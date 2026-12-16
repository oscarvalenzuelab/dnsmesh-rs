//! Contact management — fetch a user's identity record from DNS, persist a
//! contact to the local store, and list pinned contacts.

use dnsmesh_core::envelope::canonicalize_address;
use dnsmesh_core::identity::{identity_domain, parse_address, IdentityRecord};
use dnsmesh_storage::{Contact as StoredContact, NewContact};

use crate::client::DmpClient;
use crate::error::ClientError;

/// A pinned identity. Mirrors [`dnsmesh_storage::Contact`] but exposed at the
/// client API surface so callers don't have to depend on the storage crate
/// directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    /// DMP username.
    pub username: String,
    /// 32-byte X25519 encryption pubkey.
    pub x25519_pk: [u8; 32],
    /// 32-byte Ed25519 verifying key.
    pub ed25519_spk: [u8; 32],
    /// Mesh zone the contact is published under.
    pub domain: String,
}

impl Contact {
    /// Convert into the storage-layer shape. The storage `domain` column
    /// (V3) carries the per-contact zone so cross-zone receive can walk
    /// it on the next poll.
    pub(crate) fn to_new_contact(&self) -> NewContact<'_> {
        NewContact {
            username: &self.username,
            x25519_pk: &self.x25519_pk,
            ed25519_spk: &self.ed25519_spk,
            // 2A: every contact is treated as TOFU. The
            // `--require-signing-key` trust mode is exposed in 2B alongside
            // the receive path that enforces it.
            require_signing_key: false,
            domain: &self.domain,
        }
    }

    /// Promote a stored contact into the public type. The domain is read
    /// from the storage row; an empty string (V1/V2 legacy rows) is
    /// surfaced verbatim so the receive path can apply its own
    /// "treat empty as own zone" fallback at one place.
    fn from_stored(stored: StoredContact) -> Self {
        Self {
            username: stored.username,
            x25519_pk: stored.x25519_pk,
            ed25519_spk: stored.ed25519_spk,
            domain: stored.domain,
        }
    }
}

/// Canonical spelling of a zone: lowercase, no surrounding space, no
/// trailing dot. DNS names compare case-insensitively.
fn canonical_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl DmpClient {
    /// Canonical zone of a stored or supplied contact. Empty means our own
    /// zone, which is what rows written before the zone column existed hold.
    fn contact_zone(&self, domain: &str) -> String {
        let zone = canonical_zone(domain);
        if zone.is_empty() {
            canonical_zone(&self.domain)
        } else {
            zone
        }
    }

    /// Every stored row for `username` in `zone` (already canonical). The
    /// canonically spelled row comes first; rows holding an older spelling of
    /// the same zone follow it.
    fn stored_contacts(
        &self,
        username: &str,
        zone: &str,
    ) -> Result<Vec<StoredContact>, ClientError> {
        let mut rows = self.contacts.find_contacts(username)?;
        rows.retain(|c| self.contact_zone(&c.domain) == zone);
        rows.sort_by_key(|c| c.domain != zone);
        Ok(rows)
    }

    /// Find the pinned contact a caller means by `recipient`.
    ///
    /// `user@host` names exactly one contact. A bare `user` works while only
    /// one zone has that username, and is refused when several do.
    pub(crate) fn resolve_contact(&self, recipient: &str) -> Result<Contact, ClientError> {
        let not_found = || ClientError::ContactNotFound {
            username: recipient.to_string(),
        };
        let (username, zone) = if let Some((user, host)) = parse_address(recipient) {
            let zone = canonical_zone(&host);
            (user, zone)
        } else {
            let mut zones: Vec<String> = self
                .contacts
                .find_contacts(recipient)?
                .iter()
                .map(|c| self.contact_zone(&c.domain))
                .collect();
            zones.sort();
            zones.dedup();
            if zones.len() > 1 {
                return Err(ClientError::AmbiguousContact {
                    username: recipient.to_string(),
                    addresses: zones.iter().map(|z| format!("{recipient}@{z}")).collect(),
                });
            }
            (recipient.to_string(), zones.pop().ok_or_else(not_found)?)
        };
        let stored = self
            .stored_contacts(&username, &zone)?
            .into_iter()
            .next()
            .ok_or_else(not_found)?;
        Ok(Contact {
            domain: zone,
            ..Contact::from_stored(stored)
        })
    }

    /// Fetch and verify another user's [`IdentityRecord`].
    ///
    /// `address` must be in the form `user@host`; the DNS query is sent to
    /// `id-<sha256(user)[:16]>.<host>`. Verifying the signature is enough to
    /// trust the binding `(username, x25519_pk, ed25519_spk)` for the
    /// purpose of populating a contact entry — TOFU still applies once the
    /// caller pins the result via [`Self::add_contact`].
    pub async fn fetch_identity(&self, address: &str) -> Result<Contact, ClientError> {
        let (user, host) = parse_address(address).ok_or_else(|| ClientError::InvalidAddress {
            address: address.to_string(),
        })?;
        let name = identity_domain(&user, &host);
        let records = self
            .reader
            .query_txt_record(&name)
            .await?
            .ok_or_else(|| ClientError::NoRecordFound { name: name.clone() })?;
        for record in &records {
            if let Some((parsed, _sig)) = IdentityRecord::parse_and_verify(record) {
                if parsed.username != user {
                    // Verified record for a different username at this
                    // address: refuse, otherwise an attacker controlling
                    // the zone could drop someone else's signed identity
                    // here and we'd happily pin it.
                    continue;
                }
                return Ok(Contact {
                    username: parsed.username,
                    x25519_pk: parsed.x25519_pk,
                    ed25519_spk: parsed.ed25519_spk,
                    domain: host,
                });
            }
        }
        Err(ClientError::VerifyFailed { name })
    }

    /// Fetch the recipient's currently-advertised protocol versions.
    ///
    /// Looks up `id-<hash>.<contact.domain>`, parses every TXT record at
    /// the RRset, and returns the `versions` vector from the FIRST record
    /// whose `ed25519_spk` matches the pinned `contact.ed25519_spk`. The
    /// SPK filter is what makes this safe — an attacker who replaces the
    /// RRset with an unrelated record (signed under a key we haven't
    /// pinned) cannot trick us into emitting a v2 envelope.
    ///
    /// Falls back to `[1]` (v1-only) on any failure: DNS error, no
    /// matching record, or empty / malformed `versions` suffix. The
    /// fallback is conservative — a v1 wire format always works.
    pub(crate) async fn recipient_versions(&self, contact: &Contact) -> Vec<u8> {
        let name = identity_domain(&contact.username, &contact.domain);
        let Ok(Some(records)) = self.reader.query_txt_record(&name).await else {
            return vec![1];
        };
        for record in &records {
            if let Some((parsed, _sig)) = IdentityRecord::parse_and_verify(record) {
                if parsed.ed25519_spk == contact.ed25519_spk {
                    return if parsed.versions.is_empty() {
                        vec![1]
                    } else {
                        parsed.versions
                    };
                }
            }
        }
        vec![1]
    }

    /// Resolve a DMPv2 envelope `from` claim against the manifest's
    /// signing key.
    ///
    /// Returns the canonical `user@host` form ONLY when the resolved
    /// [`IdentityRecord`] at `id-<hash>.<host>` pins the same
    /// `ed25519_spk` as `expected_spk`. SPK binding is what makes the
    /// claim trustworthy — the AEAD already proved the manifest signer
    /// could decrypt with the recipient's key, and the manifest's own
    /// Ed25519 signature proves the SPK belongs to whoever wrote the
    /// slot. Tying the envelope label to that same SPK closes the loop
    /// without trusting the claim by itself.
    ///
    /// `None` on any failure: address fails canonicalization, DNS
    /// lookup fails, no record matches the expected SPK, or the matched
    /// record's username doesn't agree with the address local-part.
    /// Failure is conservative — the message still delivers, just
    /// without a trusted sender label. Transient DNS failures should
    /// not poison the cache (see [`Self::recipient_versions`] for the
    /// equivalent positive-only-cache reasoning).
    pub(crate) async fn resolve_envelope_label(
        &self,
        claimed_from: &str,
        expected_spk: &[u8; 32],
    ) -> Option<String> {
        let canonical = canonicalize_address(claimed_from)?;
        let (user, host) = parse_address(&canonical)?;
        let name = identity_domain(&user, &host);
        let records = self.reader.query_txt_record(&name).await.ok()??;
        for record in &records {
            if let Some((parsed, _sig)) = IdentityRecord::parse_and_verify(record) {
                if parsed.username == user && parsed.ed25519_spk == *expected_spk {
                    return Some(canonical);
                }
            }
        }
        None
    }

    /// Pin `contact` to the local contact store.
    ///
    /// Returns `true` if this is the first time we've pinned this address,
    /// `false` if the existing entry was overwritten with the supplied keys.
    /// The same username in another zone is a separate contact.
    ///
    /// The `async` here is API-stable scaffolding for the eventual move to
    /// `spawn_blocking` for the sqlite write.
    // unknown_lints keeps this compiling on toolchains older than the one that
    // introduced unused_async_trait_impl (Rust 1.98).
    #[allow(unknown_lints, clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn add_contact(&self, mut contact: Contact) -> Result<bool, ClientError> {
        contact.domain = self.contact_zone(&contact.domain);
        let existing = self.stored_contacts(&contact.username, &contact.domain)?;
        if let Some((first, others)) = existing.split_first() {
            if first.domain != contact.domain {
                self.contacts.set_contact_domain(
                    &first.username,
                    &first.domain,
                    &contact.domain,
                )?;
            }
            // Left behind, these would keep the old keys trusted.
            for old in others {
                self.contacts.remove_contact(&old.username, &old.domain)?;
            }
        }
        self.contacts.add_contact(contact.to_new_contact())?;
        Ok(existing.is_empty())
    }

    /// Remove a pinned contact, given as for [`Self::send_message`].
    ///
    /// Returns `false` if there was no such contact. A bare username shared
    /// by several contacts is refused rather than removing one of them.
    // unknown_lints keeps this compiling on toolchains older than the one that
    // introduced unused_async_trait_impl (Rust 1.98).
    #[allow(unknown_lints, clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn remove_contact(&self, recipient: &str) -> Result<bool, ClientError> {
        let contact = match self.resolve_contact(recipient) {
            Ok(contact) => contact,
            Err(ClientError::ContactNotFound { .. }) => return Ok(false),
            Err(e) => return Err(e),
        };
        // Every spelling goes, or the contact's keys would stay trusted.
        let mut removed = false;
        for row in self.stored_contacts(&contact.username, &contact.domain)? {
            removed |= self.contacts.remove_contact(&row.username, &row.domain)?;
        }
        Ok(removed)
    }

    /// List every pinned contact, sorted alphabetically.
    ///
    /// The contact's `domain` comes straight from the V3 storage column.
    /// Rows added before V3 (or rows added without an explicit zone)
    /// surface an empty `domain`; the receive path treats that as
    /// "use the local mesh zone" so legacy same-mesh deployments
    /// keep working without a re-add.
    ///
    /// The `async` here is API-stable scaffolding for the eventual move to
    /// `spawn_blocking` for the sqlite read.
    // unknown_lints keeps this compiling on toolchains older than the one that
    // introduced unused_async_trait_impl (Rust 1.98).
    #[allow(unknown_lints, clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn list_contacts(&self) -> Result<Vec<Contact>, ClientError> {
        let stored = self.contacts.list_contacts()?;
        Ok(stored.into_iter().map(Contact::from_stored).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_round_trips_through_new_contact() {
        let c = Contact {
            username: "alice".to_string(),
            x25519_pk: [0xAA; 32],
            ed25519_spk: [0xBB; 32],
            domain: "mesh.local".to_string(),
        };
        let nc = c.to_new_contact();
        assert_eq!(nc.username, "alice");
        assert_eq!(*nc.x25519_pk, [0xAA; 32]);
        assert_eq!(*nc.ed25519_spk, [0xBB; 32]);
        assert!(!nc.require_signing_key);
        assert_eq!(nc.domain, "mesh.local");
    }
}
