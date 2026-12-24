//! Claim routing — sender-published pointers that let recipients
//! discover messages via a third-party "provider" zone.
//!
//! Mirrors the M9/M10 claim surface in `dmp/client/client.py` (the
//! `publish_claim` block at line 794 + the `receive_claims` block at
//! line 1253). A claim record is the wire-level "I delivered a
//! message for you, here's where to find it" pointer that the sender
//! drops at a well-known DNS name under a provider zone the recipient
//! is listening on. The receiver walks claim slots at the providers
//! they trust, parses + verifies signatures, fetches the corresponding
//! manifests from the sender's home zone, and decrypts as usual.
//!
//! Scope here is the M9/M10 client-side flow:
//!
//!   * [`DmpClient::publish_claim`]  — sign + publish one claim record
//!     at a single provider zone.
//!   * [`DmpClient::send_message_with_claim`] — wrap [`DmpClient::send_message`]
//!     to also publish a claim at every provider zone the caller
//!     supplies. Manifest-publish failures bubble up as before; claim-
//!     publish failures are best-effort and logged via `tracing`.
//!   * [`DmpClient::receive_via_claim`] — poll claim records at one
//!     provider zone, fetch the referenced manifest from the sender's
//!     mailbox zone, decrypt, and route the result through the same
//!     pinned-vs-TOFU-vs-intro-queue gate as [`DmpClient::receive_messages`].
//!
//! Provider selection (`select_providers` from
//! `dmp/client/claim_routing.py`) lives at the heartbeat layer and
//! belongs to a future milestone — callers pass pre-ranked zones in.

use std::collections::HashSet;

use dnsmesh_core::claim::{claim_rrset_name, ClaimRecord, MAX_SLOT};
use dnsmesh_core::crypto::derive_user_id;
use dnsmesh_core::manifest::SlotManifest;
use dnsmesh_net::DnsRecordWriter;

use crate::addressing::{
    slot_domain, slot_for_msg_id, DEFAULT_TTL_SECONDS, MAX_MESSAGE_TTL_SECONDS,
    MIN_MESSAGE_TTL_SECONDS,
};
use crate::client::DmpClient;
use crate::error::ClientError;
use crate::receive::{query_slots, Dropped, Handoff, InboxMessage, Received, SlotAnswer, Standing};

/// Acceptable clock skew when verifying inbound claim freshness. Matches
/// the Python default in `dmp/core/claim.py` (60 seconds).
const CLAIM_TS_SKEW_SECONDS: u64 = 60;

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One provider zone whose claim record could not be published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimFailure {
    pub provider_zone: String,
    pub reason: String,
}

/// Outcome of [`DmpClient::send_message_with_claim`].
///
/// A non-empty `claim_failures` means the message was delivered but is not
/// discoverable through those zones, so a recipient who has not pinned the
/// sender will never see it. That is a partial success and callers are
/// expected to surface it.
#[derive(Debug, Clone)]
pub struct ClaimSend {
    pub msg_id: [u8; 16],
    pub claim_failures: Vec<ClaimFailure>,
    /// False when the message was encrypted to the recipient's long-term
    /// key because they had no fresh prekey, which only happens when the
    /// caller set [`SendOptions::allow_long_term_key`].
    pub forward_secret: bool,
}

/// How to send one message. See [`DmpClient::send`].
#[derive(Debug, Clone)]
pub struct SendOptions<'a> {
    /// How long the message waits for the recipient, in seconds, from
    /// [`MIN_MESSAGE_TTL_SECONDS`] to [`MAX_MESSAGE_TTL_SECONDS`].
    pub ttl_seconds: u64,
    /// Provider zones that should also carry a claim for it.
    pub claim_via: &'a [&'a str],
    /// Send even when the recipient has no fresh prekey, encrypting to
    /// their long-term key. The message then has no forward secrecy. Off by
    /// default, so such a send fails with [`ClientError::NoFreshPrekey`] and
    /// the caller can ask the user first.
    pub allow_long_term_key: bool,
}

impl Default for SendOptions<'_> {
    fn default() -> Self {
        Self {
            ttl_seconds: DEFAULT_TTL_SECONDS,
            claim_via: &[],
            allow_long_term_key: false,
        }
    }
}

pub(crate) fn check_message_ttl(ttl: u64) -> Result<(), ClientError> {
    if (MIN_MESSAGE_TTL_SECONDS..=MAX_MESSAGE_TTL_SECONDS).contains(&ttl) {
        return Ok(());
    }
    Err(ClientError::InvalidConfig(format!(
        "message lifetime must be {MIN_MESSAGE_TTL_SECONDS} to \
         {MAX_MESSAGE_TTL_SECONDS} seconds, got {ttl}",
    )))
}

impl ClaimSend {
    /// True when every requested provider zone accepted the claim.
    #[must_use]
    pub fn all_claims_published(&self) -> bool {
        self.claim_failures.is_empty()
    }
}

impl DmpClient {
    /// Sign and publish a single [`ClaimRecord`] addressed to
    /// `recipient_id` at `provider_zone`.
    ///
    /// `slot` MUST equal the manifest's slot (i.e.
    /// `slot_for_msg_id(&msg_id)`); a mismatch leaves the receiver
    /// looking at the wrong mailbox label and the message never lands.
    /// `sender_mailbox_domain` is normally `self.domain`, but the
    /// argument is exposed so a sender publishing on behalf of a
    /// foreign-zone identity can override it.
    ///
    /// Returns `true` if the writer accepted the publish.
    pub async fn publish_claim(
        &self,
        recipient_id: &[u8; 32],
        slot: u8,
        msg_id: &[u8; 16],
        exp: u64,
        provider_zone: &str,
    ) -> Result<bool, ClientError> {
        self.publish_claim_through(
            self.writer.as_ref(),
            recipient_id,
            slot,
            msg_id,
            exp,
            provider_zone,
        )
        .await
    }

    async fn publish_claim_through(
        &self,
        writer: &dyn DnsRecordWriter,
        recipient_id: &[u8; 32],
        slot: u8,
        msg_id: &[u8; 16],
        exp: u64,
        provider_zone: &str,
    ) -> Result<bool, ClientError> {
        if slot > MAX_SLOT {
            return Err(ClientError::InvalidConfig(format!(
                "publish_claim: slot {slot} exceeds MAX_SLOT ({MAX_SLOT})",
            )));
        }
        let now = unix_now();
        if exp <= now {
            return Err(ClientError::InvalidConfig(format!(
                "publish_claim: exp {exp} is not in the future (now={now})",
            )));
        }
        let claim = ClaimRecord {
            msg_id: *msg_id,
            sender_spk: self.crypto.signing_public_key_bytes(),
            sender_mailbox_domain: self.domain.clone(),
            slot,
            ts: now,
            exp,
        };
        let wire = claim
            .sign(&self.crypto)
            .map_err(|e| ClientError::InvalidConfig(format!("claim sign: {e}")))?;
        let name = claim_rrset_name(recipient_id, slot, provider_zone)
            .map_err(|e| ClientError::InvalidConfig(format!("claim_rrset_name: {e}")))?;
        let ttl_u32 = u32::try_from(exp.saturating_sub(now)).unwrap_or(u32::MAX);
        let ok = writer.publish_txt_record(&name, &wire, ttl_u32).await?;
        Ok(ok)
    }

    /// [`Self::send`] with the default lifetime and a claim at every zone in
    /// `provider_zones`.
    pub async fn send_message_with_claim(
        &self,
        recipient: &str,
        plaintext: &[u8],
        provider_zones: &[&str],
    ) -> Result<ClaimSend, ClientError> {
        let options = SendOptions {
            claim_via: provider_zones,
            ..SendOptions::default()
        };
        self.send(recipient, plaintext, &options).await
    }

    /// Send a message to a pinned contact, then publish a claim record for
    /// it at every zone in `options.claim_via`. `recipient` is given as for
    /// [`Self::send_message`].
    ///
    /// Manifest-publish failures bubble up. Claim-publish failures are
    /// best-effort and logged via `tracing::warn!` — a recipient that
    /// reaches us through any other channel (own-zone walk, a different
    /// provider) still gets the message, so a single provider being
    /// down shouldn't block delivery. Mirrors Python's
    /// `claim_outcomes` accumulator semantics: per-provider success or
    /// failure, message itself proceeds.
    ///
    /// Returns the same 16-byte `msg_id` as [`Self::send_message`].
    /// The message itself is delivered even when a claim fails to publish;
    /// the claim only affects whether an un-pinned recipient can *discover*
    /// it. Failures are returned rather than logged and dropped, because
    /// the caller asked for those providers explicitly and a silent no-op
    /// looks identical to success.
    pub async fn send(
        &self,
        recipient: &str,
        plaintext: &[u8],
        options: &SendOptions<'_>,
    ) -> Result<ClaimSend, ClientError> {
        let ttl = options.ttl_seconds;
        check_message_ttl(ttl)?;
        // The message and its claims share one expiry, so a claim does not
        // outlast its message.
        let now = unix_now();
        let exp = now.saturating_add(ttl);
        // Resolved once, so the message and its claims cannot end up
        // addressed to different people.
        let contact = self.resolve_contact(recipient)?;
        let sealed = self
            .publish_message(&contact, plaintext, now, exp, options.allow_long_term_key)
            .await?;
        let msg_id = sealed.msg_id;
        let claim_failures = self
            .publish_claims(
                self.writer.as_ref(),
                &derive_user_id(&contact.x25519_pk),
                &msg_id,
                exp,
                options.claim_via,
            )
            .await?;
        Ok(ClaimSend {
            msg_id,
            claim_failures,
            forward_secret: sealed.forward_secret,
        })
    }

    /// Publish a claim for a message at every zone in `zones`. Returns the
    /// zones that did not take it.
    pub(crate) async fn publish_claims(
        &self,
        writer: &dyn DnsRecordWriter,
        recipient_id: &[u8; 32],
        msg_id: &[u8; 16],
        exp: u64,
        zones: &[&str],
    ) -> Result<Vec<ClaimFailure>, ClientError> {
        // `slot_for_msg_id` returns a u32 because the manifest helpers
        // build DNS labels from it; ClaimRecord.slot is u8 because
        // claim labels share the same 0..=MAX_SLOT (9) space. The
        // narrowing is bounded — slot_for_msg_id is `% SLOT_COUNT` so
        // the result always fits.
        let slot_u32 = slot_for_msg_id(msg_id);
        let slot = u8::try_from(slot_u32).map_err(|_| {
            ClientError::InvalidConfig(format!(
                "send: slot {slot_u32} from slot_for_msg_id does not fit in u8",
            ))
        })?;
        let mut claim_failures = Vec::new();
        for zone in zones {
            match self
                .publish_claim_through(writer, recipient_id, slot, msg_id, exp, zone)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    // The writer declined without erroring. In practice this
                    // is a zone the configured TSIG key has no authority
                    // over, which is the common case when the provider zone
                    // belongs to a node you have not registered with.
                    tracing::warn!(provider = zone, "claim publish reported writer-no-op");
                    claim_failures.push(ClaimFailure {
                        provider_zone: (*zone).to_string(),
                        reason: "the configured publish credentials cannot write to this zone"
                            .to_string(),
                    });
                }
                Err(e) => {
                    tracing::warn!(provider = zone, error = %e, "claim publish failed");
                    claim_failures.push(ClaimFailure {
                        provider_zone: (*zone).to_string(),
                        reason: e.to_string(),
                    });
                }
            }
        }
        Ok(claim_failures)
    }

    /// Walk every claim slot at `provider_zone` for messages addressed
    /// to this client, fetch + decrypt each referenced manifest, and
    /// return the deliverable inbox messages.
    ///
    /// A claim whose manifest cannot be looked up is skipped and stays
    /// unseen, so the next call tries it again. Messages are marked as seen
    /// when the check ends, just before they are returned, so once one is
    /// opened this returns it, even if a later lookup fails: the error is
    /// logged, not returned. With nothing opened the error is returned. A
    /// call that is stopped part way marks nothing it had not handed over.
    ///
    /// Routing semantics match [`Self::receive_messages`]:
    ///
    /// * Replay-cache dedup keyed on `(sender_spk, msg_id)`.
    /// * Pinned-contacts mode + pinned sender → inbox.
    /// * Pinned-contacts mode + un-pinned + denylisted → drop.
    /// * Pinned-contacts mode + un-pinned + un-denylisted → quarantine
    ///   in the intro queue.
    /// * TOFU mode (zero pinned contacts, no group) → inbox.
    /// * Group message → the group rules, whoever sent it.
    ///
    /// Manifests are looked up at `claim.sender_mailbox_domain` (NOT
    /// `provider_zone`) — same chunk-zone integrity rule as
    /// `receive_messages`. A claim that lies about its
    /// `sender_mailbox_domain` would just send the receiver looking
    /// for chunks under the wrong zone and the fetch would miss; the
    /// signature still has to verify against the sender_spk.
    pub async fn receive_via_claim(
        &self,
        provider_zone: &str,
    ) -> Result<Vec<InboxMessage>, ClientError> {
        keep_opened(self.receive_via_claim_reporting(provider_zone).await?)
    }

    /// [`Self::receive_via_claim`], also saying which messages could not be
    /// checked, so the caller can show it. The messages returned are marked
    /// as seen whether or not there is an error.
    pub async fn receive_via_claim_reporting(
        &self,
        provider_zone: &str,
    ) -> Result<Received, ClientError> {
        if provider_zone.is_empty() {
            return Err(ClientError::InvalidConfig(
                "receive_via_claim: provider_zone must not be empty".to_string(),
            ));
        }

        self.prekeys.cleanup_expired()?;
        let listed = self.list_contacts().await?;
        let pinned: HashSet<[u8; 32]> = listed.iter().map(|c| c.ed25519_spk).collect();
        let groups = self.group_store.list()?;
        let group_peers = self.group_peers(&groups);
        let tofu_mode = pinned.is_empty() && !Self::in_a_group(&groups);

        let answers = self.read_claim_slots(provider_zone).await?;

        let now = unix_now();
        let mut opened = Handoff::default();
        let mut unpublished: HashSet<u32> = HashSet::new();
        let mut failures = Failures::default();

        for (slot, records) in (0..=MAX_SLOT).zip(answers) {
            for record in &records.unwrap_or_default() {
                // One message failing leaves it unseen and does not stop the rest.
                let checked: Result<(), ClientError> = async {
                    let Some(claim) =
                        ClaimRecord::parse_and_verify(record, Some(now), CLAIM_TS_SKEW_SECONDS)
                    else {
                        return Ok(());
                    };
                    // Embedded slot in the claim must match the slot label
                    // it was published at — otherwise we'd be willing to
                    // honor a record that happened to land under a wrong
                    // label.
                    if claim.slot != slot {
                        return Ok(());
                    }
                    let in_pinned_set = pinned.contains(&claim.sender_spk);
                    let rotation_accepted =
                        if !in_pinned_set && !tofu_mode && self.rotation_chain_enabled {
                            crate::rotation_chain::rotation_manifest_accepted(
                                &self.reader,
                                &listed,
                                &claim.sender_spk,
                            )
                            .await?
                        } else {
                            false
                        };
                    let quarantine = !tofu_mode && !in_pinned_set && !rotation_accepted;
                    let blocked = !in_pinned_set
                        && !rotation_accepted
                        && self.intro_queue.is_blocked(&claim.sender_spk)?;
                    if quarantine && blocked && !group_peers.contains(&claim.sender_spk) {
                        return Ok(());
                    }
                    if in_pinned_set
                        && self.rotation_chain_enabled
                        && crate::rotation_chain::rotation_manifest_revoked(
                            &self.reader,
                            &listed,
                            &claim.sender_spk,
                        )
                        .await?
                    {
                        return Ok(());
                    }
                    if opened.holds(&claim.sender_spk, &claim.msg_id)
                        || self
                            .replay_cache
                            .has_seen(&claim.sender_spk, &claim.msg_id)?
                    {
                        return Ok(());
                    }
                    let found = self
                        .lookup_manifest_for_claim(&claim, &claim.sender_mailbox_domain)
                        .await;
                    let Some(manifest) = found? else {
                        return Ok(());
                    };
                    if manifest.is_expired(Some(now)) {
                        return Ok(());
                    }
                    let Some(decoded) = self
                        .fetch_and_decrypt(&manifest, &claim.sender_mailbox_domain)
                        .await
                    else {
                        return Ok(());
                    };
                    let standing = Standing {
                        quarantine,
                        blocked,
                    };
                    if !self.settle(&manifest, decoded, standing, &groups, &mut opened)? {
                        return Ok(());
                    }
                    // Last, for the same reason as in `receive_messages`.
                    if unpublished.insert(manifest.prekey_id) {
                        self.unpublish_prekey(manifest.prekey_id).await;
                    }
                    Ok(())
                }
                .await;
                failures.note(checked);
            }
        }
        let delivered = self.hand_over(opened, &mut failures);
        Ok(failures.with(delivered))
    }

    /// The claim RRsets at every slot of `provider_zone`, in slot order.
    async fn read_claim_slots(&self, provider_zone: &str) -> Result<Vec<SlotAnswer>, ClientError> {
        let names = (0..=MAX_SLOT)
            .map(|slot| claim_rrset_name(&self.user_id, slot, provider_zone))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| ClientError::InvalidConfig(format!("claim_rrset_name: {e}")))?;
        Ok(query_slots(&self.reader, names)
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?)
    }

    /// Look up the manifest referenced by `claim` at the sender's
    /// mailbox zone and validate the cross-references against the
    /// claim. Returns `Ok(None)` if no record at the slot resolves to
    /// a verified manifest matching this claim.
    async fn lookup_manifest_for_claim(
        &self,
        claim: &ClaimRecord,
        sender_zone: &str,
    ) -> Result<Option<SlotManifest>, ClientError> {
        let slot_name = slot_domain(&self.user_id, u32::from(claim.slot), sender_zone);
        let Some(records) = self.reader.query_txt_record(&slot_name).await? else {
            return Ok(None);
        };
        for record in &records {
            let Some((manifest, _sig)) = SlotManifest::parse_and_verify(record) else {
                continue;
            };
            // The claim's (msg_id, sender_spk) MUST match the manifest
            // the receiver is about to act on. Without these checks an
            // attacker who controls the sender's published slot RRset
            // could swap in a different message and our claim path
            // would obediently fetch + decrypt it.
            if manifest.msg_id != claim.msg_id {
                continue;
            }
            if manifest.sender_spk != claim.sender_spk {
                continue;
            }
            if manifest.recipient_id != self.user_id {
                continue;
            }
            return Ok(Some(manifest));
        }
        Ok(None)
    }
}

/// The messages a check could not finish with. Each is left unseen, so it
/// comes again on the next check, and the rest of the check goes on.
#[derive(Default)]
pub(crate) struct Failures {
    count: usize,
    first: Option<ClientError>,
}

impl Failures {
    pub(crate) fn note(&mut self, checked: Result<(), ClientError>) {
        if let Err(e) = checked {
            tracing::warn!(error = %e, "a message could not be checked");
            self.count += 1;
            self.first.get_or_insert(e);
        }
    }

    pub(crate) fn with(self, messages: Vec<InboxMessage>) -> Received {
        Received {
            dropped: Dropped::default(),
            messages,
            unchecked: self.count,
            error: self.first,
        }
    }
}

/// The opened messages, for a caller that takes only messages. They are
/// already marked as seen, so they are returned even when others could not
/// be checked. Only a check that opened nothing returns the error.
pub(crate) fn keep_opened(received: Received) -> Result<Vec<InboxMessage>, ClientError> {
    match received.error {
        Some(e) if received.messages.is_empty() => Err(e),
        _ => Ok(received.messages),
    }
}
