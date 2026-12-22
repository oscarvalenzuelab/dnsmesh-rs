//! Unpublish — DNS UPDATE deletes for every name this client owns.
//!
//! When a user wants to "delete this identity", `rm ~/.dmp` only kills
//! local state — published records keep resolving until they TTL out
//! (24h). This module sweeps the writer with DNS UPDATE deletes against
//! every name we know we published under: the identity record, the
//! prekey RRset, all 10 mailbox slots, and the rotation/revocation
//! RRset. Chunk records aren't tracked locally (we don't keep a list
//! of msg-keys we've published for); they expire on their own.
//!
//! The `purge` flow that wipes local state on top of this lives in
//! the CLI layer (commands/purge.rs) — keeping that out of the SDK
//! since "delete my sqlite db" isn't a network operation.

use dnsmesh_core::identity::{identity_domain, IdentityRecord};
use dnsmesh_core::manifest::SlotManifest;
use dnsmesh_core::prekeys::{prekey_rrset_name, Prekey};
use dnsmesh_core::revocation::RevocationRecord;
use dnsmesh_core::rotation::{rotation_rrset_name_user_identity, RotationRecord};

use crate::addressing::{slot_domain, SLOT_COUNT};
use crate::client::DmpClient;
use crate::error::ClientError;

/// Per-name outcome of [`DmpClient::unpublish_identity`]. Operators
/// reading this can see at a glance which names are gone vs which
/// the writer rejected; the latter usually means the TSIG scope
/// doesn't include that name (and the operator should ask the node
/// admin, or wait for the records to TTL out naturally).
#[derive(Debug, Clone)]
pub struct UnpublishReport {
    /// Each entry is `(name, deleted)`. `deleted == true` means at
    /// least one of our records was found at the name and the writer
    /// accepted every delete; `false` means none of ours was found,
    /// the name could not be read, or the writer rejected a delete.
    /// The operator can grep this list for `false` to see what may
    /// still be live.
    pub deletes: Vec<(String, bool)>,
}

impl DmpClient {
    /// Delete every record this client published, by value. Returns a
    /// per-name success/failure report so the operator can see what's
    /// actually gone.
    ///
    /// Names swept (relative to `(self.username, self.domain)`):
    /// - `id-<hash16>.<domain>` — identity record
    /// - `prekeys.id-<hash12>.<domain>` — prekey RRset
    /// - `slot-{0..9}.mb-<hash12>.<domain>` — every mailbox slot
    /// - `rotate.id-<hash16>.<domain>` — rotation/revocation RRset
    ///
    /// Each name is read and only the values signed by this identity's
    /// key are deleted, each by value. Other values at the name stay: a
    /// mailbox slot holds what other people sent us, and a writer such
    /// as Cloudflare refuses a delete by name alone because it cannot
    /// tell whose records those are.
    ///
    /// Chunk records (`chunk-<num>-<key>.<domain>`) are NOT swept —
    /// we don't track the (msg_id, key) pairs locally after the
    /// initial publish. They TTL out at their original publish TTL on
    /// a node; on Cloudflare they stay until deleted by hand.
    ///
    /// Failures don't short-circuit; we sweep the whole list and
    /// report. Mirrors the "best-effort cleanup" pattern used elsewhere
    /// (unpublish_prekey in receive.rs, rotation revocation publish).
    pub async fn unpublish_identity(&self) -> Result<UnpublishReport, ClientError> {
        let spk = self.crypto.signing_public_key_bytes();
        let mut deletes: Vec<(String, bool)> = Vec::new();

        // 1. Identity record.
        let name = identity_domain(&self.username, &self.domain);
        let ok = self
            .delete_owned(&name, |v| {
                IdentityRecord::parse_and_verify(v).is_some_and(|(r, _)| r.ed25519_spk == spk)
            })
            .await;
        deletes.push((name, ok));

        // 2. Prekey RRset (every prekey we signed).
        let name = prekey_rrset_name(&self.username, &self.domain);
        let ok = self
            .delete_owned(&name, |v| Prekey::parse_and_verify(v, &spk).is_some())
            .await;
        deletes.push((name, ok));

        // 3. Every mailbox slot: only manifests we sent ourselves.
        for slot in 0..SLOT_COUNT {
            let name = slot_domain(&self.user_id, slot, &self.domain);
            let ok = self
                .delete_owned(&name, |v| {
                    SlotManifest::parse_and_verify(v).is_some_and(|(m, _)| m.sender_spk == spk)
                })
                .await;
            deletes.push((name, ok));
        }

        // 4. Rotation / revocation RRset: records about our key.
        let name = rotation_rrset_name_user_identity(&self.username, &self.domain);
        let ok = self
            .delete_owned(&name, |v| {
                RotationRecord::parse_and_verify(v, None, None, None)
                    .is_some_and(|r| r.old_spk == spk || r.new_spk == spk)
                    || RevocationRecord::parse_and_verify(v, None, None, None, None)
                        .is_some_and(|r| r.revoked_spk == spk)
            })
            .await;
        deletes.push((name, ok));

        Ok(UnpublishReport { deletes })
    }

    /// Delete, by value, each value at `name` that `owned` accepts. `true`
    /// only when at least one was found and every delete was accepted.
    async fn delete_owned(&self, name: &str, owned: impl Fn(&str) -> bool) -> bool {
        let Ok(Some(values)) = self.reader.query_txt_record(name).await else {
            return false;
        };
        let mut found = false;
        let mut all = true;
        for value in values.iter().filter(|v| owned(v)) {
            found = true;
            all &= self
                .writer
                .delete_txt_record(name, Some(value))
                .await
                .unwrap_or(false);
        }
        found && all
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use dnsmesh_core::identity::identity_domain;
    use dnsmesh_core::prekeys::prekey_rrset_name;
    use dnsmesh_core::rotation::rotation_rrset_name_user_identity;
    use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore};

    use crate::addressing::{slot_domain, SLOT_COUNT};
    use crate::{DmpClient, DmpClientConfig};

    fn salt(prefix: &str) -> Vec<u8> {
        let mut s = prefix.as_bytes().to_vec();
        while s.len() < 16 {
            s.push(b'.');
        }
        s
    }

    async fn make_client(name: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
        let cfg = DmpClientConfig {
            username: name.to_string(),
            passphrase: format!("pass-for-{name}"),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt(name)),
            db_path: None,
            writer: store.clone() as Arc<dyn DnsRecordWriter>,
            reader: store as Arc<dyn DnsRecordReader>,
            rotation_chain_enabled: false,
        };
        DmpClient::new(cfg).await.unwrap()
    }

    #[tokio::test]
    async fn unpublish_drops_identity_prekey_slots_and_rotate_rrsets() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice-unpub", store.clone()).await;

        // Publish a baseline so there's something to sweep.
        alice.publish_identity(false).await.unwrap();
        alice.refresh_prekeys(3, 3600).await.unwrap();

        // Pre-condition: identity + prekey records exist in the store.
        let id_name = identity_domain(alice.username(), alice.domain());
        let pk_name = prekey_rrset_name(alice.username(), alice.domain());
        assert!(store.query_txt_record(&id_name).await.unwrap().is_some());
        assert!(store.query_txt_record(&pk_name).await.unwrap().is_some());

        let report = alice.unpublish_identity().await.unwrap();

        // Expected length: 1 identity + 1 prekey + 10 slots + 1 rotate = 13.
        assert_eq!(report.deletes.len(), 1 + 1 + SLOT_COUNT as usize + 1);

        // Identity + prekey deletes succeeded (the records existed).
        let by_name: std::collections::HashMap<&str, bool> = report
            .deletes
            .iter()
            .map(|(n, ok)| (n.as_str(), *ok))
            .collect();
        assert_eq!(by_name.get(id_name.as_str()), Some(&true));
        assert_eq!(by_name.get(pk_name.as_str()), Some(&true));

        // Post-condition: the records are gone from the store.
        assert!(store.query_txt_record(&id_name).await.unwrap().is_none());
        assert!(store.query_txt_record(&pk_name).await.unwrap().is_none());

        // Rotation RRset entry is in the report (no records there
        // means delete returns false; that's expected post-init).
        let rotate_name = rotation_rrset_name_user_identity(alice.username(), alice.domain());
        assert!(by_name.contains_key(rotate_name.as_str()));

        // Each slot is in the report.
        for slot in 0..SLOT_COUNT {
            let n = slot_domain(&alice.user_id(), slot, alice.domain());
            assert!(
                by_name.contains_key(n.as_str()),
                "slot {slot} missing from report"
            );
        }
    }

    #[tokio::test]
    async fn unpublish_is_idempotent() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice-unpub-idem", store.clone()).await;
        alice.publish_identity(false).await.unwrap();
        // First sweep removes; second sweep is a no-op (nothing to
        // delete) but still completes without error.
        alice.unpublish_identity().await.unwrap();
        let report = alice.unpublish_identity().await.unwrap();
        // All entries report `false` since nothing was there anymore.
        for (name, ok) in &report.deletes {
            assert!(!*ok, "expected no-op delete for {name} on second sweep");
        }
    }

    /// A mailbox slot holds what other people sent us. Unpublishing our
    /// identity must leave their manifests alone.
    #[tokio::test]
    async fn unpublish_leaves_other_senders_manifests() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice-unpub-keep", store.clone()).await;
        let bob = make_client("bob-unpub-keep", store.clone()).await;
        alice.publish_identity(false).await.unwrap();
        alice.refresh_prekeys(3, 3600).await.unwrap();
        bob.publish_identity(false).await.unwrap();
        let contact = bob
            .fetch_identity("alice-unpub-keep@mesh.local")
            .await
            .unwrap();
        bob.add_contact(contact).await.unwrap();
        bob.send_message("alice-unpub-keep", b"for alice")
            .await
            .unwrap();
        let slots: Vec<String> = (0..SLOT_COUNT)
            .map(|slot| slot_domain(&alice.user_id(), slot, alice.domain()))
            .collect();
        let mut before = 0;
        for name in &slots {
            before += store
                .query_txt_record(name)
                .await
                .unwrap()
                .map_or(0, |v| v.len());
        }
        assert_eq!(before, 1);

        alice.unpublish_identity().await.unwrap();

        let mut after = 0;
        for name in &slots {
            after += store
                .query_txt_record(name)
                .await
                .unwrap()
                .map_or(0, |v| v.len());
        }
        assert_eq!(after, 1, "bob's manifest to alice was deleted");
        let id_name = identity_domain(alice.username(), alice.domain());
        assert!(store.query_txt_record(&id_name).await.unwrap().is_none());
    }

    /// A writer that refuses a delete by name alone, as Cloudflare does.
    struct RefusesDeleteByName(Arc<InMemoryDnsStore>);

    #[async_trait::async_trait]
    impl DnsRecordWriter for RefusesDeleteByName {
        async fn publish_txt_record(
            &self,
            name: &str,
            value: &str,
            ttl: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.0.publish_txt_record(name, value, ttl).await
        }

        async fn delete_txt_record(
            &self,
            name: &str,
            value: Option<&str>,
        ) -> Result<bool, dnsmesh_net::NetError> {
            if value.is_none() {
                return Ok(false);
            }
            self.0.delete_txt_record(name, value).await
        }

        /// Clearing by name is refused, so this writer has to say how a
        /// replace is done with what it does support, as the trait's
        /// default cannot: it only knows the clear was refused, not
        /// whether the name was empty, and guessing either way is how a
        /// replace comes to report a success it did not perform.
        async fn replace_txt_rrset(
            &self,
            name: &str,
            values: &[String],
            ttl_seconds: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            for existing in self.0.query_txt_record(name).await?.unwrap_or_default() {
                self.0.delete_txt_record(name, Some(&existing)).await?;
            }
            for value in values {
                if !self.0.publish_txt_record(name, value, ttl_seconds).await? {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }

    #[tokio::test]
    async fn unpublish_deletes_by_value() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = DmpClient::new(DmpClientConfig {
            username: "alice-unpub-val".to_string(),
            passphrase: "pass-for-alice-unpub-val".to_string(),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt("alice-unpub-val")),
            db_path: None,
            writer: Arc::new(RefusesDeleteByName(store.clone())),
            reader: store.clone() as Arc<dyn DnsRecordReader>,
            rotation_chain_enabled: false,
        })
        .await
        .unwrap();
        alice.publish_identity(false).await.unwrap();
        alice.refresh_prekeys(3, 3600).await.unwrap();

        let report = alice.unpublish_identity().await.unwrap();

        let id_name = identity_domain(alice.username(), alice.domain());
        let pk_name = prekey_rrset_name(alice.username(), alice.domain());
        assert!(store.query_txt_record(&id_name).await.unwrap().is_none());
        assert!(store.query_txt_record(&pk_name).await.unwrap().is_none());
        let ok: std::collections::HashMap<&str, bool> = report
            .deletes
            .iter()
            .map(|(n, ok)| (n.as_str(), *ok))
            .collect();
        assert!(ok[id_name.as_str()]);
        assert!(ok[pk_name.as_str()]);
    }
}
