//! Identity / prekey publishing.
//!
//! Both methods write TXT records via `self.writer` and persist any
//! sender-private state via `self.prekeys`. Writes are best-effort at the
//! transport layer: if the writer rejects a record we surface the failure
//! immediately, but we don't retry — the caller (CLI / SDK) decides the
//! retry policy.

use dnsmesh_core::identity::{identity_domain, make_record};
use dnsmesh_core::prekeys::prekey_rrset_name;

use crate::addressing::{DEFAULT_PREKEY_TTL_SECONDS, OLD_NODE_PREKEY_TTL_SECONDS};
use crate::client::DmpClient;
use crate::error::ClientError;

/// TTL applied to the [`dnsmesh_core::identity::IdentityRecord`] TXT publish.
///
/// 24 hours matches the Python reference (`DMPClient.publish_identity` uses
/// the same default). Identity records are cheap to refresh, so a longer TTL
/// would just delay rotations without saving meaningful work.
pub const DEFAULT_IDENTITY_TTL_SECONDS: u32 = 86_400;

/// Most prekeys the prekey RRset advertises at once.
///
/// A node refuses any UPDATE that would leave more than
/// `DMP_MAX_VALUES_PER_NAME` values at one name, and that defaults to 64.
/// A refresh republishes the whole live pool, and the pool still holds the
/// previous batch until it expires, so without this cap a refresh of 50
/// against 59 live prekeys asked for 109 and was refused with REFUSED. The
/// prekeys left out keep their private halves until they expire, so a sender
/// that fetched one earlier can still be opened.
pub const MAX_ADVERTISED_PREKEYS: usize = 64;

impl DmpClient {
    /// Publish this client's signed [`dnsmesh_core::identity::IdentityRecord`]
    /// TXT to its identity DNS name (`id-<sha256(username)[:16]>.<domain>`).
    ///
    /// `advertise_v2 = true` adds the `versions=[1,2]` suffix so v2-aware
    /// senders may emit DMPv2 envelopes when targeting this identity.
    /// `false` keeps the record bit-identical to v1 (no versions suffix).
    pub async fn publish_identity(&self, advertise_v2: bool) -> Result<(), ClientError> {
        let versions: &[u8] = if advertise_v2 { &[1, 2] } else { &[1] };
        let record = make_record(&self.crypto, &self.username, None, versions)?;
        let wire = record.sign(&self.crypto)?;
        let name = identity_domain(&self.username, &self.domain);
        // Replace, never append. An identity owns this name outright, so a
        // republish must leave exactly one record: appending stacked seven
        // copies of one identity at a single name in a day, and a resolver
        // handing a sender the stale one points them at superseded keys.
        let ok = self
            .writer
            .replace_txt_rrset(
                &name,
                std::slice::from_ref(&wire),
                DEFAULT_IDENTITY_TTL_SECONDS,
            )
            .await?;
        if !ok {
            return Err(ClientError::PublishFailed {
                kind: "identity",
                name,
            });
        }
        Ok(())
    }

    /// Start a new activation on this computer: every prekey already held
    /// stays able to open messages sent to it but is never published again,
    /// so the next refresh advertises only prekeys made from now on. Call
    /// after taking over an account that was in use on another computer.
    /// Returns how many prekeys stopped being publishable.
    pub fn start_new_activation(&self) -> Result<u64, ClientError> {
        Ok(self.prekeys.stop_publishing_all()?)
    }

    /// Generate `count` new prekeys, sign each, publish to the prekey RRset,
    /// and persist private halves to the local prekey store.
    ///
    /// `ttl_seconds` sets the signed expiry and the stored one, and is passed
    /// to the writer as the record's TTL, matching Python `refresh_prekeys`.  Returns the
    /// number of prekeys the name now advertises, which is not just the batch
    /// this call generated: the RRset is rebuilt from the live, publishable
    /// set, so a refresh of 10 against a pool of 10 still live and
    /// publishable answers 20. Prekeys from before
    /// [`Self::start_new_activation`] still open messages but are not counted
    /// or advertised. At most
    /// [`MAX_ADVERTISED_PREKEYS`] are advertised, the ones that expire last,
    /// and `count` is capped to the same number. Also deletes private halves
    /// too old for any message to still need them.
    pub async fn refresh_prekeys(&self, count: u32, ttl_seconds: u64) -> Result<u32, ClientError> {
        let ttl = if ttl_seconds == 0 {
            DEFAULT_PREKEY_TTL_SECONDS
        } else {
            ttl_seconds
        };
        self.prekeys.cleanup_expired()?;
        match self.publish_new_prekeys(count, ttl).await {
            // A node from before prekeys could last a week caps every
            // record at a day and refuses the rest. Publish for a day there
            // rather than leave the identity with no prekeys at all. Nothing
            // signed to last longer than that is advertised, from this batch
            // or from an earlier one whose write got no answer: a prekey that
            // says it lasts a week but leaves DNS after a day looks healthy to
            // whatever decides when to refresh, right until it is gone.
            Err(e) if is_refused(&e) && ttl > OLD_NODE_PREKEY_TTL_SECONDS => {
                tracing::info!("node refused a {ttl}s prekey lifetime; publishing for a day");
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                // A minute of slack for the batch about to be made.
                self.prekeys.stop_publishing_expiring_after(
                    now.saturating_add(OLD_NODE_PREKEY_TTL_SECONDS + 60),
                )?;
                self.publish_new_prekeys(count, OLD_NODE_PREKEY_TTL_SECONDS)
                    .await
            }
            other => other,
        }
    }

    /// Make `count` prekeys lasting `ttl` seconds and advertise them.
    async fn publish_new_prekeys(&self, count: u32, ttl: u64) -> Result<u32, ClientError> {
        // u32 wide enough for u32::MAX prekeys on the wire; cap at usize for the
        // local pool generator.
        let count = (count as usize).min(MAX_ADVERTISED_PREKEYS);
        let pool = self.prekeys.generate_pool(count, ttl)?;
        let name = prekey_rrset_name(&self.username, &self.domain);
        // Saturate rather than wrap a lifetime too long for a u32.
        let ttl_u32 = u32::try_from(ttl).unwrap_or(u32::MAX);

        // Sign and store first, publish second. A prekey advertised without
        // its private half can never be opened: a sender picks it, encrypts
        // to it, and the message is dropped in silence forever. Recording the
        // wire before the write risks only the harmless direction — a private
        // key nobody uses.
        for entry in pool {
            let wire = entry.prekey.sign(&self.crypto)?;
            self.prekeys.record_wire(entry.prekey.prekey_id, &wire)?;
        }

        // Then make DNS say exactly what is held locally. Appending each new
        // batch is what let the two diverge: DNS accumulated every batch ever
        // published while the local store kept only the newest, so most of an
        // advertised pool had no private half left. Rebuilding the RRset from
        // the live set also repairs an identity that has already drifted.
        //
        // Only the newest MAX_ADVERTISED_PREKEYS: a node refuses a name holding
        // more, and refusing the whole UPDATE left the identity with nothing
        // fresh advertised at all.
        let advertised = self
            .prekeys
            .newest_publishable_ids(MAX_ADVERTISED_PREKEYS)?;
        let mut wires: Vec<(u32, String)> = Vec::with_capacity(advertised.len());
        for prekey_id in advertised {
            if let Some(wire) = self.prekeys.get_wire(prekey_id)? {
                wires.push((prekey_id, wire));
            }
        }
        let values: Vec<String> = wires.iter().map(|(_, w)| w.clone()).collect();
        let replaced = self
            .writer
            .replace_txt_rrset(&name, &values, ttl_u32)
            .await?;
        if !replaced {
            return Err(ClientError::PublishFailed {
                kind: "prekeys",
                name,
            });
        }
        let used = self.take_back_used(&name, &wires).await?;
        Ok(u32::try_from(wires.len() - used).unwrap_or(u32::MAX))
    }

    /// Delete the records of prekeys in `wires` that were used while the
    /// write was on its way. They were in the snapshot it was built from, so
    /// it put them back after opening the message took them out, and ten
    /// minutes later nothing can open a message sent to them. A prekey used
    /// after this check is taken out by the receive path itself, which
    /// deletes its record after the write has landed. Returns how many were
    /// taken out. A delete that fails is logged and the record still counts
    /// as advertised; the next refresh drops it.
    async fn take_back_used(
        &self,
        name: &str,
        wires: &[(u32, String)],
    ) -> Result<usize, ClientError> {
        // Every live prekey, not just the newest: one pushed out of the
        // newest by a batch made meanwhile is still held and still opens.
        let still: std::collections::HashSet<u32> =
            self.prekeys.list_live_ids()?.into_iter().collect();
        let mut used = 0;
        for (prekey_id, wire) in wires {
            if still.contains(prekey_id) {
                continue;
            }
            match self.writer.delete_txt_record(name, Some(wire)).await {
                Ok(true) => used += 1,
                Ok(false) => tracing::warn!(prekey_id, name, "used prekey was published again"),
                Err(e) => {
                    tracing::warn!(prekey_id, name, error = %e, "used prekey was published again");
                }
            }
        }
        Ok(used)
    }
}

/// Whether `e` is a node refusing the write.
fn is_refused(e: &ClientError) -> bool {
    matches!(e, ClientError::Net(n) if n.is_refused())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Arc;

    use dnsmesh_core::identity::IdentityRecord;
    use dnsmesh_core::prekeys::Prekey;
    use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore};

    use crate::client::DmpClientConfig;

    fn salt_bytes(prefix: &str) -> Vec<u8> {
        // Salt must be at least 8 bytes for the Argon2id wrapper to accept it.
        let mut s = prefix.as_bytes().to_vec();
        while s.len() < 16 {
            s.push(b'.');
        }
        s
    }

    async fn make_client(name: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
        let cfg = DmpClientConfig {
            username: name.to_string(),
            passphrase: format!("passphrase-for-{name}"),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes(name)),
            db_path: None,
            writer: store.clone(),
            reader: store,
            rotation_chain_enabled: false,
        };
        DmpClient::new(cfg).await.unwrap()
    }

    /// Keeps what the store holds, notes the TTL of every replace, and
    /// refuses a replace longer than `cap`, as a node from before prekeys
    /// could last a week does.
    struct CappedWriter {
        store: Arc<InMemoryDnsStore>,
        cap: u32,
        ttls: std::sync::Mutex<Vec<u32>>,
        /// The next write fails as if the node never answered.
        drop_next: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl DnsRecordWriter for CappedWriter {
        async fn publish_txt_record(
            &self,
            name: &str,
            value: &str,
            ttl_seconds: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.store
                .publish_txt_record(name, value, ttl_seconds)
                .await
        }
        async fn delete_txt_record(
            &self,
            name: &str,
            value: Option<&str>,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.store.delete_txt_record(name, value).await
        }
        async fn replace_txt_rrset(
            &self,
            name: &str,
            values: &[String],
            ttl_seconds: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.ttls.lock().unwrap().push(ttl_seconds);
            if self
                .drop_next
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Err(dnsmesh_net::NetError::Transport("timed out".to_string()));
            }
            if ttl_seconds > self.cap {
                return Err(dnsmesh_net::NetError::UpdateRejected {
                    name: name.to_string(),
                    server: "node:53".to_string(),
                    rcode: "Query Refused".to_string(),
                });
            }
            self.store
                .replace_txt_rrset(name, values, ttl_seconds)
                .await
        }
    }

    async fn client_behind(name: &str, cap: u32) -> (DmpClient, Arc<CappedWriter>) {
        let store = Arc::new(InMemoryDnsStore::new());
        let writer = Arc::new(CappedWriter {
            store: store.clone(),
            cap,
            ttls: std::sync::Mutex::new(Vec::new()),
            drop_next: std::sync::atomic::AtomicBool::new(false),
        });
        let cfg = DmpClientConfig {
            username: name.to_string(),
            passphrase: format!("passphrase-for-{name}"),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes(name)),
            db_path: None,
            writer: writer.clone(),
            reader: store,
            rotation_chain_enabled: false,
        };
        (DmpClient::new(cfg).await.unwrap(), writer)
    }

    const WEEK: u32 = 7 * 86_400;

    /// A recipient who has not opened the app for a day must still have a
    /// prekey, or senders have only the long-term key left.
    #[tokio::test]
    async fn prekeys_last_a_week_by_default() {
        let (client, writer) = client_behind("wes", WEEK).await;
        assert_eq!(client.refresh_prekeys(4, 0).await.unwrap(), 4);
        assert_eq!(*writer.ttls.lock().unwrap(), [WEEK]);
    }

    /// A node that still caps every record at a day refuses the week. The
    /// refresh then publishes for a day, as before, instead of leaving the
    /// identity with no prekeys.
    #[tokio::test]
    async fn a_node_that_refuses_a_week_gets_a_day() {
        let (client, writer) = client_behind("olga", 86_400).await;
        assert_eq!(client.refresh_prekeys(4, 0).await.unwrap(), 4);
        assert_eq!(*writer.ttls.lock().unwrap(), [WEEK, 86_400]);
        let name = prekey_rrset_name(&client.username, &client.domain);
        let held = client
            .reader
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.len(), 4);
        // The signed expiry has to match too. A prekey that says it lasts a
        // week but leaves DNS after a day looks healthy to anything checking
        // when to refresh, right until it is gone.
        assert_signed_for_a_day(&client, &held);
    }

    /// Every prekey in `held` is signed to expire about a day from now.
    fn assert_signed_for_a_day(client: &DmpClient, held: &[String]) {
        let spk = client.crypto.signing_public_key_bytes();
        let day_on = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 86_400;
        for wire in held {
            let pk = Prekey::parse_and_verify(wire, &spk).expect("prekey verifies");
            assert!(
                pk.exp + 60 >= day_on && pk.exp <= day_on + 60,
                "signed to expire {}s from a day on",
                i128::from(pk.exp) - i128::from(day_on)
            );
        }
    }

    /// A week-long batch whose write got no answer is not advertised later
    /// either, when the node turns out to refuse a week.
    #[tokio::test]
    async fn a_batch_that_got_no_answer_does_not_come_back_on_an_old_node() {
        let (client, writer) = client_behind("tess", 86_400).await;
        writer
            .drop_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(client.refresh_prekeys(4, 0).await.is_err());

        assert_eq!(client.refresh_prekeys(4, 0).await.unwrap(), 4);

        let name = prekey_rrset_name(&client.username, &client.domain);
        let held = client
            .reader
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.len(), 4);
        assert_signed_for_a_day(&client, &held);
    }

    /// Only a refusal of the longer lifetime is retried. A day that is
    /// refused is a real failure and is reported.
    #[tokio::test]
    async fn a_refused_day_is_not_retried() {
        let (client, writer) = client_behind("ray", 3_600).await;
        assert!(client.refresh_prekeys(4, 86_400).await.is_err());
        assert_eq!(*writer.ttls.lock().unwrap(), [86_400]);
    }

    #[tokio::test]
    async fn publish_identity_writes_a_verifiable_record() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("alice", store.clone()).await;
        client.publish_identity(false).await.unwrap();
        let name = identity_domain(&client.username, &client.domain);
        let records = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(records.len(), 1);
        let (parsed, _sig) =
            IdentityRecord::parse_and_verify(&records[0]).expect("identity record must verify");
        assert_eq!(parsed.username, "alice");
        assert_eq!(
            parsed.x25519_pk,
            client.crypto.public_key_bytes(),
            "published x25519_pk must match the local identity",
        );
    }

    /// An identity owns its DNS name outright, so a republish must leave one
    /// record. Appending stacked seven copies of one identity at a single
    /// name in a day on a real deployment; a resolver then hands a sender
    /// whichever it likes, which may advertise superseded keys.
    ///
    /// The two publishes here differ in their advertised versions, so they are
    /// distinct records: byte-identical ones collapse into a single RR on
    /// their own and would prove nothing.
    #[tokio::test]
    async fn republishing_an_identity_leaves_exactly_one_record() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("carol", store.clone()).await;
        let name = identity_domain(&client.username, &client.domain);

        client.publish_identity(false).await.unwrap();
        client.publish_identity(true).await.unwrap();

        let records = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(
            records.len(),
            1,
            "republishing must replace the identity record, not stack a \
             superseded copy beside it",
        );
        let parsed = IdentityRecord::parse_and_verify(&records[0])
            .expect("identity record must verify")
            .0;
        assert_eq!(parsed.username, "carol");
        assert!(
            parsed.versions.contains(&2),
            "the surviving record must be the newest one published",
        );
    }

    /// The regression this file exists for. A prekey advertised in DNS whose
    /// private half is not held locally cannot be opened by anybody: the
    /// sender encrypts to it, and the message is dropped in silence, forever.
    ///
    /// Receiving a message retires the prekey it used, for forward secrecy, so
    /// the private half leaves the live set almost at once. Refreshing used to
    /// only append, so the retired prekey stayed advertised with nothing left
    /// to open it. Measured on a real identity: 64 advertised, 50 held, 14 in
    /// both, and every one of nine real messages picked an orphan.
    #[tokio::test]
    async fn a_used_prekey_stops_being_advertised() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("dave", store.clone()).await;
        let name = prekey_rrset_name(&client.username, &client.domain);
        let spk = client.crypto.signing_public_key_bytes();

        client.refresh_prekeys(4, 3600).await.unwrap();

        // Opening a message retires the prekey it arrived on.
        let used = client.prekeys.list_live_ids().unwrap()[0];
        assert!(client.prekeys.retire(used).unwrap(), "retire must find it");

        client.refresh_prekeys(4, 3600).await.unwrap();

        let advertised: Vec<u32> = store
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap()
            .iter()
            .map(|r| {
                Prekey::parse_and_verify(r, &spk)
                    .expect("advertised prekey must verify")
                    .prekey_id
            })
            .collect();

        assert!(
            !advertised.contains(&used),
            "prekey {used} was used and is no longer held, yet DNS still \
             advertises it: every message a sender encrypts to it is lost",
        );

        // And the sets must match exactly in both directions: an orphan loses
        // mail, and a held key left unadvertised is capacity thrown away.
        let mut live = client.prekeys.list_live_ids().unwrap();
        let mut seen = advertised.clone();
        live.sort_unstable();
        seen.sort_unstable();
        assert_eq!(
            seen, live,
            "DNS must advertise exactly the prekeys held locally",
        );
    }

    /// A take-over starts a new activation: the refresh after it publishes
    /// only prekeys made after it, even though the old ones expire later and
    /// are still held to open messages already sent to them.
    #[tokio::test]
    async fn refresh_after_new_activation_publishes_only_new_prekeys() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("fay", store.clone()).await;
        let name = prekey_rrset_name(&client.username, &client.domain);
        let spk = client.crypto.signing_public_key_bytes();

        client.refresh_prekeys(50, 7200).await.unwrap();
        let old: HashSet<u32> = client
            .prekeys
            .list_live_ids()
            .unwrap()
            .into_iter()
            .collect();
        assert_eq!(client.start_new_activation().unwrap(), 50);
        client.refresh_prekeys(50, 3600).await.unwrap();

        let advertised: HashSet<u32> = store
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap()
            .iter()
            .map(|r| {
                Prekey::parse_and_verify(r, &spk)
                    .expect("advertised prekey must verify")
                    .prekey_id
            })
            .collect();
        assert_eq!(advertised.len(), 50);
        assert!(
            advertised.is_disjoint(&old),
            "a prekey from before the take-over is advertised again",
        );
    }

    /// The app's own refresh, done twice inside one prekey lifetime: 50, then
    /// 50 more while the first 50 are still live. The second refresh used to
    /// write all 100 to the name, and a node refuses any name left holding more
    /// than 64 values, so the user got REFUSED and nothing fresh was advertised.
    /// Measured on dmp.dnsmesh.io, 2026-12-22.
    #[tokio::test]
    async fn a_second_refresh_advertises_at_most_the_node_limit_newest_first() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("erin", store.clone()).await;
        let name = prekey_rrset_name(&client.username, &client.domain);
        let spk = client.crypto.signing_public_key_bytes();

        // The second batch must expire later than the first, as it does in
        // real use (the first batch is hours old by then), so "newest" has a
        // single right answer.
        client.refresh_prekeys(50, 3600).await.unwrap();
        let first: HashSet<u32> = client
            .prekeys
            .list_live_ids()
            .unwrap()
            .into_iter()
            .collect();
        let n = client.refresh_prekeys(50, 7200).await.unwrap();
        let held: HashSet<u32> = client
            .prekeys
            .list_live_ids()
            .unwrap()
            .into_iter()
            .collect();
        let second: HashSet<u32> = held.difference(&first).copied().collect();
        assert_eq!(
            second.len(),
            50,
            "the second refresh must add 50 new prekeys"
        );

        let advertised: HashSet<u32> = store
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap()
            .iter()
            .map(|r| {
                Prekey::parse_and_verify(r, &spk)
                    .expect("advertised prekey must verify")
                    .prekey_id
            })
            .collect();

        assert_eq!(
            advertised.len(),
            MAX_ADVERTISED_PREKEYS,
            "a node refuses a name holding more than {MAX_ADVERTISED_PREKEYS} values",
        );
        assert_eq!(
            n as usize,
            advertised.len(),
            "the return value is what was advertised"
        );
        assert!(
            second.is_subset(&advertised),
            "every prekey from the newer batch must be advertised before any older one",
        );
        // The direction that loses mail: never advertise a key not held.
        assert!(
            advertised.is_subset(&held),
            "DNS advertises a prekey whose private half is not held locally",
        );
    }

    #[tokio::test]
    async fn refresh_prekeys_never_generates_more_than_it_can_advertise() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("frank", store.clone()).await;
        let n = client.refresh_prekeys(100, 3600).await.unwrap();
        assert_eq!(n as usize, MAX_ADVERTISED_PREKEYS);
        assert_eq!(
            client.prekeys.count_live().unwrap(),
            MAX_ADVERTISED_PREKEYS as u64,
            "prekeys beyond the advertised limit would be generated, held and never used",
        );
    }

    #[tokio::test]
    async fn refresh_prekeys_publishes_and_records_wire_bytes() {
        let store = Arc::new(InMemoryDnsStore::new());
        let client = make_client("bob", store.clone()).await;
        let n = client.refresh_prekeys(5, 3600).await.unwrap();
        assert_eq!(n, 5);
        let name = prekey_rrset_name(&client.username, &client.domain);
        let records = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(records.len(), 5);
        let spk = client.crypto.signing_public_key_bytes();
        for r in &records {
            assert!(
                Prekey::parse_and_verify(r, &spk).is_some(),
                "every published prekey must verify under the publisher's spk",
            );
        }
        // wire-record persistence: every live prekey id should round-trip through
        // get_wire so the right TXT is deleted once the prekey is used.
        for id in client.prekeys.list_live_ids().unwrap() {
            assert!(client.prekeys.get_wire(id).unwrap().is_some());
        }
    }

    #[tokio::test]
    async fn opening_a_message_retires_its_prekey() {
        let store = Arc::new(InMemoryDnsStore::new());
        let bob = make_client("bob", store).await;
        bob.publish_identity(false).await.unwrap();
        bob.refresh_prekeys(1, 3600).await.unwrap();
        let contact = bob.fetch_identity("bob@mesh.local").await.unwrap();
        bob.add_contact(contact).await.unwrap();
        bob.send_message("bob@mesh.local", b"hi").await.unwrap();
        assert_eq!(bob.prekeys.count_live().unwrap(), 1);
        assert_eq!(bob.receive_messages().await.unwrap().len(), 1);
        assert_eq!(bob.prekeys.count_live().unwrap(), 0);
    }

    /// On a computer that is not the one in use, opening a message still
    /// retires the prekey's private half locally (forward secrecy is
    /// unchanged), but nothing is deleted on the node: the write gate
    /// refuses it, and the record stays for the computer in use to manage.
    #[tokio::test]
    async fn opening_a_message_when_not_in_use_retires_locally_only() {
        let (store, name, before) = open_one_message(false).await;
        assert_eq!(
            store.query_txt_record(&name).await.unwrap().unwrap(),
            before,
            "a computer not in use deleted a record on the node"
        );
    }

    /// The control for the test above: the same receive on the computer in
    /// use does unpublish the prekey, so the test above sees the gate at
    /// work and not a receive that never tries to delete.
    #[tokio::test]
    async fn opening_a_message_in_use_unpublishes_the_prekey() {
        let (store, name, _) = open_one_message(true).await;
        let after = store.query_txt_record(&name).await.unwrap();
        assert!(
            after.as_ref().is_none_or(Vec::is_empty),
            "the used prekey is still advertised: {after:?}"
        );
    }

    /// One computer sends itself one message on a prekey, then opens it
    /// with the write gate set to `in_use_when_opening`. Returns the store,
    /// the prekey name and the RRset before opening.
    async fn open_one_message(
        in_use_when_opening: bool,
    ) -> (Arc<InMemoryDnsStore>, String, Vec<String>) {
        use dnsmesh_net::GatedWriter;
        use std::sync::atomic::{AtomicBool, Ordering};

        let store = Arc::new(InMemoryDnsStore::new());
        let in_use = Arc::new(AtomicBool::new(true));
        let gated: Arc<dyn DnsRecordWriter> =
            Arc::new(GatedWriter::new(store.clone(), in_use.clone()));
        let cfg = DmpClientConfig {
            username: "gus".to_string(),
            passphrase: "passphrase-for-gus".to_string(),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes("gus")),
            db_path: None,
            writer: gated,
            reader: store.clone(),
            rotation_chain_enabled: false,
        };
        let gus = DmpClient::new(cfg).await.unwrap();
        gus.publish_identity(false).await.unwrap();
        gus.refresh_prekeys(1, 3600).await.unwrap();
        let contact = gus.fetch_identity("gus@mesh.local").await.unwrap();
        gus.add_contact(contact).await.unwrap();
        gus.send_message("gus@mesh.local", b"hi").await.unwrap();
        let name = prekey_rrset_name(&gus.username, &gus.domain);
        let before = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(before.len(), 1);

        in_use.store(in_use_when_opening, Ordering::SeqCst);
        let got = gus.receive_messages().await.unwrap();
        assert_eq!(got.len(), 1, "the message must still be delivered");
        assert_eq!(
            gus.prekeys.count_live().unwrap(),
            0,
            "the private half must still be retired locally"
        );
        (store, name, before)
    }

    type RaceHook =
        Box<dyn FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

    /// Runs `before_replace` once, inside the next replace and before it
    /// lands, as a message being opened during a refresh would.
    struct RacingWriter {
        store: Arc<InMemoryDnsStore>,
        before_replace: std::sync::Mutex<Option<RaceHook>>,
        /// Every delete answers that nothing was deleted.
        refuse_deletes: std::sync::atomic::AtomicBool,
        /// Values every delete was asked to remove.
        deletes: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl DnsRecordWriter for RacingWriter {
        async fn publish_txt_record(
            &self,
            name: &str,
            value: &str,
            ttl_seconds: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.store
                .publish_txt_record(name, value, ttl_seconds)
                .await
        }
        async fn delete_txt_record(
            &self,
            name: &str,
            value: Option<&str>,
        ) -> Result<bool, dnsmesh_net::NetError> {
            if let Some(v) = value {
                self.deletes.lock().unwrap().push(v.to_string());
            }
            if self
                .refuse_deletes
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(false);
            }
            self.store.delete_txt_record(name, value).await
        }
        async fn replace_txt_rrset(
            &self,
            name: &str,
            values: &[String],
            ttl_seconds: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            let hook = self.before_replace.lock().unwrap().take();
            if let Some(hook) = hook {
                hook().await;
            }
            self.store
                .replace_txt_rrset(name, values, ttl_seconds)
                .await
        }
    }

    /// A prekey used while a refresh is writing was in the refresh's
    /// snapshot, so the write puts it back after the receive path took it
    /// out. Ten minutes later nothing can open a message sent to it, and it
    /// stays advertised until the next refresh.
    #[tokio::test]
    async fn a_prekey_used_during_a_refresh_is_not_put_back() {
        let store = Arc::new(InMemoryDnsStore::new());
        let writer = Arc::new(RacingWriter {
            store: store.clone(),
            before_replace: std::sync::Mutex::new(None),
            refuse_deletes: std::sync::atomic::AtomicBool::new(false),
            deletes: std::sync::Mutex::new(Vec::new()),
        });
        let cfg = DmpClientConfig {
            username: "rita".to_string(),
            passphrase: "passphrase-for-rita".to_string(),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes("rita")),
            db_path: None,
            writer: writer.clone(),
            reader: store.clone(),
            rotation_chain_enabled: false,
        };
        let client = Arc::new(DmpClient::new(cfg).await.unwrap());
        let name = prekey_rrset_name(&client.username, &client.domain);
        let spk = client.crypto.signing_public_key_bytes();
        client.refresh_prekeys(4, 3600).await.unwrap();

        let used = client.prekeys.list_live_ids().unwrap()[0];
        let used_wire = client.prekeys.get_wire(used).unwrap().unwrap();
        let weak = Arc::downgrade(&client);
        let race_store = store.clone();
        let race_name = name.clone();
        *writer.before_replace.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                // What opening a message does: retire the prekey, then delete
                // its record. Both land before the refresh's write does.
                let client = weak.upgrade().unwrap();
                assert!(client.prekeys.retire(used).unwrap());
                let deleted = race_store
                    .delete_txt_record(&race_name, Some(&used_wire))
                    .await;
                assert!(deleted.unwrap());
            })
        }));

        let advertised_count = client.refresh_prekeys(4, 3600).await.unwrap();
        assert!(writer.before_replace.lock().unwrap().is_none(), "race ran");

        let advertised: Vec<u32> = store
            .query_txt_record(&name)
            .await
            .unwrap()
            .unwrap()
            .iter()
            .map(|r| Prekey::parse_and_verify(r, &spk).unwrap().prekey_id)
            .collect();
        assert!(
            !advertised.contains(&used),
            "prekey {used} was used during the refresh and is advertised again",
        );
        let mut live = client.prekeys.list_live_ids().unwrap();
        let mut seen = advertised.clone();
        live.sort_unstable();
        seen.sort_unstable();
        assert_eq!(seen, live, "DNS must advertise exactly the prekeys held");
        assert_eq!(advertised_count as usize, advertised.len());
    }

    /// A prekey pushed out of the newest MAX_ADVERTISED_PREKEYS by a batch
    /// made during the write is still held and can still open messages. It
    /// was not used, so it is not taken out of DNS.
    #[tokio::test]
    async fn a_prekey_only_pushed_out_of_the_newest_is_left_advertised() {
        let store = Arc::new(InMemoryDnsStore::new());
        let writer = Arc::new(RacingWriter {
            store: store.clone(),
            before_replace: std::sync::Mutex::new(None),
            refuse_deletes: std::sync::atomic::AtomicBool::new(false),
            deletes: std::sync::Mutex::new(Vec::new()),
        });
        let cfg = DmpClientConfig {
            username: "nora".to_string(),
            passphrase: "passphrase-for-nora".to_string(),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes("nora")),
            db_path: None,
            writer: writer.clone(),
            reader: store.clone(),
            rotation_chain_enabled: false,
        };
        let client = Arc::new(DmpClient::new(cfg).await.unwrap());
        let name = prekey_rrset_name(&client.username, &client.domain);
        let limit = u32::try_from(MAX_ADVERTISED_PREKEYS).unwrap();

        let weak = Arc::downgrade(&client);
        *writer.before_replace.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                // Another batch, signed to last longer, made while this write
                // is on its way. It pushes the oldest prekeys of the
                // snapshot out of the newest MAX_ADVERTISED_PREKEYS.
                let client = weak.upgrade().unwrap();
                for entry in client.prekeys.generate_pool(4, 7200).unwrap() {
                    let wire = entry.prekey.sign(&client.crypto).unwrap();
                    client
                        .prekeys
                        .record_wire(entry.prekey.prekey_id, &wire)
                        .unwrap();
                }
            })
        }));
        assert_eq!(client.refresh_prekeys(limit, 3600).await.unwrap(), limit);

        let held = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(
            held.len(),
            MAX_ADVERTISED_PREKEYS,
            "every prekey written is still held and unused",
        );
    }

    /// When the used prekey cannot be taken out again, the count says how
    /// many records DNS really holds.
    #[tokio::test]
    async fn the_count_includes_a_used_prekey_that_could_not_be_taken_out() {
        let store = Arc::new(InMemoryDnsStore::new());
        let writer = Arc::new(RacingWriter {
            store: store.clone(),
            before_replace: std::sync::Mutex::new(None),
            refuse_deletes: std::sync::atomic::AtomicBool::new(false),
            deletes: std::sync::Mutex::new(Vec::new()),
        });
        let cfg = DmpClientConfig {
            username: "otto".to_string(),
            passphrase: "passphrase-for-otto".to_string(),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt_bytes("otto")),
            db_path: None,
            writer: writer.clone(),
            reader: store.clone(),
            rotation_chain_enabled: false,
        };
        let client = Arc::new(DmpClient::new(cfg).await.unwrap());
        let name = prekey_rrset_name(&client.username, &client.domain);
        client.refresh_prekeys(4, 3600).await.unwrap();
        writer
            .refuse_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let used = client.prekeys.list_live_ids().unwrap()[0];
        let used_wire = client.prekeys.get_wire(used).unwrap().unwrap();
        let weak = Arc::downgrade(&client);
        *writer.before_replace.lock().unwrap() = Some(Box::new(move || {
            Box::pin(async move {
                assert!(weak.upgrade().unwrap().prekeys.retire(used).unwrap());
            })
        }));

        let count = client.refresh_prekeys(4, 3600).await.unwrap();

        assert_eq!(
            *writer.deletes.lock().unwrap(),
            [used_wire],
            "the used prekey must be taken out again",
        );
        let held = store.query_txt_record(&name).await.unwrap().unwrap();
        assert_eq!(count as usize, held.len());
    }
}
