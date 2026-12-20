//! Public wall posts: publish, delete and verify.
//!
//! A post is published at `wall.<identity domain>` as a signed TXT value. A reader checks the
//! signature, then checks that the signing key is the one the author's identity record
//! publishes, so a valid signature by some other key is not accepted as the author's.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnsmesh_core::crypto::ED25519_KEY_LEN;
use dnsmesh_core::identity::{identity_domain, IdentityRecord};
use dnsmesh_core::wall::{is_wall_username, wall_rrset_name, wall_text_problem, WallPost};
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};

use crate::client::DmpClient;
use crate::error::ClientError;

/// TTL applied to a wall post TXT publish.
pub const WALL_TTL_SECONDS: u32 = 300;

/// How long an author's signing key is trusted from the cache.
const IDENTITY_CACHE_TTL: Duration = Duration::from_secs(300);

/// Most authors the identity cache holds.
const IDENTITY_CACHE_MAX: usize = 1024;

type Spk = [u8; ED25519_KEY_LEN];

/// Author signing keys by `(username, zone)`, with the time each was read.
#[derive(Default)]
pub(crate) struct IdentityCache(Mutex<HashMap<(String, String), (Instant, Spk)>>);

/// The zone as a node compares it: trimmed, no trailing dots, ASCII lowercase.
fn normalize_zone(zone: &str) -> String {
    zone.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl DmpClient {
    /// Sign `text` as a wall post by this client and publish it at its wall RRset.
    ///
    /// `max_chars` is the node's policy limit. Returns the post and its wire value, which is
    /// what [`DmpClient::delete_wall_post`] takes. A username the wall rule refuses fails here,
    /// because a node would refuse the post anyway.
    ///
    /// The post names this client's domain normalized (trimmed, trailing dots removed,
    /// lowercased). That domain must equal the zone the client's writer publishes to, which is
    /// the zone the node serves; otherwise the node refuses the post.
    pub async fn publish_wall_post(
        &self,
        text: &str,
        max_chars: usize,
    ) -> Result<(WallPost, String), ClientError> {
        if !is_wall_username(&self.username) {
            return Err(ClientError::WallUsernameNotAllowed {
                username: self.username.clone(),
            });
        }
        if let Some(problem) = wall_text_problem(text, max_chars) {
            return Err(ClientError::InvalidWallPost(problem));
        }
        let zone = normalize_zone(&self.domain);
        let mut post_id = [0u8; 16];
        OsRng.fill_bytes(&mut post_id);
        let post = WallPost {
            post_id,
            ts: now_secs(),
            username: self.username.clone(),
            zone: zone.clone(),
            ed25519_spk: self.crypto.signing_public_key_bytes(),
            text: text.to_string(),
        };
        let wire = post.sign(&self.crypto)?;
        let name = wall_rrset_name(&self.username, &zone);
        let ok = self
            .writer
            .publish_txt_record(&name, &wire, WALL_TTL_SECONDS)
            .await?;
        if !ok {
            return Err(ClientError::PublishFailed { kind: "wall", name });
        }
        Ok((post, wire))
    }

    /// Remove one of this client's own posts, by its exact wire value.
    ///
    /// Refuses unless the wire parses and names this client's username and signing key.
    pub async fn delete_wall_post(&self, wire: &str) -> Result<(), ClientError> {
        let mine = WallPost::parse_and_verify(wire).is_some_and(|p| {
            p.username == self.username && p.ed25519_spk == self.crypto.signing_public_key_bytes()
        });
        if !mine {
            return Err(ClientError::NotYourWallPost);
        }
        let name = wall_rrset_name(&self.username, &normalize_zone(&self.domain));
        if !self.writer.delete_txt_record(&name, Some(wire)).await? {
            return Err(ClientError::PublishFailed {
                kind: "wall-delete",
                name,
            });
        }
        Ok(())
    }

    /// Check a post against its author's published identity.
    ///
    /// `Ok(None)` for anything that is not a valid post by the key its author publishes: a bad
    /// signature, a username the wall refuses, an empty zone, no identity, a different key, or
    /// an identity answer that names two keys at its newest timestamp. The author's key is
    /// cached for five minutes; a mismatch against a cached key is looked up once more
    /// uncached, so a rotated key is picked up.
    ///
    /// The identity is checked in the zone the post itself names. A caller must also check that
    /// this zone is the one it fetched the post from; a post copied from another zone's wall
    /// is otherwise judged on its own claim.
    pub async fn verify_wall_post(&self, wire: &str) -> Result<Option<WallPost>, ClientError> {
        let Some(post) = WallPost::parse_and_verify(wire) else {
            return Ok(None);
        };
        if !is_wall_username(&post.username) || post.zone.is_empty() {
            return Ok(None);
        }
        let key = (post.username.clone(), post.zone.clone());
        let cached = self.wall_identity_cache.fresh(&key);
        if cached == Some(post.ed25519_spk) {
            return Ok(Some(post));
        }
        // Not cached, expired, or cached under a different key: one uncached lookup.
        let published = self.lookup_identity_spk(&post.username, &post.zone).await?;
        match published {
            Some(spk) => {
                self.wall_identity_cache.store(key, spk);
                Ok((spk == post.ed25519_spk).then_some(post))
            }
            None => Ok(None),
        }
    }

    /// The signing key an author's identity RRset publishes, or `None` when there is no
    /// verifiable record for them or the newest timestamp names more than one key.
    async fn lookup_identity_spk(
        &self,
        username: &str,
        zone: &str,
    ) -> Result<Option<Spk>, ClientError> {
        let name = identity_domain(username, zone);
        let Some(records) = self.reader.query_txt_record(&name).await? else {
            return Ok(None);
        };
        let verified: Vec<IdentityRecord> = records
            .iter()
            .filter_map(|r| IdentityRecord::parse_and_verify(r))
            .map(|(rec, _)| rec)
            .filter(|rec| rec.username == username)
            .collect();
        let Some(newest) = verified.iter().map(|r| r.ts).max() else {
            return Ok(None);
        };
        let keys: HashSet<Spk> = verified
            .iter()
            .filter(|r| r.ts == newest)
            .map(|r| r.ed25519_spk)
            .collect();
        if keys.len() == 1 {
            Ok(keys.into_iter().next())
        } else {
            Ok(None)
        }
    }
}

impl IdentityCache {
    fn fresh(&self, key: &(String, String)) -> Option<Spk> {
        let guard = self.0.lock();
        let (at, spk) = guard.get(key)?;
        (at.elapsed() < IDENTITY_CACHE_TTL).then_some(*spk)
    }

    fn store(&self, key: (String, String), spk: Spk) {
        let mut map = self.0.lock();
        map.retain(|_, (at, _)| at.elapsed() < IDENTITY_CACHE_TTL);
        if map.len() >= IDENTITY_CACHE_MAX && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, (Instant::now(), spk));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    use dnsmesh_core::crypto::DmpCrypto;
    use dnsmesh_core::identity::make_record;
    use dnsmesh_core::wall::{WallTextProblem, RECORD_PREFIX};
    use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore, NetError};
    use parking_lot::Mutex;

    use crate::client::DmpClientConfig;

    struct CountingReader {
        inner: Arc<InMemoryDnsStore>,
        queries: AtomicUsize,
    }

    #[async_trait]
    impl DnsRecordReader for CountingReader {
        async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            self.inner.query_txt_record(name).await
        }
    }

    fn salt(prefix: &str) -> Vec<u8> {
        let mut s = prefix.as_bytes().to_vec();
        while s.len() < 16 {
            s.push(b'.');
        }
        s
    }

    /// Writer that records TTLs and answers every call with `answer`.
    struct StubWriter {
        inner: Arc<InMemoryDnsStore>,
        answer: bool,
        ttls: Mutex<Vec<u32>>,
    }

    #[async_trait]
    impl DnsRecordWriter for StubWriter {
        async fn publish_txt_record(
            &self,
            name: &str,
            value: &str,
            ttl_seconds: u32,
        ) -> Result<bool, NetError> {
            self.ttls.lock().push(ttl_seconds);
            if self.answer {
                self.inner
                    .publish_txt_record(name, value, ttl_seconds)
                    .await
            } else {
                Ok(false)
            }
        }
        async fn delete_txt_record(
            &self,
            name: &str,
            value: Option<&str>,
        ) -> Result<bool, NetError> {
            if self.answer {
                self.inner.delete_txt_record(name, value).await
            } else {
                Ok(false)
            }
        }
    }

    async fn client_with_writer(
        name: &str,
        domain: &str,
        store: Arc<InMemoryDnsStore>,
        answer: bool,
    ) -> (DmpClient, Arc<StubWriter>) {
        let writer = Arc::new(StubWriter {
            inner: store.clone(),
            answer,
            ttls: Mutex::new(Vec::new()),
        });
        let c = DmpClient::new(DmpClientConfig {
            username: name.to_string(),
            passphrase: format!("passphrase-for-{name}"),
            domain: domain.to_string(),
            kdf_salt: Some(salt(name)),
            db_path: None,
            writer: writer.clone(),
            reader: store,
            rotation_chain_enabled: false,
        })
        .await
        .unwrap();
        (c, writer)
    }

    async fn make_client(name: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
        make_client_reading(name, store.clone(), store).await
    }

    async fn make_client_reading(
        name: &str,
        store: Arc<InMemoryDnsStore>,
        reader: Arc<dyn DnsRecordReader>,
    ) -> DmpClient {
        DmpClient::new(DmpClientConfig {
            username: name.to_string(),
            passphrase: format!("passphrase-for-{name}"),
            domain: "mesh.local".to_string(),
            kdf_salt: Some(salt(name)),
            db_path: None,
            writer: store,
            reader,
            rotation_chain_enabled: false,
        })
        .await
        .unwrap()
    }

    async fn counting_client(
        name: &str,
        store: Arc<InMemoryDnsStore>,
    ) -> (DmpClient, Arc<CountingReader>) {
        let reader = Arc::new(CountingReader {
            inner: store.clone(),
            queries: AtomicUsize::new(0),
        });
        (
            make_client_reading(name, store, reader.clone()).await,
            reader,
        )
    }

    async fn rrset(store: &InMemoryDnsStore, c: &DmpClient) -> Vec<String> {
        store
            .query_txt_record(&wall_rrset_name(&c.username, &c.domain))
            .await
            .unwrap()
            .unwrap_or_default()
    }

    fn crypto(seed: u8) -> DmpCrypto {
        DmpCrypto::from_private_bytes(&[seed; 32]).unwrap()
    }

    fn post_by(c: &DmpCrypto, username: &str, zone: &str, text: &str) -> (WallPost, String) {
        let p = WallPost {
            post_id: [9; 16],
            ts: 1_766_188_800,
            username: username.into(),
            zone: zone.into(),
            ed25519_spk: c.signing_public_key_bytes(),
            text: text.into(),
        };
        let wire = p.sign(c).unwrap();
        (p, wire)
    }

    async fn publish_identity_for(store: &InMemoryDnsStore, c: &DmpCrypto, user: &str, ts: u64) {
        let wire = make_record(c, user, Some(ts), &[1])
            .unwrap()
            .sign(c)
            .unwrap();
        store
            .publish_txt_record(&identity_domain(user, "mesh.local"), &wire, 3600)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn publish_then_read_back() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (alice, writer) = client_with_writer("alice", "mesh.local", store.clone(), true).await;
        let (post, wire) = alice.publish_wall_post("hi", 280).await.unwrap();
        assert_eq!(*writer.ttls.lock(), vec![WALL_TTL_SECONDS]);
        assert_eq!(rrset(&store, &alice).await, vec![wire.clone()]);
        assert_eq!(post.text, "hi");
        assert_eq!(post.username, "alice");
        assert_eq!(post.zone, "mesh.local");
        assert_eq!(WallPost::parse_and_verify(&wire), Some(post));
    }

    #[tokio::test]
    async fn publish_rejects_too_long_and_empty() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        let err = alice
            .publish_wall_post(&"😀".repeat(281), 280)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ClientError::InvalidWallPost(WallTextProblem::TooLong)
        ));
        let err = alice.publish_wall_post("  ", 280).await.unwrap_err();
        assert!(matches!(
            err,
            ClientError::InvalidWallPost(WallTextProblem::Empty)
        ));
        assert!(rrset(&store, &alice).await.is_empty());
    }

    #[tokio::test]
    async fn publish_refuses_a_username_the_wall_does_not_accept() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("Alice", store.clone()).await;
        let err = alice.publish_wall_post("hi", 280).await.unwrap_err();
        assert!(matches!(err, ClientError::WallUsernameNotAllowed { .. }));
        assert!(rrset(&store, &alice).await.is_empty());
    }

    #[tokio::test]
    async fn a_writer_that_declines_is_an_error_on_publish_and_delete() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (alice, _) = client_with_writer("alice", "mesh.local", store.clone(), false).await;
        let err = alice.publish_wall_post("hi", 280).await.unwrap_err();
        assert!(matches!(
            err,
            ClientError::PublishFailed { kind: "wall", .. }
        ));
        let (_, wire) = post_by(&alice.crypto, "alice", "mesh.local", "x");
        let err = alice.delete_wall_post(&wire).await.unwrap_err();
        assert!(matches!(
            err,
            ClientError::PublishFailed {
                kind: "wall-delete",
                ..
            }
        ));
    }

    #[tokio::test]
    async fn the_zone_is_normalized_for_the_post_and_its_owner_name() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (alice, _) = client_with_writer("alice", " Mesh.Example. ", store.clone(), true).await;
        let (post, wire) = alice.publish_wall_post("hi", 280).await.unwrap();
        assert_eq!(post.zone, "mesh.example");
        let name = wall_rrset_name("alice", "mesh.example");
        assert_eq!(
            store.query_txt_record(&name).await.unwrap().unwrap(),
            vec![wire.clone()]
        );
        alice.delete_wall_post(&wire).await.unwrap();
        assert!(store.query_txt_record(&name).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn delete_refuses_own_key_under_another_username() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        let (_, wire) = post_by(&alice.crypto, "bob", "mesh.local", "x");
        let err = alice.delete_wall_post(&wire).await.unwrap_err();
        assert!(matches!(err, ClientError::NotYourWallPost));
    }

    #[tokio::test]
    async fn an_identity_for_another_username_at_the_name_is_ignored() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (a, m) = (crypto(5), crypto(6));
        publish_identity_for(&store, &a, "alice", 1000).await;
        // a newer, validly signed record for someone else, planted at alice's name
        let wire = make_record(&m, "mallory", Some(3000), &[1])
            .unwrap()
            .sign(&m)
            .unwrap();
        store
            .publish_txt_record(&identity_domain("alice", "mesh.local"), &wire, 3600)
            .await
            .unwrap();
        let bob = make_client("bob", store).await;
        let (_, post) = post_by(&a, "alice", "mesh.local", "x");
        assert!(bob.verify_wall_post(&post).await.unwrap().is_some());
        let (_, forged) = post_by(&m, "alice", "mesh.local", "x");
        assert!(bob.verify_wall_post(&forged).await.unwrap().is_none());
    }

    #[test]
    fn the_identity_cache_is_bounded() {
        let cache = IdentityCache::default();
        for i in 0..(IDENTITY_CACHE_MAX + 10) {
            cache.store((format!("u{i}"), "z".into()), [1; 32]);
        }
        assert!(cache.0.lock().len() <= IDENTITY_CACHE_MAX);
        let last = format!("u{}", IDENTITY_CACHE_MAX + 9);
        assert!(cache.fresh(&(last, "z".into())).is_some());
    }

    #[test]
    fn expired_entries_are_pruned_on_store() {
        let cache = IdentityCache::default();
        let old = Instant::now()
            .checked_sub(IDENTITY_CACHE_TTL + Duration::from_secs(1))
            .unwrap();
        cache
            .0
            .lock()
            .insert(("old".into(), "z".into()), (old, [1; 32]));
        cache.store(("new".into(), "z".into()), [2; 32]);
        assert_eq!(cache.0.lock().len(), 1);
    }

    #[tokio::test]
    async fn delete_removes_only_that_value() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        let (_, first) = alice.publish_wall_post("one", 280).await.unwrap();
        let (_, second) = alice.publish_wall_post("two", 280).await.unwrap();
        alice.delete_wall_post(&first).await.unwrap();
        assert_eq!(rrset(&store, &alice).await, vec![second]);
    }

    #[tokio::test]
    async fn delete_refuses_someone_elses_post() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        let bob = make_client("bob", store.clone()).await;
        let (_, bobs) = bob.publish_wall_post("mine", 280).await.unwrap();
        let err = alice.delete_wall_post(&bobs).await.unwrap_err();
        assert!(matches!(err, ClientError::NotYourWallPost));
        assert_eq!(rrset(&store, &bob).await, vec![bobs]);
        let err = alice.delete_wall_post("garbage").await.unwrap_err();
        assert!(matches!(err, ClientError::NotYourWallPost));
    }

    #[tokio::test]
    async fn delete_refuses_same_name_under_another_key() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        let (_, forged) = post_by(&crypto(5), "alice", "mesh.local", "x");
        let err = alice.delete_wall_post(&forged).await.unwrap_err();
        assert!(matches!(err, ClientError::NotYourWallPost));
    }

    #[tokio::test]
    async fn verify_accepts_and_caches() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        alice.publish_identity(false).await.unwrap();
        let (_, one) = alice.publish_wall_post("one", 280).await.unwrap();
        let (_, two) = alice.publish_wall_post("two", 280).await.unwrap();
        let (bob, reads) = counting_client("bob", store).await;
        assert_eq!(
            bob.verify_wall_post(&one).await.unwrap().unwrap().text,
            "one"
        );
        assert_eq!(
            bob.verify_wall_post(&two).await.unwrap().unwrap().text,
            "two"
        );
        assert_eq!(reads.queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn verify_rejects_key_mismatch() {
        let store = Arc::new(InMemoryDnsStore::new());
        let alice = make_client("alice", store.clone()).await;
        alice.publish_identity(false).await.unwrap();
        let (_, forged) = post_by(&crypto(5), "alice", "mesh.local", "fake");
        let bob = make_client("bob", store).await;
        assert!(bob.verify_wall_post(&forged).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn verify_none_for_garbage_empty_zone_and_bad_username() {
        let store = Arc::new(InMemoryDnsStore::new());
        let bob = make_client("bob", store.clone()).await;
        assert!(bob.verify_wall_post("garbage").await.unwrap().is_none());
        // no identity published at all
        let (_, wire) = post_by(&crypto(5), "alice", "mesh.local", "x");
        assert!(bob.verify_wall_post(&wire).await.unwrap().is_none());
        // identity exists, but the username is not one the wall accepts
        let c = crypto(6);
        publish_identity_for(&store, &c, "Alice", 10).await;
        let (_, wire) = post_by(&c, "Alice", "mesh.local", "x");
        assert!(bob.verify_wall_post(&wire).await.unwrap().is_none());
        // a validly signed post with an empty zone
        publish_identity_for(&store, &c, "alice", 10).await;
        // ...and a verifying identity for alice exists at the name an empty zone maps to
        let at_empty = make_record(&c, "alice", Some(10), &[1])
            .unwrap()
            .sign(&c)
            .unwrap();
        store
            .publish_txt_record(&identity_domain("alice", ""), &at_empty, 3600)
            .await
            .unwrap();
        let (_, wire) = post_by(&c, "alice", "mesh.local", "x");
        let raw = B64
            .decode(wire.strip_prefix(RECORD_PREFIX).unwrap())
            .unwrap();
        let mut body = raw[..raw.len() - 64].to_vec();
        // zone length byte sits after magic(7) id(16) ts(8) ulen(1) "alice"(5)
        let zlen_at = 7 + 16 + 8 + 1 + 5;
        body.drain(zlen_at..zlen_at + 1 + "mesh.local".len());
        body.insert(zlen_at, 0);
        let mut signed = body.clone();
        signed.extend_from_slice(&c.sign_data(&body));
        let wire = format!("{RECORD_PREFIX}{}", B64.encode(signed));
        assert_eq!(WallPost::parse_and_verify(&wire).unwrap().zone, "");
        assert!(bob.verify_wall_post(&wire).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn key_rotation_is_found_by_one_uncached_lookup() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (old, new) = (crypto(5), crypto(6));
        publish_identity_for(&store, &old, "alice", 1000).await;
        let (_, old_post) = post_by(&old, "alice", "mesh.local", "old");
        let (_, new_post) = post_by(&new, "alice", "mesh.local", "new");
        let (bob, reads) = counting_client("bob", store.clone()).await;
        assert!(bob.verify_wall_post(&old_post).await.unwrap().is_some());
        assert_eq!(reads.queries.load(Ordering::SeqCst), 1);
        // alice rotates; bob still holds the old key in cache
        publish_identity_for(&store, &new, "alice", 2000).await;
        let got = bob.verify_wall_post(&new_post).await.unwrap();
        assert_eq!(got.unwrap().text, "new");
        assert_eq!(reads.queries.load(Ordering::SeqCst), 2);
        // the new key is now cached
        assert!(bob.verify_wall_post(&new_post).await.unwrap().is_some());
        assert_eq!(reads.queries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_mismatch_looks_up_once_and_still_fails() {
        let store = Arc::new(InMemoryDnsStore::new());
        publish_identity_for(&store, &crypto(5), "alice", 1000).await;
        let (_, forged) = post_by(&crypto(7), "alice", "mesh.local", "fake");
        let (bob, reads) = counting_client("bob", store).await;
        assert!(bob.verify_wall_post(&forged).await.unwrap().is_none());
        assert_eq!(reads.queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_cached_key_older_than_five_minutes_is_looked_up_again() {
        let store = Arc::new(InMemoryDnsStore::new());
        let c = crypto(5);
        publish_identity_for(&store, &c, "alice", 1000).await;
        let (_, wire) = post_by(&c, "alice", "mesh.local", "x");
        let (bob, reads) = counting_client("bob", store).await;
        assert!(bob.verify_wall_post(&wire).await.unwrap().is_some());
        {
            let mut cache = bob.wall_identity_cache.0.lock();
            let entry = cache
                .get_mut(&("alice".to_string(), "mesh.local".to_string()))
                .unwrap();
            entry.0 = Instant::now()
                .checked_sub(IDENTITY_CACHE_TTL + Duration::from_secs(1))
                .unwrap();
        }
        assert!(bob.verify_wall_post(&wire).await.unwrap().is_some());
        assert_eq!(reads.queries.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn two_keys_at_the_newest_timestamp_is_ambiguous() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (a, b) = (crypto(5), crypto(6));
        publish_identity_for(&store, &a, "alice", 1000).await;
        publish_identity_for(&store, &b, "alice", 1000).await;
        let bob = make_client("bob", store).await;
        for c in [&a, &b] {
            let (_, wire) = post_by(c, "alice", "mesh.local", "x");
            assert!(bob.verify_wall_post(&wire).await.unwrap().is_none());
        }
    }

    #[tokio::test]
    async fn a_newer_identity_wins_over_an_older_one() {
        let store = Arc::new(InMemoryDnsStore::new());
        let (a, b) = (crypto(5), crypto(6));
        publish_identity_for(&store, &a, "alice", 1000).await;
        publish_identity_for(&store, &b, "alice", 2000).await;
        let bob = make_client("bob", store).await;
        let (_, old) = post_by(&a, "alice", "mesh.local", "x");
        let (_, new) = post_by(&b, "alice", "mesh.local", "x");
        assert!(bob.verify_wall_post(&old).await.unwrap().is_none());
        assert!(bob.verify_wall_post(&new).await.unwrap().is_some());
    }
}
