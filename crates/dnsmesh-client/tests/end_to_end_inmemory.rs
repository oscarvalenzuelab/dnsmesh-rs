//! End-to-end integration tests for the M3 send + receive flow.
//!
//! Phase 2A pins down the publish + send path (manifest lands at the
//! recipient's slot, chunks at the derived chunk names). Phase 2B
//! extends this with the round-trip: bob calls `receive_messages()`,
//! decrypts the plaintext, and the second call sees the replay cache
//! drop the same message.

use std::collections::HashSet;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use dnsmesh_client::addressing::{chunk_domain, msg_key, slot_domain, slot_for_msg_id, SLOT_COUNT};
use dnsmesh_client::{DmpClient, DmpClientConfig};
use dnsmesh_core::chunking::MessageChunker;
use dnsmesh_core::crypto::derive_user_id;
use dnsmesh_core::erasure;
use dnsmesh_core::manifest::SlotManifest;
use dnsmesh_core::message::DMPMessage;
use dnsmesh_core::prekeys::prekey_rrset_name;
use dnsmesh_net::{DnsRecordReader, DnsRecordWriter, InMemoryDnsStore};

fn salt(prefix: &str) -> Vec<u8> {
    let mut s = prefix.as_bytes().to_vec();
    while s.len() < 16 {
        s.push(b'.');
    }
    s
}

async fn make_client(name: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
    make_client_in_zone(name, "mesh.local", store).await
}

async fn make_client_in_zone(name: &str, domain: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
    make_client_in_zone_with(name, domain, store, false).await
}

async fn make_client_in_zone_with(
    name: &str,
    domain: &str,
    store: Arc<InMemoryDnsStore>,
    rotation_chain_enabled: bool,
) -> DmpClient {
    let cfg = DmpClientConfig {
        username: name.to_string(),
        passphrase: format!("passphrase-for-{name}"),
        domain: domain.to_string(),
        kdf_salt: Some(salt(name)),
        db_path: None,
        writer: store.clone(),
        reader: store,
        rotation_chain_enabled,
    };
    DmpClient::new(cfg).await.expect("client construction")
}

#[tokio::test]
async fn alice_send_to_bob_publishes_chunks_and_manifest() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice", store.clone()).await;
    let bob = make_client("bob", store.clone()).await;

    // Both publish identities + prekey pools.
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    let n_alice = alice.refresh_prekeys(10, 3600).await.unwrap();
    let n_bob = bob.refresh_prekeys(10, 3600).await.unwrap();
    assert_eq!(n_alice, 10);
    assert_eq!(n_bob, 10);

    // Alice fetches bob's identity, pins him, then sends.
    let bob_contact = alice.fetch_identity("bob@mesh.local").await.unwrap();
    assert_eq!(bob_contact.username, "bob");
    assert_eq!(bob_contact.x25519_pk, bob.x25519_public_key_hex_bytes());
    assert_eq!(
        bob_contact.ed25519_spk,
        bob.ed25519_signing_public_key_hex_bytes()
    );

    let added = alice.add_contact(bob_contact.clone()).await.unwrap();
    assert!(added, "first add must report newly-added");

    let plaintext = b"hello bob from alice";
    let msg_id = alice.send_message("bob", plaintext).await.unwrap();

    // Manifest TXT must exist at the deterministic slot.
    let recipient_id = derive_user_id(&bob_contact.x25519_pk);
    let slot = slot_for_msg_id(&msg_id);
    assert!(slot < SLOT_COUNT);
    let slot_name = slot_domain(&recipient_id, slot, alice.domain());

    let records = store
        .query_txt_record(&slot_name)
        .await
        .unwrap()
        .expect("manifest TXT must exist after send");
    assert_eq!(records.len(), 1, "exactly one manifest at the slot");

    let (manifest, _sig) =
        SlotManifest::parse_and_verify(&records[0]).expect("manifest must verify under sender_spk");
    assert_eq!(manifest.msg_id, msg_id);
    assert_eq!(manifest.recipient_id, recipient_id);
    assert_eq!(
        manifest.sender_spk,
        alice.ed25519_signing_public_key_hex_bytes()
    );
    assert!(manifest.total_chunks >= manifest.data_chunks);
    assert!(manifest.data_chunks >= 1);
}

#[tokio::test]
async fn list_contacts_returns_pinned_entries() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice2", store.clone()).await;
    let bob = make_client("bob2", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    let bob_contact = alice.fetch_identity("bob2@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let listed = alice.list_contacts().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].username, "bob2");
}

#[tokio::test]
async fn add_contact_returns_false_on_overwrite() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice3", store.clone()).await;
    let bob = make_client("bob3", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    let c = alice.fetch_identity("bob3@mesh.local").await.unwrap();
    assert!(alice.add_contact(c.clone()).await.unwrap());
    assert!(!alice.add_contact(c).await.unwrap());
}

#[tokio::test]
async fn fetch_identity_rejects_malformed_address() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice4", store).await;
    let err = alice.fetch_identity("not-an-address").await.unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("invalid address"), "got {s}");
}

#[tokio::test]
async fn fetch_identity_returns_no_record_when_absent() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice5", store).await;
    let err = alice.fetch_identity("ghost@mesh.local").await.unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("no records"), "got {s}");
}

#[tokio::test]
async fn send_message_rejects_unknown_contact() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice6", store).await;
    let err = alice.send_message("nobody", b"x").await.unwrap_err();
    let s = format!("{err}");
    assert!(s.contains("not pinned"), "got {s}");
}

#[tokio::test]
async fn alice_to_bob_round_trip_with_replay_dedup() {
    // Full M3 round-trip: both publish, both pin each other, alice
    // sends, bob receives, second receive returns nothing because the
    // replay cache deduplicates.
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-rt", store.clone()).await;
    let bob = make_client("bob-rt", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    // Bidirectional pin so neither side falls back to TOFU.
    let bob_contact = alice.fetch_identity("bob-rt@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-rt@mesh.local").await.unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();
    bob.add_contact(alice_contact.clone()).await.unwrap();

    let plaintext = b"hello bob from alice";
    let _msg_id = alice.send_message("bob-rt", plaintext).await.unwrap();

    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1, "bob must see exactly one new message");
    assert_eq!(inbox[0].plaintext, plaintext);
    assert_eq!(
        inbox[0].sender_signing_pk,
        alice.ed25519_signing_public_key_hex_bytes(),
        "delivered sender_signing_pk must match alice's verifying key",
    );

    // Second poll: replay cache must drop the same (sender_spk, msg_id).
    let inbox_again = bob.receive_messages().await.unwrap();
    assert!(
        inbox_again.is_empty(),
        "replay cache must dedupe; got {inbox_again:?}",
    );
}

/// Every reason a found manifest is passed over is counted, so "no new
/// messages" can be told apart from "nine messages nobody could open".
#[tokio::test]
async fn a_message_that_is_passed_over_says_why() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-why", store.clone()).await;
    let bob = make_client("bob-why", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-why@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-why@mesh.local").await.unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    alice.send_message("bob-why", b"hello").await.unwrap();

    let first = bob.receive_messages_reporting().await.unwrap();
    assert_eq!(first.messages.len(), 1);
    assert_eq!(
        first.dropped.total(),
        0,
        "nothing was passed over on the delivering check: {:?}",
        first.dropped,
    );

    // Second check: the manifest is still published, so it is found and
    // then dropped. An empty inbox and a deduplicated one are the same
    // answer without this tally.
    let second = bob.receive_messages_reporting().await.unwrap();
    assert!(second.messages.is_empty());
    assert_eq!(
        second.dropped.already_seen, 1,
        "the replay-cache drop must be counted: {:?}",
        second.dropped,
    );
    assert_eq!(second.dropped.total(), 1, "{:?}", second.dropped);
}

/// The shape that cost hours on 2026-12-21: manifests present, verifying,
/// addressed to us and unexpired, and not one of them openable. The count
/// has to separate that from an empty mailbox, because no retry clears it.
#[tokio::test]
async fn a_message_whose_chunks_are_gone_is_counted_as_unopenable() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-gone", store.clone()).await;
    let bob = make_client("bob-gone", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-gone@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-gone@mesh.local").await.unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    let msg_id = alice.send_message("bob-gone", b"hello").await.unwrap();

    // Take the chunks away and leave the manifest. The manifest still
    // verifies and still names bob, so every earlier check passes and the
    // message dies at the fetch.
    let recipient_id = derive_user_id(&bob_contact.x25519_pk);
    let key = msg_key(
        &msg_id,
        &recipient_id,
        &alice.ed25519_signing_public_key_hex_bytes(),
    );
    for chunk_num in 0..16u32 {
        let name = chunk_domain(&key, chunk_num, "mesh.local");
        store.delete_txt_record(&name, None).await.unwrap();
    }

    let got = bob.receive_messages_reporting().await.unwrap();
    assert!(
        got.messages.is_empty(),
        "the chunks are gone, so nothing can be delivered",
    );
    assert_eq!(
        got.dropped.unopenable, 1,
        "an unopenable message must be counted, not swallowed: {:?}",
        got.dropped,
    );
}

#[tokio::test]
async fn tofu_mode_accepts_signature_valid_manifest_without_pinning() {
    // Bob has zero pinned contacts. Alice still sends successfully
    // (bob isn't on alice's contact list either, but alice DOES need
    // to pin bob to send — that's a sender-side requirement, not a
    // receiver-side one). The receive path must accept any
    // signature-valid manifest in TOFU mode.
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-tofu", store.clone()).await;
    let bob = make_client("bob-tofu", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    // Alice pins bob (sender-side requirement).
    let bob_contact = alice.fetch_identity("bob-tofu@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    // Bob deliberately does NOT pin alice — TOFU mode.
    assert!(bob.list_contacts().await.unwrap().is_empty());

    let plaintext = b"first contact in tofu mode";
    alice.send_message("bob-tofu", plaintext).await.unwrap();

    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(
        inbox.len(),
        1,
        "TOFU mode must accept any signature-valid manifest",
    );
    assert_eq!(inbox[0].plaintext, plaintext);
    assert_eq!(
        inbox[0].sender_signing_pk,
        alice.ed25519_signing_public_key_hex_bytes(),
    );
}

#[tokio::test]
async fn pinned_mode_drops_manifest_from_unknown_sender() {
    // Bob pins charlie (some unrelated contact) but not alice. When
    // alice sends, the receive path must NOT deliver to bob's inbox —
    // the message gets quarantined into the intro queue instead.
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-strict", store.clone()).await;
    let bob = make_client("bob-strict", store.clone()).await;
    let charlie = make_client("charlie-strict", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    // Alice pins bob so she can send to him.
    let bob_contact = alice.fetch_identity("bob-strict@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();

    // Bob pins charlie — anyone, just so he's NOT in TOFU mode.
    let charlie_contact = bob
        .fetch_identity("charlie-strict@mesh.local")
        .await
        .unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    alice
        .send_message("bob-strict", b"should be quarantined")
        .await
        .unwrap();

    let inbox = bob.receive_messages().await.unwrap();
    assert!(
        inbox.is_empty(),
        "pinned-mode must NOT deliver un-pinned manifests to the inbox; got {inbox:?}",
    );

    // The message is in the intro queue instead of dropped.
    let pending = bob.list_intros().await.unwrap();
    assert_eq!(
        pending.len(),
        1,
        "un-pinned manifest must land in intro queue"
    );
    assert_eq!(pending[0].payload, b"should be quarantined");
    assert_eq!(
        pending[0].sender_spk,
        alice.ed25519_signing_public_key_hex_bytes().to_vec(),
    );
}

#[tokio::test]
async fn accept_intro_promotes_payload_without_pinning_sender() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-aci", store.clone()).await;
    let bob = make_client("bob-aci", store.clone()).await;
    let charlie = make_client("charlie-aci", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-aci@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();

    let charlie_contact = bob.fetch_identity("charlie-aci@mesh.local").await.unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    alice
        .send_message("bob-aci", b"hi from alice")
        .await
        .unwrap();
    bob.receive_messages().await.unwrap(); // quarantines

    let intro_id = bob.list_intros().await.unwrap()[0].intro_id;
    let delivered = bob
        .accept_intro(intro_id)
        .await
        .unwrap()
        .expect("intro must be present");
    assert_eq!(delivered.intro_id, intro_id);
    assert_eq!(delivered.message.plaintext, b"hi from alice");
    assert_eq!(
        delivered.message.sender_signing_pk,
        alice.ed25519_signing_public_key_hex_bytes(),
    );

    // Queue is empty + sender is NOT pinned (accept ≠ trust).
    assert!(bob.list_intros().await.unwrap().is_empty());
    let names: Vec<_> = bob
        .list_contacts()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.username)
        .collect();
    assert!(
        !names.contains(&"alice-aci".to_string()),
        "accept must NOT add the sender as a contact",
    );
}

#[tokio::test]
async fn trust_intro_pins_sender_and_promotes_payload() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-trust", store.clone()).await;
    let bob = make_client("bob-trust", store.clone()).await;
    let charlie = make_client("charlie-trust", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-trust@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let charlie_contact = bob
        .fetch_identity("charlie-trust@mesh.local")
        .await
        .unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    alice
        .send_message("bob-trust", b"first contact")
        .await
        .unwrap();
    bob.receive_messages().await.unwrap();

    let intro_id = bob.list_intros().await.unwrap()[0].intro_id;
    let delivered = bob
        .trust_intro(intro_id, "alice-trust@mesh.local")
        .await
        .unwrap()
        .expect("intro must promote");
    assert_eq!(delivered.message.plaintext, b"first contact");

    // Alice is now pinned; queue is empty.
    let names: Vec<_> = bob
        .list_contacts()
        .await
        .unwrap()
        .into_iter()
        .map(|c| c.username)
        .collect();
    assert!(
        names.contains(&"alice-trust".to_string()),
        "trust must pin the sender (got {names:?})",
    );
    assert!(bob.list_intros().await.unwrap().is_empty());

    // Subsequent messages from alice now go straight to inbox without
    // quarantine.
    alice
        .send_message("bob-trust", b"second message")
        .await
        .unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"second message");
    assert!(bob.list_intros().await.unwrap().is_empty());
}

#[tokio::test]
async fn block_intro_denylists_future_messages_from_same_sender() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-blk", store.clone()).await;
    let bob = make_client("bob-blk", store.clone()).await;
    let charlie = make_client("charlie-blk", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-blk@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let charlie_contact = bob.fetch_identity("charlie-blk@mesh.local").await.unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    alice
        .send_message("bob-blk", b"abusive ping")
        .await
        .unwrap();
    bob.receive_messages().await.unwrap();

    let intro_id = bob.list_intros().await.unwrap()[0].intro_id;
    assert!(bob.block_intro(intro_id, "abusive sender").await.unwrap());
    assert!(bob.list_intros().await.unwrap().is_empty());

    // A second message from alice now never even reaches the queue.
    alice
        .send_message("bob-blk", b"second abusive ping")
        .await
        .unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert!(inbox.is_empty(), "blocked sender must not reach inbox");
    let pending = bob.list_intros().await.unwrap();
    assert!(
        pending.is_empty(),
        "blocked sender must not re-queue; got {pending:?}",
    );
}

#[tokio::test]
async fn second_receive_does_not_double_quarantine() {
    // After receive quarantines a message, polling a second time
    // should NOT add the same row again. Replay cache dedupes the
    // intro queue too, not just the inbox.
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-dq", store.clone()).await;
    let bob = make_client("bob-dq", store.clone()).await;
    let charlie = make_client("charlie-dq", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(10, 3600).await.unwrap();
    bob.refresh_prekeys(10, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-dq@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let charlie_contact = bob.fetch_identity("charlie-dq@mesh.local").await.unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    alice.send_message("bob-dq", b"hello").await.unwrap();

    bob.receive_messages().await.unwrap();
    bob.receive_messages().await.unwrap();
    bob.receive_messages().await.unwrap();

    let pending = bob.list_intros().await.unwrap();
    assert_eq!(
        pending.len(),
        1,
        "replay cache must dedup re-discovered manifests; got {pending:?}",
    );
}

#[tokio::test]
async fn receive_consumes_published_prekey_record() {
    // When receive successfully decrypts a message that used a
    // recipient prekey, the published TXT record must drop. Without the
    // DNS delete, future senders would still pick that prekey and encrypt
    // to a public key whose secret is about to be wiped, so their
    // messages could not be opened.
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-pkc", store.clone()).await;
    let bob = make_client("bob-pkc", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(3, 3600).await.unwrap();
    let n = bob.refresh_prekeys(3, 3600).await.unwrap();
    assert_eq!(n, 3);

    // Bob's prekey RRset starts at 3.
    let bob_prekey_name = prekey_rrset_name("bob-pkc", bob.domain());
    let before = store
        .query_txt_record(&bob_prekey_name)
        .await
        .unwrap()
        .expect("bob's prekey RRset must exist after refresh");
    assert_eq!(before.len(), 3, "expected 3 published prekeys before send");

    // Alice pins bob, sends, bob receives.
    let bob_contact = alice.fetch_identity("bob-pkc@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-pkc@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    alice
        .send_message("bob-pkc", b"prekey consume me")
        .await
        .unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);

    // Bob's prekey RRset must now have exactly one fewer entry — the
    // one used by alice's manifest.
    let after = store
        .query_txt_record(&bob_prekey_name)
        .await
        .unwrap()
        .expect("RRset must still exist with two remaining entries");
    assert_eq!(
        after.len(),
        2,
        "using a prekey must delete its published TXT",
    );
}

#[tokio::test]
async fn cross_zone_send_and_receive_round_trip() {
    // Alice and bob live in different zones. The SENDER publishes
    // the manifest under the SENDER's zone (Python `_slot_domain`
    // defaults to `self.domain`; the Rust send.rs publishes at
    // `slot_domain(&recipient_id, slot, &self.domain)`). Without
    // cross-zone receive, bob would only walk `bob.zone` and never
    // see alice's manifest at `alice.zone`. With the fix, bob's
    // receive walks `[bob.zone, alice.zone]` (own zone + pinned-
    // contact zone) and the round-trip succeeds.
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client_in_zone("alice-xz", "alice.zone", store.clone()).await;
    let bob = make_client_in_zone("bob-xz", "bob.zone", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    // Each fetches the other (parse_address gives us the zone) and
    // pins. Contact.domain is populated from the host part of the
    // user@host address — see contacts.rs::fetch_identity.
    let bob_contact = alice.fetch_identity("bob-xz@bob.zone").await.unwrap();
    assert_eq!(bob_contact.domain, "bob.zone");
    alice.add_contact(bob_contact.clone()).await.unwrap();

    let alice_contact = bob.fetch_identity("alice-xz@alice.zone").await.unwrap();
    assert_eq!(
        alice_contact.domain, "alice.zone",
        "fetch_identity must populate the contact's home zone for cross-zone receive",
    );
    bob.add_contact(alice_contact).await.unwrap();

    // Alice sends. Manifest publishes under alice.zone (sender's zone),
    // not bob.zone — confirm by querying bob's slot under alice.zone.
    let plaintext = b"cross-zone payload";
    let msg_id = alice.send_message("bob-xz", plaintext).await.unwrap();
    let bob_id = derive_user_id(&bob.x25519_public_key_hex_bytes());
    let slot = slot_for_msg_id(&msg_id);
    let manifest_at_alice_zone = store
        .query_txt_record(&slot_domain(&bob_id, slot, "alice.zone"))
        .await
        .unwrap();
    assert!(
        manifest_at_alice_zone.is_some(),
        "manifest must land in the SENDER's zone (alice.zone), not the recipient's",
    );
    let manifest_at_bob_zone = store
        .query_txt_record(&slot_domain(&bob_id, slot, "bob.zone"))
        .await
        .unwrap();
    assert!(
        manifest_at_bob_zone.is_none(),
        "manifest must not land in bob.zone — Python parity check",
    );

    // Bob receives. Without the cross-zone walk this returns empty;
    // with it, the message decrypts cleanly.
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(
        inbox.len(),
        1,
        "cross-zone walk must surface alice.zone manifest from bob's poll",
    );
    assert_eq!(inbox[0].plaintext, plaintext);
    assert_eq!(
        inbox[0].sender_signing_pk,
        alice.ed25519_signing_public_key_hex_bytes(),
    );

    // Second poll: replay cache must dedupe regardless of source zone.
    let inbox_again = bob.receive_messages().await.unwrap();
    assert!(inbox_again.is_empty());
}

#[tokio::test]
async fn send_message_with_claim_publishes_both_manifest_and_claim() {
    use dnsmesh_core::claim::{claim_rrset_name, ClaimRecord};

    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-claim-pub", store.clone()).await;
    let bob = make_client("bob-claim-pub", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    let bob_contact = alice
        .fetch_identity("bob-claim-pub@mesh.local")
        .await
        .unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();

    let provider_zone = "provider.example.com";
    let sent = alice
        .send_message_with_claim(
            "bob-claim-pub",
            b"hello via claim provider",
            &[provider_zone],
        )
        .await
        .unwrap();
    assert!(
        sent.all_claims_published(),
        "in-memory writer accepts every zone, so no claim should fail: {:?}",
        sent.claim_failures,
    );
    let msg_id = sent.msg_id;

    // Manifest still lands at the sender's mailbox slot (alice is the
    // sender; recipient_id is derived from bob's X25519 PK; alice
    // publishes under her own zone).
    let recipient_id = derive_user_id(&bob_contact.x25519_pk);
    let slot = slot_for_msg_id(&msg_id);
    assert!(slot < SLOT_COUNT);
    let manifest_records = store
        .query_txt_record(&slot_domain(&recipient_id, slot, "mesh.local"))
        .await
        .unwrap();
    assert!(
        manifest_records.is_some(),
        "manifest must still publish to the sender's slot",
    );

    // Claim landed at the provider zone with the same recipient_id +
    // slot. We narrow the u32 slot to u8 because the claim label uses
    // the byte form.
    let claim_slot = u8::try_from(slot).unwrap();
    let claim_name = claim_rrset_name(&recipient_id, claim_slot, provider_zone).unwrap();
    let claim_records = store
        .query_txt_record(&claim_name)
        .await
        .unwrap()
        .expect("claim TXT must exist at provider zone");
    assert_eq!(claim_records.len(), 1, "exactly one claim per provider");
    let parsed =
        ClaimRecord::parse_and_verify(&claim_records[0], None, 60).expect("claim must verify");
    assert_eq!(parsed.msg_id, msg_id);
    assert_eq!(
        parsed.sender_spk,
        alice.ed25519_signing_public_key_hex_bytes(),
    );
    assert_eq!(parsed.sender_mailbox_domain, "mesh.local");
    assert_eq!(parsed.slot, claim_slot);
}

#[tokio::test]
async fn receive_via_claim_decrypts_and_routes_to_inbox() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-rvc", store.clone()).await;
    let bob = make_client("bob-rvc", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    // Bidirectional pin so bob's receive_via_claim routes to inbox,
    // not the intro queue.
    let bob_contact = alice.fetch_identity("bob-rvc@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-rvc@mesh.local").await.unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();
    bob.add_contact(alice_contact.clone()).await.unwrap();

    let provider_zone = "provider.example.com";
    alice
        .send_message_with_claim("bob-rvc", b"hello via claim", &[provider_zone])
        .await
        .unwrap();

    let inbox = bob.receive_via_claim(provider_zone).await.unwrap();
    assert_eq!(inbox.len(), 1, "claim path must deliver pinned message");
    assert_eq!(inbox[0].plaintext, b"hello via claim");
    assert_eq!(
        inbox[0].sender_signing_pk,
        alice.ed25519_signing_public_key_hex_bytes(),
    );

    // Replay cache: a second poll on the same provider zone returns
    // nothing because the (sender_spk, msg_id) is already recorded.
    let again = bob.receive_via_claim(provider_zone).await.unwrap();
    assert!(again.is_empty(), "claim path must dedup via replay cache");
}

#[tokio::test]
async fn receive_via_claim_quarantines_unpinned_sender() {
    let store = Arc::new(InMemoryDnsStore::new());

    let alice = make_client("alice-rvcq", store.clone()).await;
    let bob = make_client("bob-rvcq", store.clone()).await;
    let charlie = make_client("charlie-rvcq", store.clone()).await;

    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    charlie.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    // Alice pins bob (sender-side requirement).
    let bob_contact = alice.fetch_identity("bob-rvcq@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    // Bob pins charlie — anyone, just so he's NOT in TOFU mode.
    let charlie_contact = bob.fetch_identity("charlie-rvcq@mesh.local").await.unwrap();
    bob.add_contact(charlie_contact).await.unwrap();

    let provider_zone = "provider.example.com";
    alice
        .send_message_with_claim("bob-rvcq", b"first contact via claim", &[provider_zone])
        .await
        .unwrap();

    let inbox = bob.receive_via_claim(provider_zone).await.unwrap();
    assert!(
        inbox.is_empty(),
        "claim path must NOT deliver un-pinned manifests to the inbox; got {inbox:?}",
    );
    let pending = bob.list_intros().await.unwrap();
    assert_eq!(
        pending.len(),
        1,
        "claim path must quarantine un-pinned senders; got {pending:?}",
    );
    assert_eq!(pending[0].payload, b"first contact via claim");
}

/// A claim whose manifest cannot be looked up after others were opened: the
/// opened ones still reach the caller. They are marked as seen when opened,
/// so losing them here would lose them for good (#31).
#[tokio::test]
async fn a_failed_claim_lookup_keeps_the_messages_already_opened() {
    one_claim_lookup_fails(SlotThatFails::Last).await;
}

/// A claim whose manifest cannot be looked up before others: the check goes
/// on to the rest instead of stopping there.
#[tokio::test]
async fn a_failed_claim_lookup_skips_only_that_claim() {
    one_claim_lookup_fails(SlotThatFails::First).await;
}

/// Claims are read in slot order.
enum SlotThatFails {
    First,
    Last,
}

/// Sends messages until they sit in at least two slots, makes the manifest
/// lookup of one slot fail, and checks that one check returns every other
/// message and the next check returns the skipped ones.
async fn one_claim_lookup_fails(which: SlotThatFails) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    use async_trait::async_trait;
    use dnsmesh_net::NetError;

    /// Fails lookups of one name while `failing` is set.
    struct OneNameFails {
        store: Arc<InMemoryDnsStore>,
        name: Mutex<String>,
        failing: AtomicBool,
    }

    #[async_trait]
    impl DnsRecordReader for OneNameFails {
        async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
            if self.failing.load(Ordering::SeqCst) && *self.name.lock().unwrap() == name {
                return Err(NetError::Transport(format!("synthetic failure for {name}")));
            }
            self.store.query_txt_record(name).await
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let reader = Arc::new(OneNameFails {
        store: store.clone(),
        name: Mutex::new(String::new()),
        failing: AtomicBool::new(false),
    });
    let alice = make_client("alice-cfl", store.clone()).await;
    let bob = DmpClient::new(DmpClientConfig {
        username: "bob-cfl".to_string(),
        passphrase: "passphrase-for-bob-cfl".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("bob-cfl")),
        db_path: None,
        writer: store.clone(),
        reader: reader.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(40, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-cfl@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-cfl@mesh.local").await.unwrap();
    alice.add_contact(bob_contact.clone()).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    // Send until two messages sit in different slots.
    let provider_zone = "provider.example.com";
    let mut sent: Vec<(u32, Vec<u8>)> = Vec::new();
    while sent
        .iter()
        .map(|(slot, _)| *slot)
        .collect::<HashSet<_>>()
        .len()
        < 2
    {
        assert!(sent.len() < 30, "thirty messages all landed in one slot");
        let body = format!("message {}", sent.len()).into_bytes();
        let out = alice
            .send_message_with_claim("bob-cfl", &body, &[provider_zone])
            .await
            .unwrap();
        sent.push((slot_for_msg_id(&out.msg_id), body));
    }
    let slots = sent.iter().map(|(slot, _)| *slot);
    let failing_slot = match which {
        SlotThatFails::First => slots.min(),
        SlotThatFails::Last => slots.max(),
    }
    .unwrap();
    let recipient_id = derive_user_id(&bob_contact.x25519_pk);
    *reader.name.lock().unwrap() = slot_domain(&recipient_id, failing_slot, "mesh.local");
    reader.failing.store(true, Ordering::SeqCst);

    let first = bob
        .receive_via_claim_reporting(provider_zone)
        .await
        .unwrap();
    assert!(first.error.is_some(), "the failed lookup was not reported");
    assert!(first.unchecked > 0);
    let opened: HashSet<Vec<u8>> = first.messages.into_iter().map(|m| m.plaintext).collect();
    let expected: HashSet<Vec<u8>> = sent
        .iter()
        .filter(|(slot, _)| *slot != failing_slot)
        .map(|(_, body)| body.clone())
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(opened, expected);

    // The skipped claim was not marked as seen, so it comes on the next pass.
    reader.failing.store(false, Ordering::SeqCst);
    let second = bob.receive_via_claim(provider_zone).await.unwrap();
    let retried: HashSet<Vec<u8>> = second.into_iter().map(|m| m.plaintext).collect();
    let skipped: HashSet<Vec<u8>> = sent
        .iter()
        .filter(|(slot, _)| *slot == failing_slot)
        .map(|(_, body)| body.clone())
        .collect();
    assert_eq!(retried, skipped);
}

/// When nothing has been opened, a failed lookup is still an error, so the
/// caller can tell "nothing arrived" from "could not look".
#[tokio::test]
async fn a_failed_claim_lookup_with_nothing_opened_is_an_error() {
    use async_trait::async_trait;
    use dnsmesh_net::NetError;

    struct SlotsFail {
        store: Arc<InMemoryDnsStore>,
    }

    #[async_trait]
    impl DnsRecordReader for SlotsFail {
        async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
            if name.starts_with("slot-") {
                return Err(NetError::Transport(format!("synthetic failure for {name}")));
            }
            self.store.query_txt_record(name).await
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-cfe", store.clone()).await;
    let bob = DmpClient::new(DmpClientConfig {
        username: "bob-cfe".to_string(),
        passphrase: "passphrase-for-bob-cfe".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("bob-cfe")),
        db_path: None,
        writer: store.clone(),
        reader: Arc::new(SlotsFail {
            store: store.clone(),
        }),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-cfe@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-cfe@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();
    alice
        .send_message_with_claim("bob-cfe", b"unreachable", &["provider.example.com"])
        .await
        .unwrap();

    let result = bob.receive_via_claim("provider.example.com").await;
    assert!(result.is_err(), "got {result:?}");
}

#[tokio::test]
async fn rotation_chain_walks_to_new_key_when_enabled() {
    // Bob pins alice-old. Alice rotates to alice-new and publishes a
    // co-signed RotationRecord at her rotation RRset. Alice-new sends.
    // With rotation_chain_enabled=true bob's receive walks the chain
    // and delivers the manifest signed by alice-new directly to the
    // inbox; with the flag off the same setup quarantines (un-pinned
    // sender) instead.
    use dnsmesh_core::crypto::DmpCrypto;
    use dnsmesh_core::rotation::{
        rotation_rrset_name_zone_anchored, RotationRecord, SUBJECT_TYPE_USER_IDENTITY,
    };

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    let store = Arc::new(InMemoryDnsStore::new());

    // Two alice identities, same username + zone (rotation IS a key
    // change, not a user change). Different passphrases give different
    // (X25519, Ed25519) keypairs from the Argon2 KDF.
    let alice_old = make_client_in_zone("alice-rot", "mesh.local", store.clone()).await;
    // alice_new uses a different passphrase via the lower-level helper
    // so the resulting client has the same username but a different
    // signing key.
    let alice_new_cfg = DmpClientConfig {
        username: "alice-rot".to_string(),
        passphrase: "rotated-passphrase-v2".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(b"alice-rot-new!!!".to_vec()),
        db_path: None,
        writer: store.clone(),
        reader: store.clone(),
        rotation_chain_enabled: false,
    };
    let alice_new = DmpClient::new(alice_new_cfg).await.unwrap();

    // alice-new publishes her current identity record so bob can fetch
    // it if needed (the rotation chain walk doesn't require it, but
    // we want a complete world). alice-old publishes too so bob's
    // initial fetch picks up alice-old's keys.
    alice_old.publish_identity(false).await.unwrap();
    // Different identity record at the SAME identity name as alice-old.
    // The InMemoryDnsStore RRset semantics let both records co-exist;
    // the receive flow (and rotation walker) verify each independently.
    alice_new.publish_identity(false).await.unwrap();
    alice_new.refresh_prekeys(5, 3600).await.unwrap();

    // Rebuild the two crypto handles directly so we can sign the
    // RotationRecord. Argon2 is deterministic from (passphrase, salt),
    // so DmpCrypto::from_passphrase reproduces alice_old and alice_new
    // bit-for-bit. This avoids exposing DmpClient.crypto publicly.
    let mut s_old = b"alice-rot".to_vec();
    while s_old.len() < 16 {
        s_old.push(b'.');
    }
    let crypto_old = DmpCrypto::from_passphrase("passphrase-for-alice-rot", Some(&s_old)).unwrap();
    let crypto_new =
        DmpCrypto::from_passphrase("rotated-passphrase-v2", Some(b"alice-rot-new!!!")).unwrap();
    let old_spk = crypto_old.signing_public_key_bytes();
    let new_spk = crypto_new.signing_public_key_bytes();
    assert_ne!(old_spk, new_spk, "old and new keys must differ");

    // Build + sign a RotationRecord pointing alice-old → alice-new.
    let now = unix_now();
    let record = RotationRecord {
        subject_type: SUBJECT_TYPE_USER_IDENTITY,
        subject: "alice-rot@mesh.local".to_string(),
        old_spk,
        new_spk,
        seq: 1,
        ts: now,
        exp: now + 3600,
    };
    let wire = record.sign(&crypto_old, &crypto_new).unwrap();
    let rotation_name = rotation_rrset_name_zone_anchored("mesh.local");
    store
        .publish_txt_record(&rotation_name, &wire, 3600)
        .await
        .unwrap();

    // Bob — note that we open him with rotation_chain_enabled = true.
    let bob = make_client_in_zone_with("bob-rot", "mesh.local", store.clone(), true).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    // Bob pins ALICE-OLD (the key he originally onboarded against).
    // Note: alice-old has a different username under the hood —
    // actually, both alice clients share the same username "alice-rot"
    // because rotation is a key change at the same identity. We pin
    // by fetching identity records; the in-memory RRset has both
    // records for alice-rot (old + new). Bob's pin captures whichever
    // verifies first; because of RRset ordering we explicitly use the
    // old crypto to construct the contact.
    let bob_pins_alice_old = dnsmesh_client::Contact {
        username: "alice-rot".to_string(),
        x25519_pk: hex::decode(alice_old.x25519_public_key_hex())
            .unwrap()
            .try_into()
            .unwrap(),
        ed25519_spk: old_spk,
        domain: "mesh.local".to_string(),
    };
    bob.add_contact(bob_pins_alice_old).await.unwrap();

    // alice-old fetches bob and pins him so alice can send.
    let bob_contact = alice_new
        .fetch_identity("bob-rot@mesh.local")
        .await
        .unwrap();
    alice_new.add_contact(bob_contact).await.unwrap();

    // alice-new (the rotated key) sends to bob.
    alice_new
        .send_message("bob-rot", b"hello after rotation")
        .await
        .unwrap();

    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(
        inbox.len(),
        1,
        "rotation chain walk must surface alice-new's manifest as if pinned",
    );
    assert_eq!(inbox[0].plaintext, b"hello after rotation");
    assert_eq!(
        inbox[0].sender_signing_pk, new_spk,
        "delivered sender_signing_pk is the new key, not the pinned old one",
    );
    assert!(
        bob.list_intros().await.unwrap().is_empty(),
        "rotation acceptance routes to inbox, not the intro queue",
    );
}

#[tokio::test]
async fn rotation_chain_disabled_quarantines_rotated_key() {
    // Same setup as the previous test but rotation_chain_enabled =
    // false on bob. The same rotated-key manifest now lands in the
    // intro queue because the chain walker never runs.
    use dnsmesh_core::crypto::DmpCrypto;
    use dnsmesh_core::rotation::{
        rotation_rrset_name_zone_anchored, RotationRecord, SUBJECT_TYPE_USER_IDENTITY,
    };

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let alice_old = make_client_in_zone("alice-nrot", "mesh.local", store.clone()).await;
    let alice_new_cfg = DmpClientConfig {
        username: "alice-nrot".to_string(),
        passphrase: "rotated-passphrase-no-chain".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(b"alice-nrot-new..".to_vec()),
        db_path: None,
        writer: store.clone(),
        reader: store.clone(),
        rotation_chain_enabled: false,
    };
    let alice_new = DmpClient::new(alice_new_cfg).await.unwrap();
    alice_old.publish_identity(false).await.unwrap();
    alice_new.publish_identity(false).await.unwrap();
    alice_new.refresh_prekeys(5, 3600).await.unwrap();

    let mut s_old = b"alice-nrot".to_vec();
    while s_old.len() < 16 {
        s_old.push(b'.');
    }
    let crypto_old = DmpCrypto::from_passphrase("passphrase-for-alice-nrot", Some(&s_old)).unwrap();
    let crypto_new =
        DmpCrypto::from_passphrase("rotated-passphrase-no-chain", Some(b"alice-nrot-new.."))
            .unwrap();
    let old_spk = crypto_old.signing_public_key_bytes();
    let new_spk = crypto_new.signing_public_key_bytes();

    let now = unix_now();
    let record = RotationRecord {
        subject_type: SUBJECT_TYPE_USER_IDENTITY,
        subject: "alice-nrot@mesh.local".to_string(),
        old_spk,
        new_spk,
        seq: 1,
        ts: now,
        exp: now + 3600,
    };
    let wire = record.sign(&crypto_old, &crypto_new).unwrap();
    let rotation_name = rotation_rrset_name_zone_anchored("mesh.local");
    store
        .publish_txt_record(&rotation_name, &wire, 3600)
        .await
        .unwrap();

    // bob with rotation_chain_enabled = false (default).
    let bob = make_client_in_zone("bob-nrot", "mesh.local", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_pins_alice_old = dnsmesh_client::Contact {
        username: "alice-nrot".to_string(),
        x25519_pk: hex::decode(alice_old.x25519_public_key_hex())
            .unwrap()
            .try_into()
            .unwrap(),
        ed25519_spk: old_spk,
        domain: "mesh.local".to_string(),
    };
    bob.add_contact(bob_pins_alice_old).await.unwrap();

    let bob_contact = alice_new
        .fetch_identity("bob-nrot@mesh.local")
        .await
        .unwrap();
    alice_new.add_contact(bob_contact).await.unwrap();

    alice_new
        .send_message("bob-nrot", b"rotated message but flag off")
        .await
        .unwrap();

    let inbox = bob.receive_messages().await.unwrap();
    assert!(
        inbox.is_empty(),
        "without rotation_chain_enabled, rotated-key manifest must NOT land in inbox; got {inbox:?}",
    );
    let pending = bob.list_intros().await.unwrap();
    assert_eq!(
        pending.len(),
        1,
        "without the flag, the rotated-key manifest is treated as un-pinned and quarantined",
    );
}

#[tokio::test]
async fn rotation_chain_revocation_check_fails_closed_on_dns_error() {
    // When rotation_chain_enabled is true and a pinned-key manifest
    // arrives, the receive flow MUST drop on a failing revocation
    // RRset query rather than silently fall through to "no revocation
    // found, deliver". Without this, a DNS provider that can
    // selectively fail the rotate.* RRset can keep a revoked pinned
    // key delivering past its revocation.
    //
    // We build a wrapper reader that proxies the legitimate store but
    // fails reads of the rotation-RRset names. With that reader bob's
    // receive must NOT deliver alice's manifest.
    use async_trait::async_trait;
    use dnsmesh_core::rotation::{
        rotation_rrset_name_user_identity, rotation_rrset_name_zone_anchored,
    };
    use dnsmesh_net::error::NetError;

    struct RotationFailingReader {
        inner: Arc<InMemoryDnsStore>,
        fail_names: Vec<String>,
    }

    #[async_trait]
    impl DnsRecordReader for RotationFailingReader {
        async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
            if self.fail_names.iter().any(|n| n == name) {
                return Err(NetError::Transport(format!(
                    "synthetic dns failure for {name}"
                )));
            }
            self.inner.query_txt_record(name).await
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());

    // Two clients pinned bidirectionally so the receive path goes
    // through the in_pinned_set branch rather than TOFU.
    let alice = make_client_in_zone_with("alice-revfc", "mesh.local", store.clone(), true).await;
    let bob = make_client_in_zone_with("bob-revfc", "mesh.local", store.clone(), true).await;
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-revfc@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-revfc@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    alice
        .send_message("bob-revfc", b"should be dropped on dns failure")
        .await
        .unwrap();

    // Rebuild bob with a reader that fails on the rotation RRset names
    // for alice. The shared store still holds alice's published
    // manifest + chunks; only the revocation lookup is being sabotaged.
    let fail_names = vec![
        rotation_rrset_name_zone_anchored("mesh.local"),
        rotation_rrset_name_user_identity("alice-revfc", "mesh.local"),
    ];
    let failing_reader = Arc::new(RotationFailingReader {
        inner: store.clone(),
        fail_names,
    });
    let cfg = DmpClientConfig {
        username: "bob-revfc-strict".to_string(),
        passphrase: "passphrase-for-bob-revfc".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("bob-revfc")), // same salt as bob → same identity
        db_path: None,
        writer: store.clone(),
        reader: failing_reader,
        rotation_chain_enabled: true,
    };
    let bob_strict = DmpClient::new(cfg).await.unwrap();
    let alice_contact_again = alice
        .fetch_identity("alice-revfc@mesh.local")
        .await
        .unwrap();
    bob_strict.add_contact(alice_contact_again).await.unwrap();

    let result = bob_strict.receive_messages().await;
    assert!(
        result.is_err(),
        "fail-closed semantics: a DNS error on the revocation RRset MUST propagate, not silently deliver. Got: {result:?}",
    );

    // Sanity check the OPPOSITE: with a working reader (the original
    // store), bob WOULD deliver the same manifest.
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(
        inbox.len(),
        1,
        "control: with a working reader, the manifest delivers normally",
    );
}

#[tokio::test]
async fn dmpv2_envelope_round_trip_populates_sender_label() {
    // Both sides advertise v2: alice publishes with --advertise-v2,
    // bob publishes with --advertise-v2, alice pins bob, alice sends,
    // bob receives. The receiver MUST surface a `sender_label` of
    // "alice@mesh.local" because the envelope's `from` claim resolves
    // back to alice's IdentityRecord with the same SPK as the
    // manifest. This is the happy path the desktop UI depends on for
    // first-contact rendering.
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-v2", store.clone()).await;
    let bob = make_client("bob-v2", store.clone()).await;

    alice.publish_identity(true).await.unwrap();
    bob.publish_identity(true).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-v2@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let alice_contact = bob.fetch_identity("alice-v2@mesh.local").await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    alice.send_message("bob-v2", b"hello v2").await.unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"hello v2");
    assert_eq!(
        inbox[0].sender_label.as_deref(),
        Some("alice-v2@mesh.local"),
        "v2 receiver must surface the SPK-verified sender label",
    );
}

#[tokio::test]
async fn dmpv2_sender_with_v1_only_recipient_uses_no_envelope() {
    // Alice advertises v2 but bob only advertises v1. The send path
    // checks bob's published `versions` (currently [1]) and falls
    // back to plain wire format. Bob's receive path decrypts without
    // an envelope and surfaces `sender_label = None` — existing v1
    // receivers continue to work unchanged.
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-mix", store.clone()).await;
    let bob = make_client("bob-mix", store.clone()).await;

    alice.publish_identity(true).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    let bob_contact = alice.fetch_identity("bob-mix@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let alice_contact = bob.fetch_identity("alice-mix@mesh.local").await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();

    alice
        .send_message("bob-mix", b"hello legacy")
        .await
        .unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"hello legacy");
    assert_eq!(
        inbox[0].sender_label, None,
        "v1-only recipient must not see a sender_label — no envelope was emitted",
    );
}

#[tokio::test]
async fn dmpv2_first_contact_intro_queue_keeps_sender_label() {
    // Alice and bob both advertise v2 but bob has NOT pinned alice.
    // Alice's message lands in bob's intro queue (quarantine). The
    // intro row must preserve the SPK-verified sender label from the
    // envelope so the desktop UI can render "alice-fc@mesh.local"
    // next to the pending-intro card instead of forcing the user to
    // recognize a raw 32-byte SPK.
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-fc", store.clone()).await;
    let bob = make_client("bob-fc", store.clone()).await;

    alice.publish_identity(true).await.unwrap();
    bob.publish_identity(true).await.unwrap();
    alice.refresh_prekeys(5, 3600).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    // Alice pins bob (so she can send). Bob has another pinned
    // contact to keep pinned-contacts mode active — without any
    // pinned contact, TOFU mode would deliver alice straight to the
    // inbox instead of quarantining her.
    let bob_contact = alice.fetch_identity("bob-fc@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    let other = make_client("other-fc", store.clone()).await;
    other.publish_identity(false).await.unwrap();
    let other_contact = bob.fetch_identity("other-fc@mesh.local").await.unwrap();
    bob.add_contact(other_contact).await.unwrap();

    alice
        .send_message("bob-fc", b"intro request")
        .await
        .unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert!(
        inbox.is_empty(),
        "alice is not pinned by bob; her message must quarantine, not deliver",
    );
    let pending = bob.list_intros().await.unwrap();
    assert_eq!(
        pending.len(),
        1,
        "alice's message must surface in the intro queue"
    );
    assert_eq!(
        pending[0].sender_username.as_deref(),
        Some("alice-fc@mesh.local"),
        "intro row must preserve the SPK-verified sender label for UI rendering",
    );
}

// Helper trait to expose the raw byte arrays in this test file. The public
// API only exposes hex strings; tests use the bytes directly to compare
// against on-wire values.
trait ClientBytes {
    fn x25519_public_key_hex_bytes(&self) -> [u8; 32];
    fn ed25519_signing_public_key_hex_bytes(&self) -> [u8; 32];
}

impl ClientBytes for DmpClient {
    fn x25519_public_key_hex_bytes(&self) -> [u8; 32] {
        let hex_str = self.x25519_public_key_hex();
        let v = hex::decode(hex_str).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }
    fn ed25519_signing_public_key_hex_bytes(&self) -> [u8; 32] {
        let hex_str = self.ed25519_signing_public_key_hex();
        let v = hex::decode(hex_str).unwrap();
        let mut a = [0u8; 32];
        a.copy_from_slice(&v);
        a
    }
}

/// A claim the writer refuses must be reported, not swallowed.
///
/// This is the shape of the real failure: a TSIG key scoped to one zone
/// cannot write a claim into another node's zone. The writer declines
/// without erroring, and the send used to return a message id as though
/// everything had worked, so an un-pinned recipient silently never saw the
/// message.
#[tokio::test]
async fn claim_failures_are_reported_not_swallowed() {
    /// Accepts the manifest and chunks, refuses anything that looks like a
    /// claim record, mirroring an out-of-zone DNS UPDATE being declined.
    #[derive(Debug)]
    struct RefusesClaims {
        inner: Arc<InMemoryDnsStore>,
    }

    #[async_trait::async_trait]
    impl DnsRecordWriter for RefusesClaims {
        async fn publish_txt_record(
            &self,
            name: &str,
            value: &str,
            ttl: u32,
        ) -> Result<bool, dnsmesh_net::NetError> {
            if name.starts_with("claim-") || name.starts_with("_dnsmesh-claim") {
                // Declined, not an error: exactly what the real writer does
                // when the name falls outside the TSIG key's zone.
                return Ok(false);
            }
            self.inner.publish_txt_record(name, value, ttl).await
        }

        async fn delete_txt_record(
            &self,
            name: &str,
            value: Option<&str>,
        ) -> Result<bool, dnsmesh_net::NetError> {
            self.inner.delete_txt_record(name, value).await
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let bob = make_client("bob-claim-refused", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();

    let writer = Arc::new(RefusesClaims {
        inner: store.clone(),
    });
    let alice = DmpClient::new(DmpClientConfig {
        username: "alice-claim-refused".to_string(),
        passphrase: "passphrase-for-alice-claim-refused".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("alice-claim-refused")),
        db_path: None,
        writer,
        reader: store.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    alice.publish_identity(false).await.unwrap();

    let bob_contact = alice
        .fetch_identity("bob-claim-refused@mesh.local")
        .await
        .unwrap();
    alice.add_contact(bob_contact).await.unwrap();

    let sent = alice
        .send_message_with_claim("bob-claim-refused", b"body", &["provider.example.com"])
        .await
        .expect("the message itself still goes out");

    assert!(
        !sent.all_claims_published(),
        "a refused claim must not report success",
    );
    assert_eq!(sent.claim_failures.len(), 1);
    assert_eq!(sent.claim_failures[0].provider_zone, "provider.example.com",);
    assert!(
        !sent.claim_failures[0].reason.is_empty(),
        "a failure needs a reason the caller can show the user",
    );
}

/// A walk must look slots up concurrently, and must stay inside its bound even
/// when pinned contacts add zones.
#[tokio::test]
async fn slot_walks_query_concurrently_within_the_bound() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use dnsmesh_net::NetError;

    #[derive(Default)]
    struct CountingReader {
        in_flight: AtomicUsize,
        peak: AtomicUsize,
        total: AtomicUsize,
    }

    #[async_trait]
    impl DnsRecordReader for CountingReader {
        async fn query_txt_record(&self, _name: &str) -> Result<Option<Vec<String>>, NetError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            self.total.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            Ok(None)
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client_in_zone("alice-cc", "alice.zone", store.clone()).await;
    alice.publish_identity(false).await.unwrap();
    let carol = make_client_in_zone("carol-cc", "carol.zone", store.clone()).await;
    let contact = carol.fetch_identity("alice-cc@alice.zone").await.unwrap();

    let reader = Arc::new(CountingReader::default());
    let bob = DmpClient::new(DmpClientConfig {
        username: "bob-cc".to_string(),
        passphrase: "passphrase-for-bob-cc".to_string(),
        domain: "bob.zone".to_string(),
        kdf_salt: Some(salt("bob-cc")),
        db_path: None,
        writer: store,
        reader: reader.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    bob.add_contact(contact).await.unwrap();

    // Own zone plus alice.zone.
    bob.receive_messages().await.unwrap();
    assert_eq!(reader.total.swap(0, Ordering::SeqCst), 20);
    assert_eq!(reader.peak.swap(0, Ordering::SeqCst), 10);

    bob.receive_via_claim("provider.zone").await.unwrap();
    assert_eq!(reader.total.load(Ordering::SeqCst), 10);
    assert_eq!(reader.peak.load(Ordering::SeqCst), 10);
}

/// Lookups finish in any order. Each answer must still be matched to the zone
/// and slot it was asked for.
#[tokio::test]
async fn slot_walks_survive_lookups_finishing_out_of_order() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use dnsmesh_net::NetError;

    /// Makes the first nine lookups after a reset much slower than later ones.
    struct SlowStartReader {
        store: Arc<InMemoryDnsStore>,
        calls: AtomicUsize,
    }

    #[async_trait]
    impl DnsRecordReader for SlowStartReader {
        async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
            let slow = self.calls.fetch_add(1, Ordering::SeqCst) < 9;
            tokio::time::sleep(Duration::from_millis(if slow { 100 } else { 1 })).await;
            self.store.query_txt_record(name).await
        }
    }

    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client_in_zone("alice-oo", "alice.zone", store.clone()).await;
    let reader = Arc::new(SlowStartReader {
        store: store.clone(),
        calls: AtomicUsize::new(0),
    });
    let bob = DmpClient::new(DmpClientConfig {
        username: "bob-oo".to_string(),
        passphrase: "passphrase-for-bob-oo".to_string(),
        domain: "bob.zone".to_string(),
        kdf_salt: Some(salt("bob-oo")),
        db_path: None,
        writer: store,
        reader: reader.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(4, 0).await.unwrap();
    let contact = alice.fetch_identity("bob-oo@bob.zone").await.unwrap();
    alice.add_contact(contact).await.unwrap();
    let contact = bob.fetch_identity("alice-oo@alice.zone").await.unwrap();
    bob.add_contact(contact).await.unwrap();

    alice
        .send_message_with_claim("bob-oo", b"via claim", &["provider.zone"])
        .await
        .unwrap();
    reader.calls.store(0, Ordering::SeqCst);
    let inbox = bob.receive_via_claim("provider.zone").await.unwrap();
    assert_eq!(inbox.len(), 1);

    // The slot comes from a random message id, and one slot in ten would be
    // matched correctly by luck, so send a few.
    for _ in 0..4 {
        alice.send_message("bob-oo", b"via slot").await.unwrap();
    }
    reader.calls.store(0, Ordering::SeqCst);
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 4);
}

/// Two people can share a username on different nodes. Both must stay
/// pinned, and a full address must reach exactly the one it names.
#[tokio::test]
async fn same_username_in_two_zones_reaches_the_right_person() {
    let store = Arc::new(InMemoryDnsStore::new());
    let sender = make_client_in_zone("sam", "home.zone", store.clone()).await;
    // Different zones derive different keys only if the passphrase or salt
    // differ, so build the second one by hand.
    let ana_a = make_client_in_zone("ana", "a.zone", store.clone()).await;
    let ana_b = DmpClient::new(DmpClientConfig {
        username: "ana".to_string(),
        passphrase: "another-person-entirely".to_string(),
        domain: "b.zone".to_string(),
        kdf_salt: Some(salt("ana-b")),
        db_path: None,
        writer: store.clone(),
        reader: store.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    for c in [&sender, &ana_a, &ana_b] {
        c.publish_identity(false).await.unwrap();
        c.refresh_prekeys(4, 0).await.unwrap();
    }
    for address in ["ana@a.zone", "ana@b.zone"] {
        let contact = sender.fetch_identity(address).await.unwrap();
        assert!(sender.add_contact(contact).await.unwrap(), "{address}");
    }
    assert_eq!(sender.list_contacts().await.unwrap().len(), 2);
    for c in [&ana_a, &ana_b] {
        let contact = c.fetch_identity("sam@home.zone").await.unwrap();
        c.add_contact(contact).await.unwrap();
    }

    sender
        .send_message("ana@a.zone", b"for ana at a")
        .await
        .unwrap();
    let sent = sender
        .send_message_with_claim("ana@B.zone.", b"for ana at b", &["home.zone"])
        .await
        .unwrap();
    let claim_at = |who: &DmpClient| {
        let id = derive_user_id(&who.x25519_public_key_hex_bytes());
        let slot = u8::try_from(slot_for_msg_id(&sent.msg_id)).unwrap();
        dnsmesh_core::claim::claim_rrset_name(&id, slot, "home.zone").unwrap()
    };
    let claim = |name: String| {
        let store = store.clone();
        async move { store.query_txt_record(&name).await.unwrap() }
    };
    assert!(claim(claim_at(&ana_b)).await.is_some(), "claim for b");
    assert!(claim(claim_at(&ana_a)).await.is_none(), "no claim for a");

    let bodies = |msgs: Vec<dnsmesh_client::InboxMessage>| {
        msgs.into_iter().map(|m| m.plaintext).collect::<Vec<_>>()
    };
    assert_eq!(
        bodies(ana_a.receive_messages().await.unwrap()),
        [b"for ana at a"]
    );
    assert_eq!(
        bodies(ana_b.receive_messages().await.unwrap()),
        [b"for ana at b"]
    );

    // A bare username no longer says who is meant.
    for err in [
        sender.send_message("ana", b"who?").await.unwrap_err(),
        sender.remove_contact("ana").await.unwrap_err(),
    ] {
        match err {
            dnsmesh_client::ClientError::AmbiguousContact { addresses, .. } => {
                assert_eq!(addresses, ["ana@a.zone", "ana@b.zone"]);
            }
            other => panic!("expected AmbiguousContact, got {other:?}"),
        }
    }
    // An address nobody pinned must not fall back to a namesake.
    assert!(matches!(
        sender.send_message("ana@c.zone", b"x").await.unwrap_err(),
        dnsmesh_client::ClientError::ContactNotFound { .. }
    ));

    assert!(sender.remove_contact("ana@a.zone").await.unwrap());
    assert!(!sender.remove_contact("ana@a.zone").await.unwrap());
    let left = sender.list_contacts().await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].domain, "b.zone");
    sender.send_message("ana", b"only one now").await.unwrap();
}

/// Rows from before the zone column hold an empty zone, meaning the zone the
/// identity lived in then. Opening the store ties them to it, so they keep
/// working and do not turn into somebody else if the identity later moves.
#[tokio::test]
async fn legacy_contact_without_a_zone_is_tied_to_the_zone_it_meant() {
    use dnsmesh_client::ClientError;
    use dnsmesh_storage::{ContactStore, NewContact, OpenedDb};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dmp.sqlite");
    let store = Arc::new(InMemoryDnsStore::new());
    let open_sam_in = |domain: &str| {
        DmpClient::new(DmpClientConfig {
            username: "sam".to_string(),
            passphrase: "passphrase-for-sam".to_string(),
            domain: domain.to_string(),
            kdf_salt: Some(salt("sam")),
            db_path: Some(path.clone()),
            writer: store.clone(),
            reader: store.clone(),
            rotation_chain_enabled: false,
        })
    };
    let bob = make_client_in_zone("bob", "home.zone", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(4, 0).await.unwrap();

    let sam = open_sam_in("home.zone").await.unwrap();
    let pinned = sam.fetch_identity("bob@home.zone").await.unwrap();
    let key = sam.storage_key();
    drop(sam);
    {
        let raw = ContactStore::new(OpenedDb::open(&path, key.as_ref()).unwrap());
        // "Home.Zone." is the same address as "home.zone", with outdated keys.
        for (username, domain, x25519_pk) in [
            ("bob", "", pinned.x25519_pk),
            ("eve", "Other.Zone.", [7; 32]),
            ("kim", "home.zone", [8; 32]),
            ("kim", "Home.Zone.", [9; 32]),
        ] {
            raw.add_contact(NewContact {
                username,
                x25519_pk: &x25519_pk,
                ed25519_spk: &pinned.ed25519_spk,
                require_signing_key: false,
                domain,
            })
            .unwrap();
        }
    }

    let expected = [
        ("bob", "home.zone", pinned.x25519_pk),
        ("eve", "other.zone", [7; 32]),
        ("kim", "home.zone", [8; 32]),
    ];
    // Opened first where it always lived, then after moving to another node.
    for own_zone in ["home.zone", "new.zone"] {
        let sam = open_sam_in(own_zone).await.unwrap();
        let listed = sam.list_contacts().await.unwrap();
        let listed: Vec<_> = listed
            .iter()
            .map(|c| (c.username.as_str(), c.domain.as_str(), c.x25519_pk))
            .collect();
        assert_eq!(listed, expected, "identity in {own_zone}");
        assert!(matches!(
            sam.send_message("bob@new.zone", b"x").await.unwrap_err(),
            ClientError::ContactNotFound { .. }
        ));
    }

    let sam = open_sam_in("home.zone").await.unwrap();
    sam.send_message("bob@home.zone", b"hi").await.unwrap();
    assert_eq!(bob.receive_messages().await.unwrap().len(), 1);
    assert!(!sam.add_contact(pinned).await.unwrap(), "already pinned");
    assert!(sam.remove_contact("bob@home.zone").await.unwrap());
    assert_eq!(sam.list_contacts().await.unwrap().len(), 2);
}

/// The lifetime the sender picks is what both the message and its claim carry.
#[tokio::test]
async fn message_lifetime_reaches_the_manifest_and_the_claim() {
    use dnsmesh_client::addressing::{MAX_MESSAGE_TTL_SECONDS, MIN_MESSAGE_TTL_SECONDS};
    use dnsmesh_client::{ClientError, SendOptions};
    use dnsmesh_core::claim::{claim_rrset_name, ClaimRecord};

    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-life", store.clone()).await;
    let bob = make_client("bob-life", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(4, 0).await.unwrap();
    let contact = alice.fetch_identity("bob-life@mesh.local").await.unwrap();
    let bob_id = derive_user_id(&contact.x25519_pk);
    alice.add_contact(contact).await.unwrap();

    // Find the signed manifest for one message and how long it lives.
    let manifest_for = |msg_id: [u8; 16]| {
        let store = store.clone();
        async move {
            let name = slot_domain(&bob_id, slot_for_msg_id(&msg_id), "mesh.local");
            let records = store.query_txt_record(&name).await.unwrap().unwrap();
            records
                .iter()
                .filter_map(|r| SlotManifest::parse_and_verify(r))
                .map(|(m, _)| m)
                .find(|m| m.msg_id == msg_id)
                .unwrap()
        }
    };

    let msg_id = alice
        .send_message("bob-life@mesh.local", b"default")
        .await
        .unwrap();
    let m = manifest_for(msg_id).await;
    assert_eq!(m.exp - m.ts, 3_600);

    let send_for = |ttl_seconds| {
        let alice = &alice;
        async move {
            let options = SendOptions {
                ttl_seconds,
                claim_via: &["provider.zone"],
                ..SendOptions::default()
            };
            alice.send("bob-life@mesh.local", b"x", &options).await
        }
    };
    for ttl in [MIN_MESSAGE_TTL_SECONDS, MAX_MESSAGE_TTL_SECONDS] {
        let sent = send_for(ttl).await.unwrap();
        assert!(sent.all_claims_published());
        let m = manifest_for(sent.msg_id).await;
        assert_eq!(m.exp - m.ts, ttl);
        // The recipient also checks the expiry inside the message itself.
        let key = msg_key(&sent.msg_id, &bob_id, &m.sender_spk);
        let mut blocks = Vec::new();
        for n in 0..m.data_chunks {
            let chunk = chunk_domain(&key, n, "mesh.local");
            let records = store.query_txt_record(&chunk).await.unwrap().unwrap();
            let wire = B64.decode(records[0].rsplit_once("d=").unwrap().1).unwrap();
            blocks.push(MessageChunker::new(true).unwrap_block(&wire).unwrap());
        }
        let shares: Vec<_> = blocks.iter().map(Vec::as_slice).enumerate().collect();
        let whole = erasure::decode(&shares, blocks.len(), m.total_chunks as usize).unwrap();
        let inner = DMPMessage::from_bytes(&whole).unwrap().header;
        assert_eq!((inner.timestamp, u64::from(inner.ttl)), (m.ts, ttl));
        let slot = u8::try_from(slot_for_msg_id(&sent.msg_id)).unwrap();
        let name = claim_rrset_name(&bob_id, slot, "provider.zone").unwrap();
        let records = store.query_txt_record(&name).await.unwrap().unwrap();
        let claim = records
            .iter()
            .filter_map(|r| ClaimRecord::parse_and_verify(r, None, 60))
            .find(|c| c.msg_id == sent.msg_id)
            .unwrap();
        assert_eq!(claim.exp, m.exp);
    }
    store.clear();
    for ttl in [0, MIN_MESSAGE_TTL_SECONDS - 1, MAX_MESSAGE_TTL_SECONDS + 1] {
        assert!(
            matches!(send_for(ttl).await, Err(ClientError::InvalidConfig(_))),
            "{ttl} must be refused",
        );
    }
    assert!(store.list_names().is_empty(), "nothing may be published");
}

/// A prekey can expire while a message encrypted to it is still waiting.
/// The recipient must be able to open it anyway.
#[tokio::test]
async fn message_outlives_the_prekey_it_was_sent_with() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-grace", store.clone()).await;
    let bob = make_client("bob-grace", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(1, 2).await.unwrap();
    let contact = alice.fetch_identity("bob-grace@mesh.local").await.unwrap();
    let bob_id = derive_user_id(&contact.x25519_pk);
    alice.add_contact(contact).await.unwrap();
    let msg_id = alice
        .send_message("bob-grace@mesh.local", b"still here")
        .await
        .unwrap();

    let name = slot_domain(&bob_id, slot_for_msg_id(&msg_id), "mesh.local");
    let records = store.query_txt_record(&name).await.unwrap().unwrap();
    let (manifest, _) = SlotManifest::parse_and_verify(&records[0]).unwrap();
    assert_ne!(manifest.prekey_id, 0, "must be encrypted to the prekey");

    tokio::time::sleep(std::time::Duration::from_millis(3_100)).await;
    // Publishing a new pool must not throw the old key away either.
    bob.refresh_prekeys(1, 3600).await.unwrap();
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"still here");
}

/// Counts chunk lookups on the way to an in-memory store.
struct ChunkCounter {
    store: Arc<InMemoryDnsStore>,
    chunk_lookups: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl DnsRecordReader for ChunkCounter {
    async fn query_txt_record(
        &self,
        name: &str,
    ) -> Result<Option<Vec<String>>, dnsmesh_net::NetError> {
        if name.starts_with("chunk-") {
            self.chunk_lookups
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.store.query_txt_record(name).await
    }
}

/// Messages stay listed for up to a day. One that can never be opened must
/// not have its chunks downloaded again on every poll.
#[tokio::test]
async fn message_for_a_lost_prekey_costs_no_chunk_lookups() {
    use std::sync::atomic::Ordering::SeqCst;

    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-lost", store.clone()).await;
    let bob = make_client("bob-lost", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(1, 3600).await.unwrap();
    let contact = alice.fetch_identity("bob-lost@mesh.local").await.unwrap();
    alice.add_contact(contact).await.unwrap();
    alice
        .send_message("bob-lost@mesh.local", b"x")
        .await
        .unwrap();

    // The same identity on a fresh database: right keys, no prekeys.
    let reader = Arc::new(ChunkCounter {
        store: store.clone(),
        chunk_lookups: 0.into(),
    });
    let reinstalled = DmpClient::new(DmpClientConfig {
        username: "bob-lost".to_string(),
        passphrase: "passphrase-for-bob-lost".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("bob-lost")),
        db_path: None,
        writer: store.clone(),
        reader: reader.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    assert!(reinstalled.receive_messages().await.unwrap().is_empty());
    assert_eq!(reader.chunk_lookups.load(SeqCst), 0);

    // Without a prekey the same client does fetch chunks, and reads it.
    let contact = alice.fetch_identity("bob-lost@mesh.local").await.unwrap();
    store.clear();
    alice.add_contact(contact).await.unwrap();
    let send_anyway = dnsmesh_client::SendOptions {
        allow_long_term_key: true,
        ..dnsmesh_client::SendOptions::default()
    };
    alice
        .send("bob-lost@mesh.local", b"y", &send_anyway)
        .await
        .unwrap();
    assert_eq!(reinstalled.receive_messages().await.unwrap().len(), 1);
    assert!(reader.chunk_lookups.load(SeqCst) > 0);
}

/// Senders pick from the published prekeys at random, so two messages waiting
/// for the same recipient can be encrypted to one prekey. Both must open, and
/// the prekey must be unpublished afterwards.
#[tokio::test]
async fn messages_waiting_on_the_same_prekey_all_open() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-share", store.clone()).await;
    let bob = make_client("bob-share", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(1, 3600).await.unwrap();
    let pool = dnsmesh_core::prekeys::prekey_rrset_name("bob-share", "mesh.local");
    let published = store.query_txt_record(&pool).await.unwrap().unwrap();
    let contact = alice.fetch_identity("bob-share@mesh.local").await.unwrap();
    alice.add_contact(contact).await.unwrap();
    for text in [&b"one"[..], b"two", b"three"] {
        alice
            .send_message("bob-share@mesh.local", text)
            .await
            .unwrap();
    }

    let mut texts: Vec<_> = bob
        .receive_messages()
        .await
        .unwrap()
        .into_iter()
        .map(|m| m.plaintext)
        .collect();
    texts.sort();
    assert_eq!(texts, [&b"one"[..], b"three", b"two"]);

    // Unpublished at once, but a sender with a minute-old copy of the pool
    // can still reach bob.
    let left = store.query_txt_record(&pool).await.unwrap();
    assert!(left.unwrap_or_default().is_empty());
    assert!(store
        .publish_txt_record(&pool, &published[0], 3600)
        .await
        .unwrap());
    alice
        .send_message("bob-share@mesh.local", b"late")
        .await
        .unwrap();
    let late = bob.receive_messages().await.unwrap();
    assert_eq!(late.len(), 1);
    assert_eq!(late[0].plaintext, b"late");
}

/// Accepts records, but never finishes deleting one.
struct StuckDelete(Arc<InMemoryDnsStore>);

#[async_trait::async_trait]
impl DnsRecordWriter for StuckDelete {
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
        _name: &str,
        _value: Option<&str>,
    ) -> Result<bool, dnsmesh_net::NetError> {
        std::future::pending().await
    }

    /// Publishing must still work; it is the unpublish that is stuck.
    ///
    /// Without this the trait default clears the name first, through the
    /// `delete_txt_record` above, so `publish_identity` never returns and
    /// the test hangs before it reaches the quit it is about. A writer
    /// that cannot clear a name has to say how a replace is done with
    /// what it does support -- here, by handing the whole operation to
    /// the store underneath, whose deletes work.
    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, dnsmesh_net::NetError> {
        self.0.replace_txt_rrset(name, values, ttl_seconds).await
    }
}

/// Unpublishing a used prekey waits on the network, and the user may quit
/// meanwhile. The message is marked as seen by then, so a first contact must
/// already be in the intro queue.
#[tokio::test]
async fn quitting_while_a_prekey_is_unpublished_keeps_the_intro() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-quit", store.clone()).await;
    let bob = DmpClient::new(DmpClientConfig {
        username: "bob-quit".to_string(),
        passphrase: "passphrase-for-bob-quit".to_string(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt("bob-quit")),
        db_path: None,
        writer: Arc::new(StuckDelete(store.clone())),
        reader: store.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(1, 3600).await.unwrap();
    let contact = alice.fetch_identity("bob-quit@mesh.local").await.unwrap();
    // Bob has a contact, and it is not alice.
    bob.add_contact(contact.clone()).await.unwrap();
    alice.add_contact(contact).await.unwrap();
    alice
        .send_message("bob-quit@mesh.local", b"hello stranger")
        .await
        .unwrap();

    let quit = std::time::Duration::from_secs(1);
    assert!(tokio::time::timeout(quit, bob.receive_messages())
        .await
        .is_err());
    let waiting = bob.list_intros().await.unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].payload, b"hello stranger");
}

/// A client whose store is a file, and a second connection to that file the
/// test can use to make the store fail.
async fn client_on_disk(
    name: &str,
    store: Arc<InMemoryDnsStore>,
    dir: &tempfile::TempDir,
) -> (DmpClient, dnsmesh_storage::OpenedDb) {
    let passphrase = format!("passphrase-for-{name}");
    let path = dir.path().join(format!("{name}.sqlite"));
    let client = DmpClient::new(DmpClientConfig {
        username: name.to_string(),
        passphrase: passphrase.clone(),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt(name)),
        db_path: Some(path.clone()),
        writer: store.clone(),
        reader: store,
        rotation_chain_enabled: false,
    })
    .await
    .unwrap();
    let key =
        dnsmesh_core::crypto::DmpCrypto::from_passphrase(&passphrase, Some(salt(name).as_slice()))
            .unwrap()
            .derive_storage_key();
    let side = dnsmesh_storage::OpenedDb::open(&path, key.as_ref()).unwrap();
    (client, side)
}

/// Makes every insert into `table` fail once it holds `rows` rows. The
/// error is an integer overflow, not a constraint, so nothing reads it as a
/// duplicate.
fn fail_inserts(side: &dnsmesh_storage::OpenedDb, table: &str, rows: u32) {
    side.connection()
        .execute_batch(&format!(
            "CREATE TRIGGER fail_{table} BEFORE INSERT ON {table} \
             WHEN (SELECT count(*) FROM {table}) >= {rows} \
             BEGIN SELECT abs(-9223372036854775808); END;"
        ))
        .unwrap();
}

fn stop_failing(side: &dnsmesh_storage::OpenedDb, table: &str) {
    side.connection()
        .execute_batch(&format!("DROP TRIGGER fail_{table};"))
        .unwrap();
}

/// A store failure on the second message of a check: the first, already
/// marked as seen, still reaches the caller, and the second comes on the
/// next check (#31).
#[tokio::test]
async fn a_store_failure_keeps_the_messages_already_opened() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-sf", store.clone()).await;
    let (bob, side) = client_on_disk("bob-sf", store.clone(), &dir).await;
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-sf@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-sf@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();
    alice.send_message("bob-sf", b"one").await.unwrap();
    alice.send_message("bob-sf", b"two").await.unwrap();

    fail_inserts(&side, "replay_cache", 1);
    let first = bob.receive_messages().await.unwrap();
    assert_eq!(first.len(), 1, "{first:?}");

    stop_failing(&side, "replay_cache");
    let second = bob.receive_messages().await.unwrap();
    let mut all: Vec<Vec<u8>> = first
        .into_iter()
        .chain(second)
        .map(|m| m.plaintext)
        .collect();
    all.sort();
    assert_eq!(all, [b"one".to_vec(), b"two".to_vec()]);
}

/// A store failure before anything is opened is still an error.
#[tokio::test]
async fn a_store_failure_with_nothing_opened_is_an_error() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-sf0", store.clone()).await;
    let (bob, side) = client_on_disk("bob-sf0", store.clone(), &dir).await;
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-sf0@mesh.local").await.unwrap();
    let alice_contact = bob.fetch_identity("alice-sf0@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    bob.add_contact(alice_contact).await.unwrap();
    alice.send_message("bob-sf0", b"one").await.unwrap();

    fail_inserts(&side, "replay_cache", 0);
    assert!(bob.receive_messages().await.is_err());
    stop_failing(&side, "replay_cache");
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
}

/// An introduction that cannot be queued is not marked as seen, so the next
/// check queues it.
#[tokio::test]
async fn an_introduction_that_cannot_be_queued_comes_again() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-iq", store.clone()).await;
    let carol = make_client("carol-iq", store.clone()).await;
    let (bob, side) = client_on_disk("bob-iq", store.clone(), &dir).await;
    alice.publish_identity(false).await.unwrap();
    carol.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let bob_contact = alice.fetch_identity("bob-iq@mesh.local").await.unwrap();
    alice.add_contact(bob_contact).await.unwrap();
    // Bob pins carol only, so alice is someone he does not know.
    let carol_contact = bob.fetch_identity("carol-iq@mesh.local").await.unwrap();
    bob.add_contact(carol_contact).await.unwrap();
    alice.send_message("bob-iq", b"hello bob").await.unwrap();

    fail_inserts(&side, "intro_queue", 0);
    assert!(bob.receive_messages().await.is_err());
    assert!(bob.list_intros().await.unwrap().is_empty());

    stop_failing(&side, "intro_queue");
    assert!(bob.receive_messages().await.unwrap().is_empty());
    let pending = bob.list_intros().await.unwrap();
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert_eq!(pending[0].payload, b"hello bob");
}

/// The store refuses everything from one sender, on every check. The
/// caller is told, and everyone else's messages still arrive, also the
/// ones read after the failing one.
#[tokio::test]
async fn a_store_failure_for_one_sender_is_reported_with_the_rest() {
    let dir = tempfile::TempDir::new().unwrap();
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice-rp", store.clone()).await;
    let carol = make_client("carol-rp", store.clone()).await;
    let (bob, side) = client_on_disk("bob-rp", store.clone(), &dir).await;
    for c in [&alice, &carol, &bob] {
        c.publish_identity(false).await.unwrap();
    }
    bob.refresh_prekeys(40, 3600).await.unwrap();
    for c in [&alice, &carol] {
        let contact = c.fetch_identity("bob-rp@mesh.local").await.unwrap();
        c.add_contact(contact).await.unwrap();
    }
    // Bob pins carol only: alice's messages go to the intro queue.
    let contact = bob.fetch_identity("carol-rp@mesh.local").await.unwrap();
    bob.add_contact(contact).await.unwrap();

    // Slots are read in order. Make one of carol's messages sit in a later
    // slot than one of alice's.
    // Slots are random, so alice's first message can land in the last slot.
    // Keep sending from both until some carol slot is after some alice slot.
    let mut alice_sent = 0usize;
    let mut lowest_alice = u32::MAX;
    let mut highest_carol = 0u32;
    let mut from_carol: Vec<Vec<u8>> = Vec::new();
    while from_carol.is_empty() || highest_carol <= lowest_alice {
        assert!(from_carol.len() < 30);
        if from_carol.len() % 5 == 0 {
            let id = alice.send_message("bob-rp", b"from alice").await.unwrap();
            lowest_alice = lowest_alice.min(slot_for_msg_id(&id));
            alice_sent += 1;
        }
        let body = format!("from carol {}", from_carol.len()).into_bytes();
        let id = carol.send_message("bob-rp", &body).await.unwrap();
        highest_carol = highest_carol.max(slot_for_msg_id(&id));
        from_carol.push(body);
    }

    fail_inserts(&side, "intro_queue", 0);
    for _ in 0..2 {
        let got = bob.receive_messages_reporting().await.unwrap();
        assert!(got.error.is_some(), "the failure was not reported");
        assert_eq!(got.unchecked, alice_sent);
        let mut bodies: Vec<Vec<u8>> = got.messages.into_iter().map(|m| m.plaintext).collect();
        bodies.sort();
        let mut want = from_carol.clone();
        want.sort();
        assert_eq!(bodies, want);
        // The next check finds carol's as seen and alice's still failing.
        from_carol.clear();
    }
    stop_failing(&side, "intro_queue");
    let got = bob.receive_messages_reporting().await.unwrap();
    assert!(got.error.is_none());
    assert_eq!(bob.list_intros().await.unwrap().len(), alice_sent);
}

#[tokio::test]
async fn wall_post_round_trip() {
    let store = Arc::new(InMemoryDnsStore::new());
    let alice = make_client("alice", store.clone()).await;
    let bob = make_client("bob", store.clone()).await;
    alice.publish_identity(false).await.unwrap();
    let (post, wire) = alice.publish_wall_post("hello wall", 280).await.unwrap();

    let name = dnsmesh_core::wall::wall_rrset_name("alice", "mesh.local");
    let at_name = store.query_txt_record(&name).await.unwrap().unwrap();
    assert_eq!(at_name, vec![wire.clone()]);

    let verified = bob.verify_wall_post(&wire).await.unwrap();
    assert_eq!(verified, Some(post));

    alice.delete_wall_post(&wire).await.unwrap();
    assert!(store.query_txt_record(&name).await.unwrap().is_none());
}
