//! A message is never sent with the long-term key unless the caller asked
//! for that. Without a prekey there is no forward secrecy, and neither side
//! would otherwise find out (#59).

use std::sync::Arc;

use async_trait::async_trait;
use dnsmesh_client::addressing::{slot_domain, SLOT_COUNT};
use dnsmesh_client::{ClientError, DmpClient, DmpClientConfig, SendOptions};
use dnsmesh_core::crypto::derive_user_id;
use dnsmesh_core::prekeys::prekey_rrset_name;
use dnsmesh_net::{DnsRecordReader, InMemoryDnsStore, NetError};

fn salt(prefix: &str) -> Vec<u8> {
    let mut s = prefix.as_bytes().to_vec();
    while s.len() < 16 {
        s.push(b'.');
    }
    s
}

async fn client_with_reader(
    name: &str,
    store: Arc<InMemoryDnsStore>,
    reader: Arc<dyn DnsRecordReader>,
) -> DmpClient {
    let cfg = DmpClientConfig {
        username: name.to_string(),
        passphrase: format!("passphrase-for-{name}"),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt(name)),
        db_path: None,
        writer: store,
        reader,
        rotation_chain_enabled: false,
    };
    DmpClient::new(cfg).await.expect("client construction")
}

async fn client(name: &str, store: Arc<InMemoryDnsStore>) -> DmpClient {
    let reader: Arc<dyn DnsRecordReader> = store.clone();
    client_with_reader(name, store, reader).await
}

/// Alice, with Bob pinned. Bob has published his identity, and prekeys only
/// when `with_prekeys`.
async fn alice_and_bob(
    store: &Arc<InMemoryDnsStore>,
    with_prekeys: bool,
) -> (DmpClient, DmpClient) {
    let alice = client("alice", store.clone()).await;
    let bob = client("bob", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    if with_prekeys {
        bob.refresh_prekeys(4, 3600).await.unwrap();
    }
    let contact = alice.fetch_identity("bob@mesh.local").await.unwrap();
    alice.add_contact(contact).await.unwrap();
    (alice, bob)
}

async fn anything_in_bobs_mailbox(store: &InMemoryDnsStore, bob: &DmpClient) -> bool {
    let mut x25519 = [0u8; 32];
    x25519.copy_from_slice(&hex::decode(bob.x25519_public_key_hex()).unwrap());
    let bob_id = derive_user_id(&x25519);
    for slot in 0..SLOT_COUNT {
        let name = slot_domain(&bob_id, slot, "mesh.local");
        if store.query_txt_record(&name).await.unwrap().is_some() {
            return true;
        }
    }
    false
}

fn send_anyway() -> SendOptions<'static> {
    SendOptions {
        allow_long_term_key: true,
        ..SendOptions::default()
    }
}

#[tokio::test]
async fn a_recipient_with_no_prekeys_is_refused_and_nothing_is_published() {
    let store = Arc::new(InMemoryDnsStore::new());
    let (alice, bob) = alice_and_bob(&store, false).await;

    let sent = alice
        .send("bob@mesh.local", b"hello", &SendOptions::default())
        .await;

    match sent {
        Err(ClientError::NoFreshPrekey { address }) => assert_eq!(address, "bob@mesh.local"),
        other => panic!("expected NoFreshPrekey, got {other:?}"),
    }
    assert!(!anything_in_bobs_mailbox(&store, &bob).await);
    // send_message has no options, so it refuses too.
    assert!(matches!(
        alice.send_message("bob@mesh.local", b"hello").await,
        Err(ClientError::NoFreshPrekey { .. })
    ));
}

#[tokio::test]
async fn send_anyway_uses_the_long_term_key_and_says_so() {
    let store = Arc::new(InMemoryDnsStore::new());
    let (alice, bob) = alice_and_bob(&store, false).await;

    let sent = alice
        .send("bob@mesh.local", b"hello", &send_anyway())
        .await
        .unwrap();

    assert!(!sent.forward_secret);
    let inbox = bob.receive_messages().await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].plaintext, b"hello");
}

#[tokio::test]
async fn a_recipient_with_prekeys_gets_forward_secrecy_either_way() {
    for options in [SendOptions::default(), send_anyway()] {
        let store = Arc::new(InMemoryDnsStore::new());
        let (alice, bob) = alice_and_bob(&store, true).await;

        let sent = alice.send("bob@mesh.local", b"hi", &options).await.unwrap();

        assert!(sent.forward_secret);
        assert_eq!(bob.receive_messages().await.unwrap().len(), 1);
    }
}

/// Answers every name from the store, except Bob's prekeys, which fail.
struct PrekeyLookupFails {
    store: Arc<InMemoryDnsStore>,
    prekeys: String,
}

#[async_trait]
impl DnsRecordReader for PrekeyLookupFails {
    async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
        if name == self.prekeys {
            return Err(NetError::Transport("resolver timed out".into()));
        }
        self.store.query_txt_record(name).await
    }
}

#[tokio::test]
async fn a_prekey_lookup_that_fails_is_an_error_not_a_downgrade() {
    let store = Arc::new(InMemoryDnsStore::new());
    let bob = client("bob", store.clone()).await;
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(4, 3600).await.unwrap();
    let reader = Arc::new(PrekeyLookupFails {
        store: store.clone(),
        prekeys: prekey_rrset_name("bob", "mesh.local"),
    });
    let alice = client_with_reader("alice", store.clone(), reader).await;
    let contact = alice.fetch_identity("bob@mesh.local").await.unwrap();
    alice.add_contact(contact).await.unwrap();

    // Not even "send anyway" may turn "could not look" into "has none".
    for options in [SendOptions::default(), send_anyway()] {
        let sent = alice.send("bob@mesh.local", b"hi", &options).await;
        assert!(
            matches!(sent, Err(ClientError::Net(NetError::Transport(_)))),
            "got {sent:?}"
        );
    }
    assert!(!anything_in_bobs_mailbox(&store, &bob).await);
}
