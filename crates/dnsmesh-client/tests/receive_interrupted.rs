//! A check that stops part way, as when the app is closed in the middle of
//! one, must not lose a message it opened but had not handed over yet.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use dnsmesh_client::{DmpClient, DmpClientConfig};
use dnsmesh_net::{DnsRecordWriter, InMemoryDnsStore, NetError};
use tokio::sync::Notify;

/// Writes to the store, except that while `stall` is set a delete never
/// finishes. The receive path deletes a used prekey right after it opens a
/// message, so this holds a check just after the open.
struct StallingWriter {
    store: Arc<InMemoryDnsStore>,
    stall: AtomicBool,
    reached: Notify,
}

#[async_trait]
impl DnsRecordWriter for StallingWriter {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        self.store
            .publish_txt_record(name, value, ttl_seconds)
            .await
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        if self.stall.load(Ordering::SeqCst) {
            self.reached.notify_one();
            std::future::pending::<()>().await;
        }
        self.store.delete_txt_record(name, value).await
    }
}

async fn client(
    name: &str,
    store: &Arc<InMemoryDnsStore>,
    writer: Arc<dyn DnsRecordWriter>,
) -> DmpClient {
    let mut salt = name.as_bytes().to_vec();
    salt.resize(16, b'.');
    DmpClient::new(DmpClientConfig {
        username: name.to_string(),
        passphrase: format!("passphrase-for-{name}"),
        domain: "mesh.local".to_string(),
        kdf_salt: Some(salt),
        db_path: None,
        writer,
        reader: store.clone(),
        rotation_chain_enabled: false,
    })
    .await
    .expect("client construction")
}

/// Alice and bob, pinned both ways, bob with prekeys and a writer that can
/// be made to stall.
async fn pair(tag: &str) -> (DmpClient, DmpClient, Arc<StallingWriter>) {
    let store = Arc::new(InMemoryDnsStore::new());
    let writer = Arc::new(StallingWriter {
        store: store.clone(),
        stall: AtomicBool::new(false),
        reached: Notify::new(),
    });
    let alice = client(&format!("alice-{tag}"), &store, store.clone()).await;
    let bob = client(&format!("bob-{tag}"), &store, writer.clone()).await;
    alice.publish_identity(false).await.unwrap();
    bob.publish_identity(false).await.unwrap();
    bob.refresh_prekeys(5, 3600).await.unwrap();
    let to_bob = alice
        .fetch_identity(&format!("bob-{tag}@mesh.local"))
        .await
        .unwrap();
    let to_alice = bob
        .fetch_identity(&format!("alice-{tag}@mesh.local"))
        .await
        .unwrap();
    alice.add_contact(to_bob).await.unwrap();
    bob.add_contact(to_alice).await.unwrap();
    (alice, bob, writer)
}

/// Run `check` until it has opened a message and stalls, then drop it, the
/// way a runtime drops a task when the app closes.
async fn stop_after_open<F: std::future::Future>(writer: &StallingWriter, check: F) {
    writer.stall.store(true, Ordering::SeqCst);
    tokio::select! {
        _ = check => panic!("the check finished without stalling"),
        () = writer.reached.notified() => {}
    }
    writer.stall.store(false, Ordering::SeqCst);
}

#[tokio::test]
async fn a_mailbox_check_stopped_after_opening_returns_the_message_next_time() {
    let (alice, bob, writer) = pair("ri").await;
    alice.send_message("bob-ri", b"hello bob").await.unwrap();

    stop_after_open(&writer, bob.receive_messages_reporting()).await;

    let got = bob.receive_messages_reporting().await.unwrap();
    assert!(got.error.is_none(), "{:?}", got.error);
    let bodies: Vec<Vec<u8>> = got.messages.into_iter().map(|m| m.plaintext).collect();
    assert_eq!(bodies, [b"hello bob".to_vec()]);
    // Handed over now, so it does not come a third time.
    assert!(bob.receive_messages().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_claim_check_stopped_after_opening_returns_the_message_next_time() {
    let (alice, bob, writer) = pair("rc").await;
    let provider = "provider.example.com";
    alice
        .send_message_with_claim("bob-rc", b"hello via claim", &[provider])
        .await
        .unwrap();

    stop_after_open(&writer, bob.receive_via_claim_reporting(provider)).await;

    let got = bob.receive_via_claim_reporting(provider).await.unwrap();
    assert!(got.error.is_none(), "{:?}", got.error);
    let bodies: Vec<Vec<u8>> = got.messages.into_iter().map(|m| m.plaintext).collect();
    assert_eq!(bodies, [b"hello via claim".to_vec()]);
    assert!(bob.receive_via_claim(provider).await.unwrap().is_empty());
}
