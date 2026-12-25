//! A writer that spreads its writes out and tries each one again.
//!
//! A node accepts 50 requests a second from one address and silently drops
//! the rest. One group message is about 200 writes, so sending them as fast
//! as the network allows would lose copies.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use dnsmesh_net::{DnsRecordWriter, NetError};
use parking_lot::Mutex;
use tokio::time::{sleep, sleep_until, Instant};

/// Time between two writes: 38 a second.
const SPACING: Duration = Duration::from_millis(26);

/// Waits before the second and the third try.
const RETRY_AFTER: [Duration; 2] = [Duration::from_millis(500), Duration::from_secs(1)];

/// Wraps a writer. Everyone who sends through the same value shares its pace.
pub(crate) struct PacedWriter {
    inner: Arc<dyn DnsRecordWriter>,
    next: Mutex<Option<Instant>>,
}

impl PacedWriter {
    pub(crate) fn new(inner: Arc<dyn DnsRecordWriter>) -> Self {
        Self {
            inner,
            next: Mutex::new(None),
        }
    }

    async fn turn(&self) {
        let start = {
            let mut next = self.next.lock();
            let now = Instant::now();
            let start = next.map_or(now, |at| at.max(now));
            *next = Some(start + SPACING);
            start
        };
        sleep_until(start).await;
    }
}

#[async_trait]
impl DnsRecordWriter for PacedWriter {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        for wait in RETRY_AFTER {
            self.turn().await;
            match self
                .inner
                .publish_txt_record(name, value, ttl_seconds)
                .await
            {
                Ok(true) => return Ok(true),
                // A writer for several servers answers `false` when too few
                // of them took the record, also if that was a timeout.
                Ok(false) => tracing::debug!(name, "write not taken, trying again"),
                // Another try cannot help: the login key was refused, this
                // computer is not the one in use, or something on the
                // network answers in the node's place. Say so at once.
                Err(
                    e @ (NetError::UpdateUnauthorized { .. }
                    | NetError::NotInUseHere { .. }
                    | NetError::UpdateUnsigned { .. }),
                ) => {
                    return Err(e);
                }
                Err(e) => tracing::debug!(name, error = %e, "write failed, trying again"),
            }
            sleep(wait).await;
        }
        self.turn().await;
        self.inner
            .publish_txt_record(name, value, ttl_seconds)
            .await
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        self.turn().await;
        self.inner.delete_txt_record(name, value).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node's limit as a bucket: 200 to start with, 50 more a second.
    /// `fail` writes are refused before that. Dropped writes answer with an
    /// error at once, where a real one would time out.
    struct Node {
        fail: Mutex<u32>,
        bucket: Mutex<(f64, Instant)>,
        accepted: Mutex<u32>,
        calls: Mutex<u32>,
    }

    impl Node {
        fn new(fail: u32, tokens: f64) -> Arc<Self> {
            Arc::new(Self {
                fail: Mutex::new(fail),
                bucket: Mutex::new((tokens, Instant::now())),
                accepted: Mutex::new(0),
                calls: Mutex::new(0),
            })
        }
    }

    #[async_trait]
    impl DnsRecordWriter for Node {
        async fn publish_txt_record(&self, _: &str, _: &str, _: u32) -> Result<bool, NetError> {
            *self.calls.lock() += 1;
            let mut fail = self.fail.lock();
            if *fail > 0 {
                *fail -= 1;
                if *fail % 2 == 1 {
                    return Ok(false);
                }
                return Err(NetError::InvalidConfig("down".to_string()));
            }
            let mut bucket = self.bucket.lock();
            let now = Instant::now();
            let tokens = (bucket.0 + (now - bucket.1).as_secs_f64() * 50.0).min(200.0);
            if tokens < 1.0 {
                *bucket = (tokens, now);
                return Err(NetError::InvalidConfig("dropped".to_string()));
            }
            *bucket = (tokens - 1.0, now);
            *self.accepted.lock() += 1;
            Ok(true)
        }

        async fn delete_txt_record(&self, _: &str, _: Option<&str>) -> Result<bool, NetError> {
            Ok(true)
        }
    }

    /// Answers every publish with `err` and counts the calls. Deletes are
    /// not used by the test and always succeed.
    struct Refuses {
        err: fn() -> NetError,
        calls: Mutex<u32>,
    }

    #[async_trait]
    impl DnsRecordWriter for Refuses {
        async fn publish_txt_record(&self, _: &str, _: &str, _: u32) -> Result<bool, NetError> {
            *self.calls.lock() += 1;
            Err((self.err)())
        }
        async fn delete_txt_record(&self, _: &str, _: Option<&str>) -> Result<bool, NetError> {
            Ok(true)
        }
    }

    /// Trying again cannot help when the login key was refused, or when
    /// this computer is not the one in use: the caller must get that
    /// answer at once, not a later local refusal after two waits.
    #[tokio::test(start_paused = true)]
    async fn a_refused_login_or_a_closed_gate_is_not_retried() {
        let cases: [fn() -> NetError; 3] = [
            || NetError::UpdateUnauthorized {
                name: "n".into(),
                server: "s".into(),
                detail: "unusable reply over UDP".into(),
            },
            || NetError::NotInUseHere { name: "n".into() },
            || NetError::UpdateUnsigned {
                name: "n".into(),
                server: "s".into(),
                detail: "UDP: missing tsig; TCP: missing tsig".into(),
            },
        ];
        for err in cases {
            let node = Arc::new(Refuses {
                err,
                calls: Mutex::new(0),
            });
            let writer = PacedWriter::new(node.clone());
            let got = writer.publish_txt_record("n", "v", 60).await.unwrap_err();
            assert_eq!(*node.calls.lock(), 1, "retried {got:?}");
            assert_eq!(
                got.to_string(),
                err().to_string(),
                "the original answer must reach the caller"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn four_senders_stay_under_the_limit_of_a_node() {
        let node = Node::new(0, 1.0);
        let writer = Arc::new(PacedWriter::new(node.clone()));
        let began = Instant::now();
        let senders: Vec<_> = (0..4)
            .map(|_| {
                let writer = writer.clone();
                tokio::spawn(async move {
                    for _ in 0..200 {
                        assert!(writer.publish_txt_record("n", "v", 60).await.unwrap());
                    }
                })
            })
            .collect();
        for sender in senders {
            sender.await.unwrap();
        }
        assert_eq!(*node.accepted.lock(), 800);
        assert_eq!(*node.calls.lock(), 800, "nothing had to be sent twice");
        assert!(
            began.elapsed() >= Duration::from_secs(20),
            "under 40 a second"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_write_is_tried_three_times() {
        let node = Node::new(2, 200.0);
        let writer = PacedWriter::new(node.clone());
        assert!(writer.publish_txt_record("n", "v", 60).await.unwrap());
        assert_eq!(*node.calls.lock(), 3);

        let node = Node::new(3, 200.0);
        let writer = PacedWriter::new(node.clone());
        assert!(writer.publish_txt_record("n", "v", 60).await.is_err());
        assert_eq!(*node.calls.lock(), 3);
    }
}
