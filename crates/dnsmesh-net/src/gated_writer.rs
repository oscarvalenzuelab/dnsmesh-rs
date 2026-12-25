//! A writer that writes only while this computer is the one in use.
//!
//! One account can live on several computers, but only one is in use at a
//! time: the node keeps one working login (TSIG) secret per account, and a
//! new registration replaces it. So the computer whose writes the node
//! accepts is the one in use, and a write refused for its login key means
//! another computer has taken over (or every computer was signed out).
//!
//! [`GatedWriter`] wraps the real writer with a shared flag. While the flag
//! is `false` every write is refused locally with [`NetError::NotInUseHere`]
//! and nothing reaches the node. When the node refuses the login key
//! ([`NetError::UpdateUnauthorized`]) the flag drops to `false`, so the
//! heartbeat and background refreshes stop at once instead of repeating a
//! confusing error. Any other failure (timeout, SERVFAIL, REFUSED, clock
//! skew) leaves the flag alone: it says nothing about who is in use.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use async_trait::async_trait;

use crate::base::DnsRecordWriter;
use crate::error::NetError;

/// See the module documentation.
pub struct GatedWriter {
    inner: Arc<dyn DnsRecordWriter>,
    in_use: Arc<AtomicBool>,
}

impl GatedWriter {
    /// Wrap `inner`. `in_use` is shared with whoever needs to read or set
    /// the state (the app persists it and shows it).
    pub fn new(inner: Arc<dyn DnsRecordWriter>, in_use: Arc<AtomicBool>) -> Self {
        Self { inner, in_use }
    }

    /// The shared in-use flag.
    #[must_use]
    pub fn in_use_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.in_use)
    }

    fn check(&self, name: &str) -> Result<(), NetError> {
        if self.in_use.load(Ordering::SeqCst) {
            Ok(())
        } else {
            Err(NetError::NotInUseHere {
                name: name.to_string(),
            })
        }
    }

    fn observe<T>(&self, result: Result<T, NetError>) -> Result<T, NetError> {
        if let Err(NetError::UpdateUnauthorized { .. }) = &result {
            self.in_use.store(false, Ordering::SeqCst);
        }
        result
    }
}

#[async_trait]
impl DnsRecordWriter for GatedWriter {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        self.check(name)?;
        self.observe(
            self.inner
                .publish_txt_record(name, value, ttl_seconds)
                .await,
        )
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        self.check(name)?;
        self.observe(self.inner.delete_txt_record(name, value).await)
    }

    /// Delegates to the inner writer's own replace, which may send the whole
    /// replace as one message. The trait default would split it into a
    /// clear and separate adds.
    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        self.check(name)?;
        self.observe(
            self.inner
                .replace_txt_rrset(name, values, ttl_seconds)
                .await,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use std::collections::VecDeque;

    /// Records each call and answers from a queue of canned results.
    #[derive(Default)]
    struct Fake {
        calls: Mutex<Vec<&'static str>>,
        answers: Mutex<VecDeque<Result<bool, NetError>>>,
    }

    impl Fake {
        fn answer(&self) -> Result<bool, NetError> {
            self.answers.lock().pop_front().unwrap_or(Ok(true))
        }
    }

    #[async_trait]
    impl DnsRecordWriter for Fake {
        async fn publish_txt_record(&self, _: &str, _: &str, _: u32) -> Result<bool, NetError> {
            self.calls.lock().push("publish");
            self.answer()
        }
        async fn delete_txt_record(&self, _: &str, _: Option<&str>) -> Result<bool, NetError> {
            self.calls.lock().push("delete");
            self.answer()
        }
        async fn replace_txt_rrset(&self, _: &str, _: &[String], _: u32) -> Result<bool, NetError> {
            self.calls.lock().push("replace");
            self.answer()
        }
    }

    fn gated(in_use: bool) -> (Arc<Fake>, GatedWriter) {
        let fake = Arc::new(Fake::default());
        let w = GatedWriter::new(fake.clone(), Arc::new(AtomicBool::new(in_use)));
        (fake, w)
    }

    fn unauthorized() -> NetError {
        NetError::UpdateUnauthorized {
            name: "prekeys.x".into(),
            server: "203.0.113.1:53".into(),
            detail: "unusable reply over UDP".into(),
        }
    }

    #[tokio::test]
    async fn refuses_every_write_when_not_in_use() {
        let (fake, w) = gated(false);
        let e1 = w.publish_txt_record("n", "v", 60).await.unwrap_err();
        let e2 = w.delete_txt_record("n", Some("v")).await.unwrap_err();
        let e3 = w
            .replace_txt_rrset("n", &["v".into()], 60)
            .await
            .unwrap_err();
        for e in [e1, e2, e3] {
            assert!(matches!(e, NetError::NotInUseHere { .. }), "got {e:?}");
        }
        assert!(fake.calls.lock().is_empty(), "nothing may reach the node");
    }

    /// An answer with no signature came from something on the network,
    /// not from the node, so it says nothing about who holds the account.
    #[tokio::test]
    async fn an_unsigned_answer_keeps_the_flag() {
        let (fake, w) = gated(true);
        fake.answers.lock().push_back(Err(NetError::UpdateUnsigned {
            name: "prekeys.x".into(),
            server: "203.0.113.1:53".into(),
            detail: "UDP: missing tsig; TCP: missing tsig".into(),
        }));
        let e = w.publish_txt_record("n", "v", 60).await.unwrap_err();
        assert!(matches!(e, NetError::UpdateUnsigned { .. }), "got {e:?}");
        assert!(w.in_use_flag().load(Ordering::SeqCst));
        fake.answers.lock().push_back(Ok(true));
        assert!(w.delete_txt_record("n", None).await.unwrap());
        assert_eq!(*fake.calls.lock(), vec!["publish", "delete"]);
    }

    #[tokio::test]
    async fn login_refusal_flips_the_flag() {
        let (fake, w) = gated(true);
        fake.answers.lock().push_back(Err(unauthorized()));
        let e = w.publish_txt_record("n", "v", 60).await.unwrap_err();
        assert!(matches!(e, NetError::UpdateUnauthorized { .. }));
        assert!(!w.in_use_flag().load(Ordering::SeqCst));
        let next = w.delete_txt_record("n", None).await.unwrap_err();
        assert!(matches!(next, NetError::NotInUseHere { .. }));
        assert_eq!(*fake.calls.lock(), vec!["publish"]);
    }

    #[tokio::test]
    async fn other_failures_leave_the_flag() {
        let (fake, w) = gated(true);
        let answers = || {
            let mut v = vec![NetError::UpdateNoResponse {
                name: "n".into(),
                server: "s".into(),
                tried: "UDP: no response".into(),
            }];
            for rcode in ["SERVFAIL", "REFUSED", "BADTIME"] {
                v.push(NetError::UpdateRejected {
                    name: "n".into(),
                    server: "s".into(),
                    rcode: rcode.into(),
                });
            }
            v
        };
        fake.answers.lock().extend(answers().into_iter().map(Err));
        for want in answers() {
            let got = w.publish_txt_record("n", "v", 60).await.unwrap_err();
            assert_eq!(
                got.to_string(),
                want.to_string(),
                "the inner answer reaches the caller"
            );
            assert!(
                w.in_use_flag().load(Ordering::SeqCst),
                "a failure that is not a login refusal changed the state"
            );
        }
        assert_eq!(
            fake.calls.lock().len(),
            4,
            "every write reached the inner writer"
        );
        assert!(fake.answers.lock().is_empty());
    }

    #[tokio::test]
    async fn replace_uses_the_inner_replace() {
        let (fake, w) = gated(true);
        assert!(w
            .replace_txt_rrset("n", &["a".into(), "b".into()], 60)
            .await
            .unwrap());
        assert_eq!(*fake.calls.lock(), vec!["replace"]);
    }
}
