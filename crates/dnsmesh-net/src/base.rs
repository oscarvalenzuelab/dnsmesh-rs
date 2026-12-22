//! Reader / writer abstractions for DNS TXT records.
//!
//! Mirrors `dmp/network/base.py`: writing happens against an authoritative source
//! (Cloudflare API, BIND RFC 2136 UPDATE, etc.) and is eventually consistent;
//! reading goes through a recursive resolver. Implementing one side does not
//! imply the other.

use async_trait::async_trait;

use crate::error::NetError;

/// Publish TXT records to an authoritative DNS zone.
#[async_trait]
pub trait DnsRecordWriter: Send + Sync {
    /// Create or update a TXT record at fully-qualified `name`.
    ///
    /// Returns `Ok(true)` if the write was accepted by the authoritative source.
    /// Propagation delay is the caller's problem.
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError>;

    /// Delete a TXT record at fully-qualified `name`.
    ///
    /// With `value`, only that value goes. Without one, BIND UPDATE and the
    /// in-memory store remove every value at the name, and Cloudflare refuses
    /// with `Ok(false)` because it cannot tell whose records those are. Callers
    /// should pass `value`: names such as mailbox slots hold other people's
    /// records too.
    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError>;

    /// Make the TXT RRset at `name` hold exactly `values`, and nothing else.
    ///
    /// The default clears the name and then adds, and answers `false` if
    /// the clear was refused. It cannot do better: `delete_txt_record`
    /// answers a bool, and a writer that refuses whole-RRset deletes is
    /// indistinguishable from one reporting an empty name, so the default
    /// would have to guess which. **A writer that cannot clear a name must
    /// override this** and say how a replace is done with what it does
    /// support -- deleting the existing values one at a time, or whatever
    /// its API offers. Leaving it to the default means every replace on
    /// that writer fails.
    ///
    /// Use this for an RRset a single identity owns outright — its identity
    /// record and its prekey pool. Do NOT use it for mailbox slots, chunks or
    /// claims: several senders share those owner names, and replacing one
    /// would delete other people's mail.
    ///
    /// The difference matters because [`Self::publish_txt_record`] is
    /// deliberately additive (RFC 2136 §2.5.1), which is right for shared
    /// names and wrong for owned ones: republishing an owned RRset with it
    /// leaves every earlier value in place. A prekey whose private half has
    /// since been dropped then stays advertised, and every message encrypted
    /// to it is undecryptable and silently lost.
    ///
    /// The default implementation deletes the whole RRset and then appends
    /// each value, which leaves a brief window with the name empty.
    /// Implementations that can do it in one transaction should override it.
    /// An empty `values` just clears the RRset.
    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        // Clearing first is the whole operation. A writer that cannot
        // delete a whole RRset must say so: doing the adds anyway is an
        // additive publish, which is the behaviour this method exists to
        // replace, and answering `Ok(true)` afterwards would tell the
        // caller the stale values are gone when they are still being
        // advertised. For prekeys that reads as messages nobody can open.
        if !self.delete_txt_record(name, None).await? {
            tracing::warn!(
                name,
                "replace_txt_rrset: could not clear the RRset, so nothing was \
                 replaced; the values already there are still advertised"
            );
            return Ok(false);
        }
        for value in values {
            if !self.publish_txt_record(name, value, ttl_seconds).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Query TXT records via a resolver.
#[async_trait]
pub trait DnsRecordReader: Send + Sync {
    /// Return the list of TXT strings at `name`, or `None` if no record.
    ///
    /// `None` means the record is absent or unreachable. Backends may coalesce
    /// NXDOMAIN / NoAnswer / transport errors to `None`; callers that need to
    /// distinguish should use a richer backend interface.
    async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError>;
}

/// A backend that supports both reading and writing TXT records.
///
/// Real production deployments typically use separate reader and writer
/// backends (resolver vs. authoritative API). [`DnsRecordStore`] is primarily
/// for [`crate::InMemoryDnsStore`] and for backends that own both sides.
pub trait DnsRecordStore: DnsRecordReader + DnsRecordWriter {}

impl<T> DnsRecordStore for T where T: DnsRecordReader + DnsRecordWriter {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// A writer that cannot delete a whole RRset, as Cloudflare cannot.
    #[derive(Default)]
    struct CannotClear {
        published: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl DnsRecordWriter for CannotClear {
        async fn publish_txt_record(
            &self,
            _name: &str,
            value: &str,
            _ttl_seconds: u32,
        ) -> Result<bool, NetError> {
            self.published.lock().unwrap().push(value.to_string());
            Ok(true)
        }

        async fn delete_txt_record(
            &self,
            _name: &str,
            _value: Option<&str>,
        ) -> Result<bool, NetError> {
            Ok(false)
        }
    }

    /// A replace that could not clear must not report a replace.
    ///
    /// Doing the adds anyway is an additive publish, which is the
    /// behaviour this method exists to replace, and answering `Ok(true)`
    /// would tell the caller the stale values are gone while they are
    /// still advertised. For prekeys that reads as messages nobody can
    /// open, which is how this was found.
    #[tokio::test]
    async fn a_writer_that_cannot_clear_does_not_claim_it_replaced() {
        let writer = CannotClear::default();
        let values = vec!["one".to_string(), "two".to_string()];

        let replaced = writer
            .replace_txt_rrset("prekeys.id-abc.example.com", &values, 300)
            .await
            .expect("a writer that cannot clear is not an error, it is a false");

        assert!(
            !replaced,
            "a replace that could not clear must answer false, not true",
        );
        assert!(
            writer.published.lock().unwrap().is_empty(),
            "and it must not append the values, which is the additive \
             publish this method exists to remove: {:?}",
            writer.published.lock().unwrap(),
        );
    }
}
