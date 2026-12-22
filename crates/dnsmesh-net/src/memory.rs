//! In-memory DNS store for tests and local development.
//!
//! Mirrors `dmp/network/memory.py` for the client-side surface (publish, delete,
//! query). The Python store also exposes anti-entropy helpers
//! (`iter_records_since`, `get_records_by_name`) used by the server's replication
//! worker — those stay in Python and are out of scope for this crate.
//!
//! Not suitable for anything that leaves a single process. Writes are instantly
//! visible to reads.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use parking_lot::Mutex;

use crate::base::{DnsRecordReader, DnsRecordWriter};
use crate::error::NetError;

#[derive(Debug, Clone)]
struct Entry {
    value: String,
    expires_at_secs: u64,
}

/// Dict-backed DNS store. Thread-safe; all operations grab a single mutex.
#[derive(Debug, Default)]
pub struct InMemoryDnsStore {
    records: Mutex<HashMap<String, Vec<Entry>>>,
}

impl InMemoryDnsStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Convenience for tests: list every name that currently has at least one
    /// non-expired entry, sorted lexicographically.
    #[must_use]
    pub fn list_names(&self) -> Vec<String> {
        let now = current_unix_secs();
        let guard = self.records.lock();
        let mut out: Vec<String> = guard
            .iter()
            .filter(|(_, entries)| entries.iter().any(|e| e.expires_at_secs > now))
            .map(|(k, _)| k.clone())
            .collect();
        out.sort();
        out
    }

    /// Drop every record. For test isolation.
    pub fn clear(&self) {
        self.records.lock().clear();
    }
}

#[async_trait]
impl DnsRecordWriter for InMemoryDnsStore {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        // DNS allows multiple TXT records at one name (an RRset). A publish at an
        // already-occupied name ADDS to the set rather than replacing it, so an
        // attacker who reaches the publish endpoint can add records but cannot
        // evict legitimate ones. Identical re-publishes are idempotent.
        let now = current_unix_secs();
        let expires = now.saturating_add(u64::from(ttl_seconds));
        let mut guard = self.records.lock();
        let entries = guard.entry(name.to_string()).or_default();
        for entry in entries.iter_mut() {
            if entry.value == value {
                entry.expires_at_secs = expires;
                return Ok(true);
            }
        }
        entries.push(Entry {
            value: value.to_string(),
            expires_at_secs: expires,
        });
        Ok(true)
    }

    /// Replace the whole RRset while holding the lock, in one step.
    ///
    /// The trait default is a clear followed by separate adds, so two
    /// replaces of the same name can interleave and leave the RRset
    /// holding some values from each while both report success. This
    /// store keeps everything behind one mutex and does no I/O, so it
    /// can just do the whole thing inside the lock, and a reader never
    /// observes the name empty or half-written.
    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        let expires = current_unix_secs().saturating_add(u64::from(ttl_seconds));
        let mut guard = self.records.lock();
        if values.is_empty() {
            guard.remove(name);
            return Ok(true);
        }
        let mut entries: Vec<Entry> = Vec::with_capacity(values.len());
        for value in values {
            // An RRset is a set: a value asked for twice is one record,
            // the same as a second publish of it would be.
            if entries.iter().any(|e: &Entry| e.value == *value) {
                continue;
            }
            entries.push(Entry {
                value: value.clone(),
                expires_at_secs: expires,
            });
        }
        guard.insert(name.to_string(), entries);
        Ok(true)
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        let mut guard = self.records.lock();
        let Some(entries) = guard.get_mut(name) else {
            // Clearing a name that holds nothing: the postcondition is
            // already met. Answering false here conflated "I removed
            // nothing" with "I could not clear it", and a replace built
            // on the second reading refuses the first publish to a new
            // name. Deleting one value that is not there is still false.
            return Ok(value.is_none());
        };
        match value {
            None => {
                guard.remove(name);
                Ok(true)
            }
            Some(v) => {
                let before = entries.len();
                entries.retain(|e| e.value != v);
                let removed = entries.len() != before;
                if entries.is_empty() {
                    guard.remove(name);
                }
                Ok(removed)
            }
        }
    }
}

#[async_trait]
impl DnsRecordReader for InMemoryDnsStore {
    async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
        let now = current_unix_secs();
        let guard = self.records.lock();
        let Some(entries) = guard.get(name) else {
            return Ok(None);
        };
        let live: Vec<String> = entries
            .iter()
            .filter(|e| e.expires_at_secs > now)
            .map(|e| e.value.clone())
            .collect();
        if live.is_empty() {
            Ok(None)
        } else {
            Ok(Some(live))
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn publish_then_query_round_trips() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alice.example.com", "v=dmp1;t=identity;d=...", 300)
            .await
            .unwrap();
        let got = store
            .query_txt_record("alice.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, vec!["v=dmp1;t=identity;d=...".to_string()]);
    }

    #[tokio::test]
    async fn missing_name_returns_none() {
        let store = InMemoryDnsStore::new();
        assert!(store.query_txt_record("nope").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rrset_supports_multiple_values() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alice.example.com", "value-1", 300)
            .await
            .unwrap();
        store
            .publish_txt_record("alice.example.com", "value-2", 300)
            .await
            .unwrap();
        let mut got = store
            .query_txt_record("alice.example.com")
            .await
            .unwrap()
            .unwrap();
        got.sort();
        assert_eq!(got, vec!["value-1".to_string(), "value-2".to_string()]);
    }

    #[tokio::test]
    async fn duplicate_publish_is_idempotent() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alice.example.com", "v", 300)
            .await
            .unwrap();
        store
            .publish_txt_record("alice.example.com", "v", 600)
            .await
            .unwrap();
        let got = store
            .query_txt_record("alice.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.len(), 1);
    }

    #[tokio::test]
    async fn delete_by_name_removes_all() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alice.example.com", "value-1", 300)
            .await
            .unwrap();
        store
            .publish_txt_record("alice.example.com", "value-2", 300)
            .await
            .unwrap();
        assert!(store
            .delete_txt_record("alice.example.com", None)
            .await
            .unwrap());
        assert!(store
            .query_txt_record("alice.example.com")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn delete_by_value_targets_exact_rrset_member() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alice.example.com", "value-1", 300)
            .await
            .unwrap();
        store
            .publish_txt_record("alice.example.com", "value-2", 300)
            .await
            .unwrap();
        assert!(store
            .delete_txt_record("alice.example.com", Some("value-1"))
            .await
            .unwrap());
        let got = store
            .query_txt_record("alice.example.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, vec!["value-2".to_string()]);
    }

    #[tokio::test]
    async fn list_names_filters_expired() {
        let store = InMemoryDnsStore::new();
        store
            .publish_txt_record("alive.example.com", "v", 600)
            .await
            .unwrap();
        store
            .publish_txt_record("dying.example.com", "v", 0)
            .await
            .unwrap();
        let names = store.list_names();
        assert!(names.contains(&"alive.example.com".to_string()));
        assert!(!names.contains(&"dying.example.com".to_string()));
    }

    /// Two replaces of one name never leave a mixture of both.
    ///
    /// The trait default clears and then adds, so a reader between the
    /// two sees the name empty and a second replace starting there sees
    /// a half-written RRset. Both calls still report success. This store
    /// does the whole thing under its mutex, so every observation is one
    /// of the two sets and nothing else.
    ///
    /// Multi-threaded on purpose. The default's awaits all resolve
    /// immediately, so on the single-threaded runtime `#[tokio::test]`
    /// gives by default each replace runs to completion in one poll and
    /// nothing can interleave: the test would pass with no override at
    /// all and prove nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_replaces_never_leave_a_mixed_rrset() {
        use std::sync::Arc;

        let store = Arc::new(InMemoryDnsStore::new());
        let name = "prekeys.id-abc.example.com";
        let a: Vec<String> = vec!["a1".into(), "a2".into(), "a3".into()];
        let b: Vec<String> = vec!["b1".into(), "b2".into(), "b3".into()];

        for _ in 0..200 {
            let (sa, sb, sr) = (store.clone(), store.clone(), store.clone());
            let (av, bv) = (a.clone(), b.clone());
            let wa = tokio::spawn(async move { sa.replace_txt_rrset(name, &av, 300).await });
            let wb = tokio::spawn(async move { sb.replace_txt_rrset(name, &bv, 300).await });
            let reader = tokio::spawn(async move {
                let mut seen = Vec::new();
                for _ in 0..8 {
                    seen.push(sr.query_txt_record(name).await);
                    tokio::task::yield_now().await;
                }
                seen
            });
            wa.await.unwrap().unwrap();
            wb.await.unwrap().unwrap();

            for observation in reader.await.unwrap() {
                let Some(values) = observation.unwrap() else {
                    continue; // never published yet, on the first round
                };
                let from_a = values.iter().any(|v| v.starts_with('a'));
                let from_b = values.iter().any(|v| v.starts_with('b'));
                assert!(
                    !(from_a && from_b),
                    "an RRset holding values from both replaces: {values:?}",
                );
                assert_eq!(
                    values.len(),
                    3,
                    "a partly written RRset is visible: {values:?}",
                );
            }
        }
    }

    /// An RRset is a set, so a value asked for twice is one record.
    ///
    /// Not a control for the override: `publish_txt_record` already
    /// collapses a repeat, so the trait default passes this too. It is
    /// here to pin the behaviour, not to prove the override is wired.
    #[tokio::test]
    async fn replace_collapses_a_repeated_value() {
        let store = InMemoryDnsStore::new();
        let values = vec!["same".to_string(), "same".to_string(), "other".to_string()];
        assert!(store
            .replace_txt_rrset("id-abc.example.com", &values, 300)
            .await
            .unwrap());
        let mut got = store
            .query_txt_record("id-abc.example.com")
            .await
            .unwrap()
            .unwrap();
        got.sort();
        assert_eq!(got, vec!["other".to_string(), "same".to_string()]);
    }
}
