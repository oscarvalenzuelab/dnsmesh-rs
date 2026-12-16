//! Resolver pool with per-host health tracking and automatic failover.
//!
//! Mirrors `dmp/network/resolver_pool.py`. Recursive resolvers fail in several
//! ways — NXDOMAIN, NoAnswer, transport timeout — and callers of
//! [`crate::DnsRecordReader::query_txt_record`] want a single boolean answer:
//! "did I get records back?" not a taxonomy of DNS failure modes.
//!
//! [`ResolverPool`] asks the highest-priority upstream first and, if that one has
//! no record, asks the rest at the same time. A failing host loses priority until
//! its cooldown elapses. It is still asked, because a host that refuses one zone
//! or lacks one record may be the only one serving another. Only a host that did
//! not reply at all is skipped, and only while some other host gives an answer.
//!
//! NXDOMAIN / NoAnswer answers are buffered: a not-found is only treated as a
//! health failure if another resolver then produces a real answer for the same
//! name (the "oracle rule" — a successful lookup proves the resolvers that had
//! already answered were lying or stale).

use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::stream::{FuturesUnordered, StreamExt};
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::{DnsError, NetError as HickoryNetError};
use hickory_proto::serialize::binary::DecodeError;
use hickory_proto::ProtoError;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::{Resolver, TokioResolver};
use parking_lot::Mutex;

use crate::base::DnsRecordReader;
use crate::error::NetError;

/// Public IPv4 resolvers, intentionally operator-diverse. IPv6 is excluded
/// because many networks lack v6 connectivity and a silently unreachable v6
/// literal would burn the probe budget for no gain.
pub const WELL_KNOWN_RESOLVERS: &[&str] = &[
    "8.8.8.8",         // Google
    "8.8.4.4",         // Google
    "1.1.1.1",         // Cloudflare
    "1.0.0.1",         // Cloudflare
    "9.9.9.9",         // Quad9
    "149.112.112.112", // Quad9
    "208.67.222.222",  // OpenDNS
    "208.67.220.220",  // OpenDNS
];

/// One entry in the [`ResolverPool::new`] hosts argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostSpec {
    /// Bare IP literal — inherits the pool-wide default port.
    Bare(IpAddr),
    /// Explicit `(ip, port)`.
    WithPort(IpAddr, u16),
}

impl HostSpec {
    fn resolve(&self, default_port: u16) -> (IpAddr, u16) {
        match self {
            Self::Bare(ip) => (*ip, default_port),
            Self::WithPort(ip, port) => (*ip, *port),
        }
    }
}

impl FromStr for HostSpec {
    type Err = NetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let ip = s.parse::<IpAddr>().map_err(|e| NetError::InvalidHost {
            host: s.to_string(),
            reason: e.to_string(),
        })?;
        Ok(Self::Bare(ip))
    }
}

impl From<(IpAddr, u16)> for HostSpec {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Self::WithPort(ip, port)
    }
}

/// Configuration knobs for [`ResolverPool`]. Defaults match the Python pool.
#[derive(Debug, Clone, Copy)]
pub struct ResolverPoolConfig {
    /// Default UDP/TCP port for bare-host entries.
    pub port: u16,
    /// Per-query socket timeout.
    pub timeout: Duration,
    /// How long a demoted host is skipped before being re-tried.
    pub cooldown: Duration,
    /// Number of consecutive transport failures before a host is put into cooldown.
    pub failure_threshold: u32,
}

impl Default for ResolverPoolConfig {
    fn default() -> Self {
        Self {
            port: 53,
            timeout: Duration::from_secs(5),
            cooldown: Duration::from_secs(60),
            failure_threshold: 1,
        }
    }
}

#[derive(Debug)]
struct HostState {
    // Kept for Debug output and the planned `snapshot()` health API; the
    // resolver itself already binds (ip, port) at construction time.
    #[allow(dead_code)]
    ip: IpAddr,
    #[allow(dead_code)]
    port: u16,
    resolver: TokioResolver,
    health: Mutex<HostHealth>,
}

#[derive(Debug, Default, Clone, Copy)]
struct HostHealth {
    consecutive_failures: u32,
    last_failure: Option<Instant>,
    /// The last failure was silence rather than an unhelpful reply.
    unresponsive: bool,
}

/// Why a host is being marked down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// It replied, but with an error or a not-found another host disproved.
    BadReply,
    /// It did not reply.
    NoReply,
}

impl HostState {
    fn record_success(&self) {
        let mut h = self.health.lock();
        *h = HostHealth::default();
    }

    fn record_failure(&self, failure: Failure) {
        let mut h = self.health.lock();
        h.consecutive_failures = h.consecutive_failures.saturating_add(1);
        h.last_failure = Some(Instant::now());
        h.unresponsive = failure == Failure::NoReply;
    }

    fn is_cooled_down(&self, threshold: u32, cooldown: Duration) -> bool {
        let h = self.health.lock();
        if h.consecutive_failures < threshold {
            return false;
        }
        h.last_failure.is_some_and(|ts| ts.elapsed() < cooldown)
    }

    fn is_unresponsive(&self) -> bool {
        self.health.lock().unresponsive
    }

    fn last_failure_age(&self) -> Duration {
        self.health
            .lock()
            .last_failure
            .map_or(Duration::MAX, |ts| ts.elapsed())
    }
}

/// A [`DnsRecordReader`] that fans a query across multiple upstream resolvers.
///
/// The first host in insertion order is asked alone, so a record it holds costs
/// one query. If it has nothing, the remaining hosts are asked concurrently and
/// the first non-empty TXT answer wins. Hosts that recently failed go last, and
/// those that did not reply at all are skipped until their cooldown elapses,
/// unless no other host gives an answer.
#[derive(Debug)]
pub struct ResolverPool {
    states: Vec<Arc<HostState>>,
    config: ResolverPoolConfig,
}

impl ResolverPool {
    /// Build a pool from a list of host specs and a configuration.
    ///
    /// Returns an error if `hosts` is empty, contains a non-IP literal, or has
    /// an out-of-range port. Hostnames are rejected on purpose — resolving them
    /// at startup would reintroduce the DNS-ordering problem the pool exists
    /// to solve.
    pub fn new(
        hosts: impl IntoIterator<Item = HostSpec>,
        config: ResolverPoolConfig,
    ) -> Result<Self, NetError> {
        if config.failure_threshold < 1 {
            return Err(NetError::InvalidConfig(
                "failure_threshold must be >= 1".into(),
            ));
        }
        let mut states: Vec<Arc<HostState>> = Vec::new();
        for spec in hosts {
            let (ip, port) = spec.resolve(config.port);
            // 0.26 groups transports under one name server instead of listing the
            // same host once per protocol. `trust_negative_responses: true` keeps
            // the 0.25 default that `NameServerConfig::new` used to apply.
            let mut udp = ConnectionConfig::udp();
            udp.port = port;
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = port;
            let cfg = ResolverConfig::from_name_servers(vec![NameServerConfig::new(
                ip,
                true,
                vec![udp, tcp],
            )]);
            let mut opts = ResolverOpts::default();
            opts.timeout = config.timeout;
            opts.attempts = 2;
            opts.use_hosts_file = hickory_resolver::config::ResolveHosts::Never;
            opts.cache_size = 0;
            let mut builder = Resolver::builder_with_config(cfg, TokioRuntimeProvider::default());
            *builder.options_mut() = opts;
            let resolver = builder.build().map_err(|e| {
                NetError::InvalidConfig(format!("resolver setup failed for {ip}: {e}"))
            })?;
            states.push(Arc::new(HostState {
                ip,
                port,
                resolver,
                health: Mutex::default(),
            }));
        }
        if states.is_empty() {
            return Err(NetError::InvalidConfig(
                "ResolverPool requires at least one host".into(),
            ));
        }
        Ok(Self { states, config })
    }

    /// Convenience constructor using the [`WELL_KNOWN_RESOLVERS`] list and default
    /// configuration.
    pub fn well_known() -> Result<Self, NetError> {
        let hosts = WELL_KNOWN_RESOLVERS
            .iter()
            .map(|s| {
                s.parse::<IpAddr>()
                    .map(HostSpec::Bare)
                    .map_err(|e| NetError::InvalidHost {
                        host: (*s).to_string(),
                        reason: e.to_string(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::new(hosts, ResolverPoolConfig::default())
    }

    /// Number of upstream hosts configured.
    #[must_use]
    pub fn len(&self) -> usize {
        self.states.len()
    }

    /// True iff the pool has no hosts. Constructor rejects this; included for
    /// clippy-len-zero ergonomics.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.states.is_empty()
    }

    /// Split the hosts into those worth asking now, best first, and those to
    /// leave alone because they recently did not reply.
    fn host_tiers(&self) -> [Vec<Arc<HostState>>; 2] {
        let cooldown = self.config.cooldown;
        let threshold = self.config.failure_threshold;
        let mut preferred: Vec<Arc<HostState>> = Vec::new();
        let mut deferred: Vec<Arc<HostState>> = Vec::new();
        for state in &self.states {
            if state.is_cooled_down(threshold, cooldown) {
                deferred.push(Arc::clone(state));
            } else {
                preferred.push(Arc::clone(state));
            }
        }
        // Within deferred tier, oldest-failure-first: most likely recovered.
        deferred.sort_by_key(|s| std::cmp::Reverse(s.last_failure_age()));
        let (silent, demoted) = deferred
            .into_iter()
            .partition::<Vec<_>, _>(|s| s.is_unresponsive());
        preferred.extend(demoted);
        [preferred, silent]
    }
}

/// What one tier of hosts had to say about a name.
enum TierOutcome {
    Found(Vec<String>),
    /// At least one host answered, and none had the record.
    NotFound,
    /// No host in the tier gave an answer.
    Unreachable,
}

/// Ask the first host alone, then every other host in the tier at once.
async fn query_tier(hosts: &[Arc<HostState>], name: &str) -> Result<TierOutcome, NetError> {
    let Some((first, rest)) = hosts.split_first() else {
        return Ok(TierOutcome::Unreachable);
    };
    let mut not_found: Vec<&HostState> = Vec::new();
    for batch in [std::slice::from_ref(first), rest] {
        let mut pending: FuturesUnordered<_> = batch
            .iter()
            .map(|state| async move { (state.as_ref(), query_one(state, name).await) })
            .collect();
        while let Some((state, outcome)) = pending.next().await {
            match outcome {
                HostOutcome::Found(values) => {
                    state.record_success();
                    // Oracle rule: any earlier "not found" is now an oracle failure.
                    for buf in &not_found {
                        buf.record_failure(Failure::BadReply);
                    }
                    return Ok(TierOutcome::Found(values));
                }
                HostOutcome::NotFound => not_found.push(state),
                HostOutcome::Failed(failure) => state.record_failure(failure),
                HostOutcome::BadName(reason) => {
                    // Caller bug — surface eagerly, don't try the rest of the pool.
                    return Err(NetError::InvalidName {
                        name: name.to_string(),
                        reason,
                    });
                }
            }
        }
    }
    if not_found.is_empty() {
        return Ok(TierOutcome::Unreachable);
    }
    // A genuinely-absent name is a HEALTHY answer for each not-found host:
    // clear their failure streaks so an old transient transport failure doesn't
    // shadow good behavior forever. No demotions (the oracle rule didn't fire —
    // nobody disproved them).
    for state in not_found {
        state.record_success();
    }
    Ok(TierOutcome::NotFound)
}

/// Outcome of one upstream's attempt at a query, before the oracle rule fires.
enum HostOutcome {
    /// Got a real answer; pool returns immediately.
    Found(Vec<String>),
    /// Authoritative not-found (NXDOMAIN or NoAnswer). Provisionally healthy.
    NotFound,
    /// No usable answer (timeout, unreachable, or an error such as REFUSED).
    /// Health -1.
    Failed(Failure),
    /// The query name itself is malformed — caller bug, not a resolver fault.
    /// Bubbles up as [`NetError::InvalidName`] without poisoning resolver health.
    BadName(String),
}

#[async_trait]
impl DnsRecordReader for ResolverPool {
    async fn query_txt_record(&self, name: &str) -> Result<Option<Vec<String>>, NetError> {
        // Validate the name once up-front so we don't burn resolver attempts on
        // a malformed input. hickory's TXT lookup expects a syntactically-valid
        // name; an empty string or invalid label gives `ProtoError`. We treat
        // those as caller bugs, not resolver health failures.
        if name.is_empty() {
            return Err(NetError::InvalidName {
                name: name.to_string(),
                reason: "name must be non-empty".into(),
            });
        }

        // A host that recently did not reply is only consulted when no other host
        // answered. Waiting on it for every absent name costs its full timeout
        // each time, and most mailbox slots are absent.
        for tier in self.host_tiers() {
            match query_tier(&tier, name).await? {
                TierOutcome::Found(values) => return Ok(Some(values)),
                TierOutcome::NotFound => return Ok(None),
                TierOutcome::Unreachable => {}
            }
        }
        Ok(None)
    }
}

async fn query_one(state: &HostState, name: &str) -> HostOutcome {
    match state.resolver.txt_lookup(name).await {
        Ok(lookup) => {
            let mut out: Vec<String> = Vec::new();
            for record in lookup.answers() {
                let hickory_proto::rr::RData::TXT(txt) = &record.data else {
                    continue;
                };
                let mut joined = String::new();
                for chunk in &txt.txt_data {
                    // TXT data is bytes-on-wire; DMP records are always ASCII /
                    // UTF-8 with the literal `v=dmp1;...` prefix. Lossy decode
                    // is fine — non-UTF-8 records aren't ours.
                    joined.push_str(&String::from_utf8_lossy(chunk));
                }
                if !joined.is_empty() {
                    out.push(joined);
                }
            }
            if out.is_empty() {
                HostOutcome::NotFound
            } else {
                HostOutcome::Found(out)
            }
        }
        Err(err) => classify_error(&err),
    }
}

fn classify_error(err: &HickoryNetError) -> HostOutcome {
    // Four buckets:
    // - `NoRecordsFound` (NXDOMAIN/NoAnswer) — authoritative "no such record",
    //   provisionally healthy.
    // - `DomainNameTooLong` / label-syntax errors — caller-supplied name is
    //   malformed; surface as `BadName` so we don't poison resolver health on
    //   a typo.
    // - Any other DNS-level error (REFUSED, SERVFAIL) — the host is up but did
    //   not help with this name.
    // - Everything else — transport-level fault.
    match err {
        HickoryNetError::Dns(DnsError::NoRecordsFound(_)) => HostOutcome::NotFound,
        HickoryNetError::Proto(
            ProtoError::Decode(
                DecodeError::DomainNameTooLong(_) | DecodeError::LabelBytesTooLong(_),
            )
            | ProtoError::CharacterDataTooLong { .. },
        ) => HostOutcome::BadName(err.to_string()),
        HickoryNetError::Dns(_) => HostOutcome::Failed(Failure::BadReply),
        _ => HostOutcome::Failed(Failure::NoReply),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[test]
    fn host_spec_parses_ipv4_literal() {
        let spec: HostSpec = "8.8.8.8".parse().unwrap();
        assert_eq!(spec, HostSpec::Bare("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn host_spec_rejects_hostname() {
        let err = "dns.example.com".parse::<HostSpec>().unwrap_err();
        assert!(matches!(err, NetError::InvalidHost { .. }));
    }

    #[test]
    fn host_spec_with_port() {
        let spec = HostSpec::WithPort("127.0.0.1".parse().unwrap(), 5353);
        assert_eq!(spec.resolve(53), ("127.0.0.1".parse().unwrap(), 5353));
    }

    #[test]
    fn well_known_resolvers_count_matches_python() {
        // Eight entries: Google v4 x2, Cloudflare v4 x2, Quad9 v4 x2, OpenDNS v4 x2.
        assert_eq!(WELL_KNOWN_RESOLVERS.len(), 8);
    }

    #[test]
    fn pool_rejects_empty_hosts() {
        let err = ResolverPool::new(std::iter::empty(), ResolverPoolConfig::default()).unwrap_err();
        assert!(matches!(err, NetError::InvalidConfig(_)));
    }

    #[test]
    fn pool_well_known_constructs() {
        let pool = ResolverPool::well_known().unwrap();
        assert_eq!(pool.len(), 8);
        // Sanity: every state has a unique (ip, port).
        let mut keys: Vec<(IpAddr, u16)> = pool.states.iter().map(|s| (s.ip, s.port)).collect();
        keys.sort();
        let unique = {
            let mut k = keys.clone();
            k.dedup();
            k.len()
        };
        assert_eq!(keys.len(), unique);
    }

    #[test]
    fn config_default_matches_python_defaults() {
        let c = ResolverPoolConfig::default();
        assert_eq!(c.port, 53);
        assert_eq!(c.failure_threshold, 1);
        assert_eq!(c.cooldown, Duration::from_secs(60));
    }

    /// What a fake upstream does with a query once it has counted it.
    enum Reply {
        Nxdomain,
        Refused,
        Txt,
        /// Answer with the record, but well after an immediate reply would land.
        SlowTxt,
        /// Hold the answer until this many hosts have been asked.
        NxdomainAfter(Arc<tokio::sync::Barrier>),
        Silent,
    }

    /// Minimal UDP name server on loopback. Returns its address and query count.
    async fn fake_host(reply: Reply) -> (HostSpec, Arc<AtomicUsize>) {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
                counter.fetch_add(1, Ordering::SeqCst);
                let query = &buf[..len];
                // Question section: labels, a zero byte, then type and class.
                let name_len = query[12..].iter().position(|b| *b == 0).unwrap() + 1;
                let question = &query[12..12 + name_len + 4];
                let (rcode, answers) = match &reply {
                    Reply::Silent => continue,
                    Reply::Txt => (0x80, 1),
                    Reply::SlowTxt => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        (0x80, 1)
                    }
                    Reply::Refused => (0x85, 0),
                    Reply::Nxdomain => (0x83, 0),
                    Reply::NxdomainAfter(barrier) => {
                        barrier.wait().await;
                        (0x83, 0)
                    }
                };
                let mut out = query[..2].to_vec();
                out.extend([0x81, rcode, 0, 1, 0, answers, 0, 0, 0, 0]);
                out.extend(question);
                if answers == 1 {
                    // Pointer to the question name, TXT, IN, TTL 60, "hello".
                    out.extend([0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 6, 5]);
                    out.extend(b"hello");
                }
                socket.send_to(&out, peer).await.unwrap();
            }
        });
        (HostSpec::WithPort(addr.ip(), addr.port()), hits)
    }

    fn pool_of(hosts: Vec<HostSpec>) -> ResolverPool {
        let config = ResolverPoolConfig {
            timeout: Duration::from_millis(500),
            ..ResolverPoolConfig::default()
        };
        ResolverPool::new(hosts, config).unwrap()
    }

    fn failures(pool: &ResolverPool) -> Vec<u32> {
        pool.states
            .iter()
            .map(|s| s.health.lock().consecutive_failures)
            .collect()
    }

    const NAME: &str = "slot.example.com.";

    #[tokio::test]
    async fn absent_name_asks_remaining_hosts_at_the_same_time() {
        // The last three only answer once all three have been asked. Asked one
        // after another, the first of them would time out and be demoted.
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let mut hosts = vec![fake_host(Reply::Nxdomain).await.0];
        for _ in 0..3 {
            let reply = Reply::NxdomainAfter(Arc::clone(&barrier));
            hosts.push(fake_host(reply).await.0);
        }
        let pool = pool_of(hosts);
        assert_eq!(pool.query_txt_record(NAME).await.unwrap(), None);
        assert_eq!(failures(&pool), [0, 0, 0, 0]);
    }

    #[tokio::test]
    async fn record_held_by_one_host_beats_not_found_from_the_others() {
        let (a, _) = fake_host(Reply::Nxdomain).await;
        let (b, _) = fake_host(Reply::Nxdomain).await;
        let (c, _) = fake_host(Reply::Silent).await;
        let (d, _) = fake_host(Reply::SlowTxt).await;
        let pool = pool_of(vec![a, b, c, d]);
        assert_eq!(
            pool.query_txt_record(NAME).await.unwrap(),
            Some(vec!["hello".to_string()])
        );
        // Only the hosts that were proved wrong are demoted.
        assert_eq!(failures(&pool), [1, 1, 0, 0]);
    }

    #[tokio::test]
    async fn host_that_replied_unhelpfully_is_still_asked() {
        // A split-horizon resolver refuses outside names but is the only one
        // serving an internal zone, so refusing one name must not hide others.
        let (public, _) = fake_host(Reply::Nxdomain).await;
        let (internal, hits) = fake_host(Reply::Refused).await;
        let pool = pool_of(vec![public, internal]);
        assert_eq!(pool.query_txt_record(NAME).await.unwrap(), None);
        assert_eq!(failures(&pool), [0, 1]);
        let before = hits.load(Ordering::SeqCst);
        assert_eq!(pool.query_txt_record(NAME).await.unwrap(), None);
        assert!(hits.load(Ordering::SeqCst) > before);
    }

    #[tokio::test]
    async fn host_demoted_by_the_oracle_rule_is_still_asked() {
        let (a, _) = fake_host(Reply::Nxdomain).await;
        let (b, _) = fake_host(Reply::Txt).await;
        let pool = pool_of(vec![a, b]);
        pool.states[1].record_failure(Failure::BadReply);
        assert!(pool.query_txt_record(NAME).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn record_at_the_first_host_costs_one_query() {
        let (a, _) = fake_host(Reply::Txt).await;
        let (b, b_hits) = fake_host(Reply::Txt).await;
        let pool = pool_of(vec![a, b]);
        assert!(pool.query_txt_record(NAME).await.unwrap().is_some());
        assert_eq!(b_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn silent_host_is_left_alone_when_another_host_answers() {
        let (a, a_hits) = fake_host(Reply::Silent).await;
        let (b, _) = fake_host(Reply::Nxdomain).await;
        let pool = pool_of(vec![a, b]);
        pool.states[0].record_failure(Failure::NoReply);
        assert_eq!(pool.query_txt_record(NAME).await.unwrap(), None);
        assert_eq!(a_hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn silent_host_is_still_tried_when_no_other_host_answers() {
        let (a, _) = fake_host(Reply::Txt).await;
        let (b, _) = fake_host(Reply::Silent).await;
        let pool = pool_of(vec![a, b]);
        pool.states[0].record_failure(Failure::NoReply);
        assert!(pool.query_txt_record(NAME).await.unwrap().is_some());
        assert_eq!(failures(&pool), [0, 1]);
    }
}
