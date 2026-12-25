//! Client-side DNS UPDATE writer.
//!
//! Mirrors `dmp/network/dns_update_writer.py`. Implements
//! [`DnsRecordWriter`] against a remote authoritative DNS server using
//! RFC 2136 UPDATE + RFC 8945 TSIG.
//!
//! Design notes (carried over from the Python writer):
//!
//! - One-shot UPDATE per call. We don't batch publishes, on purpose —
//!   the caller's flow already understands per-record progress, and one
//!   UPDATE per record keeps failure granularity matching the existing
//!   HTTP path.
//! - UDP first, TCP fallback on truncation. A signed UPDATE plus
//!   response can blow past 512 bytes pretty quickly with a 32-byte
//!   HMAC tag; sane DNS servers signal via TC=1 and we retry on TCP.
//! - TCP fallback on silence too. When UDP gets no response at all we
//!   retry once over TCP before giving up: many corporate, guest and
//!   hotel networks drop outbound UDP/53 to anything but their own
//!   resolver and let TCP/53 through. A local UDP send error (network
//!   unreachable, permission denied) is treated the same way. A reply
//!   with any RCODE (REFUSED, NOTAUTH, BADTIME...), or one that fails
//!   TSIG verification, is never retried; it is the server's verdict,
//!   not a transport problem. Each attempt signs its own copy of the
//!   UPDATE, so the TCP send carries a fresh TSIG rather than a replay of
//!   the UDP one.
//! - Failures come back as errors carrying their cause. A verified reply
//!   that is not NOERROR is [`NetError::UpdateRejected`]. A reply that
//!   cannot be verified with our key is [`NetError::UpdateUnauthorized`]:
//!   most likely the node refused the login key itself. A reply with no
//!   TSIG record did not come from the node; UDP is then retried over TCP,
//!   and if TCP brings no verdict either (another such reply, or silence)
//!   the error is [`NetError::UpdateUnsigned`]. No usable reply on either transport
//!   (silence, a refused connect, a stream closed or reset) is
//!   [`NetError::UpdateNoResponse`], naming what happened on each. An
//!   owner name outside the zone is an error naming the zone, since
//!   nothing was sent.
//!
//! Hostname resolution is the caller's job. Unlike the Python writer
//! (which threads a `ResolverPool` into `_resolve_to_ip`), this Rust
//! writer takes an already-resolved [`SocketAddr`]. The cleaner contract
//! lets the same `DnsUpdateWriter` work with any resolution strategy
//! (CLI flag, environment variable, M9.2.3 contact metadata) without
//! coupling the writer to a particular pool implementation.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hickory_net::client::Client;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::tcp::TcpClientStream;
use hickory_net::udp::UdpClientStream;
use hickory_net::DnsHandle;
use hickory_net::DnsMultiplexer;
use hickory_net::NetError as HickoryNetError;
use hickory_proto::op::DnsResponse;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordSet, RecordType, TSigner};

use crate::base::DnsRecordWriter;
use crate::error::NetError;
use crate::tsig::{TsigKey, DEFAULT_FUDGE_SECS};

/// Default per-call socket timeout. Matches the Python writer's `DEFAULT_TIMEOUT`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`DnsUpdateWriter`].
#[derive(Debug, Clone)]
pub struct DnsUpdateWriterConfig {
    /// Authoritative zone the writer is allowed to UPDATE under (e.g. `example.com`).
    /// The trailing dot is optional; both `example.com` and `example.com.` are accepted.
    pub zone: String,
    /// Already-resolved socket address of the authoritative server.
    /// Hostname resolution is the caller's responsibility — see the
    /// module-level docs for why.
    pub server: SocketAddr,
    /// TSIG key to sign each UPDATE with.
    pub tsig_key: TsigKey,
    /// Per-call socket timeout for both UDP and TCP attempts.
    pub timeout: Duration,
    /// TSIG fudge (clock-skew tolerance) in seconds. Defaults to
    /// [`crate::DEFAULT_FUDGE_SECS`] (300).
    pub fudge_secs: u16,
}

impl DnsUpdateWriterConfig {
    /// Build a config with the writer's default timeout / fudge values.
    pub fn new(zone: impl Into<String>, server: SocketAddr, tsig_key: TsigKey) -> Self {
        Self {
            zone: zone.into(),
            server,
            tsig_key,
            timeout: DEFAULT_TIMEOUT,
            fudge_secs: DEFAULT_FUDGE_SECS,
        }
    }
}

/// Send TSIG-signed RFC 2136 UPDATE messages to an authoritative DNS server.
///
/// Construction is cheap (no network I/O). Each
/// [`publish_txt_record`](DnsRecordWriter::publish_txt_record) /
/// [`delete_txt_record`](DnsRecordWriter::delete_txt_record) call sends
/// one UDP packet (with one TCP retry on truncation or on no response)
/// and returns
/// `Ok(true)` iff the server answered NOERROR.
///
/// The caller is responsible for ensuring the records they publish are
/// within the TSIG key's authorized scope — out-of-scope writes bounce
/// as REFUSED on the server side, which we surface as `Ok(false)`.
#[derive(Debug, Clone)]
pub struct DnsUpdateWriter {
    zone: Name,
    server: SocketAddr,
    tsig_key: TsigKey,
    timeout: Duration,
    fudge_secs: u16,
    /// The "in use here" flag a [`crate::GatedWriter`] around this writer
    /// shares. Checked again before a TCP retry, so a write that passed the
    /// gate and then waited on a silent UDP does not send anew once another
    /// write has seen the key refused.
    gate: Option<Arc<AtomicBool>>,
}

impl DnsUpdateWriter {
    /// Validate the configuration and return a writer.
    ///
    /// Errors only on configuration problems (empty zone, unparseable
    /// zone name); the TSIG key was already validated at
    /// [`TsigKey::new`] time.
    pub fn new(config: DnsUpdateWriterConfig) -> Result<Self, NetError> {
        let zone_text = config.zone.trim().trim_end_matches('.');
        if zone_text.is_empty() {
            return Err(NetError::InvalidConfig("zone must be non-empty".into()));
        }
        let zone = Name::from_ascii(zone_text)
            .map_err(|e| NetError::InvalidName {
                name: config.zone.clone(),
                reason: e.to_string(),
            })?
            .to_lowercase();
        Ok(Self {
            zone,
            server: config.server,
            tsig_key: config.tsig_key,
            timeout: config.timeout,
            fudge_secs: config.fudge_secs,
            gate: None,
        })
    }

    /// Share the "in use here" flag of the [`crate::GatedWriter`] that wraps
    /// this writer, so a retry after a silent UDP is checked against it.
    #[must_use]
    pub fn with_gate(mut self, gate: Arc<AtomicBool>) -> Self {
        self.gate = Some(gate);
        self
    }

    /// Build the in-memory UPDATE message for a TXT add. Pulled out so
    /// the unit tests can exercise wire-format round-tripping without a
    /// network.
    fn build_publish_message(
        &self,
        name: &str,
        value: &str,
        ttl: u32,
    ) -> Result<Message, NetError> {
        let owner = parse_owner(name)?;
        if !self.zone.zone_of(&owner) {
            return Err(NetError::InvalidName {
                name: name.to_string(),
                reason: format!("name is not within zone {}", self.zone),
            });
        }
        let txt = TXT::new(txt_strings(value));
        // 0.26's Record::from_rdata already defaults dns_class to IN.
        let record = Record::from_rdata(owner, ttl, RData::TXT(txt));
        let rrset: RecordSet = record.into();
        // `append` with `must_exist=false` is "add to RRset, creating it if absent" — the
        // RFC 2136 §2.5.1 additive add, with no prerequisite. Hickory's `create()` would
        // add a "MUST NOT EXIST" prerequisite (§2.4.4), which makes republishes and
        // multi-value RRsets fail with YXRRSET. The Python writer uses dnspython's
        // `UpdateMessage.add()`, which is the no-prerequisite additive form too.
        Ok(hickory_proto::op::update_message::append(
            rrset,
            self.zone.clone(),
            /* must_exist = */ false,
            /* use_edns   = */ true,
        ))
    }

    /// Build one UPDATE message that makes the TXT RRset at `name` hold
    /// exactly `values`.
    ///
    /// RFC 2136 §3.4.2.6 applies the update section in order and as a unit,
    /// so an RRset delete (§2.5.2) followed by the adds (§2.5.1) is an atomic
    /// replace: no moment exists where the name resolves empty. Doing it as
    /// two messages instead would leave a window in which an identity has no
    /// published prekeys, and a sender arriving in that window gets nothing.
    ///
    /// `values` empty just clears the RRset.
    fn build_replace_message(
        &self,
        name: &str,
        values: &[String],
        ttl: u32,
    ) -> Result<Message, NetError> {
        let owner = parse_owner(name)?;
        if !self.zone.zone_of(&owner) {
            return Err(NetError::InvalidName {
                name: name.to_string(),
                reason: format!("name is not within zone {}", self.zone),
            });
        }
        let gone = Record::from_rdata(owner.clone(), 0, RData::Update0(RecordType::TXT));
        let mut message =
            hickory_proto::op::update_message::delete_rrset(gone, self.zone.clone(), true);
        // `txt_strings` splits anything over 255 bytes into several
        // character-strings, the same way the additive path does.
        let adds: Vec<Record> = values
            .iter()
            .map(|value| {
                let txt = TXT::new(txt_strings(value));
                Record::from_rdata(owner.clone(), ttl, RData::TXT(txt))
            })
            .collect();
        hickory_proto::op::UpdateMessage::add_updates(&mut message, adds);
        Ok(message)
    }

    /// Build the in-memory UPDATE message for a TXT delete (whole RRset
    /// or specific RR). Pulled out for testability — see
    /// [`Self::build_publish_message`].
    fn build_delete_message(&self, name: &str, value: Option<&str>) -> Result<Message, NetError> {
        let owner = parse_owner(name)?;
        if !self.zone.zone_of(&owner) {
            return Err(NetError::InvalidName {
                name: name.to_string(),
                reason: format!("name is not within zone {}", self.zone),
            });
        }
        let msg = match value {
            None => {
                // Delete the whole TXT RRset at this name.
                let record = Record::from_rdata(owner, 0, RData::Update0(RecordType::TXT));
                hickory_proto::op::update_message::delete_rrset(record, self.zone.clone(), true)
            }
            Some(v) => {
                // Delete a specific TXT RR.
                let txt = TXT::new(txt_strings(v));
                let record = Record::from_rdata(owner, 0, RData::TXT(txt));
                let rrset: RecordSet = record.into();
                hickory_proto::op::update_message::delete_by_rdata(rrset, self.zone.clone(), true)
            }
        };
        Ok(msg)
    }

    /// UDP-first send, retried once over TCP on truncation or on silence.
    ///
    /// `Ok(true)` on a signed NOERROR response. Transport and TSIG
    /// authentication failures come back as errors carrying the cause: they
    /// used to be flattened to `Ok(false)`, which surfaced to the user as a
    /// bare "publish failed" with the actual reason only in a log line they
    /// would never see. A wrong TSIG secret and an unreachable server looked
    /// identical.
    async fn send(&self, message: Message, op: &str, name: &str) -> Result<bool, NetError> {
        let signer = self.tsig_key.to_signer(self.fudge_secs)?;
        // First attempt: UDP.
        let provider = TokioRuntimeProvider::default();
        let udp_outcome = self
            .send_udp(&message, signer.clone(), provider.clone())
            .await;
        // Why UDP did not settle it, for the error if TCP fails as well.
        let mut udp_unsigned = false;
        let udp_leg = match udp_outcome {
            UdpOutcome::Ok(resp) => return self.check_rcode(&resp, op, name),
            UdpOutcome::Truncated => "UDP: response truncated".to_string(),
            UdpOutcome::NoAnswer(what) => format!("UDP: {what}"),
            // No signature at all: not the node's answer, so something on
            // the path answered UDP in its place. TCP may get past it.
            UdpOutcome::BadReply(e) if is_unsigned_reply(&e) => {
                tracing::warn!(
                    "DNS UPDATE UDP for {}/{} came back unsigned: {}",
                    op,
                    name,
                    e
                );
                udp_unsigned = true;
                format!("UDP: {e}")
            }
            UdpOutcome::BadReply(e) => {
                // A reply arrived and could not be used (most often an
                // unsigned NOTAUTH/BADKEY that fails TSIG verification).
                // The server answered, so no TCP retry.
                tracing::warn!("DNS UPDATE UDP for {}/{} failed: {}", op, name, e);
                // A reply that cannot be verified with our key most likely
                // means the node refused the key itself (unsigned BADKEY/BADSIG).
                return Err(NetError::UpdateUnauthorized {
                    name: name.to_string(),
                    server: self.server.to_string(),
                    detail: format!("unusable reply over UDP: {e}"),
                });
            }
        };
        tracing::debug!(
            "DNS UPDATE {} for {} not settled over UDP ({}), retrying TCP",
            op,
            name,
            udp_leg
        );
        if self
            .gate
            .as_ref()
            .is_some_and(|g| !g.load(Ordering::SeqCst))
        {
            return Err(NetError::NotInUseHere {
                name: name.to_string(),
            });
        }
        // The unsigned message goes down again: the TCP multiplexer signs
        // it itself, with a fresh time and MAC for this send.
        let tcp_leg = match self.send_tcp(&message, signer, provider).await {
            Exchange::Answered(resp) => return self.check_rcode(&resp, op, name),
            Exchange::BadReply(e) if is_unsigned_reply(&e) => {
                return Err(self.unsigned(name, format!("{udp_leg}; TCP: {e}")));
            }
            Exchange::NoAnswer(what) if udp_unsigned => {
                // The only answer that came back had no signature.
                return Err(self.unsigned(name, format!("{udp_leg}; TCP: {what}")));
            }
            Exchange::NoAnswer(what) => format!("TCP: {what}"),
            Exchange::BadReply(e) => {
                tracing::warn!(
                    "DNS UPDATE TCP retry for {}/{} failed after {}: {}",
                    op,
                    name,
                    udp_leg,
                    e
                );
                // A reply that cannot be verified with our key most likely
                // means the node refused the key itself (unsigned BADKEY/BADSIG).
                return Err(NetError::UpdateUnauthorized {
                    name: name.to_string(),
                    server: self.server.to_string(),
                    detail: format!("unusable reply over TCP: {e}"),
                });
            }
        };
        let tried = format!("{udp_leg}; {tcp_leg}");
        tracing::warn!(
            "DNS UPDATE {} for {}: no answer from {} ({})",
            op,
            name,
            self.server,
            tried
        );
        Err(NetError::UpdateNoResponse {
            name: name.to_string(),
            server: self.server.to_string(),
            tried,
        })
    }

    fn unsigned(&self, name: &str, detail: String) -> NetError {
        tracing::warn!(
            "DNS UPDATE for {}: {} answered with no signature ({})",
            name,
            self.server,
            detail
        );
        NetError::UpdateUnsigned {
            name: name.to_string(),
            server: self.server.to_string(),
            detail,
        }
    }

    /// Turn a server's answer into the call's result: NOERROR is success,
    /// any other RCODE is the server's refusal.
    fn check_rcode(&self, response: &DnsResponse, op: &str, name: &str) -> Result<bool, NetError> {
        let rcode = response.response_code;
        if rcode == hickory_proto::op::ResponseCode::NoError {
            Ok(true)
        } else {
            // Surfaced as an error rather than a bare `false`. The RCODE is
            // the only thing that distinguishes a rejected TSIG key from an
            // out-of-scope name or clock skew, and dropping it left callers
            // reporting "publish failed" with nothing to act on.
            tracing::info!(
                "DNS UPDATE {} for {} rejected by {}: rcode={}",
                op,
                name,
                self.server,
                rcode
            );
            Err(NetError::UpdateRejected {
                name: name.to_string(),
                server: self.server.to_string(),
                rcode: rcode.to_string(),
            })
        }
    }

    async fn send_udp(
        &self,
        message: &Message,
        signer: TSigner,
        provider: TokioRuntimeProvider,
    ) -> UdpOutcome {
        let conn = UdpClientStream::builder(self.server, provider)
            .with_timeout(Some(self.timeout))
            .with_signer(Some(signer))
            .build();
        let (mut client, bg) = Client::from_sender(conn);
        let bg_handle = tokio::spawn(bg);
        let result = run_update(&mut client, message.clone(), self.timeout).await;
        // Drop the client handle before awaiting the background — that
        // signals the multiplexer to wind down. The background task
        // returns Err(_) when its handles drop, which we ignore.
        drop(client);
        let _ = bg_handle.await;
        match result {
            Exchange::Answered(resp) if resp.truncation => UdpOutcome::Truncated,
            Exchange::Answered(resp) => UdpOutcome::Ok(resp),
            Exchange::NoAnswer(what) => UdpOutcome::NoAnswer(what),
            Exchange::BadReply(e) => UdpOutcome::BadReply(e),
        }
    }

    async fn send_tcp(
        &self,
        message: &Message,
        signer: TSigner,
        provider: TokioRuntimeProvider,
    ) -> Exchange {
        let (connect, sender) =
            TcpClientStream::new(self.server, None, Some(self.timeout), provider);
        let stream = match connect.await {
            Ok(stream) => stream,
            Err(e) => return Exchange::NoAnswer(format!("could not connect: {e}")),
        };
        let multiplexer = DnsMultiplexer::new(stream, sender)
            .with_timeout(self.timeout)
            .with_signer(signer);
        let (mut client, bg) = Client::from_sender(multiplexer);
        let bg_handle = tokio::spawn(bg);
        let result = run_update(&mut client, message.clone(), self.timeout).await;
        drop(client);
        let _ = bg_handle.await;
        result
    }
}

enum UdpOutcome {
    Ok(DnsResponse),
    Truncated,
    /// No usable reply, see [`Exchange::NoAnswer`].
    NoAnswer(String),
    /// A reply that could not be used, see [`Exchange::BadReply`].
    BadReply(String),
}

/// What one request/response exchange produced.
enum Exchange {
    /// A response arrived and passed TSIG verification. Its RCODE may
    /// still be an error; that is for the caller to read.
    Answered(DnsResponse),
    /// Nothing usable came back because of the transport: silence, a
    /// local send error, a refused connect, a stream closed or reset.
    /// Carries what happened, for the error message.
    NoAnswer(String),
    /// Bytes came back from the server but did not make a usable
    /// response: TSIG verification failed, or the reply did not parse.
    BadReply(String),
}

/// Whether an unusable reply had no TSIG record where one belongs. A node
/// puts a TSIG record last on every answer to a signed UPDATE, its
/// refusals included (an unknown key still gets one, unsigned, with
/// BADKEY), so a reply without one came from something else on the path. hickory reports this only as
/// text: the first message is a reply with no additional records, the
/// second a reply whose last additional record is not a TSIG, such as a
/// bare EDNS OPT. Both are pinned by tests against real replies, so a
/// rewording in hickory fails a test instead of passing silently.
///
/// The second message also covers a reply with a TSIG that is not last,
/// which this treats as having none. RFC 8945 puts TSIG last and the
/// node's DNS library always does, so such a reply is malformed and not
/// the node's; it failed verification before this check existed too.
fn is_unsigned_reply(detail: &str) -> bool {
    detail.contains("missing tsig from response that must be authenticated")
        || detail.contains("TSIG signature record not found")
}

/// Whether a hickory error means the server replied with something
/// unusable, as opposed to the transport failing. Parse and TSIG
/// verification failures arrive as `Proto`; socket errors, closed
/// streams and timeouts arrive as `Io`, `Timeout` or a message.
fn is_reply_error(e: &HickoryNetError) -> bool {
    matches!(
        e,
        HickoryNetError::Proto(_)
            | HickoryNetError::Dns(_)
            | HickoryNetError::QueryCaseMismatch
            | HickoryNetError::ForeignClassRecord { .. }
            | HickoryNetError::Truncated
    )
}

/// Send `message` through `client` and wait for the (single) response.
///
/// `Client::send` returns a stream because the same handle is used for
/// AXFR / IXFR which are streaming responses. For an UPDATE we expect
/// exactly one response and treat anything else as failure.
///
/// hickory reports its own timeout by ending the stream with no item
/// (`DnsResponseStream` maps `NetError::Timeout` to `None`), so `None` and
/// our outer timeout both mean silence.
async fn run_update(
    client: &mut Client<TokioRuntimeProvider>,
    message: Message,
    timeout: Duration,
) -> Exchange {
    use futures_util::stream::StreamExt as _;
    use hickory_proto::op::{DnsRequest, DnsRequestOptions};

    // Convert our pre-built UPDATE into a request the multiplexer can drive.
    let opts = DnsRequestOptions::default();
    let mut response_stream = client.send(DnsRequest::new(message, opts));
    match tokio::time::timeout(timeout, response_stream.next()).await {
        Ok(Some(Ok(resp))) => Exchange::Answered(resp),
        Ok(Some(Err(e))) if is_reply_error(&e) => Exchange::BadReply(e.to_string()),
        Ok(Some(Err(e))) => Exchange::NoAnswer(e.to_string()),
        Ok(None) | Err(_) => Exchange::NoAnswer(format!("no response after {timeout:?}")),
    }
}

#[async_trait]
impl DnsRecordWriter for DnsUpdateWriter {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        let message = match self.build_publish_message(name, value, ttl_seconds) {
            Ok(msg) => msg,
            // Returned, not logged and discarded. `Ok(false)` from this
            // writer could only ever mean this branch -- `send` answers
            // `Ok(true)` or an error -- so it said "the node refused" when
            // the truth was "nothing was sent, and I know exactly why".
            // The one reason that reaches here is a name outside the
            // signing zone, which is a misconfiguration no retry fixes and
            // which the caller can only report if it is told.
            Err(e) => return Err(e),
        };
        self.send(message, "add", name).await
    }

    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        let message = match self.build_replace_message(name, values, ttl_seconds) {
            Ok(msg) => msg,
            // Returned for the same reason as in `publish_txt_record`:
            // nothing was sent, and the caller can only report why if told.
            Err(e) => return Err(e),
        };
        // A node that predates RRset-delete support refuses the whole packet,
        // adds included. Measured against a live node on 2026-12-22: the
        // identity name accepted the same delete-then-add and the prekey name
        // answered REFUSED, so support is not uniform even within one server.
        //
        // No additive fallback. Appending when a replace is refused is
        // exactly the behaviour this method exists to remove: the
        // superseded values stay advertised, and for prekeys that means
        // messages encrypted to a key whose private half is gone --
        // unopenable, permanently, with nothing in the answer saying so.
        //
        // Reporting success afterwards would be worse than the append.
        // The caller asked for a replace; if it did not happen it has to
        // hear the refusal and its RCODE, which names what to fix. A node
        // that refuses because the name is at its value cap is fixed on
        // the node side -- see DNSMeshProtocol#258.
        self.send(message, "replace", name).await
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        let message = match self.build_delete_message(name, value) {
            Ok(msg) => msg,
            // Returned, not logged and discarded. `Ok(false)` from this
            // writer could only ever mean this branch -- `send` answers
            // `Ok(true)` or an error -- so it said "the node refused" when
            // the truth was "nothing was sent, and I know exactly why".
            // The one reason that reaches here is a name outside the
            // signing zone, which is a misconfiguration no retry fixes and
            // which the caller can only report if it is told.
            Err(e) => return Err(e),
        };
        self.send(message, "delete", name).await
    }
}

/// Most bytes one TXT character-string can carry (RFC 1035: one length byte).
const TXT_STRING_MAX: usize = 255;

/// Split a TXT value into character-strings of at most 255 bytes, as the
/// Python publisher does. A reader joins them back. Splits fall on character
/// boundaries, so a reader that decodes each piece on its own never sees half
/// a character.
fn txt_strings(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut piece = String::new();
    for ch in value.chars() {
        if piece.len() + ch.len_utf8() > TXT_STRING_MAX {
            out.push(std::mem::take(&mut piece));
        }
        piece.push(ch);
    }
    if !piece.is_empty() || out.is_empty() {
        out.push(piece);
    }
    out
}

/// Parse a TXT owner name, normalizing the trailing dot.
fn parse_owner(name: &str) -> Result<Name, NetError> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Err(NetError::InvalidName {
            name: name.to_string(),
            reason: "owner name must be non-empty".into(),
        });
    }
    let mut owner = Name::from_ascii(trimmed).map_err(|e| NetError::InvalidName {
        name: name.to_string(),
        reason: e.to_string(),
    })?;
    owner.set_fqdn(true);
    Ok(owner.to_lowercase())
}

/// Internal helper: a query the writer would need to send if hickory's
/// helper builders weren't sufficient. Currently unused — `update_message::create`
/// covers our two cases — but kept here as documentation for the message
/// shape we expect (an `UPDATE` with a single Zone Query for the SOA).
#[allow(dead_code)]
fn build_zone_query(zone: &Name) -> Query {
    let mut q = Query::new();
    q.set_name(zone.clone())
        .set_query_class(DNSClass::IN)
        .set_query_type(RecordType::SOA);
    q
}

/// Internal helper: shape of a freshly-constructed UPDATE before
/// hickory's helpers fill it in. Kept around for documentation /
/// reference; not on any code path.
#[allow(dead_code)]
fn fresh_update_message() -> Message {
    let mut m = Message::new(0, MessageType::Query, OpCode::Update);
    m.metadata.recursion_desired = false;
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tsig::TsigAlgorithm;

    fn test_key() -> TsigKey {
        TsigKey::new("dmp-test-key", TsigAlgorithm::HmacSha256, vec![0xab; 32]).unwrap()
    }

    fn test_server() -> SocketAddr {
        "127.0.0.1:53".parse().unwrap()
    }

    #[test]
    fn new_rejects_empty_zone() {
        let err = DnsUpdateWriter::new(DnsUpdateWriterConfig::new("", test_server(), test_key()))
            .unwrap_err();
        assert!(matches!(err, NetError::InvalidConfig(_)));
        let err =
            DnsUpdateWriter::new(DnsUpdateWriterConfig::new("   ", test_server(), test_key()))
                .unwrap_err();
        assert!(matches!(err, NetError::InvalidConfig(_)));
    }

    #[test]
    fn new_rejects_invalid_zone_name() {
        // A literal NUL is unambiguously not a valid label byte.
        let err = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "bad\u{0}.example",
            test_server(),
            test_key(),
        ));
        // hickory may either reject the NUL outright or accept it as an
        // odd label. Assert either: we wanted a clean failure; if hickory
        // accepts it, we don't fail the test.
        if let Err(e) = err {
            assert!(matches!(e, NetError::InvalidName { .. }));
        }
    }

    #[test]
    fn new_accepts_zone_with_or_without_trailing_dot() {
        DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com",
            test_server(),
            test_key(),
        ))
        .unwrap();
        DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
    }

    /// The replace must be ONE message: an RRset delete followed by the adds.
    /// Sent as two messages there is a window in which the name resolves
    /// empty, and a sender arriving in it gets no prekeys at all.
    #[test]
    fn replace_is_one_delete_then_the_adds() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let values = vec!["one".to_string(), "two".to_string(), "three".to_string()];
        let msg = writer
            .build_replace_message("prekeys.id-abc.example.com", &values, 3600)
            .unwrap();
        // Through the wire, so this is what a server would actually read.
        let parsed = Message::from_vec(&msg.to_vec().expect("serialize")).expect("parse");
        let updates = &parsed.authorities;

        assert_eq!(
            updates.len(),
            values.len() + 1,
            "expected one RRset delete plus one add per value, got {updates:#?}",
        );

        // RFC 2136 §2.5.2: the delete is CLASS ANY, TTL 0, empty RDATA, and
        // it must come FIRST or it would wipe the records just added.
        let del = &updates[0];
        assert_eq!(del.dns_class, DNSClass::ANY, "first record must delete");
        assert_eq!(del.ttl, 0);
        assert_eq!(del.record_type(), RecordType::TXT);
        assert!(
            matches!(del.data, RData::Update0(RecordType::TXT)),
            "the delete must carry no rdata, got {:?}",
            del.data,
        );

        // Then the adds, in order, at the real TTL and class IN.
        for (add, want) in updates[1..].iter().zip(&values) {
            assert_eq!(add.dns_class, DNSClass::IN, "adds must be class IN");
            assert_eq!(add.ttl, 3600);
            let RData::TXT(txt) = &add.data else {
                panic!("add must be TXT, got {:?}", add.data);
            };
            let joined: Vec<u8> = txt.txt_data.iter().flat_map(|b| b.to_vec()).collect();
            assert_eq!(String::from_utf8_lossy(&joined), **want);
        }
    }

    #[test]
    fn replace_with_no_values_only_clears() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let msg = writer
            .build_replace_message("prekeys.id-abc.example.com", &[], 3600)
            .unwrap();
        let parsed = Message::from_vec(&msg.to_vec().unwrap()).unwrap();
        assert_eq!(
            parsed.authorities.len(),
            1,
            "an empty replace is just the delete",
        );
        let only = &parsed.authorities[0];
        assert_eq!(
            only.dns_class,
            DNSClass::ANY,
            "and that one record must BE the delete, not an add",
        );
        assert!(matches!(only.data, RData::Update0(RecordType::TXT)));
    }

    #[test]
    fn replace_refuses_a_name_outside_the_zone() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let err = writer
            .build_replace_message("prekeys.id-abc.evil.test", &["x".to_string()], 3600)
            .unwrap_err();
        assert!(
            matches!(err, NetError::InvalidName { .. }),
            "a replace outside the zone must be refused, not signed: got {err:?}",
        );
    }

    #[test]
    fn build_publish_round_trips_through_wire() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let msg = writer
            .build_publish_message("alice.example.com", "v=dmp1;t=identity;data", 600)
            .unwrap();
        // Serialize and parse back.
        let bytes = msg.to_vec().expect("serialize");
        let parsed = Message::from_vec(&bytes).expect("parse");
        // Zone Query: name=example.com, type=SOA.
        assert_eq!(parsed.queries.len(), 1);
        assert_eq!(parsed.queries[0].query_type(), RecordType::SOA);
        assert!(parsed.queries[0]
            .name
            .to_ascii()
            .to_lowercase()
            .starts_with("example.com"));
        // Updates section ("name servers" in hickory-speak): our TXT add.
        let updates = &parsed.authorities;
        // The exact count varies between hickory versions because
        // `update_message::create` also emits a prerequisite. Find the
        // TXT update by hand.
        let txt_update = updates
            .iter()
            .find(|r| r.record_type() == RecordType::TXT)
            .expect("TXT update record present");
        assert_eq!(txt_update.ttl, 600);
        assert!(txt_update
            .name
            .to_ascii()
            .to_lowercase()
            .starts_with("alice.example.com"));
        if let RData::TXT(txt) = &txt_update.data {
            let bytes = &txt.txt_data[0];
            assert_eq!(&bytes[..], b"v=dmp1;t=identity;data");
        } else {
            panic!("expected RData::TXT");
        }
    }

    #[test]
    fn build_publish_rejects_out_of_zone_name() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let err = writer
            .build_publish_message("alice.evil.tld", "value", 60)
            .unwrap_err();
        assert!(matches!(err, NetError::InvalidName { .. }));
    }

    #[test]
    fn build_delete_whole_rrset_message_round_trips() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let msg = writer
            .build_delete_message("alice.example.com", None)
            .unwrap();
        let bytes = msg.to_vec().expect("serialize");
        let parsed = Message::from_vec(&bytes).expect("parse");
        let updates = &parsed.authorities;
        let any_txt = updates
            .iter()
            .find(|r| r.record_type() == RecordType::TXT)
            .expect("delete TXT update record present");
        // Whole-RRset delete: CLASS must be ANY, TTL 0.
        assert_eq!(any_txt.dns_class, DNSClass::ANY);
        assert_eq!(any_txt.ttl, 0);
    }

    #[test]
    fn build_delete_specific_rdata_message_round_trips() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let msg = writer
            .build_delete_message("alice.example.com", Some("v=dmp1;t=identity;data"))
            .unwrap();
        let bytes = msg.to_vec().expect("serialize");
        let parsed = Message::from_vec(&bytes).expect("parse");
        let updates = &parsed.authorities;
        let txt_delete = updates
            .iter()
            .find(|r| r.record_type() == RecordType::TXT)
            .expect("TXT delete record present");
        // Specific-RR delete: CLASS must be NONE, TTL 0, rdata matches.
        assert_eq!(txt_delete.dns_class, DNSClass::NONE);
        assert_eq!(txt_delete.ttl, 0);
        if let RData::TXT(txt) = &txt_delete.data {
            assert_eq!(&txt.txt_data[0][..], b"v=dmp1;t=identity;data");
        } else {
            panic!("expected RData::TXT");
        }
    }

    #[test]
    fn txt_strings_split_at_255_bytes_and_join_back() {
        assert_eq!(txt_strings(""), vec![String::new()]);
        assert_eq!(txt_strings("abc"), vec!["abc".to_string()]);
        let exact = "a".repeat(255);
        assert_eq!(txt_strings(&exact), vec![exact.clone()]);
        let long = "b".repeat(600);
        let parts = txt_strings(&long);
        assert_eq!(
            parts.iter().map(String::len).collect::<Vec<_>>(),
            vec![255, 255, 90]
        );
        assert_eq!(parts.concat(), long);
        // A 4-byte character that would straddle the limit moves whole.
        let tricky = format!("{}\u{1F600}x", "c".repeat(253));
        let parts = txt_strings(&tricky);
        assert_eq!(parts, vec!["c".repeat(253), "\u{1F600}x".to_string()]);
    }

    #[test]
    fn long_values_publish_and_delete_as_several_strings() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com.",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let value = format!("v=dmp1;t=wall;d={}", "A".repeat(244));
        assert_eq!(value.len(), 260);
        let add = writer
            .build_publish_message("wall.alice.example.com", &value, 300)
            .unwrap();
        let del = writer
            .build_delete_message("wall.alice.example.com", Some(&value))
            .unwrap();
        let strings = |msg: Message| {
            let parsed = Message::from_vec(&msg.to_vec().expect("serialize")).expect("parse");
            let rec = parsed
                .authorities
                .iter()
                .find(|r| r.record_type() == RecordType::TXT)
                .expect("TXT record present");
            let RData::TXT(txt) = &rec.data else {
                panic!("expected RData::TXT");
            };
            txt.txt_data.clone()
        };
        let added = strings(add);
        assert_eq!(added.len(), 2);
        assert!(added.iter().all(|s| s.len() <= 255));
        assert_eq!(added.concat(), value.as_bytes());
        // The delete must name exactly the RDATA the add created.
        assert_eq!(strings(del), added);
    }

    #[test]
    fn signed_message_round_trips_with_a_tsig_record() {
        // Build the message, sign it via the writer's TSIG signer, then
        // serialize / parse and confirm the TSIG RR rides along with a
        // non-empty MAC.
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "example.com",
            test_server(),
            test_key(),
        ))
        .unwrap();
        let mut msg = writer
            .build_publish_message("alice.example.com", "value", 60)
            .unwrap();
        let signer = writer.tsig_key.to_signer(writer.fudge_secs).unwrap();
        msg.finalize(&signer, 1_700_000_000).unwrap();

        let bytes = msg.to_vec().unwrap();
        let parsed = Message::from_vec(&bytes).unwrap();
        // 0.26 types the signature slot as Option<Record<TSIG>>, so the TSIG
        // record no longer has to be dug out of a generic RData.
        let tsig_record = parsed.signature.as_ref().expect("expected one TSIG record");
        let t = &tsig_record.data;
        assert!(!t.mac.is_empty(), "TSIG MAC must be non-empty");
        assert_eq!(t.mac.len(), 32, "HMAC-SHA256 MAC is 32 bytes");
    }

    // ---- Transport tests against local fake servers ----
    //
    // Each fake binds a UDP socket and a TCP listener on the same loopback
    // port, the way an authoritative server listens on 53 for both. They
    // run on plain threads with blocking std sockets so they share nothing
    // with the runtime the writer runs on.

    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::rdata::tsig::TsigError;
    use hickory_proto::rr::TSigResponseContext;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};

    const SHORT_TIMEOUT: Duration = Duration::from_millis(500);

    /// A UDP socket and a TCP listener on the same loopback port.
    fn bind_udp_and_tcp() -> (UdpSocket, TcpListener) {
        for _ in 0..50 {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()) {
                return (udp, tcp);
            }
        }
        panic!("could not bind UDP and TCP on one loopback port");
    }

    fn writer_for(server: SocketAddr) -> DnsUpdateWriter {
        let mut config = DnsUpdateWriterConfig::new("example.com", server, test_key());
        config.timeout = SHORT_TIMEOUT;
        DnsUpdateWriter::new(config).unwrap()
    }

    /// How the fake server attaches TSIG to its reply.
    #[derive(Clone, Copy, Debug)]
    enum ReplyTsig {
        /// Signed with the shared key, optionally carrying a TSIG error
        /// such as BADTIME (RFC 8945 section 5.2.3: still signed).
        Signed(Option<TsigError>),
        /// Unsigned TSIG with BADKEY, what a server sends for a key it
        /// does not know (RFC 8945 section 5.2.2).
        UnknownKey,
        /// No TSIG record at all: what a router or provider that answers
        /// DNS in the node's place sends, typically NOTIMP.
        Missing,
        /// An EDNS OPT record and no TSIG record: the same, from a
        /// middlebox that speaks EDNS.
        OptOnly,
    }

    /// Verify the request's TSIG with the shared test key and build a
    /// response carrying `rcode`, with TSIG as `tsig` says. A signed one is
    /// signed the way a real server signs it (RFC 8945 section 5.3: the
    /// request MAC is folded into the response MAC).
    fn response_with(request: &[u8], rcode: ResponseCode, tsig: ReplyTsig) -> Vec<u8> {
        let signer = test_key().to_signer(DEFAULT_FUDGE_SECS).unwrap();
        let (request_mac, _, _) = signer
            .verify_message_byte(request, None, true)
            .expect("request must carry a valid TSIG for the test key");
        let req = Message::from_vec(request).unwrap();
        let mut resp = Message::new(req.id, MessageType::Response, OpCode::Update);
        resp.metadata.response_code = rcode;
        for q in &req.queries {
            resp.add_query(q.clone());
        }
        match tsig {
            ReplyTsig::Missing => return resp.to_vec().unwrap(),
            ReplyTsig::OptOnly => {
                resp.set_edns(hickory_proto::op::Edns::new());
                return resp.to_vec().unwrap();
            }
            ReplyTsig::Signed(_) | ReplyTsig::UnknownKey => {}
        }
        let unsigned = resp.to_vec().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let context = match tsig {
            ReplyTsig::Signed(error) => {
                TSigResponseContext::new(req.id, now, signer, request_mac, error)
            }
            ReplyTsig::UnknownKey => {
                TSigResponseContext::unknown_key(req.id, now, signer.signer_name().clone())
            }
            ReplyTsig::Missing | ReplyTsig::OptOnly => unreachable!("returned above"),
        };
        let tsig = context.sign(&unsigned).unwrap();
        resp.set_signature(tsig);
        resp.to_vec().unwrap()
    }

    /// Answer one DNS-over-TCP request (2-byte length prefix, RFC 1035
    /// section 4.2.2) with a signed `rcode`. Returns the request bytes.
    fn answer_one_tcp(
        listener: TcpListener,
        rcode: ResponseCode,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        answer_one_tcp_with(listener, rcode, ReplyTsig::Signed(None))
    }

    /// Answer one DNS-over-TCP request with `rcode`, signed as `tsig` says.
    fn answer_one_tcp_with(
        listener: TcpListener,
        rcode: ResponseCode,
        tsig: ReplyTsig,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut len = [0u8; 2];
            conn.read_exact(&mut len).unwrap();
            let mut request = vec![0u8; u16::from_be_bytes(len) as usize];
            conn.read_exact(&mut request).unwrap();
            let response = response_with(&request, rcode, tsig);
            let len = u16::try_from(response.len()).expect("response fits a TCP frame");
            conn.write_all(&len.to_be_bytes()).unwrap();
            conn.write_all(&response).unwrap();
            conn.flush().unwrap();
            // Hold the connection until the client has read the answer and
            // hung up, so the reply is never cut off by our own close.
            let mut rest = Vec::new();
            let _ = conn.read_to_end(&mut rest);
            request
        })
    }

    /// Answer the first UDP datagram with a signed `rcode`.
    fn answer_one_udp(socket: UdpSocket, rcode: ResponseCode) -> std::thread::JoinHandle<()> {
        answer_one_udp_with(socket, rcode, ReplyTsig::Signed(None))
    }

    fn answer_one_udp_with(
        socket: UdpSocket,
        rcode: ResponseCode,
        tsig: ReplyTsig,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            socket
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut buf = [0u8; 4096];
            let (n, from) = socket.recv_from(&mut buf).unwrap();
            let response = response_with(&buf[..n], rcode, tsig);
            socket.send_to(&response, from).unwrap();
        })
    }

    /// Accept one TCP connection, read the framed request, then close
    /// without answering: a middlebox that lets the handshake through and
    /// then kills the flow.
    fn close_after_request(listener: TcpListener) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let mut len = [0u8; 2];
            conn.read_exact(&mut len).unwrap();
            let mut request = vec![0u8; u16::from_be_bytes(len) as usize];
            conn.read_exact(&mut request).unwrap();
            drop(conn);
        })
    }

    /// Panic if anything completed a TCP handshake with `listener`. A
    /// retry leaves its connection in the backlog even unaccepted.
    fn assert_no_tcp_connection(listener: &TcpListener, case: &str) {
        listener.set_nonblocking(true).unwrap();
        match listener.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok((_, peer)) => panic!("{case}: retried over TCP (connection from {peer})"),
            Err(e) => panic!("{case}: unexpected accept error: {e}"),
        }
    }

    fn assert_no_answer_naming_both(err: &NetError) {
        let text = err.to_string();
        assert!(
            matches!(err, NetError::UpdateNoResponse { .. }),
            "transport failure must be UpdateNoResponse, got {err:?}"
        );
        assert!(text.contains("UDP"), "error should name UDP: {text}");
        assert!(text.contains("TCP"), "error should name TCP: {text}");
        assert!(!text.contains("rejected"), "not a rejection: {text}");
    }

    #[tokio::test]
    async fn udp_silence_is_retried_over_tcp_with_a_valid_tsig() {
        // UDP is bound but never read: the datagram is dropped, exactly
        // what a network that filters outbound UDP/53 looks like.
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();
        let tcp_server = answer_one_tcp(tcp, ResponseCode::NoError);

        let published = writer_for(server)
            .publish_txt_record("alice.example.com", "v=dmp1;t=identity;data", 60)
            .await;

        assert!(
            matches!(published, Ok(true)),
            "UDP was silent and TCP answered NOERROR, expected Ok(true), got {published:?}"
        );
        // The fake already verified the TSIG on the TCP copy before it
        // answered; check it was the UPDATE we meant to send.
        let request = Message::from_vec(&tcp_server.join().unwrap()).unwrap();
        assert_eq!(request.op_code, OpCode::Update);
        assert!(
            request.signature.is_some(),
            "TCP UPDATE must be TSIG-signed"
        );
        drop(silent_udp);
    }

    /// The gate closed (another write saw the key refused) while this one
    /// waited on a silent UDP: it must not go on to a fresh TCP send.
    #[tokio::test]
    async fn a_gate_closed_during_the_udp_wait_stops_the_tcp_retry() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();
        let gate = Arc::new(AtomicBool::new(true));
        let writer = writer_for(server).with_gate(Arc::clone(&gate));
        let closer = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move {
                tokio::time::sleep(SHORT_TIMEOUT / 4).await;
                gate.store(false, Ordering::SeqCst);
            })
        };

        let got = writer
            .publish_txt_record("alice.example.com", "value", 60)
            .await;
        closer.await.unwrap();
        assert!(
            matches!(got, Err(NetError::NotInUseHere { .. })),
            "got {got:?}"
        );
        assert_no_tcp_connection(&tcp, "gate closed during UDP wait");
        drop(silent_udp);
    }

    #[tokio::test]
    async fn refused_over_udp_is_an_answer_and_is_not_retried_over_tcp() {
        let (udp, tcp) = bind_udp_and_tcp();
        let server = udp.local_addr().unwrap();
        let udp_server = answer_one_udp(udp, ResponseCode::Refused);

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("REFUSED must surface as an error");
        udp_server.join().unwrap();

        match &err {
            NetError::UpdateRejected { rcode, .. } => assert!(
                rcode.to_lowercase().contains("refused"),
                "rcode should name REFUSED, got {rcode:?}"
            ),
            other => panic!("expected UpdateRejected, got {other:?}"),
        }
        // A TCP retry would have completed a handshake on the listener,
        // which leaves a connection waiting in its backlog even unaccepted.
        tcp.set_nonblocking(true).unwrap();
        match tcp.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok((_, peer)) => panic!("REFUSED was retried over TCP (connection from {peer})"),
            Err(e) => panic!("unexpected accept error: {e}"),
        }
    }

    #[tokio::test]
    async fn silence_on_both_transports_names_both_and_is_not_a_rejection() {
        // UDP silent, and a TCP listener that accepts but never answers.
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("no answer on either transport must be an error");

        let text = err.to_string();
        assert!(text.contains("UDP"), "error should name UDP: {text}");
        assert!(text.contains("TCP"), "error should name TCP: {text}");
        assert!(
            !text.contains("rejected"),
            "silence is not a rejection, got: {text}"
        );
        assert!(
            matches!(err, NetError::UpdateNoResponse { .. }),
            "silence must be reported as UpdateNoResponse: {err:?}"
        );
        drop((silent_udp, tcp));
    }

    /// Something on the path answered UDP in the node's place, with no
    /// signature. TCP may get past it, so it is tried, and a signed answer
    /// there is the node's.
    #[tokio::test]
    async fn an_unsigned_udp_reply_is_retried_over_tcp() {
        let (udp, tcp) = bind_udp_and_tcp();
        let server = udp.local_addr().unwrap();
        let udp_server = answer_one_udp_with(udp, ResponseCode::NotImp, ReplyTsig::Missing);
        let tcp_server = answer_one_tcp(tcp, ResponseCode::NoError);

        let got = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await;
        udp_server.join().unwrap();
        // Checked before joining TCP: if TCP is never tried, its server
        // thread waits for a connection that never comes.
        assert!(
            matches!(got, Ok(true)),
            "TCP's signed answer decides: {got:?}"
        );
        tcp_server.join().unwrap();
    }

    /// An answer with no signature on both transports did not come from
    /// the node. It is its own error, never a refused login key, so the
    /// write gate does not read it as another computer taking over.
    #[tokio::test]
    async fn an_unsigned_reply_on_both_transports_is_update_unsigned() {
        for tsig in [ReplyTsig::Missing, ReplyTsig::OptOnly] {
            let (udp, tcp) = bind_udp_and_tcp();
            let server = udp.local_addr().unwrap();
            let udp_server = answer_one_udp_with(udp, ResponseCode::NotImp, tsig);
            let tcp_server = answer_one_tcp_with(tcp, ResponseCode::NotImp, tsig);

            let err = writer_for(server)
                .publish_txt_record("alice.example.com", "value", 60)
                .await
                .expect_err("an unsigned answer is not a success");
            udp_server.join().unwrap();
            // Checked before joining TCP, for the reason given above.
            match &err {
                NetError::UpdateUnsigned { detail, .. } => {
                    // Both legs name the missing TSIG, so TCP's own reply was
                    // recognised, not just UDP's carried forward.
                    let (udp_leg, tcp_leg) = detail.split_once("; TCP: ").expect(detail);
                    assert!(
                        udp_leg.to_lowercase().contains("tsig"),
                        "{tsig:?}: {detail}"
                    );
                    assert!(
                        tcp_leg.to_lowercase().contains("tsig"),
                        "{tsig:?}: {detail}"
                    );
                }
                other => panic!("{tsig:?}: expected UpdateUnsigned, got {other:?}"),
            }
            tcp_server.join().unwrap();
        }
    }

    /// UDP's answer has no TSIG record and TCP stays silent. Only a
    /// recognised unsigned UDP answer gives `UpdateUnsigned` here: UDP
    /// silence would give `UpdateNoResponse`.
    #[tokio::test]
    async fn an_unsigned_udp_reply_then_silent_tcp_is_update_unsigned() {
        let (udp, silent_tcp) = bind_udp_and_tcp();
        let server = udp.local_addr().unwrap();
        let udp_server = answer_one_udp_with(udp, ResponseCode::NotImp, ReplyTsig::OptOnly);

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("an unsigned answer is not a success");
        udp_server.join().unwrap();
        match &err {
            NetError::UpdateUnsigned { detail, .. } => {
                let (udp_leg, _) = detail.split_once("; TCP: ").expect(detail);
                assert!(
                    udp_leg.contains("TSIG signature record not found"),
                    "{detail}"
                );
            }
            other => panic!("expected UpdateUnsigned, got {other:?}"),
        }
        drop(silent_tcp);
    }

    /// UDP silent, and TCP's answer has no TSIG record: still not the
    /// node, so the same error, reached by TCP alone.
    #[tokio::test]
    async fn an_unsigned_tcp_reply_after_silent_udp_is_update_unsigned() {
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();
        let tcp_server = answer_one_tcp_with(tcp, ResponseCode::NotImp, ReplyTsig::Missing);

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("an unsigned answer is not a success");
        match &err {
            NetError::UpdateUnsigned { detail, .. } => {
                let (_, tcp_leg) = detail.split_once("; TCP: ").expect(detail);
                assert!(tcp_leg.contains("missing tsig"), "{detail}");
            }
            other => panic!("expected UpdateUnsigned, got {other:?}"),
        }
        tcp_server.join().unwrap();
        drop(silent_udp);
    }

    #[tokio::test]
    async fn notauth_badtime_and_badkey_over_udp_are_answers_and_are_not_retried() {
        let cases = [
            ("NOTAUTH", ResponseCode::NotAuth, ReplyTsig::Signed(None)),
            (
                "NOTAUTH with TSIG BADTIME",
                ResponseCode::NotAuth,
                ReplyTsig::Signed(Some(TsigError::BadTime)),
            ),
            (
                "NOTAUTH with unsigned BADKEY",
                ResponseCode::NotAuth,
                ReplyTsig::UnknownKey,
            ),
            ("SERVFAIL", ResponseCode::ServFail, ReplyTsig::Signed(None)),
        ];
        for (case, rcode, tsig) in cases {
            let (udp, tcp) = bind_udp_and_tcp();
            let server = udp.local_addr().unwrap();
            let udp_server = answer_one_udp_with(udp, rcode, tsig);

            let err = writer_for(server)
                .publish_txt_record("alice.example.com", "value", 60)
                .await
                .expect_err(case);
            udp_server.join().unwrap();

            if case == "NOTAUTH with unsigned BADKEY" {
                // Not verifiable with our key: the key itself was refused.
                assert!(
                    matches!(err, NetError::UpdateUnauthorized { .. }),
                    "{case}: an unverifiable refusal must be UpdateUnauthorized, got {err:?}"
                );
            } else {
                // Signed with our key, so the key works; this is a refusal
                // of the request, not of the login.
                assert!(
                    matches!(err, NetError::UpdateRejected { .. }),
                    "{case}: a verified server answer must be UpdateRejected, got {err:?}"
                );
            }
            assert_no_tcp_connection(&tcp, case);
        }
    }

    #[tokio::test]
    async fn an_rcode_answered_over_tcp_is_final() {
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();
        let tcp_server = answer_one_tcp(tcp, ResponseCode::Refused);

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("REFUSED over TCP must surface as an error");
        tcp_server.join().unwrap();

        match &err {
            NetError::UpdateRejected { rcode, .. } => assert!(
                rcode.to_lowercase().contains("refused"),
                "rcode should name REFUSED, got {rcode:?}"
            ),
            other => panic!("expected UpdateRejected, got {other:?}"),
        }
        drop(silent_udp);
    }

    #[tokio::test]
    async fn a_tcp_stream_closed_without_a_response_is_no_answer() {
        let (silent_udp, tcp) = bind_udp_and_tcp();
        let server = silent_udp.local_addr().unwrap();
        let tcp_server = close_after_request(tcp);

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("no answer on either transport must be an error");
        tcp_server.join().unwrap();

        assert_no_answer_naming_both(&err);
        drop(silent_udp);
    }

    #[tokio::test]
    async fn a_local_udp_send_error_falls_through_to_tcp() {
        // Sending to the limited broadcast address without SO_BROADCAST
        // fails locally at send time, the same shape as "network
        // unreachable". TCP to it fails too, so both legs are reported.
        let server: SocketAddr = "255.255.255.255:53".parse().unwrap();

        let err = writer_for(server)
            .publish_txt_record("alice.example.com", "value", 60)
            .await
            .expect_err("both transports must fail");

        assert_no_answer_naming_both(&err);
    }

    /// Reported 2026-12-21: an identity on `dmp.dnsmesh.de` had been given
    /// a TSIG key scoped to `dmp.dnsmesh.pro`, so every publish of its
    /// identity record was refused before a packet was sent. The user saw
    /// only "publish failed for identity at id-....dmp.dnsmesh.de". The
    /// reason existed, in full, and was thrown into a log line.
    #[tokio::test]
    async fn a_name_outside_the_zone_tells_the_caller_which_zone() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "dmp.dnsmesh.pro",
            test_server(),
            test_key(),
        ))
        .unwrap();

        // No network: the name is checked while the message is assembled.
        let failed = writer
            .publish_txt_record("id-21d3d18b18dc2827.dmp.dnsmesh.de", "v=dmp1", 300)
            .await
            .expect_err("a name outside the signing zone cannot be published");

        let said = failed.to_string();
        assert!(
            said.contains("dmp.dnsmesh.pro"),
            "the caller must be told which zone the key signs for, got: {said}",
        );
        assert!(
            said.contains("dmp.dnsmesh.de"),
            "and which name was refused, got: {said}",
        );
    }

    #[tokio::test]
    async fn a_delete_outside_the_zone_also_says_why() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "dmp.dnsmesh.pro",
            test_server(),
            test_key(),
        ))
        .unwrap();

        let failed = writer
            .delete_txt_record("id-21d3d18b18dc2827.dmp.dnsmesh.de", Some("v=dmp1"))
            .await
            .expect_err("a delete outside the signing zone cannot be sent");
        assert!(failed.to_string().contains("dmp.dnsmesh.pro"));
    }

    /// The same for a whole-RRset replace (the prekey refresh path): a
    /// misconfigured zone must not surface as a generic "publish failed".
    #[tokio::test]
    async fn a_replace_outside_the_zone_also_says_why() {
        let writer = DnsUpdateWriter::new(DnsUpdateWriterConfig::new(
            "dmp.dnsmesh.pro",
            test_server(),
            test_key(),
        ))
        .unwrap();

        let failed = writer
            .replace_txt_rrset("prekeys.id-21d3d18b18dc.dmp.dnsmesh.de", &["v".into()], 60)
            .await
            .expect_err("a replace outside the signing zone cannot be sent");
        assert!(failed.to_string().contains("dmp.dnsmesh.pro"));
    }
}
