//! Shared error type for DMP network transports.

/// Errors returned by [`crate::DnsRecordReader`] / [`crate::DnsRecordWriter`] backends.
///
/// Backends are expected to coalesce DNS-level failure modes (NXDOMAIN, NoAnswer,
/// transport timeout) to `Ok(None)` from `query_txt_record` rather than surface them as
/// errors — callers only need to know "did I get records back or not?". A `NetError`
/// indicates a *configuration* or *transport* problem severe enough that the call
/// can't be answered at all (e.g. the supplied host list is empty, the resolver
/// couldn't be constructed, or an authoritative write was rejected).
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// The supplied host list was empty or otherwise invalid.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    /// A host literal could not be parsed as an IPv4 or IPv6 address.
    #[error("invalid host literal {host:?}: {reason}")]
    InvalidHost { host: String, reason: String },
    /// A port number was outside the legal 1..=65535 range or had the wrong type.
    #[error("invalid port {port}: {reason}")]
    InvalidPort { port: i64, reason: String },
    /// The DNS query name could not be parsed as a valid name.
    #[error("invalid dns name {name:?}: {reason}")]
    InvalidName { name: String, reason: String },
    /// All upstream resolvers refused or failed transport for this query, and there
    /// was no oracle for "name not found".
    #[error("no resolver returned a usable answer")]
    NoUsableAnswer,
    /// An authoritative write backend rejected the request.
    /// The authoritative server answered a DNS UPDATE with a non-zero
    /// RCODE. Carries the code so callers can tell a rejected TSIG key
    /// (NOTAUTH), an out-of-scope name (REFUSED) and clock skew (BADTIME)
    /// apart, instead of reporting an unqualified failure.
    #[error("{server} rejected the DNS UPDATE for {name}: {rcode}")]
    UpdateRejected {
        name: String,
        server: String,
        rcode: String,
    },
    /// The server answered a DNS UPDATE with a reply that could not be
    /// verified with this computer's login (TSIG) key: an unsigned BADKEY or
    /// BADSIG, or a reply the library cannot read for that reason. The node
    /// keeps one working key per account and a new registration replaces it,
    /// so the likely cause is another computer taking over the account, or
    /// every computer being signed out; a reply garbled on the way looks the
    /// same. A reply that verifies (even NOTAUTH or BADTIME) proves the key
    /// still works and is [`NetError::UpdateRejected`].
    #[error(
        "{server} answered the update for {name} with a reply this computer's login key \
         cannot verify ({detail}); another computer may be using the account"
    )]
    UpdateUnauthorized {
        name: String,
        server: String,
        detail: String,
    },
    /// At least one reply to a DNS UPDATE had no TSIG record where one
    /// belongs (none at all, or not last as RFC 8945 requires), and no
    /// transport brought back a verdict from the node. A node puts a TSIG
    /// record on every answer to a signed update, its refusals included
    /// (an unknown key gets an unsigned one with BADKEY), so an answer
    /// without one did not come from the node: something on the network
    /// path, such as a router or an internet provider, answered in its
    /// place. `detail` says what happened on each transport, which may be
    /// such an answer on one and silence on the other. This says nothing
    /// about the login key and must not be read as another computer taking
    /// over; that is [`NetError::UpdateUnauthorized`].
    #[error(
        "{server} answered the update for {name} without a TSIG record ({detail}); \
         something on the network, such as a router or internet provider, is \
         probably answering DNS in the node's place"
    )]
    UpdateUnsigned {
        name: String,
        server: String,
        detail: String,
    },
    /// A write was not sent because this computer is not the one in use for
    /// the account. See [`crate::GatedWriter`].
    #[error(
        "this computer is not the one in use for this account; nothing was written for {name}"
    )]
    NotInUseHere { name: String },
    /// No answer came back to a DNS UPDATE over any transport tried. This is
    /// a network-path problem, not a verdict from the server, so it is kept
    /// apart from [`NetError::UpdateRejected`]: the reader should look at
    /// what sits between them and the server, not at the server.
    #[error(
        "no answer from {server} to the DNS UPDATE for {name} ({tried}); \
         the network may be blocking outbound DNS on port 53"
    )]
    UpdateNoResponse {
        name: String,
        server: String,
        /// Each transport tried and what happened, e.g.
        /// `UDP: no response after 5s; TCP: could not connect: ...`.
        tried: String,
    },
    #[error("authoritative write failed: {0}")]
    WriteFailed(String),
    /// A lower-level DNS protocol error escaped a backend that didn't translate it.
    #[error("dns transport: {0}")]
    Transport(String),
    /// A TSIG primitive (key construction, signer setup) rejected the input.
    #[error("tsig: {0}")]
    Tsig(#[from] crate::tsig::TsigError),
}

impl NetError {
    /// True when the server answered an UPDATE with REFUSED: the request was
    /// understood and authenticated, and declined by policy, such as a TTL
    /// above the node's cap.
    #[must_use]
    pub fn is_refused(&self) -> bool {
        matches!(
            self,
            NetError::UpdateRejected { rcode, .. }
                if rcode == &hickory_proto::op::ResponseCode::Refused.to_string()
        )
    }
}
