//! HTTP-API DNS publisher targeting the Cloudflare v4 endpoint.
//!
//! Mirrors `CloudflarePublisher` in `dmp/network/dns_publisher.py`.
//! Useful for operators whose authoritative zones live on Cloudflare
//! and who don't want to set up an RFC 2136 TSIG-signed UPDATE path
//! via a self-hosted BIND/PowerDNS deployment. The free tier supports
//! up to 1000 records per zone, which covers a single-user identity
//! plus prekey pool plus active mailbox slots and chunks comfortably.
//!
//! API surface used (all under `https://api.cloudflare.com/client/v4`):
//!
//! - `GET  /zones/{zone}/dns_records?name={fqdn}&type=TXT` — list by name
//! - `POST /zones/{zone}/dns_records`                       — create
//! - `DELETE /zones/{zone}/dns_records/{id}`                — delete
//!
//! Auth is a single API token in `Authorization: Bearer <token>`. The
//! token must hold the `Zone:DNS:Edit` permission for the target
//! zone. Cloudflare splits long values into multi-string TXT RDATA
//! internally (~2048-character cap on `content`) — we pass the value
//! as a single string and let Cloudflare's edge handle the split,
//! same as the Python reference.
//!
//! A name holds a set of values, as with the other writers: a publish
//! adds its value beside the ones already there, and a delete removes
//! one value, or every value when none is given. Two messages can land
//! in one mailbox slot, and a prekey pool is a single name, so writing
//! over the record already at a name would hide all but the last.
//!
//! A delete without a value is refused (`Ok(false)`, nothing removed):
//! the publisher cannot tell which records at a name are the caller's, and
//! other senders' manifests share mailbox slot names.
//!
//! Cloudflare never removes a record on its own, where a DNSMesh node
//! drops it when its TTL runs out. So each record carries its end in its
//! `comment`, with a tag naming its owner when one is configured, and a
//! publish at a name first deletes the records there that carry this
//! owner's tag and whose end has passed. Nothing else is ever pruned:
//! not another owner's records, whose end our clock should not judge, and
//! not records written before this or without an owner. Chunk records sit
//! at names unique to one message and are never published to again, so
//! they are never pruned and still pile up.
//!
//! Feature-gated under `cloudflare` so non-cloudflare consumers
//! (mobile FFI, the standard DnsUpdateWriter path) don't carry the
//! reqwest + serde_json dep weight.

use std::time::Duration;

use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::base::DnsRecordWriter;
use crate::error::NetError;

/// Configuration for [`CloudflarePublisher`].
///
/// `api_token` MUST hold `Zone:DNS:Edit` for `zone_id`. Anything wider
/// (e.g. an account-level token) is unnecessary surface area on the
/// runner; if it leaks, the blast radius is the entire Cloudflare
/// account rather than just one zone.
pub struct CloudflarePublisherConfig {
    /// Cloudflare zone ID (the 32-char hex string from the zone
    /// dashboard, NOT the human-readable zone name).
    pub zone_id: String,
    /// Cloudflare API token, scoped to `Zone:DNS:Edit` on the target
    /// zone.
    pub api_token: Zeroizing<String>,
    /// Override the API base URL. Default `https://api.cloudflare.com`
    /// — tests point this at a wiremock server.
    pub api_base: Option<String>,
    /// HTTP client timeout per request. Defaults to 10 seconds —
    /// matches the Python reference's `dns.query.tcp(... timeout=10)`.
    pub request_timeout: Duration,
    /// Who publishes, e.g. `alice@example.com`. Only records tagged with
    /// this owner are ever pruned. `None` prunes nothing.
    pub owner: Option<String>,
}

impl std::fmt::Debug for CloudflarePublisherConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflarePublisherConfig")
            .field("zone_id", &self.zone_id)
            .field("api_token", &"<redacted>")
            .field("api_base", &self.api_base)
            .field("request_timeout", &self.request_timeout)
            .field("owner", &self.owner)
            .finish()
    }
}

impl CloudflarePublisherConfig {
    /// Convenience constructor for the production defaults.
    pub fn new(zone_id: impl Into<String>, api_token: impl Into<String>) -> Self {
        Self {
            zone_id: zone_id.into(),
            api_token: Zeroizing::new(api_token.into()),
            api_base: None,
            request_timeout: Duration::from_secs(10),
            owner: None,
        }
    }

    /// Set [`Self::owner`].
    #[must_use]
    pub fn with_owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = Some(owner.into());
        self
    }
}

/// HTTP-backed [`DnsRecordWriter`] for Cloudflare-hosted zones.
pub struct CloudflarePublisher {
    client: reqwest::Client,
    base_url: String,
    /// Cached header map so every request reuses the same Authorization
    /// header without rebuilding it. The token lives in this map and
    /// nowhere else after construction.
    headers: HeaderMap,
    /// Serializes the GET-then-POST critical section per publisher
    /// instance so two concurrent publishes of one value can't both
    /// miss it and add it twice.
    publish_lock: tokio::sync::Mutex<()>,
    /// The owner's tag in record comments, from [`CloudflarePublisherConfig::owner`].
    owner_tag: Option<String>,
    /// Set once the missing owner has been logged.
    told_unowned: std::sync::atomic::AtomicBool,
}

impl std::fmt::Debug for CloudflarePublisher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The Authorization header carries the API token — never
        // surface its content in Debug, even in dev logs. The
        // finish_non_exhaustive intentionally elides the headers
        // map and the reqwest::Client's internal state.
        f.debug_struct("CloudflarePublisher")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

impl CloudflarePublisher {
    /// Build a publisher from `config`. Validates the API token can
    /// be encoded as an HTTP header value (rejects newlines / control
    /// chars) and constructs the underlying [`reqwest::Client`].
    pub fn new(config: CloudflarePublisherConfig) -> Result<Self, NetError> {
        // Pre-validate zone_id format so an operator who pasted the
        // human-readable zone NAME (e.g. "example.com") instead of
        // the 32-char hex zone ID gets a clear error at config-load
        // time, not a 404 from Cloudflare on the first publish. The
        // dashboard prints zone IDs in lowercase hex, but we accept
        // mixed-case for tolerance.
        let zid = config.zone_id.trim();
        let zone_id_ok = zid.len() == 32 && zid.chars().all(|c| c.is_ascii_hexdigit());
        if !zone_id_ok {
            return Err(NetError::InvalidConfig(format!(
                "cloudflare zone_id must be 32 hex chars (the value Cloudflare's dashboard \
                 prints as `Zone ID`, NOT the human-readable zone name); got {zid:?}"
            )));
        }
        // Use the trimmed form in the URL path too — trimming only
        // for validation but interpolating the original would let a
        // `\t<id>\n` zone_id validate while still producing a
        // malformed request URL.
        let zone_id = zid.to_string();

        let api_base = config
            .api_base
            .unwrap_or_else(|| "https://api.cloudflare.com".to_string());
        // Validate scheme — production talks https only. The wiremock
        // test fixtures bind on http://127.0.0.1:<port>, so we allow
        // http when the base resolves to a loopback address. Anything
        // else with a non-https scheme is refused at construction so
        // a copy-paste config error can never ship the bearer over
        // cleartext.
        let scheme_is_loopback_http = api_base_is_loopback_http(&api_base);
        if !api_base.starts_with("https://") && !scheme_is_loopback_http {
            return Err(NetError::InvalidConfig(format!(
                "cloudflare api_base must be https:// (or http:// to a loopback for tests); got {api_base}"
            )));
        }
        let base_url = format!("{api_base}/client/v4/zones/{zone_id}/dns_records");

        let mut headers = HeaderMap::new();
        let bearer = format!("Bearer {}", config.api_token.as_str());
        let mut auth_value = HeaderValue::from_str(&bearer).map_err(|e| {
            NetError::InvalidConfig(format!("api_token unencodable as header: {e}"))
        })?;
        auth_value.set_sensitive(true);
        headers.insert(AUTHORIZATION, auth_value);
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let mut builder = reqwest::Client::builder()
            .timeout(config.request_timeout)
            // We never want a transparent redirect to leak the
            // Authorization header to a non-Cloudflare host.
            .redirect(reqwest::redirect::Policy::none());
        if !scheme_is_loopback_http {
            // Reject HTTP-scheme requests at the transport layer so a
            // hostile DNS rebinding (api.cloudflare.com → 127.0.0.1)
            // followed by a cleartext-only response can't trick us
            // into sending the bearer over the wire unencrypted. Skip
            // for the loopback-http test fixture so wiremock keeps
            // working.
            builder = builder.https_only(true);
        }
        let client = builder
            .build()
            .map_err(|e| NetError::InvalidConfig(format!("cloudflare http client: {e}")))?;

        let owner_tag = config.owner.as_deref().map(owner_tag);
        Ok(Self {
            client,
            base_url,
            headers,
            publish_lock: tokio::sync::Mutex::new(()),
            owner_tag,
            told_unowned: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Every TXT record at `name`, across all pages. Wraps Cloudflare's
    /// GET /dns_records?name=&type=. A page that fails fails the whole
    /// list: "could not look" must not read as "nothing there".
    async fn find_records(&self, name: &str) -> Result<Vec<DnsRecord>, NetError> {
        let mut records = Vec::new();
        for page in 1..=MAX_PAGES {
            let body = self.list_page(name, page).await?;
            records.extend(body.result);
            let total = body.result_info.map_or(1, |info| info.total_pages);
            if page >= total {
                return Ok(records);
            }
        }
        Err(NetError::Transport(format!(
            "cloudflare GET {name}: more than {MAX_PAGES} pages of TXT records"
        )))
    }

    async fn list_page(&self, name: &str, page: u32) -> Result<ListResponse, NetError> {
        let page = page.to_string();
        let per_page = PAGE_SIZE.to_string();
        let resp = self
            .client
            .get(&self.base_url)
            .headers(self.headers.clone())
            .query(&[
                ("name", name),
                ("type", "TXT"),
                ("page", page.as_str()),
                ("per_page", per_page.as_str()),
            ])
            .send()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare GET: {e}")))?;
        if !resp.status().is_success() {
            return Err(NetError::Transport(format!(
                "cloudflare GET {} status {}",
                name,
                resp.status(),
            )));
        }
        let body: ListResponse = resp
            .json()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare GET decode: {e}")))?;
        if !body.success {
            return Err(NetError::Transport(format!(
                "cloudflare GET {name} unsuccessful: {:?}",
                body.errors
            )));
        }
        Ok(body)
    }

    async fn delete_record(&self, name: &str, id: &str) -> Result<(), NetError> {
        let url = format!("{}/{}", self.base_url, id);
        let resp = self
            .client
            .delete(url)
            .headers(self.headers.clone())
            .send()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare DELETE: {e}")))?;
        let status = resp.status();
        let body: DeleteResponse = resp
            .json()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare DELETE decode: {e}")))?;
        if !body.success {
            return Err(NetError::Transport(format!(
                "cloudflare DELETE {name} status={status} unsuccessful: {:?}",
                body.errors
            )));
        }
        Ok(())
    }
}

/// Cloudflare's answer to a record identical to one it already holds.
const IDENTICAL_RECORD_EXISTS: i64 = 81058;

/// Starts the comment of every record this publisher writes. Then comes the
/// unix time after which the record is no longer wanted and, when an owner
/// is configured, ` owner=` and its tag.
const EXPIRY_COMMENT_PREFIX: &str = "dnsmesh-expires=";

/// Records asked for per page of a listing, and the most pages read.
const PAGE_SIZE: u32 = 100;
const MAX_PAGES: u32 = 50;

/// The tag for `owner` in record comments: the first 16 hex characters
/// of its SHA-256, so comments stay short and do not spell out addresses.
fn owner_tag(owner: &str) -> String {
    use sha2::{Digest as _, Sha256};
    use std::fmt::Write as _;
    Sha256::digest(owner.as_bytes())[..8]
        .iter()
        .fold(String::with_capacity(16), |mut tag, byte| {
            let _ = write!(tag, "{byte:02x}");
            tag
        })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// How long resolvers may keep one of our answers. DNSMesh nodes use the same.
const CACHE_TTL_SECONDS: u32 = 60;

#[async_trait]
impl DnsRecordWriter for CloudflarePublisher {
    async fn publish_txt_record(
        &self,
        name: &str,
        value: &str,
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        // `ttl_seconds` is how long the record is wanted, kept in its comment
        // (see the module docs). The DNS TTL is only how long resolvers may
        // cache the answer, and a long one on a mailbox slot would hide the
        // next message put there, so it is always the shortest Cloudflare
        // accepts.
        let now = unix_now();
        let end = now.saturating_add(u64::from(ttl_seconds));
        if self.owner_tag.is_none()
            && !self
                .told_unowned
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!(
                "cloudflare publisher has no owner, so pruning is off: records left by \
                 ended messages stay in the zone"
            );
        }
        let comment = match &self.owner_tag {
            Some(tag) => format!("{EXPIRY_COMMENT_PREFIX}{end} owner={tag}"),
            None => format!("{EXPIRY_COMMENT_PREFIX}{end}"),
        };
        let payload = WriteRecord {
            r#type: "TXT",
            name,
            content: value,
            ttl: CACHE_TTL_SECONDS,
            proxied: false,
            comment: &comment,
        };

        // Hold the publish lock across the GET-then-write so two
        // concurrent publishes of one value can't both miss it. Separate
        // processes still race at the API, and Cloudflare then refuses the
        // second copy as identical, which is handled below.
        let _guard = self.publish_lock.lock().await;
        let mut same = None;
        for record in self.find_records(name).await? {
            if record.holds(value) {
                same = Some(record.id);
            } else if self
                .owner_tag
                .as_deref()
                .is_some_and(|tag| record.ended_and_owned_by(tag, now))
            {
                // Not fatal: the value asked for can still be published.
                if let Err(e) = self.delete_record(name, &record.id).await {
                    tracing::warn!(name, error = %e, "could not delete an ended record");
                }
            }
        }
        // The same value again: give it its new end rather than a copy.
        let request = match same {
            Some(id) => self.client.put(format!("{}/{id}", self.base_url)),
            None => self.client.post(&self.base_url),
        };
        let resp = request
            .headers(self.headers.clone())
            .json(&payload)
            .send()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare write: {e}")))?;
        let status = resp.status();
        let body: WriteResponse = resp
            .json()
            .await
            .map_err(|e| NetError::Transport(format!("cloudflare write decode: {e}")))?;
        if !body.success {
            if body
                .errors
                .iter()
                .any(|e| e.code == IDENTICAL_RECORD_EXISTS)
            {
                return Ok(true);
            }
            return Err(NetError::Transport(format!(
                "cloudflare write {name} status={status} unsuccessful: {:?}",
                body.errors
            )));
        }
        Ok(true)
    }

    /// Replace by clearing this publisher's records at `name`, then adding.
    ///
    /// The trait's default clears the name with `delete_txt_record(name,
    /// None)`, which this writer refuses: that call is also made against
    /// mailbox slots, where other senders' records share the owner name,
    /// and Cloudflare deletes by record id so there is no "everything
    /// here" it can safely issue. This method is narrower than that call
    /// -- the trait restricts it to a name one identity owns outright --
    /// so here, and only here, "every record of ours at this name" is a
    /// thing worth asking for. The owner tag is what tells them apart,
    /// the same rule the pruning in `publish_txt_record` follows. With no
    /// owner tag nothing proves ownership, so it refuses rather than
    /// delete somebody else's record.
    ///
    /// Clear-then-add, the same order as the default and for a reason
    /// worth stating: adding first would mean deciding which of the
    /// records then at the name are the ones just written, and the only
    /// thing available to decide that on is their content. Cloudflare
    /// returns a value longer than 255 bytes split into several
    /// character-strings, so a content comparison does not recognise the
    /// record it just created and the replace deletes its own new value.
    /// Picking by owner tag cannot help: it cannot tell a record written
    /// a second ago from one written last week. Nothing here compares
    /// content.
    ///
    /// The cost is a window where the name holds none of our values. It
    /// is accepted: a reader in that window sees no prekeys and comes
    /// back, where the additive publish this replaces leaves superseded
    /// prekeys advertised for their full lifetime with their private
    /// halves already gone, and every message sent to one is lost for
    /// good.
    ///
    /// Concurrency: deletes name the record ids read at the top, so two
    /// replaces running at once cannot delete a value the other added
    /// afterwards. Interleaved, they settle as last-writer-wins on a
    /// name one identity owns, which is the right answer for an RRset.
    /// Neither can leave the name empty while reporting success.
    async fn replace_txt_rrset(
        &self,
        name: &str,
        values: &[String],
        ttl_seconds: u32,
    ) -> Result<bool, NetError> {
        let Some(tag) = self.owner_tag.as_deref() else {
            tracing::warn!(
                name,
                "cloudflare publisher has no owner, so it cannot tell its own records \
                 from anybody else's and will not replace an RRset"
            );
            return Ok(false);
        };
        let mut foreign = 0usize;
        for record in self.find_records(name).await? {
            if record.owned_by(tag) {
                self.delete_record(name, &record.id).await?;
            } else {
                // Not ours to delete: a record written before owner
                // tagging, or by somebody else. Counted, not touched.
                foreign += 1;
            }
        }
        for value in values {
            if !self.publish_txt_record(name, value, ttl_seconds).await? {
                return Ok(false);
            }
        }
        if foreign > 0 {
            // The values asked for are published; what is left over is
            // somebody else's. The name does not hold exactly `values`,
            // so this is not the replace the caller asked for and saying
            // otherwise would hide a superseded value still being served.
            tracing::warn!(
                name,
                foreign,
                "replace left records this publisher does not own, so values it cannot \
                 account for are still advertised at this name"
            );
            return Ok(false);
        }
        Ok(true)
    }

    async fn delete_txt_record(&self, name: &str, value: Option<&str>) -> Result<bool, NetError> {
        // Without a value we cannot tell whose records these are: other
        // senders' manifests share slot names. Refuse, remove nothing.
        let Some(value) = value else {
            return Ok(false);
        };
        // Cloudflare deletes by record ID: only the records holding the
        // value go. Nothing to delete is success, for idempotent deletes.
        for record in self.find_records(name).await? {
            if record.holds(value) {
                self.delete_record(name, &record.id).await?;
            }
        }
        Ok(true)
    }
}

/// Return true iff `base` is `http://<loopback>[:port]` — the shape
/// the in-tree wiremock fixtures bind to. Used to gate the strict
/// https-only check so production configs can't be pointed at an
/// http endpoint while tests still work.
fn api_base_is_loopback_http(base: &str) -> bool {
    let Some(rest) = base.strip_prefix("http://") else {
        return false;
    };
    let host = rest
        .split_once('/')
        .map_or(rest, |(h, _)| h)
        .split_once(':')
        .map_or(rest, |(h, _)| h);
    // Accept both literal IPs (127.0.0.1, ::1) and the "localhost"
    // hostname. We don't resolve — a hostname literally spelled
    // "localhost" satisfies the test fixture; anything else doesn't.
    matches!(host, "127.0.0.1" | "[::1]" | "::1" | "localhost")
}

#[derive(Debug, Serialize)]
struct WriteRecord<'a> {
    r#type: &'a str,
    name: &'a str,
    content: &'a str,
    ttl: u32,
    proxied: bool,
    comment: &'a str,
}

#[derive(Debug, Deserialize)]
struct DnsRecord {
    id: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    comment: Option<String>,
}

impl DnsRecord {
    /// Whether this record holds `value`. Cloudflare may hand TXT content
    /// back wrapped in quotes, so both spellings count.
    fn holds(&self, value: &str) -> bool {
        self.content == value
            || self
                .content
                .strip_prefix('"')
                .and_then(|c| c.strip_suffix('"'))
                == Some(value)
    }

    /// Whether this record carries the owner tag `tag`, whatever its end.
    ///
    /// Replacing an RRset has to remove this owner's superseded values
    /// whether or not they have expired -- that is the point of it --
    /// while pruning only touches ones that have ended.
    fn owned_by(&self, tag: &str) -> bool {
        self.comment
            .as_deref()
            .and_then(|c| c.strip_prefix(EXPIRY_COMMENT_PREFIX))
            .is_some_and(|rest| rest.ends_with(&format!(" owner={tag}")))
    }

    /// Whether this record carries the owner tag `tag` and a recorded end
    /// at or before `now`. Anything else, another owner's record or one
    /// written without an end or owner, never counts.
    fn ended_and_owned_by(&self, tag: &str, now: u64) -> bool {
        self.comment
            .as_deref()
            .and_then(|c| c.strip_prefix(EXPIRY_COMMENT_PREFIX))
            .and_then(|rest| rest.strip_suffix(tag))
            .and_then(|rest| rest.strip_suffix(" owner="))
            .and_then(|end| end.parse::<u64>().ok())
            .is_some_and(|end| end <= now)
    }
}

#[derive(Debug, Deserialize)]
struct ListResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    #[serde(default)]
    result: Vec<DnsRecord>,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Debug, Deserialize)]
struct ResultInfo {
    #[serde(default = "one_page")]
    total_pages: u32,
}

fn one_page() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
struct WriteResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Debug, Deserialize)]
struct DeleteResponse {
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ApiError {
    code: i64,
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    pub(super) fn config_for(server: &MockServer, zone_id: &str) -> CloudflarePublisherConfig {
        CloudflarePublisherConfig {
            zone_id: zone_id.to_string(),
            api_token: Zeroizing::new("test-token".to_string()),
            api_base: Some(server.uri()),
            request_timeout: Duration::from_secs(5),
            owner: None,
        }
    }

    #[tokio::test]
    async fn publish_creates_when_record_does_not_exist() {
        let server = MockServer::start().await;
        let zone_id = "0123456789abcdef0123456789abcdef";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        // GET returns success with empty result → no existing record.
        Mock::given(method("GET"))
            .and(path(&base))
            .and(query_param("name", "alice.example.com"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        // POST creates the record. Cloudflare's response carries the
        // newly-allocated id; success: true is the load-bearing flag.
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "newrec1", "name": "alice.example.com" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "v=dmp1;…", 300)
            .await
            .unwrap());
    }

    thread_local! {
        static THREAD_LOGS: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Writes into the log buffer of the thread that logged.
    struct ThreadLogs;

    impl std::io::Write for ThreadLogs {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            THREAD_LOGS.with(|logs| logs.borrow_mut().extend_from_slice(buf));
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Start capturing what this thread logs. The subscriber is global, not
    /// set per test: tracing caches per call site whether anyone listens,
    /// and a test on another thread with no subscriber would cache "nobody"
    /// for the call sites this test watches.
    fn capture_this_thread() {
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| ThreadLogs)
                .with_ansi(false)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        THREAD_LOGS.with(|logs| logs.borrow_mut().clear());
    }

    fn this_thread_logs() -> String {
        THREAD_LOGS.with(|logs| String::from_utf8_lossy(&logs.borrow()).into_owned())
    }

    /// Publishing without an owner prunes nothing, and the operator is told
    /// so once, not on every publish.
    #[tokio::test]
    async fn publishing_without_an_owner_warns_once() {
        capture_this_thread();

        let server = MockServer::start().await;
        let zone_id = "dddddddddddddddddddddddddddddddd";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[]).await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true, "errors": [], "result": { "id": "n" },
            })))
            .mount(&server)
            .await;

        let unowned = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        let owned =
            CloudflarePublisher::new(config_for(&server, zone_id).with_owner("alice@example.com"))
                .unwrap();
        for publisher in [&owned, &unowned, &unowned, &owned] {
            assert!(publisher
                .publish_txt_record("alice.example.com", "v", 300)
                .await
                .unwrap());
        }
        let text = this_thread_logs();
        assert_eq!(text.matches("pruning is off").count(), 1, "{text}");
    }

    /// A GET at `base` answering with these `(id, content)` records.
    async fn mount_records(server: &MockServer, base: &str, records: &[(&str, &str)]) {
        let result: Vec<serde_json::Value> = records
            .iter()
            .map(|(id, content)| {
                json!({ "id": id, "name": "alice.example.com", "type": "TXT", "content": content })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path(base))
            .and(query_param("name", "alice.example.com"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": result,
            })))
            .mount(server)
            .await;
    }

    /// Two messages can share a mailbox slot, and a prekey pool is one name:
    /// a second value is added beside the first, never written over it.
    #[tokio::test]
    async fn publish_adds_beside_a_different_value() {
        let server = MockServer::start().await;
        let zone_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[("first-id", "first message")]).await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "second-id" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "second message", 300)
            .await
            .unwrap());
        let requests = server.received_requests().await.unwrap();
        let writes: Vec<&str> = requests
            .iter()
            .map(|r| r.method.as_str())
            .filter(|m| *m != "GET")
            .collect();
        assert_eq!(writes, ["POST"]);
        let post = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert_eq!(body["content"], "second message");
    }

    /// Publishing a value that is already there gives that record its new
    /// end instead of adding a copy.
    #[tokio::test]
    async fn publish_of_a_value_already_there_updates_it() {
        let server = MockServer::start().await;
        let zone_id = "abababababababababababababababab";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[("a", "other"), ("b", "same")]).await;
        Mock::given(method("PUT"))
            .and(path(format!("{base}/b")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "same", 300)
            .await
            .unwrap());
        let writes: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() != "GET")
            .map(|r| format!("{} {}", r.method, r.url.path()))
            .collect();
        assert_eq!(writes, [format!("PUT {base}/b")]);
    }

    /// Every record carries the time after which it is no longer wanted.
    #[tokio::test]
    async fn publish_records_when_the_value_ends() {
        let server = MockServer::start().await;
        let zone_id = "afafafafafafafafafafafafafafafaf";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[]).await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "x" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let before = unix_now();
        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        pub_.publish_txt_record("alice.example.com", "v", 3600)
            .await
            .unwrap();
        let after = unix_now();
        let requests = server.received_requests().await.unwrap();
        let post = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        let end: u64 = body["comment"]
            .as_str()
            .unwrap()
            .strip_prefix(EXPIRY_COMMENT_PREFIX)
            .unwrap()
            .parse()
            .unwrap();
        assert!(before + 3600 <= end && end <= after + 3600, "{end}");
    }

    /// Cloudflare keeps a record until it is deleted, so a publish removes
    /// this owner's records at that name whose end has passed. Without this
    /// every identity republish and prekey refresh would add a record for
    /// good. Another owner's records are never judged by our clock, and
    /// records written without an owner are left alone.
    #[tokio::test]
    async fn publish_deletes_only_its_own_ended_records() {
        let server = MockServer::start().await;
        let zone_id = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        let now = unix_now();
        let ours = owner_tag("alice@example.com");
        let theirs = owner_tag("bob@example.com");
        let record = |id: &str, comment: Option<String>| {
            json!({ "id": id, "name": "alice.example.com", "type": "TXT",
                    "content": format!("value {id}"), "comment": comment })
        };
        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [
                    record("ours-ended", Some(format!("{EXPIRY_COMMENT_PREFIX}{} owner={ours}", now - 10))),
                    record("ours-live", Some(format!("{EXPIRY_COMMENT_PREFIX}{} owner={ours}", now + 3600))),
                    record("theirs-ended", Some(format!("{EXPIRY_COMMENT_PREFIX}{} owner={theirs}", now - 10))),
                    record("nobodys-ended", Some(format!("{EXPIRY_COMMENT_PREFIX}{}", now - 10))),
                    record("old", None),
                    record("noted", Some("written by hand".to_string())),
                ],
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "new" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ =
            CloudflarePublisher::new(config_for(&server, zone_id).with_owner("alice@example.com"))
                .unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "new value", 300)
            .await
            .unwrap());
        let requests = server.received_requests().await.unwrap();
        let deleted: Vec<String> = requests
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(deleted, [format!("{base}/ours-ended")]);
        let post = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        assert!(
            body["comment"]
                .as_str()
                .unwrap()
                .ends_with(&format!(" owner={ours}")),
            "{body}"
        );
    }

    /// With no owner configured nothing is pruned, even a record whose end
    /// has passed.
    #[tokio::test]
    async fn publish_without_an_owner_prunes_nothing() {
        let server = MockServer::start().await;
        let zone_id = "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        let now = unix_now();
        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [{ "id": "e", "content": "old",
                             "comment": format!("{EXPIRY_COMMENT_PREFIX}{}", now - 10) }],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "new" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        pub_.publish_txt_record("alice.example.com", "new", 300)
            .await
            .unwrap();
        let requests = server.received_requests().await.unwrap();
        assert!(requests.iter().all(|r| r.method.as_str() != "DELETE"));
    }

    /// Cloudflare refuses a record identical to one it holds. That value is
    /// published, which is what the caller asked for.
    #[tokio::test]
    async fn publish_answered_with_identical_record_exists_is_ok() {
        let server = MockServer::start().await;
        let zone_id = "acacacacacacacacacacacacacacacac";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[]).await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "success": false,
                "errors": [{ "code": 81058, "message": "An identical record already exists." }],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "v", 300)
            .await
            .unwrap());
    }

    /// Deleting one value leaves the others at that name.
    #[tokio::test]
    async fn delete_with_a_value_removes_only_that_value() {
        let server = MockServer::start().await;
        let zone_id = "adadadadadadadadadadadadadadadad";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(
            &server,
            &base,
            &[("keep-id", "keep me"), ("drop-id", "drop me")],
        )
        .await;
        Mock::given(method("DELETE"))
            .and(path(format!("{base}/drop-id")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .delete_txt_record("alice.example.com", Some("drop me"))
            .await
            .unwrap());
        let deleted: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(deleted, [format!("{base}/drop-id")]);
    }

    /// Without a value the publisher cannot tell whose records are at the
    /// name, so it refuses and removes nothing, without asking Cloudflare.
    #[tokio::test]
    async fn delete_without_a_value_is_refused() {
        let server = MockServer::start().await;
        let zone_id = "aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        mount_records(&server, &base, &[("one", "x"), ("two", "y")]).await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(!pub_
            .delete_txt_record("alice.example.com", None)
            .await
            .unwrap());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// A value on the second page of a listing is still found.
    #[tokio::test]
    async fn delete_finds_a_value_on_a_later_page() {
        let server = MockServer::start().await;
        let zone_id = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        for (page, id) in [("1", "p1"), ("2", "p2")] {
            Mock::given(method("GET"))
                .and(path(&base))
                .and(query_param("page", page))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "success": true,
                    "errors": [],
                    "result": [{ "id": id, "content": format!("value {id}") }],
                    "result_info": { "page": page.parse::<u32>().unwrap(), "total_pages": 2 },
                })))
                .expect(1)
                .mount(&server)
                .await;
        }
        Mock::given(method("DELETE"))
            .and(path(format!("{base}/p2")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .delete_txt_record("alice.example.com", Some("value p2"))
            .await
            .unwrap());
    }

    /// A listing that never ends is an error, not a partial answer.
    #[tokio::test]
    async fn a_listing_past_the_page_bound_is_an_error() {
        let server = MockServer::start().await;
        let zone_id = "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [{ "id": "x", "content": "other" }],
                "result_info": { "total_pages": MAX_PAGES + 1 },
            })))
            .expect(u64::from(MAX_PAGES))
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        let err = pub_
            .delete_txt_record("alice.example.com", Some("v"))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("pages"), "{err}");
    }

    #[tokio::test]
    async fn delete_when_absent_is_idempotent_ok() {
        let server = MockServer::start().await;
        let zone_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        // No DELETE mock — if delete_txt_record tried to call the
        // endpoint when the record is absent, wiremock's "no match"
        // surface would surface as a 404 and the assertion below
        // would fail.

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(
            pub_.delete_txt_record("alice.example.com", Some("v=dmp1;…"))
                .await
                .unwrap(),
            "delete of absent record returns Ok(true) (idempotent)",
        );
    }

    #[tokio::test]
    async fn delete_when_present_calls_delete_endpoint() {
        let server = MockServer::start().await;
        let zone_id = "cccccccccccccccccccccccccccccccc";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        let delete_path = format!("{base}/rec-to-drop");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [{ "id": "rec-to-drop", "name": "alice.example.com", "content": "v=dmp1;…" }],
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path(delete_path))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .delete_txt_record("alice.example.com", Some("v=dmp1;…"))
            .await
            .unwrap());
    }

    #[tokio::test]
    async fn write_unsuccessful_response_surfaces_as_error() {
        let server = MockServer::start().await;
        let zone_id = "dddddddddddddddddddddddddddddddd";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": false,
                "errors": [{ "code": 1004, "message": "DNS Validation Error" }],
            })))
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        let err = pub_
            .publish_txt_record("alice.example.com", "bad", 300)
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("unsuccessful"));
    }

    #[tokio::test]
    async fn refuses_short_or_non_hex_zone_id() {
        // A zone_id that's the human-readable zone name (or any
        // non-32-hex string) must fail at construction so an operator
        // gets a clear error before the first publish 404s.
        for bad in [
            "example.com",
            "deadbeef",
            "ZID",
            "0123456789abcdef0123456789abcdez",
        ] {
            let cfg = CloudflarePublisherConfig {
                zone_id: bad.to_string(),
                api_token: Zeroizing::new("t".to_string()),
                api_base: None,
                request_timeout: Duration::from_secs(1),
                owner: None,
            };
            let err = CloudflarePublisher::new(cfg).unwrap_err();
            assert!(
                format!("{err}").contains("32 hex"),
                "expected zone_id format refusal for {bad:?}; got: {err}",
            );
        }
    }

    #[tokio::test]
    async fn refuses_non_loopback_http_api_base() {
        // Plain-http override pointing at a non-loopback host must fail
        // at construction so a copy-paste mistake can't ship the bearer
        // over cleartext. wiremock tests above use 127.0.0.1 and pass.
        let cfg = CloudflarePublisherConfig {
            zone_id: "0123456789abcdef0123456789abcdef".to_string(),
            api_token: Zeroizing::new("test-token".to_string()),
            api_base: Some("http://api.cloudflare.com".to_string()),
            request_timeout: Duration::from_secs(1),
            owner: None,
        };
        let err = CloudflarePublisher::new(cfg).unwrap_err();
        assert!(
            format!("{err}").contains("https"),
            "expected https-only refusal, got: {err}",
        );
    }

    #[test]
    fn a_quoted_value_is_the_same_value() {
        let record = |content: &str| DnsRecord {
            id: "x".into(),
            content: content.into(),
            comment: None,
        };
        assert!(record("v=1").holds("v=1"));
        assert!(record("\"v=1\"").holds("v=1"));
        assert!(!record("v=12").holds("v=1"));
        assert!(!record("\"v=1").holds("v=1"));
    }

    #[test]
    fn only_an_ended_record_of_this_owner_counts() {
        let record = |comment: Option<&str>| DnsRecord {
            id: "x".into(),
            content: "v".into(),
            comment: comment.map(str::to_string),
        };
        assert!(record(Some("dnsmesh-expires=100 owner=aa")).ended_and_owned_by("aa", 100));
        assert!(!record(Some("dnsmesh-expires=101 owner=aa")).ended_and_owned_by("aa", 100));
        assert!(!record(Some("dnsmesh-expires=100 owner=bb")).ended_and_owned_by("aa", 100));
        assert!(!record(Some("dnsmesh-expires=100 owner=xaa")).ended_and_owned_by("aa", 100));
        assert!(!record(Some("dnsmesh-expires=100")).ended_and_owned_by("aa", 100));
        assert!(!record(None).ended_and_owned_by("aa", 100));
        assert!(!record(Some("dnsmesh-expires=soon owner=aa")).ended_and_owned_by("aa", 100));
    }

    #[tokio::test]
    async fn cache_time_does_not_follow_the_message_lifetime() {
        assert_eq!(published_ttl(30).await, 60);
        assert_eq!(published_ttl(85_800).await, 60);
    }

    /// The `ttl` field Cloudflare receives when asked to publish with `asked`.
    async fn published_ttl(asked: u32) -> u64 {
        let server = MockServer::start().await;
        let zone_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [],
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": { "id": "x" },
            })))
            .expect(1)
            .mount(&server)
            .await;

        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();
        assert!(pub_
            .publish_txt_record("alice.example.com", "v", asked)
            .await
            .unwrap());
        let requests = server.received_requests().await.unwrap();
        let post = requests
            .iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&post.body).unwrap();
        body["ttl"].as_u64().unwrap()
    }
}

#[cfg(test)]
mod replace_tests {
    use super::tests::config_for;
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    // The comment carries a hash of the owner, not the owner itself, so
    // the fixture has to derive it the same way the publisher does.
    fn owned(id: &str, content: &str, owner: &str) -> serde_json::Value {
        let tag = owner_tag(owner);
        json!({
            "id": id,
            "name": "prekeys.id-abc.example.com",
            "type": "TXT",
            "content": content,
            "comment": format!("{EXPIRY_COMMENT_PREFIX}9999999999 owner={tag}"),
        })
    }

    /// A replace must take this owner's superseded values away.
    ///
    /// Before this override the writer appended, which is how a prekey
    /// stays advertised after its private half is gone and the messages
    /// sent to it can never be opened. Every record this publisher owns
    /// goes and the wanted values are written back; a record it does not
    /// own is counted and left, and means this was not a replace.
    #[tokio::test]
    async fn replace_removes_this_owners_superseded_values() {
        let server = MockServer::start().await;
        let zone_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [
                    owned("ours-wanted", "wanted", "me"),
                    owned("ours-superseded", "superseded", "me"),
                    // Another sender's record at the same name. Deleting
                    // it is the reason a blanket clear is refused here.
                    {
                        "id": "not-mine",
                        "name": "prekeys.id-abc.example.com",
                        "type": "TXT",
                        "content": "somebody-elses",
                        "comment": format!(
                            "{EXPIRY_COMMENT_PREFIX}9999999999 owner={}",
                            owner_tag("them"),
                        ),
                    },
                ],
            })))
            .mount(&server)
            .await;
        for m in ["DELETE", "POST", "PUT"] {
            Mock::given(method(m))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "success": true, "errors": [], "result": { "id": "x" },
                })))
                .mount(&server)
                .await;
        }

        let mut cfg = config_for(&server, zone_id);
        cfg.owner = Some("me".to_string());
        let pub_ = CloudflarePublisher::new(cfg).unwrap();

        // Somebody else's record is still at the name, so it does not
        // hold exactly `values` and this is not a replace.
        assert!(
            !pub_
                .replace_txt_rrset("prekeys.id-abc.example.com", &["wanted".to_string()], 300,)
                .await
                .unwrap(),
            "a leftover record it cannot remove means the replace did not happen",
        );

        let requests = server.received_requests().await.unwrap();
        let mut deleted: Vec<String> = requests
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| r.url.path().rsplit('/').next().unwrap().to_string())
            .collect();
        deleted.sort();
        assert_eq!(
            deleted,
            vec!["ours-superseded".to_string(), "ours-wanted".to_string()],
            "every record of ours goes and nobody else's does: {deleted:?}",
        );
        assert!(
            requests.iter().any(|r| {
                matches!(r.method.as_str(), "POST" | "PUT")
                    && String::from_utf8_lossy(&r.body).contains("wanted")
            }),
            "and the wanted value is written back after the clear",
        );
    }

    /// With only this owner's records at the name, the replace is real,
    /// and nothing is added until the clear has happened.
    ///
    /// The order is the point. Adding first would leave the removal loop
    /// deciding which records are the ones it just wrote, and content is
    /// the only thing it could decide that on -- see
    /// `a_value_too_long_for_one_string_is_still_matched_by_owner`.
    #[tokio::test]
    async fn replace_succeeds_when_every_record_is_ours() {
        let server = MockServer::start().await;
        let zone_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");

        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [
                    owned("ours-wanted", "wanted", "me"),
                    owned("ours-superseded", "superseded", "me"),
                ],
            })))
            .mount(&server)
            .await;
        for m in ["DELETE", "POST", "PUT"] {
            Mock::given(method(m))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "success": true, "errors": [], "result": { "id": "x" },
                })))
                .mount(&server)
                .await;
        }

        let mut cfg = config_for(&server, zone_id);
        cfg.owner = Some("me".to_string());
        let pub_ = CloudflarePublisher::new(cfg).unwrap();

        assert!(pub_
            .replace_txt_rrset("prekeys.id-abc.example.com", &["wanted".to_string()], 300)
            .await
            .unwrap());

        let requests = server.received_requests().await.unwrap();
        let last_delete = requests
            .iter()
            .rposition(|r| r.method.as_str() == "DELETE")
            .expect("the clear issues deletes");
        let first_write = requests
            .iter()
            .position(|r| matches!(r.method.as_str(), "POST" | "PUT"))
            .expect("the adds follow it");
        assert!(
            last_delete < first_write,
            "every delete precedes every add, so no add can be mistaken for an \
             old value and removed",
        );
    }

    /// A value Cloudflare returns split into several character-strings
    /// is still this owner's record, because nothing here reads content.
    ///
    /// Any TXT value over 255 bytes comes back as `"part" "part"`, which
    /// `DnsRecord::holds` does not match. A replace that added first and
    /// then removed whatever did not match the wanted values would fail
    /// to recognise the record it had just written, and delete it -- so
    /// the name ends up advertising nothing while the call reports
    /// success. Prekey wires are long enough for this to be the ordinary
    /// case, not an edge.
    ///
    /// The second listing below is what makes this test able to see it:
    /// it includes the copy the add has just created, as the real API
    /// would. Without that the destructive order looks identical.
    #[tokio::test]
    async fn a_value_too_long_for_one_string_is_still_matched_by_owner() {
        let server = MockServer::start().await;
        let zone_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let base = format!("/client/v4/zones/{zone_id}/dns_records");
        let long = "v=dmp1;".to_string() + &"a".repeat(400);

        // Exactly how the API reports it: two quoted strings, space-joined.
        let split = format!("\"{}\" \"{}\"", &long[..255], &long[255..]);
        assert!(
            !DnsRecord {
                id: "x".into(),
                content: split.clone(),
                comment: None,
            }
            .holds(&long),
            "the control for this test: a content comparison does NOT match a \
             split value, which is why the replace must not use one",
        );

        // wiremock matches in mount order, so the first listing is
        // mounted first and bounded to one answer. Every later listing
        // also carries the copy an add would have created by then, as
        // the real API would report it.
        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [owned("ours-long", &split, "me")],
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(&base))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "success": true,
                "errors": [],
                "result": [
                    owned("ours-long", &split, "me"),
                    owned("fresh-copy", &split, "me"),
                ],
            })))
            .mount(&server)
            .await;
        for m in ["DELETE", "POST", "PUT"] {
            Mock::given(method(m))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "success": true, "errors": [], "result": { "id": "x" },
                })))
                .mount(&server)
                .await;
        }

        let mut cfg = config_for(&server, zone_id);
        cfg.owner = Some("me".to_string());
        let pub_ = CloudflarePublisher::new(cfg).unwrap();

        assert!(
            pub_.replace_txt_rrset(
                "prekeys.id-abc.example.com",
                std::slice::from_ref(&long),
                300,
            )
            .await
            .unwrap(),
            "every record at the name is ours, so this is a real replace",
        );

        let requests = server.received_requests().await.unwrap();
        let deleted: Vec<String> = requests
            .iter()
            .filter(|r| r.method.as_str() == "DELETE")
            .map(|r| r.url.path().rsplit('/').next().unwrap().to_string())
            .collect();
        assert_eq!(
            deleted,
            vec!["ours-long".to_string()],
            "only what was there before the call goes. Deleting `fresh-copy` \
             would be deleting the value this very call published: {deleted:?}",
        );
        assert!(
            requests.iter().any(|r| {
                matches!(r.method.as_str(), "POST" | "PUT")
                    && String::from_utf8_lossy(&r.body).contains(&long)
            }),
            "and the long value is published whole, so the name ends up \
             advertising it rather than nothing",
        );
    }

    /// With no owner tag there is nothing to prove ownership with.
    #[tokio::test]
    async fn replace_without_an_owner_refuses_rather_than_guessing() {
        let server = MockServer::start().await;
        let zone_id = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let pub_ = CloudflarePublisher::new(config_for(&server, zone_id)).unwrap();

        assert!(
            !pub_
                .replace_txt_rrset("prekeys.id-abc.example.com", &["v".to_string()], 300)
                .await
                .unwrap(),
            "it must answer false, not delete somebody else's record",
        );
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "and it must not call the API at all",
        );
    }
}
