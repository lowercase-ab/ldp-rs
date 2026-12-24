//! Declarative namespace resource management types and minimal JSON codecs
//! (zero external JSON dependencies so `ldp-client` stays lightweight even
//! without the optional `json` feature).

use std::fmt::Write as _;
use std::time::Duration;

use crate::{Error, whole_ms, whole_secs};

/// What an idempotent `ensure_*` call did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceOutcome {
    /// The resource did not exist and was created.
    Created,
    /// The resource existed and its mutable settings were updated.
    Updated,
    /// The resource already matched the declared settings.
    Unchanged,
}

/// Storage tier for a KV store or queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Durable,
    Memory,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Tier::Durable => "durable",
            Tier::Memory => "memory",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "durable" => Some(Tier::Durable),
            "memory" => Some(Tier::Memory),
            _ => None,
        }
    }
}

/// What a KV store does when it reaches `max_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WhenFull {
    Reject,
    Evict,
}

impl WhenFull {
    pub fn as_str(self) -> &'static str {
        match self {
            WhenFull::Reject => "reject",
            WhenFull::Evict => "evict",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "reject" => Some(WhenFull::Reject),
            "evict" => Some(WhenFull::Evict),
            _ => None,
        }
    }
}

/// Optional extra async read replicas on Tier 0 nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadReplicas {
    Count(u8),
    All,
}

impl Default for ReadReplicas {
    fn default() -> Self {
        ReadReplicas::Count(0)
    }
}

impl ReadReplicas {
    pub fn label(self) -> String {
        match self {
            ReadReplicas::Count(n) => n.to_string(),
            ReadReplicas::All => "all".to_string(),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("all") {
            Some(ReadReplicas::All)
        } else {
            s.parse::<u8>().ok().map(ReadReplicas::Count)
        }
    }
}

/// Desired settings for [`crate::Client::ensure_kv_store`].
///
/// Any `None` field uses the default on creation (`durable`; replication
/// inherited from the namespace, else surviving one node failure with no
/// read replicas; no TTL/size limit, `reject`) and leaves the existing
/// setting unchanged if the KV store already exists. Replication needs no
/// setting: copies follow the eligible nodes. A `tolerance` or
/// `read_replicas` the nodes cannot hold now is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KvStoreSpec {
    pub tier: Option<Tier>,
    /// Node failures to survive (1 or 2).
    pub tolerance: Option<u8>,
    pub read_replicas: Option<ReadReplicas>,
    /// Default key TTL in whole seconds (`Some(Duration::ZERO)` disables TTL).
    pub ttl: Option<Duration>,
    /// Maximum size in bytes (`Some(0)` disables the size limit).
    pub max_bytes: Option<u64>,
    pub when_full: Option<WhenFull>,
    /// Optional subject prefix to publish mutations to (`<prefix>.put`,
    /// `<prefix>.delete`, `<prefix>.expire`, `<prefix>.evict`).
    /// `None`: leave unchanged (`None` on create); `Some(None)`: disable;
    /// `Some(Some(prefix))`: enable or update.
    pub publish_to: Option<Option<String>>,
}

impl KvStoreSpec {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn durable(mut self) -> Self {
        self.tier = Some(Tier::Durable);
        self
    }
    pub fn memory(mut self) -> Self {
        self.tier = Some(Tier::Memory);
        self
    }
    pub fn tier(mut self, tier: Tier) -> Self {
        self.tier = Some(tier);
        self
    }
    pub fn tolerance(mut self, node_failures: u8) -> Self {
        self.tolerance = Some(node_failures);
        self
    }
    pub fn read_replicas(mut self, read_replicas: ReadReplicas) -> Self {
        self.read_replicas = Some(read_replicas);
        self
    }
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }
    pub fn when_full(mut self, when_full: WhenFull) -> Self {
        self.when_full = Some(when_full);
        self
    }
    /// Publish KV mutations to `<prefix>.<op>` (`put`, `delete`, `expire`, `evict`).
    /// Passing an empty string clears `publish_to` (same as [`KvStoreSpec::no_publish`]).
    pub fn publish_to(mut self, prefix: impl Into<String>) -> Self {
        let p = prefix.into();
        self.publish_to = Some(if p.is_empty() { None } else { Some(p) });
        self
    }
    /// Stop publishing mutations from this KV.
    pub fn no_publish(mut self) -> Self {
        self.publish_to = Some(None);
        self
    }

    pub(crate) fn to_json(&self) -> Result<String, Error> {
        let mut s = String::from("{");
        let mut first = true;
        let mut comma = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };
        if let Some(t) = self.tier {
            comma(&mut s);
            let _ = write!(s, "\"tier\":\"{}\"", t.as_str());
        }
        if let Some(t) = self.tolerance {
            comma(&mut s);
            let _ = write!(s, "\"tolerance\":{t}");
        }
        if let Some(rr) = self.read_replicas {
            comma(&mut s);
            let _ = write!(s, "\"readReplicas\":\"{}\"", rr.label());
        }
        if let Some(ttl) = self.ttl {
            comma(&mut s);
            let _ = write!(s, "\"ttlSecs\":{}", whole_secs::<u64>("ttl", ttl)?);
        }
        if let Some(mb) = self.max_bytes {
            comma(&mut s);
            let _ = write!(s, "\"maxBytes\":{mb}");
        }
        if let Some(wf) = self.when_full {
            comma(&mut s);
            let _ = write!(s, "\"whenFull\":\"{}\"", wf.as_str());
        }
        if let Some(pub_to) = &self.publish_to {
            comma(&mut s);
            s.push_str("\"publishTo\":");
            match pub_to {
                Some(prefix) => push_json_str(&mut s, prefix),
                None => s.push_str("null"),
            }
        }
        s.push('}');
        Ok(s)
    }
}

/// Metadata of a KV store in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvStoreInfo {
    pub name: String,
    pub tier: Tier,
    /// Set on the KV store itself (`None`: inherited).
    pub tolerance: Option<u8>,
    /// Set on the KV store itself (`None`: inherited).
    pub read_replicas: Option<ReadReplicas>,
    pub ttl: Duration,
    pub max_bytes: u64,
    pub when_full: WhenFull,
    pub publish_to: Option<String>,
    pub created_at: crate::Timestamp,
    pub created_by: String,
}

/// Result of [`crate::Client::ensure_kv_store`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedKvStore {
    pub outcome: ResourceOutcome,
    #[deprecated(note = "use `kv_store()`")]
    pub kv: KvStoreInfo,
}

impl AppliedKvStore {
    /// The KV store as it is now.
    #[allow(deprecated)]
    pub fn kv_store(&self) -> &KvStoreInfo {
        &self.kv
    }
}

/// The older name of [`KvStoreSpec`].
#[deprecated(note = "use `KvStoreSpec`")]
pub type KvSpec = KvStoreSpec;
/// The older name of [`KvStoreInfo`].
#[deprecated(note = "use `KvStoreInfo`")]
pub type KvInfo = KvStoreInfo;
/// The older name of [`AppliedKvStore`].
#[deprecated(note = "use `AppliedKvStore`")]
pub type AppliedKv = AppliedKvStore;

/// Token-bucket delivery rate limit applied to a queue or consumer.
/// Per-interval token-bucket delivery limit (`max` messages per `per_ms` window, optional `burst`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    pub max: u32,
    pub per_ms: u32,
    pub burst: Option<u32>,
}

impl RateLimit {
    pub fn new(max: u32, per_ms: u32) -> Self {
        Self { max, per_ms, burst: None }
    }

    pub fn burst(mut self, burst: u32) -> Self {
        self.burst = Some(burst);
        self
    }

    pub(crate) fn write_json(&self, out: &mut String) {
        let _ = write!(out, "{{\"max\":{},\"perMs\":{}", self.max, self.per_ms);
        if let Some(b) = self.burst {
            let _ = write!(out, ",\"burst\":{b}");
        }
        out.push('}');
    }
}

/// Live controls update for a queue or consumer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueControls {
    pub paused: Option<bool>,
    /// `Some(None)` clears an existing limit; `None` leaves it unchanged.
    pub rate_limit: Option<Option<RateLimit>>,
    /// `Some(0)` clears an existing max-in-flight cap.
    pub max_in_flight: Option<u32>,
}

impl QueueControls {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pause() -> Self {
        Self { paused: Some(true), ..Default::default() }
    }

    pub fn resume() -> Self {
        Self { paused: Some(false), ..Default::default() }
    }

    pub fn paused(mut self, paused: bool) -> Self {
        self.paused = Some(paused);
        self
    }

    pub fn rate_limit(mut self, limit: RateLimit) -> Self {
        self.rate_limit = Some(Some(limit));
        self
    }

    pub fn clear_rate_limit(mut self) -> Self {
        self.rate_limit = Some(None);
        self
    }

    pub fn max_in_flight(mut self, max: u32) -> Self {
        self.max_in_flight = Some(max);
        self
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        if let Some(p) = self.paused {
            let _ = write!(s, "\"paused\":{p}");
            first = false;
        }
        if let Some(rl) = &self.rate_limit {
            if !first {
                s.push(',');
            }
            s.push_str("\"rateLimit\":");
            match rl {
                Some(r) => r.write_json(&mut s),
                None => s.push_str("null"),
            }
            first = false;
        }
        if let Some(mif) = self.max_in_flight {
            if !first {
                s.push(',');
            }
            let _ = write!(s, "\"maxInFlight\":{mif}");
        }
        s.push('}');
        s
    }
}

/// Parameters for a read-only queue peek.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeekOptions {
    pub after: Option<u64>,
    pub before: Option<u64>,
    pub limit: Option<u32>,
    pub subject: Option<String>,
    pub newest_first: bool,
    pub include_payload: bool,
}

impl Default for PeekOptions {
    fn default() -> Self {
        Self {
            after: None,
            before: None,
            limit: None,
            subject: None,
            newest_first: false,
            include_payload: true,
        }
    }
}

impl PeekOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn after(mut self, seq: u64) -> Self {
        self.after = Some(seq);
        self
    }
    pub fn before(mut self, seq: u64) -> Self {
        self.before = Some(seq);
        self
    }
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }
    pub fn newest_first(mut self, yes: bool) -> Self {
        self.newest_first = yes;
        self
    }
    pub fn include_payload(mut self, yes: bool) -> Self {
        self.include_payload = yes;
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeekResult {
    pub first: u64,
    pub last: u64,
    pub total: u64,
    pub bytes: u64,
    pub more: bool,
    pub messages: Vec<crate::proto::PeekedMessage>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteResult {
    pub deleted: u64,
    pub freed_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeOptions {
    pub before_seq: Option<u64>,
    pub subject: Option<String>,
    pub limit: Option<u32>,
}

impl PurgeOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn before_seq(mut self, seq: u64) -> Self {
        self.before_seq = Some(seq);
        self
    }
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PurgeResult {
    pub deleted: u64,
    pub freed_bytes: u64,
    pub more: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequeueOptions {
    pub target_queue: Option<String>,
    pub target_subject: Option<String>,
    pub keep: bool,
    pub subject: Option<String>,
    pub limit: Option<u32>,
}

impl RequeueOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn target_queue(mut self, queue: impl Into<String>) -> Self {
        self.target_queue = Some(queue.into());
        self
    }
    pub fn target_subject(mut self, subject: impl Into<String>) -> Self {
        self.target_subject = Some(subject.into());
        self
    }
    pub fn keep(mut self, keep: bool) -> Self {
        self.keep = keep;
        self
    }
    pub fn subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequeueError {
    pub seq: u64,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequeueResult {
    pub requeued: u64,
    pub deleted: u64,
    pub skipped: u64,
    pub more: bool,
    pub errors: Vec<RequeueError>,
}

/// Live state and controls of one durable consumer on a queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumerInfo {
    pub name: String,
    pub acked: u64,
    pub leased: u64,
    pub lag: u64,
    pub filter: Option<String>,
    pub oldest_leased: Option<u64>,
    pub delayed: u64,
    pub dead_lettered: u64,
    pub paused: bool,
    pub rate_limit: Option<RateLimit>,
    pub max_in_flight: u32,
    pub active_fetchers: u32,
    pub last_active_at: Option<crate::Timestamp>,
}

/// Desired settings for [`crate::Client::ensure_queue`].
///
/// `tier` and `latest_per_subject` are immutable after creation;
/// `subjects`, `tolerance`, `max_bytes`, `max_age`, `ack_wait`,
/// `max_deliveries`, `dead_letter_subject`, `paused`, `rate_limit`,
/// and `max_in_flight` can be updated live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSpec {
    pub subjects: Vec<String>,
    pub tier: Option<Tier>,
    /// Node failures to survive (1 or 2; default: the namespace's, else 1).
    pub tolerance: Option<u8>,
    pub max_bytes: Option<u64>,
    /// Maximum message age in whole seconds (`Some(Duration::ZERO)` disables the age limit).
    pub max_age: Option<Duration>,
    /// Time before an unacked message is redelivered, in whole seconds (1 s to 1 day).
    pub ack_wait: Option<Duration>,
    pub latest_per_subject: Option<bool>,
    /// Maximum deliveries per message before dead-lettering or dropping (`Some(0)` = unlimited).
    pub max_deliveries: Option<u32>,
    /// Concrete subject to publish exhausted messages to (`Some("")` clears it).
    pub dead_letter_subject: Option<String>,
    pub paused: Option<bool>,
    pub rate_limit: Option<Option<RateLimit>>,
    pub max_in_flight: Option<u32>,
}

impl QueueSpec {
    pub fn new<S: Into<String>>(subjects: impl IntoIterator<Item = S>) -> Self {
        QueueSpec {
            subjects: subjects.into_iter().map(Into::into).collect(),
            tier: None,
            tolerance: None,
            max_bytes: None,
            max_age: None,
            ack_wait: None,
            latest_per_subject: None,
            max_deliveries: None,
            dead_letter_subject: None,
            paused: None,
            rate_limit: None,
            max_in_flight: None,
        }
    }
    pub fn durable(mut self) -> Self {
        self.tier = Some(Tier::Durable);
        self
    }
    pub fn memory(mut self) -> Self {
        self.tier = Some(Tier::Memory);
        self
    }
    pub fn tier(mut self, tier: Tier) -> Self {
        self.tier = Some(tier);
        self
    }
    pub fn tolerance(mut self, node_failures: u8) -> Self {
        self.tolerance = Some(node_failures);
        self
    }
    pub fn max_bytes(mut self, bytes: u64) -> Self {
        self.max_bytes = Some(bytes);
        self
    }
    pub fn max_age(mut self, max_age: Duration) -> Self {
        self.max_age = Some(max_age);
        self
    }
    pub fn ack_wait(mut self, ack_wait: Duration) -> Self {
        self.ack_wait = Some(ack_wait);
        self
    }
    pub fn latest_per_subject(mut self, yes: bool) -> Self {
        self.latest_per_subject = Some(yes);
        self
    }
    /// Cap deliveries per message per consumer before dead-lettering (or dropping if no
    /// [`QueueSpec::dead_letter_subject`] is set). `0` removes the cap.
    pub fn max_deliveries(mut self, max: u32) -> Self {
        self.max_deliveries = Some(max);
        self
    }
    /// Publish messages that exceed `max_deliveries` to this concrete subject.
    /// Passing an empty string clears the dead-letter subject.
    pub fn dead_letter_subject(mut self, subject: impl Into<String>) -> Self {
        self.dead_letter_subject = Some(subject.into());
        self
    }
    pub fn paused(mut self, paused: bool) -> Self {
        self.paused = Some(paused);
        self
    }
    pub fn rate_limit(mut self, limit: RateLimit) -> Self {
        self.rate_limit = Some(Some(limit));
        self
    }
    pub fn clear_rate_limit(mut self) -> Self {
        self.rate_limit = Some(None);
        self
    }
    pub fn max_in_flight(mut self, max: u32) -> Self {
        self.max_in_flight = Some(max);
        self
    }

    pub(crate) fn to_json(&self) -> Result<String, Error> {
        let mut s = String::from("{\"subjects\":[");
        for (i, subj) in self.subjects.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            push_json_str(&mut s, subj);
        }
        s.push(']');
        if let Some(t) = self.tier {
            let _ = write!(s, ",\"tier\":\"{}\"", t.as_str());
        }
        if let Some(t) = self.tolerance {
            let _ = write!(s, ",\"tolerance\":{t}");
        }
        if let Some(mb) = self.max_bytes {
            let _ = write!(s, ",\"maxBytes\":{mb}");
        }
        if let Some(ma) = self.max_age {
            let _ = write!(s, ",\"maxAgeSecs\":{}", whole_secs::<u64>("max_age", ma)?);
        }
        if let Some(aw) = self.ack_wait {
            let _ = write!(s, ",\"ackWaitSecs\":{}", whole_secs::<u64>("ack_wait", aw)?);
        }
        if let Some(lps) = self.latest_per_subject {
            let _ = write!(s, ",\"latestPerSubject\":{lps}");
        }
        if let Some(md) = self.max_deliveries {
            let _ = write!(s, ",\"maxDeliveries\":{md}");
        }
        if let Some(dl) = &self.dead_letter_subject {
            s.push_str(",\"deadLetterSubject\":");
            push_json_str(&mut s, dl);
        }
        if let Some(p) = self.paused {
            let _ = write!(s, ",\"paused\":{p}");
        }
        if let Some(rl) = &self.rate_limit {
            s.push_str(",\"rateLimit\":");
            match rl {
                Some(r) => r.write_json(&mut s),
                None => s.push_str("null"),
            }
        }
        if let Some(mif) = self.max_in_flight {
            let _ = write!(s, ",\"maxInFlight\":{mif}");
        }
        s.push('}');
        Ok(s)
    }
}

/// Metadata and live metrics of a queue in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueInfo {
    pub name: String,
    pub subjects: Vec<String>,
    pub tier: Tier,
    /// Set on the queue itself (`None`: inherited).
    pub tolerance: Option<u8>,
    pub max_bytes: u64,
    pub max_age: Duration,
    pub ack_wait: Duration,
    pub latest_per_subject: bool,
    /// Maximum deliveries per message per consumer (`0` = unlimited).
    pub max_deliveries: u32,
    /// Concrete subject for exhausted messages (empty = drop on exhaustion).
    pub dead_letter_subject: String,
    pub paused: bool,
    pub rate_limit: Option<RateLimit>,
    pub max_in_flight: u32,
    pub health: String,
    pub stats_available: bool,
    pub messages: u64,
    pub bytes: u64,
    pub first: u64,
    pub last: u64,
    pub consumers: Vec<ConsumerInfo>,
    pub created_at: crate::Timestamp,
    pub created_by: String,
}

/// Result of [`crate::Client::ensure_queue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedQueue {
    pub outcome: ResourceOutcome,
    pub queue: QueueInfo,
}

/// What a schedule does with ticks it could not fire on time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Missed {
    /// Fire a late tick only within its grace (a tenth of the interval, at most 30 s).
    #[default]
    Skip,
    /// Fire once, for the latest tick due.
    Latest,
    /// Fire every tick due, oldest first (at most 100).
    All,
}

impl Missed {
    pub fn as_str(self) -> &'static str {
        match self {
            Missed::Skip => "skip",
            Missed::Latest => "latest",
            Missed::All => "all",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "skip" => Some(Missed::Skip),
            "latest" => Some(Missed::Latest),
            "all" => Some(Missed::All),
            _ => None,
        }
    }
}

/// Desired settings for [`crate::ScheduleHandle::ensure`]: publish to
/// `subject` every interval (at multiples of it since the Unix epoch) or by
/// a cron expression, once per tick across the cluster.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScheduleSpec {
    pub subject: String,
    /// Fire at this interval (whole milliseconds, at least 1 s).
    pub every: Option<Duration>,
    /// A cron expression (5 fields, or 6 with seconds first; `@daily`, …).
    pub cron: Option<String>,
    /// IANA time zone for `cron` (default UTC).
    pub timezone: Option<String>,
    pub missed: Option<Missed>,
    pub headers: Vec<(String, String)>,
    pub payload: Vec<u8>,
    /// `None` keeps what it was (a new schedule runs).
    pub paused: Option<bool>,
}

impl ScheduleSpec {
    /// Publish to `subject` every `interval`.
    pub fn every(subject: impl Into<String>, interval: std::time::Duration) -> Self {
        ScheduleSpec { subject: subject.into(), every: Some(interval), ..Default::default() }
    }
    /// Publish to `subject` by a cron expression (UTC unless [`ScheduleSpec::timezone`]).
    pub fn cron(subject: impl Into<String>, expr: impl Into<String>) -> Self {
        ScheduleSpec { subject: subject.into(), cron: Some(expr.into()), ..Default::default() }
    }
    pub fn timezone(mut self, tz: impl Into<String>) -> Self {
        self.timezone = Some(tz.into());
        self
    }
    pub fn missed(mut self, missed: Missed) -> Self {
        self.missed = Some(missed);
        self
    }
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
    pub fn payload(mut self, payload: impl Into<Vec<u8>>) -> Self {
        self.payload = payload.into();
        self
    }
    pub fn paused(mut self, paused: bool) -> Self {
        self.paused = Some(paused);
        self
    }

    pub(crate) fn to_json(&self) -> Result<String, Error> {
        let mut s = String::from("{\"subject\":");
        push_json_str(&mut s, &self.subject);
        if let Some(every) = self.every {
            let _ = write!(s, ",\"everyMs\":{}", whole_ms::<u64>("every", every)?);
        }
        if let Some(c) = &self.cron {
            s.push_str(",\"cron\":");
            push_json_str(&mut s, c);
        }
        if let Some(tz) = &self.timezone {
            s.push_str(",\"timezone\":");
            push_json_str(&mut s, tz);
        }
        if let Some(m) = self.missed {
            let _ = write!(s, ",\"missed\":\"{}\"", m.as_str());
        }
        if !self.headers.is_empty() {
            s.push_str(",\"headers\":[");
            for (i, (n, v)) in self.headers.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push('[');
                push_json_str(&mut s, n);
                s.push(',');
                push_json_str(&mut s, v);
                s.push(']');
            }
            s.push(']');
        }
        if !self.payload.is_empty() {
            s.push_str(",\"payloadBase64\":\"");
            s.push_str(&base64(&self.payload));
            s.push('"');
        }
        if let Some(p) = self.paused {
            let _ = write!(s, ",\"paused\":{p}");
        }
        s.push('}');
        Ok(s)
    }
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// A schedule as the server reports it, with its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleInfo {
    pub name: String,
    pub subject: String,
    /// Zero for a cron schedule.
    pub every: Duration,
    pub cron: String,
    pub timezone: String,
    pub missed: Missed,
    pub paused: bool,
    /// When it fires next, if it will.
    pub next_at: Option<crate::Timestamp>,
    /// Ticks fired, and ticks passed over by its missed-tick setting.
    pub fired: u64,
    pub missed_ticks: u64,
    pub last_fired_at: Option<crate::Timestamp>,
    pub last_error: Option<String>,
    pub created_at: crate::Timestamp,
    pub created_by: String,
}

/// Result of [`crate::ScheduleHandle::ensure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedSchedule {
    pub outcome: ResourceOutcome,
    pub schedule: ScheduleInfo,
}

/// Desired settings for [`crate::Client::ensure_database`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DatabaseSpec {
    /// Node failures to survive (1 or 2; default: the namespace's, else 1).
    pub tolerance: Option<u8>,
    pub read_replicas: Option<ReadReplicas>,
    /// Whether this database participates in cluster-wide continuous backups (`None`: keep/default enabled).
    pub backup: Option<bool>,
}

impl DatabaseSpec {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn tolerance(mut self, node_failures: u8) -> Self {
        self.tolerance = Some(node_failures);
        self
    }
    pub fn read_replicas(mut self, read_replicas: ReadReplicas) -> Self {
        self.read_replicas = Some(read_replicas);
        self
    }
    /// Set whether this database participates in cluster-wide continuous backups.
    pub fn backup(mut self, enabled: bool) -> Self {
        self.backup = Some(enabled);
        self
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        let mut comma = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };
        if let Some(t) = self.tolerance {
            comma(&mut s);
            let _ = write!(s, "\"tolerance\":{t}");
        }
        if let Some(rr) = self.read_replicas {
            comma(&mut s);
            let _ = write!(s, "\"readReplicas\":\"{}\"", rr.label());
        }
        if let Some(b) = self.backup {
            comma(&mut s);
            let _ = write!(s, "\"backup\":{b}");
        }
        s.push('}');
        s
    }
}

/// Metadata of a SQL database in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseInfo {
    pub name: String,
    /// Set on the database itself (`None`: inherited).
    pub tolerance: Option<u8>,
    /// Set on the database itself (`None`: inherited).
    pub read_replicas: Option<ReadReplicas>,
    /// Whether continuous backups are enabled for this database.
    pub backup: bool,
    pub views: bool,
    pub created_at: crate::Timestamp,
    pub created_by: String,
}

/// Result of [`crate::Client::ensure_database`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedDatabase {
    pub outcome: ResourceOutcome,
    pub database: DatabaseInfo,
}

/// Desired settings for [`crate::Client::ensure_catalog`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogSpec {
    /// Node failures to survive (1 or 2; default: the namespace's Search default, else 1).
    pub tolerance: Option<u8>,
    pub read_replicas: Option<ReadReplicas>,
}

impl CatalogSpec {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn tolerance(mut self, node_failures: u8) -> Self {
        self.tolerance = Some(node_failures);
        self
    }
    pub fn read_replicas(mut self, read_replicas: ReadReplicas) -> Self {
        self.read_replicas = Some(read_replicas);
        self
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        let mut comma = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };
        if let Some(t) = self.tolerance {
            comma(&mut s);
            let _ = write!(s, "\"tolerance\":{t}");
        }
        if let Some(rr) = self.read_replicas {
            comma(&mut s);
            let _ = write!(s, "\"readReplicas\":\"{}\"", rr.label());
        }
        s.push('}');
        s
    }
}

/// Metadata of a search catalog in a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogInfo {
    pub name: String,
    /// Set on the catalog itself (`None`: inherited).
    pub tolerance: Option<u8>,
    /// Set on the catalog itself (`None`: inherited).
    pub read_replicas: Option<ReadReplicas>,
    pub created_at: crate::Timestamp,
    pub created_by: String,
}

/// Result of [`crate::Client::ensure_catalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedCatalog {
    pub outcome: ResourceOutcome,
    pub catalog: CatalogInfo,
}

/// Live per-lane outbox state for one SQL database.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxLaneStatus {
    pub kind: String,
    pub target: String,
    pub target_db: Option<String>,
    pub target_sync: Option<String>,
    pub in_flight: u64,
    pub retrying: u64,
    pub pending: bool,
    pub waiting_s: f64,
    pub delivered: u64,
    pub dropped: u64,
    pub last_lsn: u64,
    pub last_remote_lsn: Option<u64>,
    pub last_error: String,
    pub last_drop_error: String,
}

/// One bounded recent outbox drop entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxDrop {
    pub lsn: u64,
    pub lane: String,
    pub doc_id: Option<String>,
    pub error: String,
    pub at: crate::Timestamp,
}

/// Live outbox backlog, lane status, and recent drops of a SQL database.
#[derive(Debug, Clone, PartialEq)]
pub struct OutboxStatus {
    pub database: String,
    pub lsn: u64,
    pub pending: u64,
    pub waiting: u64,
    pub waiting_s: f64,
    pub oldest_pending_lsn: Option<u64>,
    pub scanned_lsn: u64,
    pub drained_lsn: u64,
    pub dropped: u64,
    pub error: Option<String>,
    pub drop_error: Option<String>,
    pub lanes: Vec<OutboxLaneStatus>,
    pub recent_drops: Vec<OutboxDrop>,
}

/// Options for waiting on a SQL database's outbox (`wait_outbox`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitOutboxOptions {
    pub lsn: Option<u64>,
    pub target: Option<String>,
    pub follow: bool,
    pub timeout_ms: Option<u64>,
}

impl WaitOutboxOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn lsn(mut self, lsn: u64) -> Self {
        self.lsn = Some(lsn);
        self
    }
    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }
    pub fn follow(mut self, follow: bool) -> Self {
        self.follow = follow;
        self
    }
    pub fn timeout(mut self, d: std::time::Duration) -> Self {
        self.timeout_ms = Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }
    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        let mut comma = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };
        if let Some(lsn) = self.lsn {
            comma(&mut s);
            let _ = write!(s, "\"lsn\":{lsn}");
        }
        if let Some(ref target) = self.target {
            comma(&mut s);
            s.push_str("\"target\":");
            push_json_str(&mut s, target);
        }
        if self.follow {
            comma(&mut s);
            s.push_str("\"follow\":true");
        }
        if let Some(ms) = self.timeout_ms {
            comma(&mut s);
            let _ = write!(s, "\"timeoutMs\":{ms}");
        }
        s.push('}');
        s
    }
}

/// Downstream cross-database wait status returned when `follow = true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowedOutboxResult {
    pub database: String,
    pub reached: bool,
    pub timed_out: bool,
    pub lsn: u64,
    pub target_lsn: u64,
    pub drained_lsn: u64,
    pub pending: u64,
    pub dropped: u64,
    pub error: Option<String>,
}

/// Result of waiting for outbox / sync delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitOutboxResult {
    pub reached: bool,
    pub timed_out: bool,
    pub lsn: u64,
    pub target_lsn: u64,
    pub drained_lsn: u64,
    pub pending: u64,
    pub dropped: u64,
    pub error: Option<String>,
    pub followed: Vec<FollowedOutboxResult>,
}

/// Options for waiting on a named `CREATE SYNC` (`wait_sync`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitSyncOptions {
    pub lsn: Option<u64>,
    pub follow: bool,
    pub timeout_ms: Option<u64>,
}

impl WaitSyncOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn lsn(mut self, lsn: u64) -> Self {
        self.lsn = Some(lsn);
        self
    }
    pub fn follow(mut self, follow: bool) -> Self {
        self.follow = follow;
        self
    }
    pub fn timeout(mut self, d: std::time::Duration) -> Self {
        self.timeout_ms = Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }
    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub(crate) fn to_json(&self) -> String {
        let mut s = String::from("{");
        let mut first = true;
        let mut comma = |buf: &mut String| {
            if !first {
                buf.push(',');
            }
            first = false;
        };
        if let Some(lsn) = self.lsn {
            comma(&mut s);
            let _ = write!(s, "\"lsn\":{lsn}");
        }
        if self.follow {
            comma(&mut s);
            s.push_str("\"follow\":true");
        }
        if let Some(ms) = self.timeout_ms {
            comma(&mut s);
            let _ = write!(s, "\"timeoutMs\":{ms}");
        }
        s.push('}');
        s
    }
}

/// Dependency table of a `CREATE SYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDep {
    pub table: String,
    pub via: String,
}

/// Projected output column of a `CREATE SYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncColumn {
    pub name: String,
    pub ty: String,
    pub nullable: bool,
    pub type_override: Option<String>,
}

/// Target search collection health reported alongside a `CREATE SYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncTargetStatus {
    pub exists: bool,
    pub health: String,
    pub documents: u64,
    pub schema_version: u32,
    pub reindexing: bool,
    pub unfit_documents: u64,
}

/// Schema or target compatibility diagnostic for a `CREATE SYNC`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncDiagnostic {
    pub level: String,
    pub code: String,
    pub field: Option<String>,
    pub message: String,
}

/// Introspection report of one `CREATE SYNC`.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncStatus {
    pub name: String,
    pub target_kind: String,
    pub target: String,
    pub catalog: Option<String>,
    pub collection: Option<String>,
    pub root_table: String,
    pub alias: String,
    pub filter: Option<String>,
    pub deps: Vec<SyncDep>,
    pub columns: Vec<SyncColumn>,
    pub tracked_roots: u64,
    pub tracked_documents: u64,
    pub lane: Option<OutboxLaneStatus>,
    pub target_status: Option<SyncTargetStatus>,
    pub diagnostics: Vec<SyncDiagnostic>,
    pub ok: bool,
}

/// All `CREATE SYNC` statuses for a SQL database.
#[derive(Debug, Clone, PartialEq)]
pub struct SyncsStatus {
    pub database: String,
    pub lsn: u64,
    pub syncs: Vec<SyncStatus>,
}

/// Options for [`crate::Collection::wait_ready`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitReadyOptions {
    pub timeout_ms: Option<u64>,
    pub poll_interval_ms: Option<u64>,
}

impl WaitReadyOptions {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn timeout(mut self, d: std::time::Duration) -> Self {
        self.timeout_ms = Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }
    pub fn poll_interval(mut self, d: std::time::Duration) -> Self {
        self.poll_interval_ms = Some(u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// --- Minimal zero-dependency JSON parser for resource responses --------------

#[derive(Debug, Clone, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(u64),
    Float(f64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            JVal::Num(n) => Some(*n),
            JVal::Float(f) if *f >= 0.0 && f.fract() == 0.0 => Some(*f as u64),
            _ => None,
        }
    }
    fn as_f64(&self) -> Option<f64> {
        match self {
            JVal::Num(n) => Some(*n as f64),
            JVal::Float(f) => Some(*f),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { bytes: input, pos: 0 }
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("expected '{}' at byte {}", b as char, self.pos))
        }
    }
    fn parse_val(&mut self) -> Result<JVal, String> {
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JVal::Str),
            Some(b't') => self.parse_lit(b"true", JVal::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", JVal::Bool(false)),
            Some(b'n') => self.parse_lit(b"null", JVal::Null),
            Some(b'0'..=b'9') | Some(b'-') => self.parse_num(),
            other => Err(format!("unexpected JSON token {other:?} at byte {}", self.pos)),
        }
    }
    fn parse_lit(&mut self, lit: &[u8], val: JVal) -> Result<JVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }
    fn parse_num(&mut self) -> Result<JVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let mut is_float = false;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-')
        {
            if matches!(self.bytes[self.pos], b'.' | b'e' | b'E') {
                is_float = true;
            }
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
        if is_float || s.starts_with('-') {
            Ok(JVal::Float(s.parse::<f64>().unwrap_or(0.0)))
        } else {
            Ok(JVal::Num(s.parse::<u64>().unwrap_or(0)))
        }
    }
    fn parse_str(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape".into());
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err("short \\u escape".into());
                        }
                        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).map_err(|e| e.to_string())?;
                        let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                        self.pos += 4;
                        if let Some(ch) = char::from_u32(code) {
                            out.push(ch);
                        }
                    }
                    other => return Err(format!("unknown escape \\{}", other as char)),
                }
            } else {
                let start = self.pos - 1;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'"' && self.bytes[self.pos] != b'\\' {
                    self.pos += 1;
                }
                let chunk = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|e| e.to_string())?;
                out.push_str(chunk);
            }
        }
        Err("unterminated string".into())
    }
    fn parse_arr(&mut self) -> Result<JVal, String> {
        self.expect(b'[')?;
        let mut out = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Arr(out));
        }
        loop {
            out.push(self.parse_val()?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JVal::Arr(out));
                }
                _ => return Err(format!("expected ',' or ']' at byte {}", self.pos)),
            }
        }
    }
    fn parse_obj(&mut self) -> Result<JVal, String> {
        self.expect(b'{')?;
        let mut out = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Obj(out));
        }
        loop {
            let key = self.parse_str()?;
            self.expect(b':')?;
            let val = self.parse_val()?;
            out.push((key, val));
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JVal::Obj(out));
                }
                _ => return Err(format!("expected ',' or '}}' at byte {}", self.pos)),
            }
        }
    }
}

fn parse_outcome(v: &JVal) -> ResourceOutcome {
    match v.get("applied").and_then(JVal::as_str) {
        Some("created") => ResourceOutcome::Created,
        Some("updated") => ResourceOutcome::Updated,
        _ => ResourceOutcome::Unchanged,
    }
}

fn parse_opt_ts(v: &JVal, at_key: &str) -> Option<crate::Timestamp> {
    v.get(at_key).and_then(JVal::as_str)?.parse::<crate::Timestamp>().ok()
}

fn parse_ts_default(v: &JVal, at_key: &str) -> crate::Timestamp {
    parse_opt_ts(v, at_key).unwrap_or(crate::Timestamp::UNIX_EPOCH)
}

fn parse_kv_val(v: &JVal) -> Result<KvStoreInfo, String> {
    let name = v.get("name").and_then(JVal::as_str).ok_or("missing kv name")?.to_string();
    let tier = v.get("tier").and_then(JVal::as_str).and_then(Tier::parse).unwrap_or(Tier::Durable);
    let tolerance = v.get("tolerance").and_then(JVal::as_u64).map(|t| t as u8);
    let read_replicas = parse_read_replicas(v);
    let ttl = Duration::from_secs(v.get("ttlSecs").and_then(JVal::as_u64).unwrap_or(0));
    let max_bytes = v.get("maxBytes").and_then(JVal::as_u64).unwrap_or(0);
    let when_full = v.get("whenFull").and_then(JVal::as_str).and_then(WhenFull::parse).unwrap_or(WhenFull::Reject);
    let publish_to = v.get("publishTo").and_then(JVal::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    let created_at = parse_ts_default(v, "createdAt");
    let created_by = v.get("createdBy").and_then(JVal::as_str).unwrap_or("").to_string();
    Ok(KvStoreInfo { name, tier, tolerance, read_replicas, ttl, max_bytes, when_full, publish_to, created_at, created_by })
}

fn parse_rate_limit_val(v: &JVal) -> Option<RateLimit> {
    let max = v.get("max").and_then(JVal::as_u64)? as u32;
    let per_ms = v.get("perMs").and_then(JVal::as_u64)? as u32;
    let burst = v.get("burst").and_then(JVal::as_u64).filter(|&b| b > 0).map(|b| b as u32);
    Some(RateLimit { max, per_ms, burst })
}

fn parse_consumer_val(v: &JVal) -> Result<ConsumerInfo, String> {
    let name = v.get("name").and_then(JVal::as_str).ok_or("missing consumer name")?.to_string();
    Ok(ConsumerInfo {
        name,
        acked: v.get("acked").and_then(JVal::as_u64).unwrap_or(0),
        leased: v.get("leased").and_then(JVal::as_u64).unwrap_or(0),
        lag: v.get("lag").and_then(JVal::as_u64).unwrap_or(0),
        filter: v.get("filter").and_then(JVal::as_str).filter(|s| !s.is_empty()).map(str::to_string),
        oldest_leased: v.get("oldestLeased").and_then(JVal::as_u64),
        delayed: v.get("delayed").and_then(JVal::as_u64).unwrap_or(0),
        dead_lettered: v.get("deadLettered").and_then(JVal::as_u64).unwrap_or(0),
        paused: v.get("paused").and_then(JVal::as_bool).unwrap_or(false),
        rate_limit: v.get("rateLimit").and_then(parse_rate_limit_val),
        max_in_flight: v.get("maxInFlight").and_then(JVal::as_u64).unwrap_or(0) as u32,
        active_fetchers: v.get("activeFetchers").and_then(JVal::as_u64).unwrap_or(0) as u32,
        last_active_at: parse_opt_ts(v, "lastActiveAt"),
    })
}

pub(crate) fn parse_consumer_controls_reply(body: &[u8]) -> Result<Option<ConsumerInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    match root.get("consumer") {
        Some(c) if matches!(c, JVal::Obj(_)) => parse_consumer_val(c).map(Some),
        _ => Ok(None),
    }
}

fn parse_queue_val(v: &JVal) -> Result<QueueInfo, String> {
    let name = v.get("name").and_then(JVal::as_str).ok_or("missing queue name")?.to_string();
    let subjects = v
        .get("subjects")
        .and_then(JVal::as_arr)
        .map(|arr| arr.iter().filter_map(JVal::as_str).map(str::to_string).collect())
        .unwrap_or_default();
    let tier = v.get("tier").and_then(JVal::as_str).and_then(Tier::parse).unwrap_or(Tier::Durable);
    let tolerance = v.get("tolerance").and_then(JVal::as_u64).map(|t| t as u8);
    let max_bytes = v.get("maxBytes").and_then(JVal::as_u64).unwrap_or(0);
    let max_age = Duration::from_secs(v.get("maxAgeSecs").and_then(JVal::as_u64).unwrap_or(0));
    let ack_wait = Duration::from_secs(v.get("ackWaitSecs").and_then(JVal::as_u64).unwrap_or(30));
    let latest_per_subject = v.get("latestPerSubject").and_then(JVal::as_bool).unwrap_or(false);
    let max_deliveries = v.get("maxDeliveries").and_then(JVal::as_u64).unwrap_or(0) as u32;
    let dead_letter_subject = v.get("deadLetterSubject").and_then(JVal::as_str).unwrap_or("").to_string();
    let paused = v.get("paused").and_then(JVal::as_bool).unwrap_or(false);
    let rate_limit = v.get("rateLimit").and_then(parse_rate_limit_val);
    let max_in_flight = v.get("maxInFlight").and_then(JVal::as_u64).unwrap_or(0) as u32;
    let health = v.get("health").and_then(JVal::as_str).unwrap_or("in_sync").to_string();
    let stats_available = v.get("statsAvailable").and_then(JVal::as_bool).unwrap_or(false);
    let messages = v.get("messages").and_then(JVal::as_u64).unwrap_or(0);
    let bytes = v.get("bytes").and_then(JVal::as_u64).unwrap_or(0);
    let first = v.get("first").and_then(JVal::as_u64).unwrap_or(0);
    let last = v.get("last").and_then(JVal::as_u64).unwrap_or(0);
    let consumers = v
        .get("consumers")
        .and_then(JVal::as_arr)
        .map(|arr| arr.iter().map(parse_consumer_val).collect::<Result<Vec<_>, _>>())
        .transpose()?
        .unwrap_or_default();
    let created_at = parse_ts_default(v, "createdAt");
    let created_by = v.get("createdBy").and_then(JVal::as_str).unwrap_or("").to_string();
    Ok(QueueInfo {
        name,
        subjects,
        tier,
        tolerance,
        max_bytes,
        max_age,
        ack_wait,
        latest_per_subject,
        max_deliveries,
        dead_letter_subject,
        paused,
        rate_limit,
        max_in_flight,
        health,
        stats_available,
        messages,
        bytes,
        first,
        last,
        consumers,
        created_at,
        created_by,
    })
}

fn parse_database_val(v: &JVal) -> Result<DatabaseInfo, String> {
    let name = v.get("name").and_then(JVal::as_str).ok_or("missing database name")?.to_string();
    let tolerance = v.get("tolerance").and_then(JVal::as_u64).map(|t| t as u8);
    let read_replicas = parse_read_replicas(v);
    let backup = v.get("backup").and_then(JVal::as_bool).unwrap_or(true);
    let views = v.get("views").and_then(JVal::as_bool).unwrap_or(false);
    let created_at = parse_ts_default(v, "createdAt");
    let created_by = v.get("createdBy").and_then(JVal::as_str).unwrap_or("").to_string();
    Ok(DatabaseInfo { name, tolerance, read_replicas, backup, views, created_at, created_by })
}

fn parse_catalog_val(v: &JVal) -> Result<CatalogInfo, String> {
    let name = v.get("name").and_then(JVal::as_str).ok_or("missing catalog name")?.to_string();
    let tolerance = v.get("tolerance").and_then(JVal::as_u64).map(|t| t as u8);
    let read_replicas = parse_read_replicas(v);
    let created_at = parse_ts_default(v, "createdAt");
    let created_by = v.get("createdBy").and_then(JVal::as_str).unwrap_or("").to_string();
    Ok(CatalogInfo { name, tolerance, read_replicas, created_at, created_by })
}

/// `read_replicas` as set on the entity (`null` or absent: inherited).
fn parse_read_replicas(v: &JVal) -> Option<ReadReplicas> {
    match v.get("readReplicas") {
        Some(JVal::Str(s)) => ReadReplicas::parse(s),
        Some(JVal::Num(n)) => Some(ReadReplicas::Count(*n as u8)),
        _ => None,
    }
}

#[allow(deprecated)]
pub(crate) fn parse_applied_kv(body: &[u8]) -> Result<AppliedKvStore, String> {
    let root = Parser::new(body).parse_val()?;
    let outcome = parse_outcome(&root);
    let kv = parse_kv_val(root.get("kvStore").ok_or("missing kvStore field")?)?;
    Ok(AppliedKvStore { outcome, kv })
}

pub(crate) fn parse_kv(body: &[u8]) -> Result<KvStoreInfo, String> {
    parse_kv_val(&Parser::new(body).parse_val()?)
}

pub(crate) fn parse_kv_list(body: &[u8]) -> Result<Vec<KvStoreInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    let arr = root.get("kvStores").and_then(JVal::as_arr).ok_or("missing kvStores array")?;
    arr.iter().map(parse_kv_val).collect()
}

pub(crate) fn parse_applied_queue(body: &[u8]) -> Result<AppliedQueue, String> {
    let root = Parser::new(body).parse_val()?;
    let outcome = parse_outcome(&root);
    let queue = parse_queue_val(root.get("queue").ok_or("missing queue field")?)?;
    Ok(AppliedQueue { outcome, queue })
}

pub(crate) fn parse_queue(body: &[u8]) -> Result<QueueInfo, String> {
    parse_queue_val(&Parser::new(body).parse_val()?)
}

pub(crate) fn parse_queue_list(body: &[u8]) -> Result<Vec<QueueInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    let arr = root.get("queues").and_then(JVal::as_arr).ok_or("missing queues array")?;
    arr.iter().map(parse_queue_val).collect()
}

pub(crate) fn parse_applied_database(body: &[u8]) -> Result<AppliedDatabase, String> {
    let root = Parser::new(body).parse_val()?;
    let outcome = parse_outcome(&root);
    let database = parse_database_val(root.get("database").ok_or("missing database field")?)?;
    Ok(AppliedDatabase { outcome, database })
}

pub(crate) fn parse_database(body: &[u8]) -> Result<DatabaseInfo, String> {
    parse_database_val(&Parser::new(body).parse_val()?)
}

pub(crate) fn parse_database_list(body: &[u8]) -> Result<Vec<DatabaseInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    let arr = root.get("databases").and_then(JVal::as_arr).ok_or("missing databases array")?;
    arr.iter().map(parse_database_val).collect()
}

pub(crate) fn parse_applied_catalog(body: &[u8]) -> Result<AppliedCatalog, String> {
    let root = Parser::new(body).parse_val()?;
    let outcome = parse_outcome(&root);
    let catalog = parse_catalog_val(root.get("catalog").ok_or("missing catalog field")?)?;
    Ok(AppliedCatalog { outcome, catalog })
}

pub(crate) fn parse_catalog(body: &[u8]) -> Result<CatalogInfo, String> {
    parse_catalog_val(&Parser::new(body).parse_val()?)
}

pub(crate) fn parse_catalog_list(body: &[u8]) -> Result<Vec<CatalogInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    let arr = root.get("catalogs").and_then(JVal::as_arr).ok_or("missing catalogs array")?;
    arr.iter().map(parse_catalog_val).collect()
}

fn parse_schedule_val(v: &JVal) -> Result<ScheduleInfo, String> {
    let text = |k: &str| v.get(k).and_then(JVal::as_str).unwrap_or("").to_string();
    let num = |k: &str| v.get(k).and_then(JVal::as_u64);
    Ok(ScheduleInfo {
        name: v.get("name").and_then(JVal::as_str).ok_or("missing schedule name")?.to_string(),
        subject: text("subject"),
        every: Duration::from_millis(num("everyMs").unwrap_or(0)),
        cron: text("cron"),
        timezone: text("timezone"),
        missed: v.get("missed").and_then(JVal::as_str).and_then(Missed::parse).unwrap_or_default(),
        paused: v.get("paused").and_then(JVal::as_bool).unwrap_or(false),
        next_at: parse_opt_ts(v, "nextAt"),
        fired: num("fired").unwrap_or(0),
        missed_ticks: num("missedTicks").unwrap_or(0),
        last_fired_at: parse_opt_ts(v, "lastFiredAt"),
        last_error: v.get("lastError").and_then(JVal::as_str).map(str::to_string),
        created_at: parse_ts_default(v, "createdAt"),
        created_by: text("createdBy"),
    })
}

pub(crate) fn parse_applied_schedule(body: &[u8]) -> Result<AppliedSchedule, String> {
    let root = Parser::new(body).parse_val()?;
    let outcome = parse_outcome(&root);
    let schedule = parse_schedule_val(root.get("schedule").ok_or("missing schedule field")?)?;
    Ok(AppliedSchedule { outcome, schedule })
}

pub(crate) fn parse_schedule(body: &[u8]) -> Result<ScheduleInfo, String> {
    parse_schedule_val(&Parser::new(body).parse_val()?)
}

pub(crate) fn parse_schedule_list(body: &[u8]) -> Result<Vec<ScheduleInfo>, String> {
    let root = Parser::new(body).parse_val()?;
    let arr = root.get("schedules").and_then(JVal::as_arr).ok_or("missing schedules array")?;
    arr.iter().map(parse_schedule_val).collect()
}

fn parse_outbox_lane(v: &JVal) -> Result<OutboxLaneStatus, String> {
    Ok(OutboxLaneStatus {
        kind: v.get("kind").and_then(JVal::as_str).unwrap_or("").to_string(),
        target: v.get("target").and_then(JVal::as_str).unwrap_or("").to_string(),
        target_db: v.get("targetDb").and_then(JVal::as_str).map(str::to_string),
        target_sync: v.get("targetSync").and_then(JVal::as_str).map(str::to_string),
        in_flight: v.get("inFlight").and_then(JVal::as_u64).unwrap_or(0),
        retrying: v.get("retrying").and_then(JVal::as_u64).unwrap_or(0),
        pending: v.get("pending").and_then(JVal::as_bool).unwrap_or(false),
        waiting_s: v.get("waitingS").and_then(JVal::as_f64).unwrap_or(0.0),
        delivered: v.get("delivered").and_then(JVal::as_u64).unwrap_or(0),
        dropped: v.get("dropped").and_then(JVal::as_u64).unwrap_or(0),
        last_lsn: v.get("lastLsn").and_then(JVal::as_u64).unwrap_or(0),
        last_remote_lsn: v.get("lastRemoteLsn").and_then(JVal::as_u64),
        last_error: v.get("lastError").and_then(JVal::as_str).unwrap_or("").to_string(),
        last_drop_error: v.get("lastDropError").and_then(JVal::as_str).unwrap_or("").to_string(),
    })
}

fn parse_outbox_drop(v: &JVal) -> Result<OutboxDrop, String> {
    Ok(OutboxDrop {
        lsn: v.get("lsn").and_then(JVal::as_u64).unwrap_or(0),
        lane: v.get("lane").and_then(JVal::as_str).unwrap_or("").to_string(),
        doc_id: v.get("docId").and_then(JVal::as_str).map(str::to_string),
        error: v.get("error").and_then(JVal::as_str).unwrap_or("").to_string(),
        at: parse_ts_default(v, "at"),
    })
}

pub(crate) fn parse_outbox_status(body: &[u8]) -> Result<OutboxStatus, String> {
    let v = Parser::new(body).parse_val()?;
    let lanes = v
        .get("lanes")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(parse_outbox_lane)
        .collect::<Result<Vec<_>, _>>()?;
    let recent_drops = v
        .get("recentDrops")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(parse_outbox_drop)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(OutboxStatus {
        database: v.get("database").and_then(JVal::as_str).unwrap_or("").to_string(),
        lsn: v.get("lsn").and_then(JVal::as_u64).unwrap_or(0),
        pending: v.get("pending").and_then(JVal::as_u64).unwrap_or(0),
        waiting: v.get("waiting").and_then(JVal::as_u64).unwrap_or(0),
        waiting_s: v.get("waitingS").and_then(JVal::as_f64).unwrap_or(0.0),
        oldest_pending_lsn: v.get("oldestPendingLsn").and_then(JVal::as_u64),
        scanned_lsn: v.get("scannedLsn").and_then(JVal::as_u64).unwrap_or(0),
        drained_lsn: v.get("drainedLsn").and_then(JVal::as_u64).unwrap_or(0),
        dropped: v.get("dropped").and_then(JVal::as_u64).unwrap_or(0),
        error: v.get("error").and_then(JVal::as_str).map(str::to_string),
        drop_error: v.get("dropError").and_then(JVal::as_str).map(str::to_string),
        lanes,
        recent_drops,
    })
}

fn parse_followed_outbox(v: &JVal) -> FollowedOutboxResult {
    FollowedOutboxResult {
        database: v.get("database").and_then(JVal::as_str).unwrap_or("").to_string(),
        reached: v.get("reached").and_then(JVal::as_bool).unwrap_or(false),
        timed_out: v.get("timedOut").and_then(JVal::as_bool).unwrap_or(false),
        lsn: v.get("lsn").and_then(JVal::as_u64).unwrap_or(0),
        target_lsn: v.get("targetLsn").and_then(JVal::as_u64).unwrap_or(0),
        drained_lsn: v.get("drainedLsn").and_then(JVal::as_u64).unwrap_or(0),
        pending: v.get("pending").and_then(JVal::as_u64).unwrap_or(0),
        dropped: v.get("dropped").and_then(JVal::as_u64).unwrap_or(0),
        error: v.get("error").and_then(JVal::as_str).map(str::to_string),
    }
}

pub(crate) fn parse_wait_outbox_result(body: &[u8]) -> Result<WaitOutboxResult, String> {
    let v = Parser::new(body).parse_val()?;
    let followed = v
        .get("followed")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(parse_followed_outbox)
        .collect();
    Ok(WaitOutboxResult {
        reached: v.get("reached").and_then(JVal::as_bool).unwrap_or(false),
        timed_out: v.get("timedOut").and_then(JVal::as_bool).unwrap_or(false),
        lsn: v.get("lsn").and_then(JVal::as_u64).unwrap_or(0),
        target_lsn: v.get("targetLsn").and_then(JVal::as_u64).unwrap_or(0),
        drained_lsn: v.get("drainedLsn").and_then(JVal::as_u64).unwrap_or(0),
        pending: v.get("pending").and_then(JVal::as_u64).unwrap_or(0),
        dropped: v.get("dropped").and_then(JVal::as_u64).unwrap_or(0),
        error: v.get("error").and_then(JVal::as_str).map(str::to_string),
        followed,
    })
}

fn parse_sync_status(v: &JVal) -> Result<SyncStatus, String> {
    let deps = v
        .get("deps")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(|d| SyncDep {
            table: d.get("table").and_then(JVal::as_str).unwrap_or("").to_string(),
            via: d.get("via").and_then(JVal::as_str).unwrap_or("").to_string(),
        })
        .collect();
    let columns = v
        .get("columns")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(|c| SyncColumn {
            name: c.get("name").and_then(JVal::as_str).unwrap_or("").to_string(),
            ty: c.get("type").and_then(JVal::as_str).unwrap_or("").to_string(),
            nullable: c.get("nullable").and_then(JVal::as_bool).unwrap_or(true),
            type_override: c.get("typeOverride").and_then(JVal::as_str).map(str::to_string),
        })
        .collect();
    let lane = v.get("lane").filter(|x| !matches!(x, JVal::Null)).map(parse_outbox_lane).transpose()?;
    let target_status = v.get("targetStatus").filter(|x| !matches!(x, JVal::Null)).map(|ts| SyncTargetStatus {
        exists: ts.get("exists").and_then(JVal::as_bool).unwrap_or(false),
        health: ts.get("health").and_then(JVal::as_str).unwrap_or("").to_string(),
        documents: ts.get("documents").and_then(JVal::as_u64).unwrap_or(0),
        schema_version: ts.get("schemaVersion").and_then(JVal::as_u64).unwrap_or(0) as u32,
        reindexing: ts.get("reindexing").and_then(JVal::as_bool).unwrap_or(false),
        unfit_documents: ts.get("unfitDocuments").and_then(JVal::as_u64).unwrap_or(0),
    });
    let diagnostics = v
        .get("diagnostics")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(|d| SyncDiagnostic {
            level: d.get("level").and_then(JVal::as_str).unwrap_or("").to_string(),
            code: d.get("code").and_then(JVal::as_str).unwrap_or("").to_string(),
            field: d.get("field").and_then(JVal::as_str).map(str::to_string),
            message: d.get("message").and_then(JVal::as_str).unwrap_or("").to_string(),
        })
        .collect();
    Ok(SyncStatus {
        name: v.get("name").and_then(JVal::as_str).unwrap_or("").to_string(),
        target_kind: v.get("targetKind").and_then(JVal::as_str).unwrap_or("").to_string(),
        target: v.get("target").and_then(JVal::as_str).unwrap_or("").to_string(),
        catalog: v.get("catalog").and_then(JVal::as_str).map(str::to_string),
        collection: v.get("collection").and_then(JVal::as_str).map(str::to_string),
        root_table: v.get("rootTable").and_then(JVal::as_str).unwrap_or("").to_string(),
        alias: v.get("alias").and_then(JVal::as_str).unwrap_or("").to_string(),
        filter: v.get("filter").and_then(JVal::as_str).map(str::to_string),
        deps,
        columns,
        tracked_roots: v.get("trackedRoots").and_then(JVal::as_u64).unwrap_or(0),
        tracked_documents: v.get("trackedDocuments").and_then(JVal::as_u64).unwrap_or(0),
        lane,
        target_status,
        diagnostics,
        ok: v.get("ok").and_then(JVal::as_bool).unwrap_or(false),
    })
}

pub(crate) fn parse_syncs_status(body: &[u8]) -> Result<SyncsStatus, String> {
    let v = Parser::new(body).parse_val()?;
    let syncs = v
        .get("syncs")
        .and_then(JVal::as_arr)
        .unwrap_or(&[])
        .iter()
        .map(parse_sync_status)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SyncsStatus {
        database: v.get("database").and_then(JVal::as_str).unwrap_or("").to_string(),
        lsn: v.get("lsn").and_then(JVal::as_u64).unwrap_or(0),
        syncs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedule_spec_and_parse() {
        let spec = ScheduleSpec::cron("jobs.cleanup", "*/5 * * * *")
            .timezone("Europe/Stockholm")
            .missed(Missed::Latest)
            .header("content-type", "application/json")
            .payload(b"{\"a\":1}".to_vec());
        assert_eq!(
            spec.to_json().unwrap(),
            r#"{"subject":"jobs.cleanup","cron":"*/5 * * * *","timezone":"Europe/Stockholm","missed":"latest","headers":[["content-type","application/json"]],"payloadBase64":"eyJhIjoxfQ=="}"#
        );
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(base64(b"a"), "YQ==");
        let every = ScheduleSpec::every("t", std::time::Duration::from_secs(300)).paused(true);
        assert_eq!(every.to_json().unwrap(), r#"{"subject":"t","everyMs":300000,"paused":true}"#);
        let body = br#"{"applied":"created","schedule":{"name":"cleanup","subject":"jobs.cleanup","everyMs":0,
            "cron":"*/5 * * * *","timezone":"","missed":"skip","paused":false,"nextAt":"2027-01-15T08:00:00Z","fired":3,
            "missedTicks":1,"lastFiredAt":null,"lastError":null,"createdAt":"2027-01-01T00:00:00Z","createdBy":"tok"}}"#;
        let applied = parse_applied_schedule(body).unwrap();
        assert_eq!(applied.outcome, ResourceOutcome::Created);
        assert_eq!(applied.schedule.next_at.unwrap().to_string(), "2027-01-15T08:00:00Z");
        assert_eq!((applied.schedule.fired, applied.schedule.missed_ticks), (3, 1));
        assert_eq!(applied.schedule.last_fired_at, None);
        let rfc_body = br#"{"applied":"created","schedule":{"name":"cleanup","subject":"jobs.cleanup","everyMs":0,
            "cron":"*/5 * * * *","timezone":"","missed":"skip","paused":false,"nextAt":"2027-01-15T08:00:00.123456Z","fired":0,
            "missedTicks":0,"lastFiredAt":"2027-01-15T07:55:00Z","lastError":null,"createdAt":"2027-01-01T00:00:00Z","createdBy":"tok"}}"#;
        let rfc = parse_applied_schedule(rfc_body).unwrap();
        assert_eq!(rfc.schedule.next_at.unwrap().to_string(), "2027-01-15T08:00:00.123456Z");
        assert_eq!(rfc.schedule.last_fired_at.unwrap().to_string(), "2027-01-15T07:55:00Z");
        assert_eq!(rfc.schedule.created_at.to_string(), "2027-01-01T00:00:00Z");
    }

    #[test]
    fn kv_spec_and_parse_roundtrip() {
        let spec = KvStoreSpec::new()
            .memory()
            .tolerance(2)
            .read_replicas(ReadReplicas::All)
            .ttl(Duration::from_secs(900))
            .max_bytes(1024)
            .when_full(WhenFull::Evict)
            .publish_to("kv.sessions");
        assert_eq!(
            spec.to_json().unwrap(),
            r#"{"tier":"memory","tolerance":2,"readReplicas":"all","ttlSecs":900,"maxBytes":1024,"whenFull":"evict","publishTo":"kv.sessions"}"#
        );
        assert_eq!(KvStoreSpec::new().no_publish().to_json().unwrap(), r#"{"publishTo":null}"#);
        let parsed = parse_applied_kv(
            br#"{"applied":"created","kvStore":{"name":"sessions","tier":"memory","tolerance":2,"readReplicas":"all","ttlSecs":900,"maxBytes":1024,"whenFull":"evict","publishTo":"kv.sessions","createdAt":"2027-01-01T00:00:00Z","createdBy":"token:app"}}"#,
        )
        .unwrap();
        assert_eq!(parsed.outcome, ResourceOutcome::Created);
        assert_eq!(parsed.kv_store().name, "sessions");
        assert_eq!(parsed.kv_store().tier, Tier::Memory);
        assert_eq!(parsed.kv_store().read_replicas, Some(ReadReplicas::All));
        assert_eq!(parsed.kv_store().tolerance, Some(2));
        assert_eq!(parsed.kv_store().when_full, WhenFull::Evict);
        assert_eq!(parsed.kv_store().publish_to.as_deref(), Some("kv.sessions"));
    }

    #[test]
    fn queue_spec_and_parse_roundtrip() {
        let spec = QueueSpec::new(["orders.>", "billing.*"])
            .durable()
            .ack_wait(Duration::from_secs(60))
            .max_age(Duration::from_secs(3600))
            .latest_per_subject(true)
            .max_deliveries(5)
            .dead_letter_subject("dlq.orders");
        assert_eq!(
            spec.to_json().unwrap(),
            r#"{"subjects":["orders.>","billing.*"],"tier":"durable","maxAgeSecs":3600,"ackWaitSecs":60,"latestPerSubject":true,"maxDeliveries":5,"deadLetterSubject":"dlq.orders"}"#
        );
        let parsed = parse_applied_queue(
            br#"{"applied":"updated","queue":{"name":"jobs","subjects":["orders.>","billing.*"],"tier":"durable","tolerance":null,"maxBytes":0,"maxAgeSecs":3600,"ackWaitSecs":60,"latestPerSubject":true,"maxDeliveries":5,"deadLetterSubject":"dlq.orders","createdAt":"2027-01-01T00:00:00Z","createdBy":"admin"}}"#,
        )
        .unwrap();
        assert_eq!(parsed.outcome, ResourceOutcome::Updated);
        assert_eq!(parsed.queue.subjects, vec!["orders.>", "billing.*"]);
        assert!(parsed.queue.latest_per_subject);
        assert_eq!(parsed.queue.max_deliveries, 5);
        assert_eq!(parsed.queue.dead_letter_subject, "dlq.orders");
    }

    #[test]
    fn database_list_parse() {
        let parsed = parse_database_list(
            br#"{"databases":[{"name":"main","tolerance":null,"readReplicas":"2","createdAt":"2027-01-01T00:00:00Z","createdBy":"token:app"}]}"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "main");
        assert_eq!(parsed[0].read_replicas, Some(ReadReplicas::Count(2)));
        assert_eq!(parsed[0].tolerance, None);
        assert!(parsed[0].backup);
    }

    #[test]
    fn database_spec_and_backup_parse_roundtrip() {
        let spec = DatabaseSpec::new().tolerance(1).backup(false);
        assert_eq!(spec.to_json(), r#"{"tolerance":1,"backup":false}"#);
        assert_eq!(DatabaseSpec::new().backup(true).to_json(), r#"{"backup":true}"#);
        let parsed = parse_database_list(
            br#"{"databases":[
                {"name":"main","tolerance":1,"readReplicas":null,"backup":true,"createdAt":"2027-01-01T00:00:00Z","createdBy":"admin"},
                {"name":"scratch","tolerance":null,"readReplicas":"all","backup":false,"createdAt":"2027-01-01T00:00:00Z","createdBy":"admin"},
                {"name":"legacy","tolerance":null,"readReplicas":null,"createdAt":"2027-01-01T00:00:00Z","createdBy":"admin"}
            ]}"#,
        )
        .unwrap();
        assert_eq!(parsed.len(), 3);
        assert!(parsed[0].backup);
        assert!(!parsed[1].backup);
        assert!(parsed[2].backup);
    }

    #[test]
    fn queue_controls_live_metrics_and_consumer_parse() {
        let rl = RateLimit::new(25, 1000).burst(50);
        let controls = QueueControls::new().paused(true).rate_limit(rl).max_in_flight(10);
        assert_eq!(
            controls.to_json(),
            r#"{"paused":true,"rateLimit":{"max":25,"perMs":1000,"burst":50},"maxInFlight":10}"#
        );
        let clear = QueueControls::new().paused(false).clear_rate_limit().max_in_flight(0);
        assert_eq!(clear.to_json(), r#"{"paused":false,"rateLimit":null,"maxInFlight":0}"#);

        let spec = QueueSpec::new(["orders.>"])
            .paused(true)
            .rate_limit(RateLimit::new(10, 500))
            .max_in_flight(4);
        assert_eq!(
            spec.to_json().unwrap(),
            r#"{"subjects":["orders.>"],"paused":true,"rateLimit":{"max":10,"perMs":500},"maxInFlight":4}"#
        );

        let q = parse_queue(
            br#"{
                "name":"orders",
                "subjects":["orders.>"],
                "tier":"durable",
                "tolerance":1,
                "maxBytes":4096,
                "maxAgeSecs":3600,
                "ackWaitSecs":30,
                "latestPerSubject":false,
                "maxDeliveries":3,
                "deadLetterSubject":"dlq.orders",
                "paused":true,
                "rateLimit":{"max":25,"perMs":1000,"burst":50},
                "maxInFlight":10,
                "health":"in_sync",
                "statsAvailable":true,
                "messages":42,
                "bytes":8192,
                "first":1,
                "last":42,
                "consumers":[{
                    "name":"workers",
                    "acked":40,
                    "leased":2,
                    "lag":0,
                    "filter":"orders.paid",
                    "oldestLeased":41,
                    "delayed":1,
                    "deadLettered":3,
                    "paused":false,
                    "rateLimit":{"max":5,"perMs":1000},
                    "maxInFlight":2,
                    "activeFetchers":1,
                    "lastActiveAt":"2023-11-14T22:13:20Z"
                }],
                "createdAt":"2027-01-01T00:00:00Z",
                "createdBy":"admin"
            }"#,
        )
        .unwrap();
        assert!(q.paused);
        assert_eq!(q.rate_limit, Some(rl));
        assert_eq!(q.max_in_flight, 10);
        assert_eq!(q.health, "in_sync");
        assert!(q.stats_available);
        assert_eq!((q.messages, q.bytes, q.first, q.last), (42, 8192, 1, 42));
        assert_eq!(q.consumers.len(), 1);
        let c = &q.consumers[0];
        assert_eq!(c.name, "workers");
        assert_eq!((c.acked, c.leased, c.lag), (40, 2, 0));
        assert_eq!(c.filter.as_deref(), Some("orders.paid"));
        assert_eq!(c.oldest_leased, Some(41));
        assert_eq!((c.delayed, c.dead_lettered), (1, 3));
        assert!(!c.paused);
        assert_eq!(c.rate_limit, Some(RateLimit::new(5, 1000)));
        assert_eq!(
            (c.max_in_flight, c.active_fetchers, c.last_active_at),
            (2, 1, Some(crate::Timestamp::from_millis(1_700_000_000_000)))
        );

        let c_reply = parse_consumer_controls_reply(
            br#"{"ok":true,"consumer":{"name":"workers","acked":1,"leased":0,"lag":0,"paused":true,"maxInFlight":3,"activeFetchers":0,"lastActiveAt":"1970-01-01T00:00:00.009Z"}}"#,
        )
        .unwrap()
        .unwrap();
        assert!(c_reply.paused);
        assert_eq!(c_reply.max_in_flight, 3);
        assert_eq!(c_reply.last_active_at, Some(crate::Timestamp::from_millis(9)));
        assert_eq!(parse_consumer_controls_reply(br#"{"ok":true}"#).unwrap(), None);
    }

    #[test]
    fn outbox_and_syncs_round_trip() {
        let wo = WaitOutboxOptions::new().lsn(12).target("shop.pages").follow(true).timeout_ms(5000).to_json();
        assert_eq!(wo, r#"{"lsn":12,"target":"shop.pages","follow":true,"timeoutMs":5000}"#);
        let ws = WaitSyncOptions::new().lsn(9).follow(true).timeout_ms(2500).to_json();
        assert_eq!(ws, r#"{"lsn":9,"follow":true,"timeoutMs":2500}"#);

        let ob = parse_outbox_status(
            br#"{
                "database":"main",
                "lsn":15,
                "pending":1,
                "waiting":2,
                "waitingS":1.25,
                "oldestPendingLsn":14,
                "scannedLsn":15,
                "drainedLsn":13,
                "dropped":1,
                "dropError":"bad doc",
                "lanes":[{
                    "kind":"collection",
                    "target":"shop.pages",
                    "inFlight":1,
                    "retrying":0,
                    "pending":true,
                    "waitingS":0.75,
                    "delivered":10,
                    "dropped":1,
                    "lastLsn":14,
                    "lastError":"",
                    "lastDropError":"bad doc"
                }],
                "recentDrops":[{"lsn":11,"lane":"collection:shop.pages","docId":"p9","error":"bad doc","at":"1970-01-01T00:00:01Z"}]
            }"#,
        )
        .unwrap();
        assert_eq!(ob.database, "main");
        assert!((ob.waiting_s - 1.25).abs() < 1e-9);
        assert_eq!(ob.lanes[0].target, "shop.pages");
        assert!((ob.lanes[0].waiting_s - 0.75).abs() < 1e-9);
        assert_eq!(ob.recent_drops[0].doc_id.as_deref(), Some("p9"));
        assert_eq!(ob.recent_drops[0].at, crate::Timestamp::from_millis(1000));

        let wr = parse_wait_outbox_result(
            br#"{
                "reached":true,
                "timedOut":false,
                "lsn":15,
                "targetLsn":15,
                "drainedLsn":15,
                "pending":0,
                "dropped":0,
                "followed":[{"database":"downstream","reached":true,"timedOut":false,"lsn":7,"targetLsn":7,"drainedLsn":7,"pending":0,"dropped":0}]
            }"#,
        )
        .unwrap();
        assert!(wr.reached);
        assert_eq!(wr.followed.len(), 1);
        assert_eq!(wr.followed[0].database, "downstream");

        let syncs = parse_syncs_status(
            br#"{
                "database":"main",
                "lsn":15,
                "syncs":[{
                    "name":"pages_sync",
                    "targetKind":"collection",
                    "target":"shop.pages",
                    "catalog":"shop",
                    "collection":"pages",
                    "rootTable":"pages",
                    "alias":"p",
                    "deps":[{"table":"pages","via":"root"}],
                    "columns":[{"name":"id","type":"text","nullable":false},{"name":"title","type":"text","nullable":true}],
                    "trackedRoots":5,
                    "trackedDocuments":5,
                    "targetStatus":{"exists":true,"health":"ready","documents":5,"schemaVersion":1,"reindexing":false,"unfitDocuments":0},
                    "diagnostics":[{"level":"warning","code":"nullable_required_field","field":"title","message":"title may be null"}],
                    "ok":true
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(syncs.syncs[0].name, "pages_sync");
        assert!(syncs.syncs[0].target_status.as_ref().unwrap().exists);
        assert_eq!(syncs.syncs[0].diagnostics[0].level, "warning");
    }
}
