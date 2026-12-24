//! Client for ldp.
//!
//! A [`Client`] is bound to one namespace. It connects to any of its seed
//! nodes (in random order), learns the cluster's live node list and which
//! node leads each KV store and queue from the server, and reconnects to
//! another node on its own when its node goes away, subscribing again.
//! Subjects work through any node. Key-value requests, and fetching from and
//! acknowledging to queues, go straight to the node that leads them, over a
//! second connection to that node opened when first needed; a node that no
//! longer leads says which one does, and the request follows.
//!
//! ```no_run
//! # async fn run() -> Result<(), ldp_client::Error> {
//! use ldp_client::{Auth, Client, Options};
//! let client = Client::connect(Options::new(["10.0.0.1:7423", "10.0.0.2:7423?pin=…"], "orders", Auth::Token("ldp_…".into()))).await?;
//! let mut sub = client.subscribe("orders.*.created").await?;
//! client.publish("orders.eu.created", "hello").await?;
//! let msg = sub.recv().await.unwrap();
//!
//! // Headers travel with a message: metadata such as its media type.
//! use ldp_client::Headers;
//! let headers = Headers::new().with("content-type", "application/json");
//! client.publish_with("orders.eu.created", &headers, r#"{"id":1}"#).await?;
//!
//! // Request and reply: a responder answers on the message's reply subject.
//! let mut service = client.subscribe("prices.get").await?;
//! let responder = client.clone();
//! tokio::spawn(async move {
//!     while let Some(msg) = service.recv().await {
//!         if let Some(reply) = &msg.reply {
//!             let _ = responder.publish(reply, "42").await;
//!         }
//!     }
//! });
//! let answer = client.request("prices.get", "apples", std::time::Duration::from_secs(2)).await?;
//! # Ok(()) }
//! ```

#[cfg(feature = "actors")]
pub mod actors;
mod bound;
pub mod migrate;
pub mod tls;
pub mod proto;
pub mod resources;
pub mod searchwire;
pub mod setup;
pub mod skill;
pub mod sqlwire;
#[cfg(feature = "testing")]
pub mod testing;
pub mod timestamp;
pub mod typed;
#[cfg(feature = "workflows")]
pub mod workflows;
#[cfg(any(feature = "actors", feature = "workflows"))]
mod queuecheck;
#[cfg(any(feature = "actors", feature = "workflows"))]
pub(crate) use queuecheck::check_queue_for;

pub use bound::{Bound, SearchFilter, SqlFragment, subject_token};
pub use timestamp::{ParseTimestampError, Timestamp};

pub use ldp_client_macros::{
    migrations, query, query_as, query_file, query_file_as, query_file_scalar, query_scalar,
};
#[allow(deprecated)]
pub use resources::{AppliedKv, KvInfo, KvSpec};
pub use resources::{
    AppliedCatalog, AppliedDatabase, AppliedKvStore, AppliedQueue, AppliedSchedule, CatalogInfo, CatalogSpec, ConsumerInfo,
    DatabaseInfo, DatabaseSpec, DeleteResult, FollowedOutboxResult, KvStoreInfo, KvStoreSpec, Missed, OutboxDrop,
    OutboxLaneStatus, OutboxStatus, PeekOptions, PeekResult, PurgeOptions, PurgeResult, QueueControls, QueueInfo,
    QueueSpec, RateLimit, ReadReplicas, RequeueError, RequeueOptions, RequeueResult, ResourceOutcome, ScheduleInfo,
    ScheduleSpec, SyncColumn, SyncDep, SyncDiagnostic, SyncStatus, SyncTargetStatus, SyncsStatus, Tier,
    WaitOutboxOptions, WaitOutboxResult, WaitReadyOptions, WaitSyncOptions, WhenFull,
};
pub use searchwire::{
    AppliedCollection, CollationSpec, CollationStrength, CollectionInfo, CollectionSpec, FacetCount, FacetResult,
    FacetSpec, FacetStats, FacetValue, FieldChange, FieldSpec, ImportItemResult, IncludeSpec, JoinSpec, LinkSpec,
    MultiSearchItem, SchemaDiff, SearchHit, SearchOp, SearchParam, SearchQuery, SearchReply, SearchResult,
    SearchWireError, VectorQuery, diff_collection_schema,
};
pub use setup::{
    AppliedCollectionTarget, AppliedMigrationTarget, AppliedScheduleTarget, CollectionSetup, MigrationSetup,
    MigrationSource, NamespaceAdmin, Provision, ProvisionReport, ScheduleSetup, Setup, SetupReport,
};
#[cfg(feature = "json")]
pub use typed::Json;
pub use typed::{
    DatabaseHandle, FromSqlValue, QueryExecutor, SqlTx, StaleQueryExecutor, ToSqlParam, TransactionOptions, TxHandle,
    TxSession, TypedQuery, TypedSqlStream, types,
};

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use rand::seq::SliceRandom;
use rustc_hash::FxHashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls::{Stream, WrHalf as OwnedWriteHalf};
use tokio::sync::{mpsc, oneshot};
use tracing::Instrument as _;

pub use proto::{
    Auth, BatchItem, DLQ_CONSUMER_HEADER, DLQ_DELIVERIES_HEADER, DLQ_MSG_ID_HEADER, DLQ_QUEUE_HEADER, DLQ_SEQ_HEADER,
    DLQ_SUBJECT_HEADER, DeadLetterMeta, Delivered, Entry, Headers, KEY_BASE64_HEADER, KEY_HEADER, KV_HEADER, KvEvent,
    KvEventOp, LockHolderInfo, LockInfo, LockMode, NodeAddr, OP_HEADER, PeekedMessage, Role, SCHEDULE_HEADER,
    STATUS_HEADER, STATUS_NO_RESPONDERS, TICK_HEADER, TIME_HEADER, VERSION_HEADER, new_inbox,
};
use proto::{Connect, Connected, Frame, KvOp, KvReply, LockOp, LockReply, QueueOp, QueueReply, TimerOp, TimerReply};

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// Credentials refused, or no access to the namespace.
    #[error("refused: {0}")]
    Refused(String),
    /// The server refused to check the credentials for now (too many failed
    /// logins from this user or address); nothing was done. Retry later.
    #[error("rate limited: {0}")]
    RateLimited(String),
    /// Client and server share no supported binary protocol version.
    #[error("incompatible protocol version: {0}")]
    IncompatibleVersion(String),
    #[error("no node could be reached: {0}")]
    Unreachable(String),
    /// The connection was lost before the operation was confirmed.
    #[error("disconnected")]
    Disconnected,
    /// The client was closed, or gave up after its access was revoked.
    #[error("the client is closed")]
    Closed,
    #[error("{0}")]
    Invalid(String),
    /// An expected version did not match; nothing was written.
    #[error("conflict: {0}")]
    Conflict(String),
    /// The KV store could not take the request; nothing was done.
    #[error("unavailable: {0}")]
    Unavailable(String),
    /// The write may or may not have happened.
    #[error("outcome unknown: {0}")]
    Unknown(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// The KV store is at its size limit and refuses writes that need more
    /// room; nothing was written.
    #[error("full: {0}")]
    Full(String),
    /// No reply to a request came in time.
    #[error("no reply in time")]
    Timeout,
    /// Nobody subscribes to the request subject and no queue collects it.
    #[error("no responders: nobody receives this subject")]
    NoResponders,
}

impl Error {
    /// The SQLSTATE of a failed SQL statement (`"23505"`, `"40001"`, …), read
    /// from the `(code)` that [`sql_error`] puts at the end of the message.
    pub fn sqlstate(&self) -> Option<&str> {
        let msg = match self {
            Error::Refused(m)
            | Error::Invalid(m)
            | Error::Conflict(m)
            | Error::Unavailable(m)
            | Error::Unknown(m)
            | Error::NotFound(m)
            | Error::Full(m) => m.as_str(),
            _ => return None,
        };
        let code = msg.strip_suffix(')')?.rsplit_once('(')?.1;
        (code.len() == 5 && code.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(code)
    }
}

/// W3C Trace Context (`traceparent` and optional `tracestate`) attached to
/// outgoing binary requests when sampled and the server negotiates
/// [`proto::FEAT_TRACE`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceContext {
    pub traceparent: String,
    pub tracestate: Option<String>,
}

impl TraceContext {
    /// Construct from a W3C `traceparent` string and optional `tracestate`.
    pub fn new(traceparent: impl Into<String>, tracestate: Option<String>) -> Self {
        Self { traceparent: traceparent.into(), tracestate }
    }

    /// Returns `true` if the W3C `traceparent` flags byte has the sampled bit (`0x01`) set.
    pub fn is_sampled(&self) -> bool {
        let b = self.traceparent.as_bytes();
        let n = b.len();
        if n < 3 || b[n - 3] != b'-' || !b[n - 2].is_ascii_hexdigit() {
            return false;
        }
        match b[n - 1] {
            b'0'..=b'9' => (b[n - 1] - b'0') & 1 != 0,
            b'a'..=b'f' => (b[n - 1] - b'a' + 10) & 1 != 0,
            b'A'..=b'F' => (b[n - 1] - b'A' + 10) & 1 != 0,
            _ => false,
        }
    }

    /// Format a W3C `traceparent` from raw OpenTelemetry span context bytes and
    /// trace flags. Returns `None` if `trace_id` or `span_id` is all zeros
    /// (invalid / no-op span).
    pub fn from_parts(
        trace_id: [u8; 16],
        span_id: [u8; 8],
        trace_flags: u8,
        tracestate: Option<String>,
    ) -> Option<Self> {
        if trace_id == [0u8; 16] || span_id == [0u8; 8] {
            return None;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut tp = String::with_capacity(55);
        tp.push_str("00-");
        for b in trace_id {
            tp.push(HEX[(b >> 4) as usize] as char);
            tp.push(HEX[(b & 0x0f) as usize] as char);
        }
        tp.push('-');
        for b in span_id {
            tp.push(HEX[(b >> 4) as usize] as char);
            tp.push(HEX[(b & 0x0f) as usize] as char);
        }
        tp.push('-');
        tp.push(HEX[(trace_flags >> 4) as usize] as char);
        tp.push(HEX[(trace_flags & 0x0f) as usize] as char);
        Some(Self { traceparent: tp, tracestate })
    }
}

/// Callback supplying the active W3C [`TraceContext`] for outgoing requests.
///
/// Called inside the client's `tracing` span for each operation when the
/// server supports [`proto::FEAT_TRACE`], allowing any OpenTelemetry crate
/// version to propagate its active span context without adding a dependency
/// to `ldp-client`. Zero overhead when unset.
pub type TraceContextFn = Arc<dyn Fn() -> Option<TraceContext> + Send + Sync>;

#[derive(Clone)]
pub struct Options {
    /// `host:port` of one or more nodes. More are discovered after connecting.
    pub seeds: Vec<String>,
    pub namespace: String,
    pub auth: Auth,
    /// Optional default SQL database for typed queries and `begin()`.
    pub database: Option<String>,
    /// Shown in the server's logs.
    pub name: String,
    pub connect_timeout: Duration,
    /// Stay on the seed nodes: no others are tried. Used for the
    /// connections to the nodes that lead KV stores and queues.
    pub pinned: bool,
    /// The fingerprint of the cluster's root certificate, from the
    /// connection string's `?pin=` (see [`tls`]): connections are TLS, to
    /// that cluster only.
    pub pin: Option<String>,
    /// Optional callback returning the active W3C [`TraceContext`] to propagate
    /// over the binary protocol (`T_TRACE` prefix frames when sampled). Zero
    /// overhead when `None`.
    pub trace_context: Option<TraceContextFn>,
    /// Whether to include raw SQL text as `db.query.text` on `ldp_client::sql`
    /// tracing spans. Defaults to `false`.
    pub record_sql_text: bool,
    /// What was wrong with the connection string, said on connect.
    invalid: Option<String>,
}

impl std::fmt::Debug for Options {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Options")
            .field("seeds", &self.seeds)
            .field("namespace", &self.namespace)
            .field("auth", &self.auth)
            .field("database", &self.database)
            .field("name", &self.name)
            .field("connect_timeout", &self.connect_timeout)
            .field("pinned", &self.pinned)
            .field("pin", &self.pin)
            .field("trace_context", &self.trace_context.as_ref().map(|_| "<fn>"))
            .field("record_sql_text", &self.record_sql_text)
            .field("invalid", &self.invalid)
            .finish()
    }
}

const NO_PIN: &str = "the connection string names no cluster (its ?pin= is missing): copy the connection string from the web interface";

impl Options {
    /// `seeds`: a connection string split on commas
    /// (`["a:7423", "b:7423?pin=…"]`), or the addresses alone (then set
    /// [`pin`](Self::pin)).
    pub fn new<S: Into<String>>(seeds: impl IntoIterator<Item = S>, namespace: impl Into<String>, auth: Auth) -> Self {
        let seeds: Vec<String> = seeds.into_iter().map(Into::into).collect();
        let (seeds, pin, invalid) = match tls::split_pin(&seeds) {
            Ok((seeds, pin)) => (seeds, pin, None),
            Err(e) => (seeds, None, Some(e)),
        };
        Options {
            seeds,
            pin,
            invalid,
            namespace: namespace.into(),
            auth,
            database: None,
            name: String::new(),
            connect_timeout: Duration::from_secs(3),
            pinned: false,
            trace_context: None,
            record_sql_text: false,
        }
    }

    /// Parse a comma-separated connection string (`"a:7423,b:7423?pin=…"`).
    pub fn from_seeds(seeds: &str, namespace: impl Into<String>, auth: Auth) -> Self {
        let list: Vec<String> =
            seeds.split(',').map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string).collect();
        Self::new(list, namespace, auth)
    }

    /// Build [`Options`] from standard `LDP_*` environment variables:
    /// - `LDP_SEEDS`: comma-separated connection string (`host:7423,…?pin=…`)
    /// - `LDP_NAMESPACE`: target namespace
    /// - `LDP_TOKEN` (or `LDP_USER` + `LDP_PASSWORD`): credentials
    /// - `LDP_DATABASE` (optional): default SQL database
    pub fn from_env() -> Result<Self, Error> {
        Self::from_env_with_token_var("LDP_TOKEN")
    }

    /// Build [`Options`] for an explicit namespace-admin bootstrap/provisioning
    /// session:
    /// - `LDP_SEEDS`: comma-separated connection string
    /// - `LDP_NAMESPACE`: target namespace
    /// - `LDP_ADMIN_TOKEN` (or `LDP_USER` + `LDP_PASSWORD`): admin credentials
    /// - `LDP_DATABASE` (optional): default SQL database
    ///
    /// Deliberately does **not** fall back to `LDP_TOKEN` so runtime `read_write`
    /// tokens and administrative provisioning credentials stay strictly separated.
    pub fn admin_from_env() -> Result<Self, Error> {
        Self::from_env_with_token_var("LDP_ADMIN_TOKEN")
    }

    fn from_env_with_token_var(token_var: &str) -> Result<Self, Error> {
        let env_opt = |k: &str| std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        let seeds = env_opt("LDP_SEEDS")
            .ok_or_else(|| Error::Invalid("LDP_SEEDS environment variable is required".into()))?;
        let namespace = env_opt("LDP_NAMESPACE")
            .ok_or_else(|| Error::Invalid("LDP_NAMESPACE environment variable is required".into()))?;
        let auth = if let Some(token) = env_opt(token_var) {
            Auth::Token(token)
        } else if let (Some(user), Some(password)) = (env_opt("LDP_USER"), env_opt("LDP_PASSWORD")) {
            Auth::Password { user, password }
        } else {
            return Err(Error::Invalid(format!(
                "{token_var} (or LDP_USER and LDP_PASSWORD) environment variable is required"
            )));
        };
        let mut opts = Self::from_seeds(&seeds, namespace, auth);
        if let Some(db) = env_opt("LDP_DATABASE") {
            opts.database = Some(db);
        }
        Ok(opts)
    }

    /// Set the default SQL database for typed queries (`query!`, `query_as!`,
    /// `query_scalar!`, and `Client::begin`).
    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    /// Set the client name shown in server logs and diagnostics.
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = name.into();
        self
    }

    /// Propagate active W3C trace context (`traceparent` / `tracestate`) over
    /// the binary protocol by invoking `f` for each outgoing request.
    pub fn trace_context<F>(mut self, f: F) -> Self
    where
        F: Fn() -> Option<TraceContext> + Send + Sync + 'static,
    {
        self.trace_context = Some(Arc::new(f));
        self
    }

    /// Control whether raw SQL query text is recorded on `ldp_client::sql`
    /// tracing spans as `db.query.text` (default `false`).
    pub fn record_sql_text(mut self, enabled: bool) -> Self {
        self.record_sql_text = enabled;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub subject: String,
    /// The subject to answer the message on, if its publisher gave one
    /// (a requester's inbox, for example).
    pub reply: Option<String>,
    pub headers: Headers,
    pub payload: Bytes,
}

impl Message {
    /// Decode the payload as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.payload)
    }

    /// Deserialize the payload as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, Error> {
        serde_json::from_slice(&self.payload).map_err(|e| Error::Invalid(e.to_string()))
    }
}

/// How many bytes of publishes may wait for the connection before
/// [`Client::publish`] waits for them to be sent.
const MAX_PENDING: usize = 4 << 20;

/// A request waiting for its answer (other than a KV store's, queue's, sql's or search's).
enum Pending {
    Admin(oneshot::Sender<AdminAnswer>),
    Lock(oneshot::Sender<LockReply>),
    Timer(oneshot::Sender<TimerReply>),
}

/// The answer to a namespace admin HTTP-over-binary request (`/kvs`, `/queues`, `/databases`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminAnswer {
    pub status: u16,
    pub body: Bytes,
}

impl AdminAnswer {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

struct SearchWaiter {
    tx: oneshot::Sender<Result<searchwire::SearchReply, proto::ProtoError>>,
    chunks: Option<BytesMut>,
}

enum Cmd {
    Sub { sid: u32, pattern: String, tx: mpsc::UnboundedSender<Message> },
    Unsub(u32),
    /// Unsubscribe on the server but keep delivering locally ([`Subscription::drain`]).
    UnsubKeep(u32),
    /// Stop delivering locally (after [`Cmd::UnsubKeep`] and a flush).
    Forget(u32),
    Flush(oneshot::Sender<()>),
    Kv { kv: String, op: KvOp, trace: Option<TraceContext>, tx: oneshot::Sender<Result<KvReply, Error>> },
    Queue { queue: String, op: QueueOp, trace: Option<TraceContext>, tx: oneshot::Sender<Result<QueueReply, Error>> },
    Search { body: Bytes, trace: Option<TraceContext>, tx: oneshot::Sender<Result<searchwire::SearchReply, proto::ProtoError>> },
    Admin { method: String, path: String, body: Bytes, trace: Option<TraceContext>, tx: oneshot::Sender<AdminAnswer> },
    Sql {
        database: String,
        body: Bytes,
        trace: Option<TraceContext>,
        tx: oneshot::Sender<Result<sqlwire::SqlAnswer, proto::ProtoError>>,
    },
    SqlStream {
        database: String,
        body: Bytes,
        trace: Option<TraceContext>,
        tx: mpsc::UnboundedSender<Result<SqlStreamMsg, proto::ProtoError>>,
        req_id_out: Arc<AtomicU32>,
    },
    Lock { op: LockOp, trace: Option<TraceContext>, tx: oneshot::Sender<LockReply> },
    Timer { op: TimerOp, trace: Option<TraceContext>, tx: oneshot::Sender<TimerReply> },
    Close,
}

struct StreamResultMeta {
    tag: String,
    rows_affected: u64,
    columns: Arc<[sqlwire::SqlColumn]>,
}

enum SqlStreamMsg {
    Batch(sqlwire::SqlBatch),
    Done { session: Option<String>, lsn: Option<u64> },
    Error(sqlwire::SqlAnswer),
}

enum SqlWaiter {
    Buffered {
        tx: oneshot::Sender<Result<sqlwire::SqlAnswer, proto::ProtoError>>,
        builder: Option<sqlwire::SqlAnswerBuilder>,
    },
    Stream {
        tx: mpsc::UnboundedSender<Result<SqlStreamMsg, proto::ProtoError>>,
        decoder: sqlwire::SqlChunkDecoder,
        current: Option<StreamResultMeta>,
    },
}

struct SqlCancelHandle {
    shared: Arc<Shared>,
    req_id: Arc<AtomicU32>,
}

impl SqlCancelHandle {
    fn cancel(&self) {
        let id = self.req_id.swap(0, Ordering::AcqRel);
        if id == 0 {
            return;
        }
        if let Some(live) = self.shared.live.load_full() {
            live.cancel_sql_stream(id, &self.shared);
        }
    }
}

/// Row-batch stream for a SQL query (`DatabaseHandle::sql_stream`,
/// `SqlTx::sql_stream`).
///
/// Yields complete row batches (~512 KiB per wire frame; oversized single rows
/// are reassembled and yielded as 1-row batches). Dropping an unfinished
/// `SqlStream` sends `T_SQL_CANCEL` so the server stops streaming immediately.
pub struct SqlStream {
    rx: mpsc::UnboundedReceiver<Result<SqlStreamMsg, proto::ProtoError>>,
    first: Option<SqlStreamMsg>,
    cancel: Option<SqlCancelHandle>,
    session: Option<String>,
    lsn: Option<u64>,
    finished: bool,
}

impl SqlStream {
    /// Receive the next batch of rows, or `Ok(None)` once the query finishes.
    pub async fn next_batch(&mut self) -> Result<Option<sqlwire::SqlBatch>, Error> {
        if self.finished {
            return Ok(None);
        }
        loop {
            let msg = if let Some(m) = self.first.take() {
                Ok(m)
            } else {
                match self.rx.recv().await {
                    Some(m) => m,
                    None => {
                        self.finished = true;
                        self.cancel = None;
                        return Err(Error::Unknown("disconnected".into()));
                    }
                }
            };
            match msg {
                Ok(SqlStreamMsg::Batch(batch)) => return Ok(Some(batch)),
                Ok(SqlStreamMsg::Done { session, lsn }) => {
                    self.session = session;
                    self.lsn = lsn;
                    self.finished = true;
                    self.cancel = None;
                    return Ok(None);
                }
                Ok(SqlStreamMsg::Error(ans)) => {
                    self.session = ans.session.clone();
                    self.finished = true;
                    self.cancel = None;
                    return Err(sql_error(&ans));
                }
                Err(e) => {
                    self.finished = true;
                    self.cancel = None;
                    return Err(Error::Invalid(e.to_string()));
                }
            }
        }
    }

    /// Open transaction session id, populated once the stream finishes.
    pub fn session(&self) -> Option<&str> {
        self.session.as_deref()
    }

    /// Serving copy LSN, populated once the stream finishes.
    pub fn lsn(&self) -> Option<u64> {
        self.lsn
    }

    /// Cancel the stream early and ask the server to stop sending remaining chunks.
    pub fn cancel(&mut self) {
        self.finished = true;
        self.first = None;
        if let Some(c) = self.cancel.take() {
            c.cancel();
        }
    }
}

impl Drop for SqlStream {
    fn drop(&mut self) {
        if !self.finished
            && let Some(c) = self.cancel.take()
        {
            c.cancel();
        }
    }
}

#[derive(Default)]
struct LiveOut {
    buf: BytesMut,
    enqueue_seq: u64,
}

struct WriteState {
    wr: OwnedWriteHalf,
    scratch: BytesMut,
}

#[inline]
fn next_req_id(next: &AtomicU32) -> u32 {
    loop {
        let v = next.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        if v != 0 {
            return v;
        }
    }
}

struct LiveConn {
    wr: tokio::sync::Mutex<WriteState>,
    out: Mutex<LiveOut>,
    written_seq: AtomicU64,
    flushed_notify: tokio::sync::Notify,
    closed: AtomicBool,
    supports_trace: bool,
    next_id: Arc<AtomicU32>,
    kv_pending: [Mutex<FxHashMap<u32, oneshot::Sender<Result<KvReply, Error>>>>; 16],
    queue_pending: [Mutex<FxHashMap<u32, oneshot::Sender<Result<QueueReply, Error>>>>; 16],
    sql_pending: [Mutex<FxHashMap<u32, SqlWaiter>>; 16],
    search_pending: [Mutex<FxHashMap<u32, SearchWaiter>>; 16],
}

impl LiveConn {
    fn new(wr: OwnedWriteHalf, next_id: Arc<AtomicU32>, supports_trace: bool) -> Arc<LiveConn> {
        Arc::new(LiveConn {
            wr: tokio::sync::Mutex::new(WriteState { wr, scratch: BytesMut::with_capacity(64 * 1024) }),
            out: Mutex::new(LiveOut { buf: BytesMut::with_capacity(64 * 1024), enqueue_seq: 0 }),
            written_seq: AtomicU64::new(0),
            flushed_notify: tokio::sync::Notify::new(),
            closed: AtomicBool::new(false),
            supports_trace,
            next_id,
            kv_pending: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
            queue_pending: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
            sql_pending: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
            search_pending: std::array::from_fn(|_| Mutex::new(FxHashMap::default())),
        })
    }

    #[inline]
    fn insert_kv_pending(&self, req_id: u32, tx: oneshot::Sender<Result<KvReply, Error>>) -> bool {
        let shard = &self.kv_pending[(req_id as usize) & 15];
        let mut map = shard.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        map.insert(req_id, tx);
        true
    }

    #[inline]
    fn remove_kv_pending(&self, req_id: u32) {
        let shard = &self.kv_pending[(req_id as usize) & 15];
        shard.lock().remove(&req_id);
    }

    #[inline]
    fn complete_kv(&self, req_id: u32, reply: KvReply) {
        let tx = self.kv_pending[(req_id as usize) & 15].lock().remove(&req_id);
        if let Some(tx) = tx {
            let _ = tx.send(Ok(reply));
        }
    }

    #[inline]
    fn insert_queue_pending(&self, req_id: u32, tx: oneshot::Sender<Result<QueueReply, Error>>) -> bool {
        let shard = &self.queue_pending[(req_id as usize) & 15];
        let mut map = shard.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        map.insert(req_id, tx);
        true
    }

    #[inline]
    fn remove_queue_pending(&self, req_id: u32) {
        let shard = &self.queue_pending[(req_id as usize) & 15];
        shard.lock().remove(&req_id);
    }

    #[inline]
    fn complete_queue(&self, req_id: u32, reply: QueueReply) {
        let tx = self.queue_pending[(req_id as usize) & 15].lock().remove(&req_id);
        if let Some(tx) = tx {
            let _ = tx.send(Ok(reply));
        }
    }

    #[inline]
    fn insert_sql_pending(
        &self,
        req_id: u32,
        tx: oneshot::Sender<Result<sqlwire::SqlAnswer, proto::ProtoError>>,
    ) -> bool {
        let shard = &self.sql_pending[(req_id as usize) & 15];
        let mut map = shard.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        map.insert(req_id, SqlWaiter::Buffered { tx, builder: None });
        true
    }

    #[inline]
    fn insert_sql_stream(
        &self,
        req_id: u32,
        tx: mpsc::UnboundedSender<Result<SqlStreamMsg, proto::ProtoError>>,
    ) -> bool {
        let shard = &self.sql_pending[(req_id as usize) & 15];
        let mut map = shard.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        map.insert(req_id, SqlWaiter::Stream { tx, decoder: sqlwire::SqlChunkDecoder::new(), current: None });
        true
    }

    #[inline]
    fn remove_sql_pending(&self, req_id: u32) {
        let shard = &self.sql_pending[(req_id as usize) & 15];
        shard.lock().remove(&req_id);
    }

    #[inline]
    fn take_sql_pending(&self, req_id: u32) -> Option<SqlWaiter> {
        self.sql_pending[(req_id as usize) & 15].lock().remove(&req_id)
    }

    fn cancel_sql_stream(&self, req_id: u32, shared: &Shared) {
        self.remove_sql_pending(req_id);
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        {
            let mut out = self.out.lock();
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            out.enqueue_seq += 1;
            proto::encode_sql_cancel(&mut out.buf, req_id);
        }
        shared.wake.notify_one();
    }

    fn handle_sql_resp(&self, id: u32, status: u16, body_slice: &[u8]) {
        let Some(waiter) = self.take_sql_pending(id) else {
            return;
        };
        let ans = sqlwire::decode_answer_slice(status, body_slice);
        match waiter {
            SqlWaiter::Buffered { tx, .. } => {
                let _ = tx.send(ans);
            }
            SqlWaiter::Stream { tx, .. } => match ans {
                Err(e) => {
                    let _ = tx.send(Err(e));
                }
                Ok(ans) if !ans.is_success() => {
                    let _ = tx.send(Ok(SqlStreamMsg::Error(ans)));
                }
                Ok(ans) => {
                    for (idx, r) in ans.results.into_iter().enumerate() {
                        if !r.rows.is_empty() {
                            let batch = sqlwire::SqlBatch {
                                result_index: idx,
                                columns: Arc::from(r.columns),
                                rows: r.rows,
                                tag: r.tag,
                                rows_affected: r.rows_affected,
                            };
                            if tx.send(Ok(SqlStreamMsg::Batch(batch))).is_err() {
                                return;
                            }
                        }
                    }
                    let _ = tx.send(Ok(SqlStreamMsg::Done { session: ans.session, lsn: ans.lsn }));
                }
            },
        }
    }

    fn handle_sql_chunk(&self, id: u32, kind: u8, chunk_body: &[u8], shared: &Shared) {
        enum Action {
            None,
            Cancel,
            FinishBuffered(oneshot::Sender<Result<sqlwire::SqlAnswer, proto::ProtoError>>, Result<sqlwire::SqlAnswer, proto::ProtoError>),
            SendStream(mpsc::UnboundedSender<Result<SqlStreamMsg, proto::ProtoError>>, Result<SqlStreamMsg, proto::ProtoError>),
        }
        let action = {
            let shard = &self.sql_pending[(id as usize) & 15];
            let mut map = shard.lock();
            match map.get_mut(&id) {
                None => Action::None,
                Some(SqlWaiter::Buffered { builder, .. }) => {
                    match builder.get_or_insert_with(sqlwire::SqlAnswerBuilder::new).push(kind, chunk_body) {
                        Ok(None) => Action::None,
                        Ok(Some(ans)) => {
                            let Some(SqlWaiter::Buffered { tx, .. }) = map.remove(&id) else { unreachable!() };
                            Action::FinishBuffered(tx, Ok(ans))
                        }
                        Err(e) => {
                            let Some(SqlWaiter::Buffered { tx, .. }) = map.remove(&id) else { unreachable!() };
                            Action::FinishBuffered(tx, Err(e))
                        }
                    }
                }
                Some(SqlWaiter::Stream { tx, decoder, current }) => match decoder.decode(kind, chunk_body) {
                    Ok(None) => Action::None,
                    Ok(Some(sqlwire::SqlChunkEvent::ResultHead {
                        result_index: _,
                        tag,
                        rows_affected,
                        columns,
                    })) => {
                        *current = Some(StreamResultMeta { tag, rows_affected, columns });
                        Action::None
                    }
                    Ok(Some(sqlwire::SqlChunkEvent::Rows { result_index, rows })) => {
                        let Some(meta) = current.as_ref() else {
                            let Some(SqlWaiter::Stream { tx, .. }) = map.remove(&id) else { unreachable!() };
                            return drop(tx.send(Err(proto::ProtoError::Invalid("SQL rows without header"))));
                        };
                        let batch = sqlwire::SqlBatch {
                            result_index,
                            columns: meta.columns.clone(),
                            rows,
                            tag: meta.tag.clone(),
                            rows_affected: meta.rows_affected,
                        };
                        if tx.send(Ok(SqlStreamMsg::Batch(batch))).is_err() {
                            map.remove(&id);
                            Action::Cancel
                        } else {
                            Action::None
                        }
                    }
                    Ok(Some(sqlwire::SqlChunkEvent::Done { session, lsn })) => {
                        let Some(SqlWaiter::Stream { tx, .. }) = map.remove(&id) else { unreachable!() };
                        Action::SendStream(tx, Ok(SqlStreamMsg::Done { session, lsn }))
                    }
                    Ok(Some(sqlwire::SqlChunkEvent::Error { status, code, message, session })) => {
                        let Some(SqlWaiter::Stream { tx, .. }) = map.remove(&id) else { unreachable!() };
                        Action::SendStream(
                            tx,
                            Ok(SqlStreamMsg::Error(sqlwire::SqlAnswer {
                                status,
                                session,
                                lsn: None,
                                results: Vec::new(),
                                error: Some((code, message)),
                            })),
                        )
                    }
                    Err(e) => {
                        let Some(SqlWaiter::Stream { tx, .. }) = map.remove(&id) else { unreachable!() };
                        Action::SendStream(tx, Err(e))
                    }
                },
            }
        };
        match action {
            Action::None => {}
            Action::Cancel => self.cancel_sql_stream(id, shared),
            Action::FinishBuffered(tx, res) => {
                let _ = tx.send(res);
            }
            Action::SendStream(tx, msg) => {
                let _ = tx.send(msg);
            }
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for shard in &self.kv_pending {
            let mut map = shard.lock();
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(Error::Disconnected));
            }
        }
        for shard in &self.queue_pending {
            let mut map = shard.lock();
            for (_, tx) in map.drain() {
                let _ = tx.send(Err(Error::Disconnected));
            }
        }
        for shard in &self.sql_pending {
            shard.lock().clear();
        }
        for shard in &self.search_pending {
            shard.lock().clear();
        }
        self.flushed_notify.notify_waiters();
    }

    #[inline]
    fn insert_search_pending(
        &self,
        req_id: u32,
        tx: oneshot::Sender<Result<searchwire::SearchReply, proto::ProtoError>>,
    ) -> bool {
        let shard = &self.search_pending[(req_id as usize) & 15];
        let mut map = shard.lock();
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        map.insert(req_id, SearchWaiter { tx, chunks: None });
        true
    }

    #[inline]
    fn remove_search_pending(&self, req_id: u32) {
        self.search_pending[(req_id as usize) & 15].lock().remove(&req_id);
    }

    fn handle_search_resp(&self, id: u32, body_slice: &[u8]) {
        let Some(waiter) = self.search_pending[(id as usize) & 15].lock().remove(&id) else {
            return;
        };
        let reply = searchwire::SearchReply::decode(Bytes::copy_from_slice(body_slice));
        let _ = waiter.tx.send(reply);
    }

    fn handle_search_chunk(&self, id: u32, flags: u8, chunk_body: &[u8]) {
        let finished = {
            let shard = &self.search_pending[(id as usize) & 15];
            let mut map = shard.lock();
            match map.get_mut(&id) {
                None => None,
                Some(waiter) => {
                    let buf = waiter.chunks.get_or_insert_with(|| BytesMut::with_capacity(chunk_body.len() * 2));
                    buf.extend_from_slice(chunk_body);
                    if (flags & searchwire::SEARCH_CHUNK_FINAL) != 0 {
                        let waiter = map.remove(&id).unwrap();
                        let full = waiter.chunks.unwrap_or_default().freeze();
                        Some((waiter.tx, searchwire::SearchReply::decode(full)))
                    } else {
                        None
                    }
                }
            }
        };
        if let Some((tx, res)) = finished {
            let _ = tx.send(res);
        }
    }

    async fn drain_locked(&self, ws: &mut WriteState, shared: &Shared) -> std::io::Result<bool> {
        let mut flushed = false;
        loop {
            let publishes = {
                let mut out = shared.out.lock();
                if out.is_empty() { Bytes::new() } else { out.split().freeze() }
            };
            if !publishes.is_empty() {
                shared.drained.notify_waiters();
            }
            let batch_seq = {
                let mut out = self.out.lock();
                if publishes.is_empty() && out.buf.is_empty() {
                    return Ok(flushed);
                }
                ws.scratch.clear();
                if publishes.is_empty() {
                    std::mem::swap(&mut out.buf, &mut ws.scratch);
                } else {
                    ws.scratch.extend_from_slice(&publishes);
                    ws.scratch.extend_from_slice(&out.buf);
                    out.buf.clear();
                }
                if out.buf.capacity() > (1 << 20) {
                    out.buf = BytesMut::with_capacity(64 * 1024);
                }
                out.enqueue_seq
            };
            let res = match ws.wr.write_all(&ws.scratch).await {
                Ok(()) => ws.wr.flush().await,
                Err(e) => Err(e),
            };
            if ws.scratch.capacity() > (1 << 20) {
                ws.scratch = BytesMut::with_capacity(64 * 1024);
            }
            res?;
            flushed = true;
            self.written_seq.store(batch_seq, Ordering::Release);
        }
    }

    async fn flush(&self, my_seq: u64, shared: &Shared) -> Result<(), Error> {
        loop {
            if self.written_seq.load(Ordering::Acquire) >= my_seq {
                return Ok(());
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Disconnected);
            }
            let notified = self.flushed_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.written_seq.load(Ordering::Acquire) >= my_seq {
                return Ok(());
            }
            if self.closed.load(Ordering::Acquire) {
                return Err(Error::Disconnected);
            }
            if let Ok(mut ws) = self.wr.try_lock() {
                if self.written_seq.load(Ordering::Acquire) >= my_seq {
                    drop(ws);
                    self.flushed_notify.notify_waiters();
                    return Ok(());
                }
                if self.closed.load(Ordering::Acquire) {
                    drop(ws);
                    self.close();
                    return Err(Error::Disconnected);
                }
                let res = self.drain_locked(&mut ws, shared).await;
                drop(ws);
                if res.is_err() {
                    self.close();
                    return Err(Error::Disconnected);
                }
                self.flushed_notify.notify_waiters();
                if self.written_seq.load(Ordering::Acquire) >= my_seq {
                    return Ok(());
                }
                continue;
            }
            notified.await;
        }
    }
}

#[derive(Default)]
struct Shared {
    /// Publishes not yet taken by the connection, as encoded frames. A
    /// command takes what is here before it, under this lock, so frames go
    /// out in the order they were made (see [`Client::cmd`]).
    out: Mutex<BytesMut>,
    /// The connection has publishes to send.
    wake: tokio::sync::Notify,
    /// Pending PONG requested by the reader task (written on the writer task).
    pong_pending: AtomicBool,
    /// The connection took the publishes: there is room again.
    drained: tokio::sync::Notify,
    nodes: ArcSwap<Vec<NodeAddr>>,
    /// Route table by component and entity name: leader + readable copies
    /// (from ROUTES, and from the hints in MOVED answers).
    routes: ArcSwap<FxHashMap<u8, FxHashMap<String, RouteEntry>>>,
    routes_write: Mutex<()>,
    info: ArcSwapOption<Connected>,
    live: ArcSwapOption<LiveConn>,
    /// A session is up right now.
    connected: AtomicBool,
    last_error: Mutex<Option<String>>,
    /// The address the last session was made on: tried first next time.
    last_good: Mutex<Option<String>>,
    next_sid: AtomicU32,
    /// This client's inbox, subscribed to on the first request.
    inbox: tokio::sync::OnceCell<String>,
    /// Requests waiting for their reply, by the last token of their reply subject.
    replies: Mutex<FxHashMap<u64, oneshot::Sender<Message>>>,
    next_reply: AtomicU64,
}

#[derive(Clone, Debug, Default)]
struct RouteEntry {
    leader: String,
    readers: Vec<String>,
    rr: Arc<std::sync::atomic::AtomicUsize>,
}

#[derive(Clone)]
pub struct Client {
    tx: mpsc::Sender<(Bytes, Cmd)>,
    shared: Arc<Shared>,
    opts: Arc<Options>,
    /// Connections to the nodes that lead KV stores and queues, by node name.
    peers: Arc<tokio::sync::Mutex<FxHashMap<String, Client>>>,
    /// Lock-free snapshot of `peers` for fast-path KV routing.
    peers_snap: Arc<ArcSwap<FxHashMap<String, Client>>>,
}

pub struct Subscription {
    sid: u32,
    rx: mpsc::UnboundedReceiver<Message>,
    client: Client,
    drained: bool,
}

impl Subscription {
    /// The next message; `None` once the client is closed (or the
    /// subscription drained and every message was received).
    pub async fn recv(&mut self) -> Option<Message> {
        self.rx.recv().await
    }

    /// Unsubscribe without losing messages already on their way: messages
    /// the server sent before it took the unsubscribe are still delivered.
    /// Afterwards [`Subscription::recv`] returns them, then `None`.
    pub async fn drain(&mut self) -> Result<(), Error> {
        if self.drained {
            return Ok(());
        }
        self.drained = true;
        self.client.cmd(Cmd::UnsubKeep(self.sid)).await?;
        // Messages sent before the server took the unsubscribe arrive before
        // the answer to this flush.
        let flushed = self.client.flush().await;
        self.client.cmd(Cmd::Forget(self.sid)).await?;
        flushed
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if self.drained {
            return;
        }
        let out = self.client.shared.out.lock();
        if let Ok(permit) = self.client.tx.try_reserve() {
            send_after(permit, out, Cmd::Unsub(self.sid));
        }
    }
}

impl Client {
    /// Connect using standard `LDP_*` environment variables (see [`Options::from_env`]).
    pub async fn connect_from_env() -> Result<Client, Error> {
        Self::connect(Options::from_env()?).await
    }

    /// Connect for an explicit namespace-admin bootstrap/provisioning session
    /// using `LDP_ADMIN_TOKEN` (or `LDP_USER` + `LDP_PASSWORD`; see
    /// [`Options::admin_from_env`]).
    pub async fn connect_admin_from_env() -> Result<Client, Error> {
        Self::connect(Options::admin_from_env()?).await
    }

    /// Connect to the first seed that answers. Fails if none does, or if the
    /// credentials are refused.
    pub async fn connect(opts: Options) -> Result<Client, Error> {
        if opts.seeds.is_empty() {
            return Err(Error::Invalid("no seed nodes given".into()));
        }
        if let Some(e) = &opts.invalid {
            return Err(Error::Invalid(e.clone()));
        }
        if opts.pin.is_none() {
            return Err(Error::Invalid(NO_PIN.into()));
        }
        let (tx, rx) = mpsc::channel(1024);
        let shared = Arc::new(Shared::default());
        let (first_tx, first_rx) = oneshot::channel();
        let options = Arc::new(opts.clone());
        tokio::spawn(run(opts, shared.clone(), rx, first_tx));
        first_rx.await.map_err(|_| Error::Closed)??;
        Ok(Client { tx, shared, opts: options, peers: Arc::default(), peers_snap: Arc::default() })
    }

    /// Publish a message. Returns once it is queued for the connection; use
    /// [`Client::flush`] to wait until the server has processed it.
    pub async fn publish(&self, subject: &str, payload: impl AsRef<[u8]>) -> Result<(), Error> {
        self.publish_with(subject, &Headers::new(), payload).await
    }

    /// Publish a message with headers (for example `content-type`).
    pub async fn publish_with(&self, subject: &str, headers: &Headers, payload: impl AsRef<[u8]>) -> Result<(), Error> {
        self.publish_message(subject, None, headers, payload.as_ref()).await
    }

    /// Publish a message that asks its receivers to answer on `reply`.
    pub async fn publish_with_reply(
        &self,
        subject: &str,
        reply: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
    ) -> Result<(), Error> {
        self.publish_message(subject, Some(reply), headers, payload.as_ref()).await
    }

    /// Publish a request and wait up to `timeout` for the first reply. The
    /// reply subject is in this client's inbox, which it subscribes to once.
    /// Subscribers and queue consumers alike can answer. Fails immediately
    /// with [`Error::NoResponders`] when no subscriber or queue receives
    /// `subject`.
    pub async fn request(&self, subject: &str, payload: impl AsRef<[u8]>, timeout: Duration) -> Result<Message, Error> {
        self.request_with(subject, &Headers::new(), payload, timeout).await
    }

    /// [`Client::request`], with headers.
    pub async fn request_with(
        &self,
        subject: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
        timeout: Duration,
    ) -> Result<Message, Error> {
        let inbox = self.inbox().await?;
        let token = self.shared.next_reply.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        self.shared.replies.lock().insert(token, tx);
        // Forget the request however this ends, also when cancelled.
        struct Waiting<'a>(&'a Shared, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.replies.lock().remove(&self.1);
            }
        }
        let _waiting = Waiting(&self.shared, token);
        self.publish_message(subject, Some(&format!("{inbox}.{token}")), headers, payload.as_ref()).await?;
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => {
                if reply.payload.is_empty()
                    && reply.headers.get(proto::STATUS_HEADER) == Some(proto::STATUS_NO_RESPONDERS)
                {
                    return Err(Error::NoResponders);
                }
                Ok(reply)
            }
            Ok(Err(_)) => Err(Error::Closed),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// Publish a stored request (confirmed into every collecting queue) and
    /// wait up to `timeout` for the first reply. Fails immediately with
    /// [`Error::NoResponders`] when neither a queue nor a live subscriber
    /// received `subject`.
    pub async fn request_stored(
        &self,
        subject: &str,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Message, Error> {
        self.request_stored_inner(subject, &Headers::new(), payload.as_ref(), msg_id, false, timeout).await
    }

    /// [`Client::request_stored`], with headers.
    pub async fn request_stored_with(
        &self,
        subject: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Message, Error> {
        self.request_stored_inner(subject, headers, payload.as_ref(), msg_id, false, timeout).await
    }

    /// Like [`Client::request_stored_with`], waiting for durable `fdatasync`
    /// on collecting queues before awaiting the reply.
    pub async fn request_stored_sync_with(
        &self,
        subject: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
        timeout: Duration,
    ) -> Result<Message, Error> {
        self.request_stored_inner(subject, headers, payload.as_ref(), msg_id, true, timeout).await
    }

    async fn request_stored_inner(
        &self,
        subject: &str,
        headers: &Headers,
        payload: &[u8],
        msg_id: Option<&str>,
        sync: bool,
        timeout: Duration,
    ) -> Result<Message, Error> {
        headers.validate().map_err(|e| Error::Invalid(e.into()))?;
        let inbox = self.inbox().await?;
        let token = self.shared.next_reply.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = oneshot::channel();
        self.shared.replies.lock().insert(token, tx);
        struct Waiting<'a>(&'a Shared, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                self.0.replies.lock().remove(&self.1);
            }
        }
        let _waiting = Waiting(&self.shared, token);
        let reply_subject = format!("{inbox}.{token}");
        let msg_id_str = msg_id.unwrap_or_default();
        let repeatable = msg_id.is_some();
        let stored = match self
            .queue_fast_publish_call(subject, Some(&reply_subject), msg_id_str, headers, payload, sync, repeatable)
            .await
        {
            Some(res) => res?,
            None => {
                let op = QueueOp::Publish {
                    subject: subject.to_string(),
                    reply: Some(reply_subject),
                    msg_id: msg_id_str.to_string(),
                    headers: headers.clone(),
                    payload: Bytes::copy_from_slice(payload),
                    sync,
                };
                self.queue_request("", op, repeatable).await?
            }
        };
        match stored {
            QueueReply::Stored { queues: 0, reached: 0 } => return Err(Error::NoResponders),
            QueueReply::Stored { .. } => {}
            _ => return Err(Error::Invalid("unexpected reply".into())),
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(reply)) => {
                if reply.payload.is_empty()
                    && reply.headers.get(proto::STATUS_HEADER) == Some(proto::STATUS_NO_RESPONDERS)
                {
                    return Err(Error::NoResponders);
                }
                Ok(reply)
            }
            Ok(Err(_)) => Err(Error::Closed),
            Err(_) => Err(Error::Timeout),
        }
    }

    /// The inbox prefix of this client, subscribed to (`<inbox>.*`) the
    /// first time it is needed. Replies are handed to the waiting requests
    /// by a task that ends with the connection.
    async fn inbox(&self) -> Result<&str, Error> {
        let inbox = self
            .shared
            .inbox
            .get_or_try_init(|| async {
                let inbox = proto::new_inbox();
                let sid = self.shared.next_sid.fetch_add(1, Ordering::Relaxed) + 1;
                let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
                self.cmd(Cmd::Sub { sid, pattern: format!("{inbox}.*"), tx }).await?;
                // Holds the shared state only, not a sender: the client still
                // closes when the last handle is dropped.
                let shared = Arc::downgrade(&self.shared);
                tokio::spawn(async move {
                    while let Some(msg) = rx.recv().await {
                        let Some(shared) = shared.upgrade() else {
                            return;
                        };
                        let token = msg.subject.rsplit('.').next().and_then(|t| t.parse::<u64>().ok());
                        let waiting = token.and_then(|t| shared.replies.lock().remove(&t));
                        if let Some(tx) = waiting {
                            let _ = tx.send(msg);
                        }
                    }
                });
                Ok::<_, Error>(inbox)
            })
            .await?;
        Ok(inbox)
    }

    #[inline]
    fn current_trace(&self) -> Option<TraceContext> {
        self.opts.trace_context.as_ref().and_then(|f| f()).filter(TraceContext::is_sampled)
    }

    #[inline]
    fn supports_trace(&self) -> bool {
        self.shared.info.load().as_ref().is_some_and(|c| c.features & proto::FEAT_TRACE != 0)
    }

    async fn publish_message(
        &self,
        subject: &str,
        reply: Option<&str>,
        headers: &Headers,
        payload: &[u8],
    ) -> Result<(), Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::pub",
            "ldp.pub",
            "otel.kind" = "client",
            "messaging.system" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "messaging.destination.name" = subject,
            "messaging.operation.name" = "publish",
        );
        async move {
            if subject.is_empty() || subject.len() > u16::MAX as usize {
                return Err(Error::Invalid("invalid subject".into()));
            }
            if reply.is_some_and(|r| r.is_empty() || r.len() > u16::MAX as usize) {
                return Err(Error::Invalid("invalid reply subject".into()));
            }
            headers.validate().map_err(|e| Error::Invalid(e.into()))?;
            let trace = if self.supports_trace() { self.current_trace() } else { None };
            loop {
                let drained = self.shared.drained.notified();
                tokio::pin!(drained);
                drained.as_mut().enable();
                {
                    let mut out = self.shared.out.lock();
                    if out.len() < MAX_PENDING {
                        let was_empty = out.is_empty();
                        if let Some(ref tc) = trace {
                            proto::encode_trace_into(
                                &mut out,
                                &tc.traceparent,
                                tc.tracestate.as_deref().unwrap_or(""),
                            );
                        }
                        proto::encode_pub(&mut out, subject, reply, headers, payload);
                        drop(out);
                        if was_empty {
                            self.shared.wake.notify_one();
                        }
                        return Ok(());
                    }
                }
                tokio::select! {
                    _ = drained => {}
                    _ = self.tx.closed() => return Err(Error::Closed),
                }
            }
        }
        .instrument(span)
        .await
    }

    /// Subscribe to a subject or pattern (`*` matches one token, `>` the rest).
    pub async fn subscribe(&self, pattern: &str) -> Result<Subscription, Error> {
        let sid = self.shared.next_sid.fetch_add(1, Ordering::Relaxed) + 1;
        let (tx, rx) = mpsc::unbounded_channel();
        self.cmd(Cmd::Sub { sid, pattern: pattern.to_string(), tx }).await?;
        Ok(Subscription { sid, rx, client: self.clone(), drained: false })
    }

    /// Wait until the server has processed everything sent so far.
    pub async fn flush(&self) -> Result<(), Error> {
        let (tx, rx) = oneshot::channel();
        self.cmd(Cmd::Flush(tx)).await?;
        rx.await.map_err(|_| Error::Disconnected)
    }

    /// The cluster's nodes, as last reported by the server.
    pub fn nodes(&self) -> Vec<NodeAddr> {
        self.shared.nodes.load().to_vec()
    }

    /// What the server said when this client last connected.
    pub fn info(&self) -> Option<Connected> {
        self.shared.info.load().as_deref().cloned()
    }

    /// The last error the server reported (for example a refused publish),
    /// cleared by reading it.
    pub fn take_error(&self) -> Option<String> {
        self.shared.last_error.lock().take()
    }

    /// A KV store of this connection's namespace.
    pub fn kv_store(&self, name: &str) -> KvStore {
        KvStore { client: self.clone(), name: name.to_string() }
    }

    /// The older name of [`Client::kv_store`].
    #[deprecated(note = "use `kv_store`")]
    pub fn kv(&self, name: &str) -> KvStore {
        self.kv_store(name)
    }

    /// The older way to write [`KvStore::batch`]: every item names the same KV
    /// store.
    #[deprecated(note = "use `kv_store(name).batch(…)`")]
    pub async fn kv_batch(&self, items: Vec<BatchItem>) -> Result<Vec<u64>, Error> {
        self.kv_batch_with(items, false).await
    }

    /// The older way to write [`KvStore::batch_sync`].
    #[deprecated(note = "use `kv_store(name).batch_sync(…)`")]
    pub async fn kv_batch_sync(&self, items: Vec<BatchItem>) -> Result<Vec<u64>, Error> {
        self.kv_batch_with(items, true).await
    }

    async fn kv_batch_with(&self, items: Vec<BatchItem>, sync: bool) -> Result<Vec<u64>, Error> {
        let kv = items.first().map(|i| i.kv.clone()).ok_or_else(|| Error::Invalid("empty batch".into()))?;
        let span = tracing::debug_span!(
            target: "ldp_client::kv",
            "ldp.kv.batch",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "db.collection.name" = %kv,
            "db.operation.name" = "batch",
        );
        async move {
            for item in &items {
                if let Some(ttl) = item.ttl {
                    whole_secs::<u32>("ttl", ttl)?;
                }
            }
            match self.kv_request(&kv, KvOp::Batch { items, sync }).await? {
                KvReply::Versions(versions) => Ok(versions),
                _ => Err(Error::Invalid("unexpected reply".into())),
            }
        }
        .instrument(span)
        .await
    }

    fn kv_error(code: u8, message: String) -> Error {
        match code {
            proto::KV_NOT_FOUND => Error::NotFound(message),
            proto::KV_PERMISSION => Error::Refused(message),
            proto::KV_CONFLICT => Error::Conflict(message),
            proto::KV_UNKNOWN => Error::Unknown(message),
            proto::KV_FULL => Error::Full(message),
            _ => Error::Invalid(message),
        }
    }

    /// Send a single-request KV frame straight over the leader's cached
    /// `LiveConn` without cloning `KvOp` or hopping through the session command
    /// channel. Returns `None` when the caller should fall back to `kv_request`
    /// (unestablished peer, disconnected pre-send or repeatable read, `KV_MOVED`,
    /// or `KV_UNAVAILABLE`).
    async fn kv_fast_call(
        &self,
        kv: &str,
        is_write: bool,
        encode: impl FnOnce(&mut BytesMut, u32),
    ) -> Option<Result<KvReply, Error>> {
        self.kv_fast_call_with(kv, is_write, false, encode).await
    }

    async fn kv_fast_call_with(
        &self,
        kv: &str,
        is_write: bool,
        stale: bool,
        encode: impl FnOnce(&mut BytesMut, u32),
    ) -> Option<Result<KvReply, Error>> {
        if self.tx.is_closed() {
            return Some(Err(Error::Closed));
        }
        let target = if stale {
            self.via_reader_fast(proto::ROUTE_KV, kv)?
        } else {
            self.via_fast(proto::ROUTE_KV, kv)?
        };
        let peer_shared: &Shared = &target;
        let live = peer_shared.live.load_full()?;
        if live.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_id = next_req_id(&live.next_id);
        let (tx, rx) = oneshot::channel();
        if !live.insert_kv_pending(req_id, tx) {
            return None;
        }
        struct PendingGuard<'a>(&'a LiveConn, u32, bool);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                if !self.2 {
                    self.0.remove_kv_pending(self.1);
                }
            }
        }
        let mut guard = PendingGuard(&live, req_id, false);
        let trace = if live.supports_trace { self.current_trace() } else { None };
        let my_seq = {
            let mut out = live.out.lock();
            if live.closed.load(Ordering::Acquire) {
                return None;
            }
            out.enqueue_seq += 1;
            if let Some(ref tc) = trace {
                proto::encode_trace_into(&mut out.buf, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
            }
            encode(&mut out.buf, req_id);
            out.enqueue_seq
        };
        if live.flush(my_seq, peer_shared).await.is_err() {
            return if is_write { Some(Err(Error::Unknown("disconnected".into()))) } else { None };
        }
        let res = match rx.await {
            Ok(res) => {
                guard.2 = true;
                res
            }
            Err(_) => {
                guard.2 = true;
                Err(Error::Disconnected)
            }
        };
        match res {
            Ok(KvReply::Error { code: proto::KV_MOVED, message }) => {
                self.moved(proto::ROUTE_KV, kv, &message);
                None
            }
            Ok(KvReply::Error { code: proto::KV_UNAVAILABLE, .. }) => None,
            Ok(KvReply::Error { code, message }) => Some(Err(Self::kv_error(code, message))),
            Ok(reply) => Some(Ok(reply)),
            Err(Error::Disconnected) => {
                if is_write {
                    Some(Err(Error::Unknown("disconnected".into())))
                } else {
                    None
                }
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Send a key-value request. A request the cluster could not take
    /// (during a failover, say) is tried again for a few seconds; one whose
    /// outcome is unknown is not.
    async fn kv_request(&self, kv: &str, op: KvOp) -> Result<KvReply, Error> {
        self.kv_request_for(kv, op, KV_RETRY_FOR).await
    }

    async fn kv_request_for(&self, kv: &str, op: KvOp, retry_for: Duration) -> Result<KvReply, Error> {
        let mut deadline: Option<tokio::time::Instant> = None;
        let mut wait = Duration::from_millis(50);
        let mut hops = 0;
        let stale = op.is_stale();
        let trace = self.current_trace();
        loop {
            if self.tx.is_closed() {
                return Err(Error::Closed);
            }
            let (tx, rx) = oneshot::channel();
            let via = if stale {
                self.via_reader(proto::ROUTE_KV, kv).await
            } else {
                self.via(proto::ROUTE_KV, kv).await
            };
            let retry = match via.cmd(Cmd::Kv { kv: kv.to_string(), op: op.clone(), trace: trace.clone(), tx }).await {
                Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                Err(_) => Error::Disconnected,
                Ok(()) => match rx.await {
                    Ok(Ok(KvReply::Error { code: proto::KV_MOVED, message })) => {
                        self.moved(proto::ROUTE_KV, kv, &message);
                        hops += 1;
                        if hops <= 3 && !message.is_empty() {
                            continue;
                        }
                        Error::Unavailable(format!("the KV store moved to {message}"))
                    }
                    Ok(Ok(KvReply::Error { code: proto::KV_UNAVAILABLE, message })) => Error::Unavailable(message),
                    Ok(Ok(KvReply::Error { code, message })) => {
                        return Err(Self::kv_error(code, message));
                    }
                    Ok(Ok(reply)) => return Ok(reply),
                    // The connection dropped with the request in flight. A read
                    // can be repeated; a write may have happened.
                    Ok(Err(_)) | Err(_) if op.is_write() => return Err(Error::Unknown("disconnected".into())),
                    Ok(Err(_)) | Err(_) => Error::Disconnected,
                },
            };
            let now = tokio::time::Instant::now();
            let d = *deadline.get_or_insert_with(|| now + retry_for);
            if now + wait > d {
                return Err(retry);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_millis(500));
        }
    }

    async fn search_fast_call(
        &self,
        catalog: Option<&str>,
        is_read: bool,
        body: &Bytes,
    ) -> Option<Result<searchwire::SearchReply, Error>> {
        if self.tx.is_closed() {
            return Some(Err(Error::Closed));
        }
        if !self.shared.out.lock().is_empty() {
            return None;
        }
        let target = if let Some(cat) = catalog {
            if is_read {
                self.via_reader_fast(proto::ROUTE_SEARCH, cat)?
            } else {
                self.via_fast(proto::ROUTE_SEARCH, cat)?
            }
        } else {
            FastTarget::Peer(self.shared.clone())
        };
        let shared: &Shared = &target;
        let live = shared.live.load_full()?;
        if live.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_id = next_req_id(&live.next_id);
        let (tx, rx) = oneshot::channel();
        if !live.insert_search_pending(req_id, tx) {
            return None;
        }
        struct SearchPendingGuard<'a>(&'a LiveConn, u32, bool);
        impl Drop for SearchPendingGuard<'_> {
            fn drop(&mut self) {
                if !self.2 {
                    self.0.remove_search_pending(self.1);
                }
            }
        }
        let mut guard = SearchPendingGuard(&live, req_id, false);
        let trace = if live.supports_trace { self.current_trace() } else { None };
        let my_seq = {
            let mut out = live.out.lock();
            if live.closed.load(Ordering::Acquire) {
                return None;
            }
            out.enqueue_seq += 1;
            if let Some(ref tc) = trace {
                proto::encode_trace_into(&mut out.buf, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
            }
            proto::encode_search_req(&mut out.buf, req_id, body);
            out.enqueue_seq
        };
        if live.flush(my_seq, shared).await.is_err() {
            return Some(Err(if is_read { Error::Disconnected } else { Error::Unknown("disconnected".into()) }));
        }
        let res = match rx.await {
            Ok(r) => {
                guard.2 = true;
                r
            }
            Err(_) => {
                guard.2 = true;
                return Some(Err(if is_read { Error::Disconnected } else { Error::Unknown("disconnected".into()) }));
            }
        };
        Some(res.map_err(|e| Error::Invalid(e.to_string())))
    }

    /// Execute a native binary search operation against this connection's
    /// namespace. Reads route round-robin to caught-up search readers of the
    /// target catalog; writes route to that catalog's leader. Transient
    /// unavailability (and disconnects on reads or idempotent ops) are retried
    /// automatically.
    pub async fn search_op(&self, op: SearchOp) -> Result<SearchReply, Error> {
        let is_read = op.is_read();
        let is_idempotent = op.is_idempotent();
        let catalog = op.catalog().map(str::to_string);
        let span = tracing::info_span!(
            target: "ldp_client::search",
            "ldp.search",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "ldp.catalog" = catalog.as_deref().unwrap_or(""),
            "db.operation.name" = if is_read { "search" } else { "search.write" },
        );
        async move {
            let encoded = op.encode();
            let retry_for = if matches!(op, SearchOp::EnsureCollection { .. }) {
                Duration::from_secs(10)
            } else {
                SEARCH_RETRY_FOR
            };
            let mut deadline: Option<tokio::time::Instant> = None;
            let mut wait = Duration::from_millis(50);
            loop {
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                let attempt = if let Some(res) = self.search_fast_call(catalog.as_deref(), is_read, &encoded).await {
                    res
                } else {
                    let (tx, rx) = oneshot::channel();
                    let via = match catalog.as_deref() {
                        Some(cat) if is_read => self.via_reader(proto::ROUTE_SEARCH, cat).await,
                        Some(cat) => self.via(proto::ROUTE_SEARCH, cat).await,
                        None => self.clone(),
                    };
                    let trace = self.current_trace();
                    match via.cmd(Cmd::Search { body: encoded.clone(), trace, tx }).await {
                        Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                        Err(e) => Err(e),
                        Ok(()) => match rx.await {
                            Ok(Ok(reply)) => Ok(reply),
                            Ok(Err(e)) => Err(Error::Invalid(e.to_string())),
                            Err(_) if !is_idempotent => return Err(Error::Unknown("disconnected".into())),
                            Err(_) => Err(Error::Disconnected),
                        },
                    }
                };
                let retry_err = match attempt {
                    Ok(SearchReply::Error(ref e)) if e.code == searchwire::SEARCH_UNAVAILABLE => {
                        Err(search_wire_error(e.clone()))
                    }
                    Ok(reply) => return Ok(reply),
                    Err(Error::Unknown(m)) if is_idempotent && m == "disconnected" => Err(Error::Disconnected),
                    Err(Error::Disconnected) if is_idempotent => Err(Error::Disconnected),
                    Err(e) => return Err(e),
                };
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                let now = tokio::time::Instant::now();
                let d = *deadline.get_or_insert_with(|| now + retry_for);
                if now + wait > d {
                    return retry_err;
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_millis(500));
            }
        }
        .instrument(span)
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn sql_fast_call(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
        begin: bool,
    ) -> Option<Result<sqlwire::SqlAnswer, Error>> {
        if self.tx.is_closed() {
            return Some(Err(Error::Closed));
        }
        if database.len() > u16::MAX as usize || !self.shared.out.lock().is_empty() {
            return None;
        }
        let target = if stale {
            self.via_reader_fast(proto::ROUTE_DB, database)?
        } else {
            self.via_fast(proto::ROUTE_DB, database)?
        };
        let shared: &Shared = &target;
        let live = shared.live.load_full()?;
        if live.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_id = next_req_id(&live.next_id);
        let (tx, rx) = oneshot::channel();
        if !live.insert_sql_pending(req_id, tx) {
            return None;
        }
        struct SqlPendingGuard<'a>(&'a LiveConn, u32, bool);
        impl Drop for SqlPendingGuard<'_> {
            fn drop(&mut self) {
                if !self.2 {
                    self.0.remove_sql_pending(self.1);
                }
            }
        }
        let mut guard = SqlPendingGuard(&live, req_id, false);
        let trace = if live.supports_trace { self.current_trace() } else { None };
        let my_seq = {
            let mut out = live.out.lock();
            if live.closed.load(Ordering::Acquire) {
                return None;
            }
            out.enqueue_seq += 1;
            if let Some(ref tc) = trace {
                proto::encode_trace_into(&mut out.buf, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
            }
            proto::encode_sql_req_with_flags(&mut out.buf, req_id, database, session, sql, params, stale, min_lsn, begin);
            out.enqueue_seq
        };
        if live.flush(my_seq, shared).await.is_err() {
            return Some(Err(Error::Unknown("disconnected".into())));
        }
        let res = match rx.await {
            Ok(r) => {
                guard.2 = true;
                r
            }
            Err(_) => {
                guard.2 = true;
                return Some(Err(Error::Unknown("disconnected".into())));
            }
        };
        Some(res.map_err(|e| Error::Invalid(e.to_string())))
    }

    pub(crate) fn supports_sql_begin(&self) -> bool {
        self.info().is_some_and(|c| c.features & proto::FEAT_SQL_BEGIN != 0)
    }

    pub(crate) async fn sql_query(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
    ) -> Result<sqlwire::SqlAnswer, Error> {
        self.sql_query_with_flags(database, sql, params, session, false, None, false).await
    }

    pub(crate) async fn sql_query_with_lsn(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
    ) -> Result<sqlwire::SqlAnswer, Error> {
        self.sql_query_with_flags(database, sql, params, session, stale, min_lsn, false).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn sql_query_with_flags(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
        begin: bool,
    ) -> Result<sqlwire::SqlAnswer, Error> {
        let span = tracing::info_span!(
            target: "ldp_client::sql",
            "ldp.sql",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "ldp.database" = database,
            "db.operation.name" = "sql",
            "db.query.text" = self.opts.record_sql_text.then_some(sql),
        );
        async move {
            let mut deadline: Option<tokio::time::Instant> = None;
            let mut wait = Duration::from_millis(50);
            loop {
                let a = self.sql_once(database, sql, params, session, stale, min_lsn, begin).await?;
                if session.is_some() || !refused_not_run(&a) {
                    return Ok(a);
                }
                let now = tokio::time::Instant::now();
                let d = *deadline.get_or_insert_with(|| now + SQL_RETRY_FOR);
                if now + wait > d {
                    return Ok(a);
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_millis(500));
            }
        }
        .instrument(span)
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn sql_once(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
        begin: bool,
    ) -> Result<sqlwire::SqlAnswer, Error> {
        if let Some(res) = self.sql_fast_call(database, sql, params, session, stale, min_lsn, begin).await {
            return res;
        }
        let target = if stale {
            self.via_reader(proto::ROUTE_DB, database).await
        } else {
            self.via(proto::ROUTE_DB, database).await
        };
        let body = sqlwire::encode_request_with_flags(session, sql, params, stale, min_lsn, begin);
        let trace = self.current_trace();
        let (tx, rx) = oneshot::channel();
        target.cmd(Cmd::Sql { database: database.to_string(), body, trace, tx }).await?;
        let res = rx.await.map_err(|_| Error::Unknown("disconnected".into()))?;
        res.map_err(|e| Error::Invalid(e.to_string()))
    }

    async fn sql_stream_once(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
    ) -> Result<(mpsc::UnboundedReceiver<Result<SqlStreamMsg, proto::ProtoError>>, SqlCancelHandle), Error> {
        if self.tx.is_closed() {
            return Err(Error::Closed);
        }
        if database.len() <= u16::MAX as usize && self.shared.out.lock().is_empty() {
            let fast_target = if stale {
                self.via_reader_fast(proto::ROUTE_DB, database)
            } else {
                self.via_fast(proto::ROUTE_DB, database)
            };
            if let Some(shared) = fast_target
                && let Some(live) = shared.live.load_full()
                && !live.closed.load(Ordering::Acquire)
            {
                let req_id = next_req_id(&live.next_id);
                let (tx, rx) = mpsc::unbounded_channel();
                if live.insert_sql_stream(req_id, tx) {
                    let trace = if live.supports_trace { self.current_trace() } else { None };
                    let my_seq = {
                        let mut out = live.out.lock();
                        if live.closed.load(Ordering::Acquire) {
                            live.remove_sql_pending(req_id);
                            None
                        } else {
                            out.enqueue_seq += 1;
                            if let Some(ref tc) = trace {
                                proto::encode_trace_into(
                                    &mut out.buf,
                                    &tc.traceparent,
                                    tc.tracestate.as_deref().unwrap_or(""),
                                );
                            }
                            proto::encode_sql_req_with_lsn(
                                &mut out.buf,
                                req_id,
                                database,
                                session,
                                sql,
                                params,
                                stale,
                                min_lsn,
                            );
                            Some(out.enqueue_seq)
                        }
                    };
                    if let Some(seq) = my_seq {
                        if live.flush(seq, &shared).await.is_err() {
                            live.remove_sql_pending(req_id);
                            return Err(Error::Unknown("disconnected".into()));
                        }
                        let shared_arc = match shared {
                            FastTarget::Local(_) => self.shared.clone(),
                            FastTarget::Peer(s) => s,
                        };
                        let cancel = SqlCancelHandle {
                            shared: shared_arc,
                            req_id: Arc::new(AtomicU32::new(req_id)),
                        };
                        return Ok((rx, cancel));
                    }
                }
            }
        }
        let target = if stale {
            self.via_reader(proto::ROUTE_DB, database).await
        } else {
            self.via(proto::ROUTE_DB, database).await
        };
        let body = sqlwire::encode_request_with_lsn(session, sql, params, stale, min_lsn);
        let trace = self.current_trace();
        let (tx, rx) = mpsc::unbounded_channel();
        let req_id_out = Arc::new(AtomicU32::new(0));
        let cancel = SqlCancelHandle { shared: target.shared.clone(), req_id: req_id_out.clone() };
        target.cmd(Cmd::SqlStream { database: database.to_string(), body, trace, tx, req_id_out }).await?;
        Ok((rx, cancel))
    }

    /// Run `sql` with `params` on `database` and stream results in row batches
    /// (~512 KiB per wire frame; oversized single rows arrive as 1-row batches).
    ///
    pub(crate) async fn sql_stream(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
    ) -> Result<SqlStream, Error> {
        self.sql_stream_with_lsn(database, sql, params, session, false, None).await
    }

    pub(crate) async fn sql_stream_with_lsn(
        &self,
        database: &str,
        sql: &str,
        params: &[sqlwire::SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
    ) -> Result<SqlStream, Error> {
        let span = tracing::info_span!(
            target: "ldp_client::sql",
            "ldp.sql",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "ldp.database" = database,
            "db.operation.name" = "sql.stream",
            "db.query.text" = self.opts.record_sql_text.then_some(sql),
        );
        async move {
            let mut deadline: Option<tokio::time::Instant> = None;
            let mut wait = Duration::from_millis(50);
            loop {
                let (mut rx, cancel) = self.sql_stream_once(database, sql, params, session, stale, min_lsn).await?;
                match rx.recv().await {
                    Some(Ok(SqlStreamMsg::Batch(batch))) => {
                        return Ok(SqlStream {
                            rx,
                            first: Some(SqlStreamMsg::Batch(batch)),
                            cancel: Some(cancel),
                            session: None,
                            lsn: None,
                            finished: false,
                        });
                    }
                    Some(Ok(SqlStreamMsg::Done { session, lsn })) => {
                        return Ok(SqlStream {
                            rx,
                            first: None,
                            cancel: None,
                            session,
                            lsn,
                            finished: true,
                        });
                    }
                    Some(Ok(SqlStreamMsg::Error(a))) => {
                        if session.is_none() && refused_not_run(&a) {
                            let now = tokio::time::Instant::now();
                            let d = *deadline.get_or_insert_with(|| now + SQL_RETRY_FOR);
                            if now + wait <= d {
                                tokio::time::sleep(wait).await;
                                wait = (wait * 2).min(Duration::from_millis(500));
                                continue;
                            }
                        }
                        return Err(sql_error(&a));
                    }
                    Some(Err(e)) => return Err(Error::Invalid(e.to_string())),
                    None => return Err(Error::Unknown("disconnected".into())),
                }
            }
        }
        .instrument(span)
        .await
    }

    /// Namespace this client is bound to.
    pub fn namespace(&self) -> &str {
        &self.opts.namespace
    }

    /// Default SQL database configured on [`Options::database`], if any.
    pub fn default_database(&self) -> Option<&str> {
        self.opts.database.as_deref()
    }

    /// Run a declarative `read_write` application startup plan:
    /// verifies that all declared admin-provisioned containers exist (failing
    /// fast if any are missing), applies declared SQL migrations, ensures
    /// search collections inside their catalogs, and ensures schedules.
    pub async fn setup(&self, setup: Setup) -> Result<SetupReport, Error> {
        setup::run_setup(self, setup).await
    }

    /// Return an explicit namespace-admin handle ([`NamespaceAdmin`]) for
    /// provisioning or deleting durable infrastructure containers (databases,
    /// catalogs, KV stores, queues). Requires a namespace `admin` token.
    pub fn admin(&self) -> NamespaceAdmin<'_> {
        NamespaceAdmin::new(self)
    }

    /// Return a lightweight handle bound to a specific SQL `database` in this
    /// namespace. All SQL queries, streams, transactions, and migrations run
    /// through [`DatabaseHandle`].
    pub fn db(&self, database: impl Into<String>) -> DatabaseHandle {
        DatabaseHandle::new(self.clone(), database.into())
    }

    /// Return a [`DatabaseHandle`] bound to the client's default SQL database
    /// ([`Options::database`]), returning [`Error::Invalid`] if none is set.
    pub fn default_db(&self) -> Result<DatabaseHandle, Error> {
        let db = self
            .default_database()
            .ok_or_else(|| Error::Invalid("no default database configured on Options::database".into()))?;
        Ok(self.db(db))
    }

    /// Take a lock on `name` in this connection's namespace: for reading,
    /// shared with other readers, or for writing, alone or with up to
    /// `max_writers - 1` other writers ([`LockMode`]; like `RwLock`). A
    /// writer whose `max_writers` differs from the other writers' of the
    /// lock gets [`Error::Conflict`]. Waits up
    /// to `opts.wait` for it (zero: only if free now); `None` if it was not
    /// granted in that time. The lock renews its lease in the background
    /// until it is released or dropped; see [`Lock`].
    pub async fn lock(&self, name: &str, mode: LockMode, opts: LockOptions) -> Result<Option<Lock>, Error> {
        let lease_ms = whole_ms::<u32>("lease", opts.lease)?.max(1);
        let op = LockOp::Acquire {
            name: name.to_string(),
            mode,
            lease_ms,
            wait_ms: whole_ms("wait", opts.wait)?,
            owner: opts.owner.clone(),
            session: 0,
        };
        match self.lock_request(op, false).await? {
            LockReply::Granted { token, lease_ms } => Ok(Some(Lock::start(self.clone(), name, token, lease_ms))),
            LockReply::Busy => Ok(None),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// Open a lock session: one background renewal task keeps every lock
    /// acquired through the session alive, and closing or dropping the
    /// session releases all of them together in bounded batches.
    pub async fn lock_session(&self, opts: LockSessionOptions) -> Result<LockSession, Error> {
        let lease_ms = whole_ms::<u32>("lease", opts.lease)?.max(1);
        let op = LockOp::OpenSession { lease_ms, owner: opts.owner.clone() };
        match self.lock_request(op, false).await? {
            LockReply::Session { id, lease_ms } => Ok(LockSession::start(self.clone(), id, lease_ms, opts.owner)),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// List held or waited locks in the client's namespace, optionally
    /// restricted to names starting with `prefix`. Works with read-only tokens.
    pub async fn list_locks(&self, prefix: Option<&str>) -> Result<Vec<LockInfo>, Error> {
        let op = LockOp::List { prefix: prefix.unwrap_or_default().to_string() };
        match self.lock_request(op, true).await? {
            LockReply::List(locks) => Ok(locks),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// [`Client::lock`] for writing, waiting up to `wait`.
    pub async fn lock_write(&self, name: &str, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::write(), LockOptions { wait, ..Default::default() }).await
    }

    /// [`Client::lock`] for writing with up to `max_writers` writers at a
    /// time, waiting up to `wait`: a counting lock, to cap how many run in
    /// parallel.
    pub async fn lock_writers(&self, name: &str, max_writers: u32, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::writers(max_writers), LockOptions { wait, ..Default::default() }).await
    }

    /// [`Client::lock`] for reading, waiting up to `wait`.
    pub async fn lock_read(&self, name: &str, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::Read, LockOptions { wait, ..Default::default() }).await
    }

    /// Send a lock request to the namespace's lock leader. One the cluster
    /// could not take is tried again for up to 20 s; an acquire whose
    /// outcome is unknown is not (`repeatable` for the others).
    async fn lock_request(&self, op: LockOp, repeatable: bool) -> Result<LockReply, Error> {
        let op_name = match &op {
            LockOp::Acquire { .. } => "acquire",
            LockOp::Renew { .. } => "renew",
            LockOp::Release { .. } => "release",
            LockOp::OpenSession { .. } => "open_session",
            LockOp::RenewSession { .. } => "renew_session",
            LockOp::CloseSession { .. } => "close_session",
            LockOp::List { .. } => "list",
        };
        let span = tracing::info_span!(
            target: "ldp_client::lock",
            "ldp.lock",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "db.operation.name" = op_name,
        );
        async move {
            let repeatable = repeatable || !matches!(op, LockOp::Acquire { .. } | LockOp::OpenSession { .. });
            // Longer than a new leader takes to be chosen when the old one's
            // node goes away (about ten seconds).
            let mut deadline: Option<tokio::time::Instant> = None;
            let mut wait = Duration::from_millis(50);
            let mut hops = 0;
            let trace = self.current_trace();
            loop {
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                let (tx, rx) = oneshot::channel();
                let via = self.via(proto::ROUTE_LOCKS, "").await;
                let retry = match via.cmd(Cmd::Lock { op: op.clone(), trace: trace.clone(), tx }).await {
                    Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                    Err(_) => Error::Disconnected,
                    Ok(()) => match rx.await {
                        Ok(LockReply::Error { code: proto::KV_MOVED, message }) => {
                            self.moved(proto::ROUTE_LOCKS, "", &message);
                            hops += 1;
                            if hops <= 3 && !message.is_empty() {
                                continue;
                            }
                            Error::Unavailable(format!("the locks moved to {message}"))
                        }
                        Ok(LockReply::Error { code: proto::KV_UNAVAILABLE, message }) => Error::Unavailable(message),
                        Ok(LockReply::Error { code, message }) => {
                            return Err(match code {
                                proto::KV_NOT_FOUND => Error::NotFound(message),
                                proto::KV_PERMISSION => Error::Refused(message),
                                proto::KV_UNKNOWN => Error::Unknown(message),
                                proto::KV_FULL => Error::Full(message),
                                proto::KV_CONFLICT => Error::Conflict(message),
                                _ => Error::Invalid(message),
                            });
                        }
                        Ok(reply) => return Ok(reply),
                        Err(_) if !repeatable => return Err(Error::Unknown("disconnected".into())),
                        Err(_) => Error::Disconnected,
                    },
                };
                let now = tokio::time::Instant::now();
                let d = *deadline.get_or_insert_with(|| now + Duration::from_secs(20));
                if now + wait > d {
                    return Err(retry);
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_millis(500));
            }
        }
        .instrument(span)
        .await
    }

    /// Handle for a search catalog in this connection's namespace.
    pub fn catalog(&self, name: impl Into<String>) -> Catalog {
        Catalog { client: self.clone(), name: name.into() }
    }

    /// Run several search queries in one round trip (across collections, catalogs, or namespaces).
    pub async fn multi_search(&self, searches: Vec<MultiSearchItem>) -> Result<Vec<Result<SearchResult, Error>>, Error> {
        match self.search_op(SearchOp::MultiSearch { searches }).await? {
            SearchReply::MultiSearchResult { results } => {
                Ok(results.into_iter().map(|r| r.map_err(search_wire_error)).collect())
            }
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Send a namespace resource management request (`GET`/`PUT`/`DELETE`
    /// under `/kvs`, `/queues`, `/databases`) over the binary protocol.
    /// Retries transient 503/disconnects for up to 10 s because these
    /// operations are idempotent.
    pub async fn admin_request(&self, method: &str, path: &str, body: Bytes) -> Result<AdminAnswer, Error> {
        self.admin_request_with_timeout(method, path, body, Duration::from_secs(10)).await
    }

    /// Like [`Client::admin_request`], with an explicit retry budget for transient `503` /
    /// disconnects (useful for long-poll waits longer than 10s).
    pub async fn admin_request_with_timeout(
        &self,
        method: &str,
        path: &str,
        body: Bytes,
        retry_for: Duration,
    ) -> Result<AdminAnswer, Error> {
        let span = tracing::info_span!(
            target: "ldp_client::admin",
            "ldp.admin",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "http.request.method" = method,
            "url.path" = path,
        );
        async move {
            let repeatable = method.eq_ignore_ascii_case("GET")
                || method.eq_ignore_ascii_case("HEAD")
                || method.eq_ignore_ascii_case("PUT")
                || method.eq_ignore_ascii_case("DELETE")
                || (method.eq_ignore_ascii_case("POST") && (path.ends_with("/describe") || path.ends_with("/wait")));
            let deadline = tokio::time::Instant::now() + retry_for;
            let mut wait = Duration::from_millis(50);
            let trace = self.current_trace();
            loop {
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                let (tx, rx) = oneshot::channel();
                let err = match self
                    .cmd(Cmd::Admin {
                        method: method.to_string(),
                        path: path.to_string(),
                        body: body.clone(),
                        trace: trace.clone(),
                        tx,
                    })
                    .await
                {
                    Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                    Err(e) => e,
                    Ok(()) => match rx.await {
                        Ok(answer) if answer.status != 503 => return Ok(answer),
                        Ok(answer) => admin_error(answer),
                        Err(_) if !repeatable => return Err(Error::Unknown("disconnected".into())),
                        Err(_) => Error::Disconnected,
                    },
                };
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                if tokio::time::Instant::now() + wait > deadline {
                    return Err(err);
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_millis(500));
            }
        }
        .instrument(span)
        .await
    }

    /// The older way to write [`DatabaseHandle::outbox_status`].
    #[deprecated(note = "use `db(name).outbox_status()`")]
    pub async fn outbox_status(&self, database: &str) -> Result<OutboxStatus, Error> {
        self.db(database).outbox_status().await
    }

    /// The older way to write [`DatabaseHandle::syncs_status`].
    #[deprecated(note = "use `db(name).syncs_status()`")]
    pub async fn syncs_status(&self, database: &str) -> Result<SyncsStatus, Error> {
        self.db(database).syncs_status().await
    }

    /// The older way to write [`DatabaseHandle::wait_outbox`].
    #[deprecated(note = "use `db(name).wait_outbox(…)`")]
    pub async fn wait_outbox(&self, database: &str, opts: &WaitOutboxOptions) -> Result<WaitOutboxResult, Error> {
        self.db(database).wait_outbox(opts).await
    }

    /// The older way to write [`DatabaseHandle::wait_sync`].
    #[deprecated(note = "use `db(name).wait_sync(…)`")]
    pub async fn wait_sync(
        &self,
        database: &str,
        sync: &str,
        opts: &WaitSyncOptions,
    ) -> Result<WaitOutboxResult, Error> {
        self.db(database).wait_sync(sync, opts).await
    }

    /// Publish `payload` to `subject` later: after `opts.delay`, or at
    /// `opts.at`. The namespace's timers keep it (durably, replicated) and
    /// publish it when it is due, like [`Client::publish_stored`]: to the
    /// subject's subscribers and into the queues that collect it, with the
    /// header `ldp-tick` (when it was due, ms since the epoch). It is never
    /// sent early; it may be late by a leader election. A non-empty
    /// `opts.msg_id` replaces a message waiting with that id (and can take it
    /// back, [`Client::cancel_delayed`]). Answers once it is kept.
    pub async fn publish_delayed(
        &self,
        subject: &str,
        payload: impl Into<Bytes>,
        opts: DelayOptions,
    ) -> Result<Delayed, Error> {
        let op = TimerOp::Delay {
            subject: subject.to_string(),
            reply: opts.reply,
            msg_id: opts.msg_id,
            headers: opts.headers,
            payload: payload.into(),
            delay_ms: whole_ms("delay", opts.delay)?,
            at: opts.at,
            sync: opts.sync,
        };
        match self.timer_request(op).await? {
            TimerReply::Delayed { at, replaced } => Ok(Delayed { at, replaced }),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// [`Client::publish_delayed`] after `delay`.
    pub async fn publish_after(&self, subject: &str, delay: Duration, payload: impl Into<Bytes>) -> Result<Delayed, Error> {
        self.publish_delayed(subject, payload, DelayOptions { delay, ..Default::default() }).await
    }

    /// Take back the delayed message waiting with `msg_id`: false if none was.
    pub async fn cancel_delayed(&self, msg_id: &str) -> Result<bool, Error> {
        match self.timer_request(TimerOp::Cancel { msg_id: msg_id.to_string() }).await? {
            TimerReply::Cancelled { found } => Ok(found),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// Send a timer request (any node takes it). One the cluster could not
    /// take is tried again for up to 10 s: a delayed publish with a message
    /// id is idempotent; one without may be kept twice if an answer is lost.
    async fn timer_request(&self, op: TimerOp) -> Result<TimerReply, Error> {
        let op_name = match &op {
            TimerOp::Delay { .. } => "delay",
            TimerOp::Cancel { .. } => "cancel",
        };
        let span = tracing::info_span!(
            target: "ldp_client::timer",
            "ldp.timer",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "db.operation.name" = op_name,
        );
        async move {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut wait = Duration::from_millis(50);
            let trace = self.current_trace();
            loop {
                if self.tx.is_closed() {
                    return Err(Error::Closed);
                }
                let (tx, rx) = oneshot::channel();
                let retry = match self.cmd(Cmd::Timer { op: op.clone(), trace: trace.clone(), tx }).await {
                    Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                    Err(e) => e,
                    Ok(()) => match rx.await {
                        Ok(TimerReply::Error { code: proto::KV_UNAVAILABLE, message }) => Error::Unavailable(message),
                        Ok(TimerReply::Error { code, message }) => {
                            return Err(match code {
                                proto::KV_NOT_FOUND => Error::NotFound(message),
                                proto::KV_PERMISSION => Error::Refused(message),
                                proto::KV_UNKNOWN => Error::Unknown(message),
                                proto::KV_FULL => Error::Full(message),
                                proto::KV_CONFLICT => Error::Conflict(message),
                                _ => Error::Invalid(message),
                            });
                        }
                        Ok(reply) => return Ok(reply),
                        Err(_) => Error::Disconnected,
                    },
                };
                if tokio::time::Instant::now() + wait > deadline {
                    return Err(retry);
                }
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_millis(500));
            }
        }
        .instrument(span)
        .await
    }

    /// Open a handle to schedule `name` in this namespace: create or update it,
    /// inspect it, pause and resume it, run it now, or delete it.
    pub fn schedule(&self, name: impl Into<String>) -> ScheduleHandle {
        ScheduleHandle { client: self.clone(), name: name.into() }
    }

    /// List the schedules of this namespace, with their state.
    pub async fn list_schedules(&self) -> Result<Vec<ScheduleInfo>, Error> {
        let answer = self.admin_request("GET", "/schedules", Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_schedule_list(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// The older way to write [`ScheduleHandle::ensure`].
    #[deprecated(note = "use `schedule(name).ensure(…)`")]
    pub async fn ensure_schedule(&self, name: &str, spec: ScheduleSpec) -> Result<AppliedSchedule, Error> {
        self.schedule(name).ensure(spec).await
    }

    /// The older way to write [`ScheduleHandle::info`].
    #[deprecated(note = "use `schedule(name).info()`")]
    pub async fn get_schedule(&self, name: &str) -> Result<Option<ScheduleInfo>, Error> {
        self.schedule(name).info().await
    }

    /// The older way to write [`ScheduleHandle::delete`].
    #[deprecated(note = "use `schedule(name).delete()`")]
    pub async fn delete_schedule(&self, name: &str) -> Result<bool, Error> {
        self.schedule(name).delete().await
    }

    /// The older way to write [`ScheduleHandle::pause`].
    #[deprecated(note = "use `schedule(name).pause()`")]
    pub async fn pause_schedule(&self, name: &str) -> Result<ScheduleInfo, Error> {
        self.schedule(name).pause().await
    }

    /// The older way to write [`ScheduleHandle::resume`].
    #[deprecated(note = "use `schedule(name).resume()`")]
    pub async fn resume_schedule(&self, name: &str) -> Result<ScheduleInfo, Error> {
        self.schedule(name).resume().await
    }

    /// The older way to write [`ScheduleHandle::run`].
    #[deprecated(note = "use `schedule(name).run()`")]
    pub async fn run_schedule(&self, name: &str) -> Result<ScheduleInfo, Error> {
        self.schedule(name).run().await
    }

    /// Declaratively ensure a KV store exists in this namespace with the
    /// specified settings (requires namespace `admin` role).
    ///
    /// Creates the KV store if missing, updates mutable settings (`ttl`,
    /// `max_bytes`, `when_full`, `tolerance`, `read_replicas`) if changed, or
    /// returns [`ResourceOutcome::Unchanged`]. Returns [`Error::Conflict`] if
    /// `tier` differs from the existing KV. Replication needs no setting:
    /// copies follow the eligible nodes.
    pub(crate) async fn ensure_kv_store(&self, name: &str, spec: KvStoreSpec) -> Result<AppliedKvStore, Error> {
        let answer = self.admin_request("PUT", &bound::admin_path(&["kvs", name]), Bytes::from(spec.to_json()?)).await?;
        if answer.is_success() {
            resources::parse_applied_kv(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Inspect one KV store in this namespace (`None` if it does not exist).
    pub async fn get_kv_store(&self, name: &str) -> Result<Option<KvStoreInfo>, Error> {
        let answer = self.admin_request("GET", &bound::admin_path(&["kvs", name]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_kv(&answer.body).map(Some).map_err(Error::Invalid)
        } else if answer.status == 404 {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// The older name of [`Client::get_kv_store`].
    #[deprecated(note = "use `get_kv_store`")]
    pub async fn get_kv(&self, name: &str) -> Result<Option<KvStoreInfo>, Error> {
        self.get_kv_store(name).await
    }

    /// The older name of [`Client::list_kv_stores`].
    #[deprecated(note = "use `list_kv_stores`")]
    pub async fn list_kvs(&self) -> Result<Vec<KvStoreInfo>, Error> {
        self.list_kv_stores().await
    }

    /// List KV stores in this namespace.
    pub async fn list_kv_stores(&self) -> Result<Vec<KvStoreInfo>, Error> {
        // The older path: servers up to 0.2.5 do not know `/kv-stores`.
        let answer = self.admin_request("GET", "/kvs", Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_kv_list(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete a KV store from this namespace (requires namespace `admin` role).
    /// Returns `Ok(true)` if deleted, or `Ok(false)` if it did not exist.
    pub(crate) async fn delete_kv_store(&self, name: &str) -> Result<bool, Error> {
        let answer = self.admin_request("DELETE", &bound::admin_path(&["kvs", name]), Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Declaratively ensure a queue exists in this namespace with the
    /// specified settings (requires namespace `admin` role).
    ///
    /// Creates the queue if missing, updates mutable settings (`subjects`,
    /// `tolerance`, `max_bytes`, `max_age`, `ack_wait`) if changed, or returns
    /// [`ResourceOutcome::Unchanged`]. Returns [`Error::Conflict`] if an
    /// immutable setting (`tier` or `latest_per_subject`) differs.
    pub(crate) async fn ensure_queue(&self, name: &str, spec: QueueSpec) -> Result<AppliedQueue, Error> {
        let answer = self.admin_request("PUT", &bound::admin_path(&["queues", name]), Bytes::from(spec.to_json()?)).await?;
        if answer.is_success() {
            resources::parse_applied_queue(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Inspect one queue in this namespace (`None` if it does not exist).
    pub async fn get_queue(&self, name: &str) -> Result<Option<QueueInfo>, Error> {
        let answer = self.admin_request("GET", &bound::admin_path(&["queues", name]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_queue(&answer.body).map(Some).map_err(Error::Invalid)
        } else if answer.status == 404 {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// List queues in this namespace (excluding internal key-value change feeds).
    pub async fn list_queues(&self) -> Result<Vec<QueueInfo>, Error> {
        let answer = self.admin_request("GET", "/queues", Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_queue_list(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete a queue from this namespace (requires namespace `admin` role).
    /// Returns `Ok(true)` if deleted, or `Ok(false)` if it did not exist.
    pub(crate) async fn delete_queue(&self, name: &str) -> Result<bool, Error> {
        let answer = self.admin_request("DELETE", &bound::admin_path(&["queues", name]), Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Declaratively ensure a SQL database exists in this namespace with the
    /// specified settings (requires namespace `admin` role).
    ///
    /// Creates the database if missing, updates `tolerance` and
    /// `read_replicas` if changed, or returns [`ResourceOutcome::Unchanged`].
    pub(crate) async fn ensure_database(&self, name: &str, spec: DatabaseSpec) -> Result<AppliedDatabase, Error> {
        let answer = self.admin_request("PUT", &bound::admin_path(&["databases", name]), Bytes::from(spec.to_json())).await?;
        if answer.is_success() {
            resources::parse_applied_database(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Inspect one SQL database in this namespace (`None` if it does not exist).
    pub async fn get_database(&self, name: &str) -> Result<Option<DatabaseInfo>, Error> {
        let answer = self.admin_request("GET", &bound::admin_path(&["databases", name]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_database(&answer.body).map(Some).map_err(Error::Invalid)
        } else if answer.status == 404 {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// List SQL databases in this namespace.
    pub async fn list_databases(&self) -> Result<Vec<DatabaseInfo>, Error> {
        let answer = self.admin_request("GET", "/databases", Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_database_list(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete a SQL database from this namespace (requires namespace `admin` role).
    /// Returns `Ok(true)` if deleted, or `Ok(false)` if it did not exist.
    pub(crate) async fn delete_database(&self, name: &str) -> Result<bool, Error> {
        let answer = self.admin_request("DELETE", &bound::admin_path(&["databases", name]), Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Declaratively ensure a search catalog exists in this namespace with the
    /// specified settings (requires namespace `admin` role).
    ///
    /// Creates the catalog if missing, updates `tolerance` and
    /// `read_replicas` if changed, or returns [`ResourceOutcome::Unchanged`].
    pub(crate) async fn ensure_catalog(&self, name: &str, spec: CatalogSpec) -> Result<AppliedCatalog, Error> {
        let answer = self.admin_request("PUT", &bound::admin_path(&["catalogs", name]), Bytes::from(spec.to_json())).await?;
        if answer.is_success() {
            resources::parse_applied_catalog(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Inspect one search catalog in this namespace (`None` if it does not exist).
    pub async fn get_catalog(&self, name: &str) -> Result<Option<CatalogInfo>, Error> {
        let answer = self.admin_request("GET", &bound::admin_path(&["catalogs", name]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_catalog(&answer.body).map(Some).map_err(Error::Invalid)
        } else if answer.status == 404 {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// List search catalogs in this namespace.
    pub async fn list_catalogs(&self) -> Result<Vec<CatalogInfo>, Error> {
        let answer = self.admin_request("GET", "/catalogs", Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_catalog_list(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete a search catalog from this namespace (requires namespace `admin` role).
    /// Returns `Ok(true)` if deleted, or `Ok(false)` if it did not exist.
    pub(crate) async fn delete_catalog(&self, name: &str) -> Result<bool, Error> {
        let answer = self.admin_request("DELETE", &bound::admin_path(&["catalogs", name]), Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Publish to a subject and wait until every queue that collects it has
    /// stored the message; returns how many did. With `msg_id`, the message
    /// replaces a kept one with the same id (so retrying after an uncertain
    /// outcome leaves one copy).
    pub async fn publish_stored(
        &self,
        subject: &str,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
    ) -> Result<u16, Error> {
        self.publish_stored_with(subject, &Headers::new(), payload, msg_id).await
    }

    /// Like [`Client::publish_stored`], waiting until every durable replica has
    /// `fdatasync`ed the message to disk before answering.
    pub async fn publish_stored_sync(
        &self,
        subject: &str,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
    ) -> Result<u16, Error> {
        self.publish_stored_sync_with(subject, &Headers::new(), payload, msg_id).await
    }

    /// [`Client::publish_stored`], with headers.
    pub async fn publish_stored_with(
        &self,
        subject: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
    ) -> Result<u16, Error> {
        self.publish_stored_inner(subject, headers, payload.as_ref(), msg_id, false).await
    }

    /// [`Client::publish_stored_sync`], with headers.
    pub async fn publish_stored_sync_with(
        &self,
        subject: &str,
        headers: &Headers,
        payload: impl AsRef<[u8]>,
        msg_id: Option<&str>,
    ) -> Result<u16, Error> {
        self.publish_stored_inner(subject, headers, payload.as_ref(), msg_id, true).await
    }

    async fn publish_stored_inner(
        &self,
        subject: &str,
        headers: &Headers,
        payload: &[u8],
        msg_id: Option<&str>,
        sync: bool,
    ) -> Result<u16, Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::queue",
            "ldp.queue.publish",
            "otel.kind" = "client",
            "messaging.system" = "ldp",
            "db.namespace" = %self.opts.namespace,
            "messaging.destination.name" = subject,
            "messaging.operation.name" = "publish",
        );
        async move {
            headers.validate().map_err(|e| Error::Invalid(e.into()))?;
            let msg_id_str = msg_id.unwrap_or_default();
            // Safe to repeat only with an id that makes the repeat a no-op.
            let repeatable = msg_id.is_some();
            if let Some(res) =
                self.queue_fast_publish_call(subject, None, msg_id_str, headers, payload, sync, repeatable).await
            {
                return match res? {
                    QueueReply::Stored { queues, .. } => Ok(queues),
                    _ => Err(Error::Invalid("unexpected reply".into())),
                };
            }
            let op = QueueOp::Publish {
                subject: subject.to_string(),
                reply: None,
                msg_id: msg_id_str.to_string(),
                headers: headers.clone(),
                payload: Bytes::copy_from_slice(payload),
                sync,
            };
            match self.queue_request("", op, repeatable).await? {
                QueueReply::Stored { queues, .. } => Ok(queues),
                _ => Err(Error::Invalid("unexpected reply".into())),
            }
        }
        .instrument(span)
        .await
    }

    fn queue_error(code: u8, message: String) -> Error {
        match code {
            proto::KV_NOT_FOUND => Error::NotFound(message),
            proto::KV_PERMISSION => Error::Refused(message),
            proto::KV_CONFLICT => Error::Conflict(message),
            proto::KV_FULL => Error::Full(message),
            proto::KV_UNKNOWN => Error::Unknown(message),
            _ => Error::Invalid(message),
        }
    }

    /// Send a stored publish straight over the cached `LiveConn` without
    /// allocating `QueueOp::Publish` or hopping through the session command
    /// channel. Returns `None` when the caller should fall back to
    /// `queue_request` (not connected yet, disconnected before send, or a
    /// retryable error).
    #[allow(clippy::too_many_arguments)]
    async fn queue_fast_publish_call(
        &self,
        subject: &str,
        reply: Option<&str>,
        msg_id: &str,
        headers: &Headers,
        payload: &[u8],
        sync: bool,
        repeatable: bool,
    ) -> Option<Result<QueueReply, Error>> {
        if self.tx.is_closed() {
            return Some(Err(Error::Closed));
        }
        if subject.len() > u16::MAX as usize
            || msg_id.len() > u16::MAX as usize
            || reply.is_some_and(|r| r.len() > u16::MAX as usize)
        {
            return None;
        }
        if !self.shared.connected.load(Ordering::Acquire) {
            return None;
        }
        let live = self.shared.live.load_full()?;
        if live.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_id = next_req_id(&live.next_id);
        let (tx, rx) = oneshot::channel();
        if !live.insert_queue_pending(req_id, tx) {
            return None;
        }
        struct QueuePendingGuard<'a>(&'a LiveConn, u32, bool);
        impl Drop for QueuePendingGuard<'_> {
            fn drop(&mut self) {
                if !self.2 {
                    self.0.remove_queue_pending(self.1);
                }
            }
        }
        let mut guard = QueuePendingGuard(&live, req_id, false);
        let trace = if live.supports_trace { self.current_trace() } else { None };
        let my_seq = {
            let mut out = live.out.lock();
            if live.closed.load(Ordering::Acquire) {
                return None;
            }
            out.enqueue_seq += 1;
            if let Some(ref tc) = trace {
                proto::encode_trace_into(&mut out.buf, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
            }
            proto::encode_queue_publish_with(&mut out.buf, req_id, subject, reply, msg_id, headers, payload, sync);
            out.enqueue_seq
        };
        if live.flush(my_seq, &self.shared).await.is_err() {
            return if repeatable { None } else { Some(Err(Error::Unknown("disconnected".into()))) };
        }
        let res = match rx.await {
            Ok(res) => {
                guard.2 = true;
                res
            }
            Err(_) => {
                guard.2 = true;
                Err(Error::Disconnected)
            }
        };
        match res {
            Ok(QueueReply::Error { code: proto::KV_UNAVAILABLE, .. }) => None,
            Ok(QueueReply::Error { code: proto::KV_UNKNOWN, .. }) if repeatable => None,
            Ok(QueueReply::Error { code, message }) => Some(Err(Self::queue_error(code, message))),
            Ok(reply) => Some(Ok(reply)),
            Err(Error::Disconnected) => {
                if repeatable { None } else { Some(Err(Error::Unknown("disconnected".into()))) }
            }
            Err(e) => Some(Err(e)),
        }
    }

    /// Send a repeatable leader-routed queue request (`FETCH` or `ACK`) straight
    /// over the queue leader's cached `LiveConn` without cloning `QueueOp` or
    /// hopping through the session command channel. Returns `None` when the
    /// caller should fall back to `queue_request`.
    async fn queue_fast_leader_call(
        &self,
        queue: &str,
        encode: impl FnOnce(&mut BytesMut, u32),
    ) -> Option<Result<QueueReply, Error>> {
        if self.tx.is_closed() {
            return Some(Err(Error::Closed));
        }
        let target = self.via_fast(proto::ROUTE_QUEUE, queue)?;
        let peer_shared: &Shared = &target;
        let live = peer_shared.live.load_full()?;
        if live.closed.load(Ordering::Acquire) {
            return None;
        }
        let req_id = next_req_id(&live.next_id);
        let (tx, rx) = oneshot::channel();
        if !live.insert_queue_pending(req_id, tx) {
            return None;
        }
        struct QueueLeaderPendingGuard<'a>(&'a LiveConn, u32, bool);
        impl Drop for QueueLeaderPendingGuard<'_> {
            fn drop(&mut self) {
                if !self.2 {
                    self.0.remove_queue_pending(self.1);
                }
            }
        }
        let mut guard = QueueLeaderPendingGuard(&live, req_id, false);
        let trace = if live.supports_trace { self.current_trace() } else { None };
        let my_seq = {
            let mut out = live.out.lock();
            if live.closed.load(Ordering::Acquire) {
                return None;
            }
            out.enqueue_seq += 1;
            if let Some(ref tc) = trace {
                proto::encode_trace_into(&mut out.buf, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
            }
            encode(&mut out.buf, req_id);
            out.enqueue_seq
        };
        if live.flush(my_seq, peer_shared).await.is_err() {
            return None;
        }
        let res = match rx.await {
            Ok(res) => {
                guard.2 = true;
                res
            }
            Err(_) => {
                guard.2 = true;
                return None;
            }
        };
        match res {
            Ok(QueueReply::Error { code: proto::KV_MOVED, message }) => {
                self.moved(proto::ROUTE_QUEUE, queue, &message);
                None
            }
            Ok(QueueReply::Error { code: proto::KV_UNAVAILABLE | proto::KV_UNKNOWN, .. }) => None,
            Ok(QueueReply::Error { code, message }) => Some(Err(Self::queue_error(code, message))),
            Ok(reply) => Some(Ok(reply)),
            Err(Error::Disconnected) => None,
            Err(e) => Some(Err(e)),
        }
    }

    /// Open a handle to queue `name` in this namespace for message inspection,
    /// DLQ requeue, deletion/purging, and live pause/rate-limit controls.
    pub fn queue(&self, name: impl Into<String>) -> QueueHandle {
        QueueHandle { client: self.clone(), name: name.into() }
    }

    /// The older way to write [`QueueHandle::consumer`].
    #[deprecated(note = "use `queue(name).consumer(…)`")]
    pub fn consumer(&self, queue: &str, name: &str) -> Consumer {
        self.queue(queue).consumer(name)
    }

    async fn queue_request(&self, queue: &str, op: QueueOp, repeatable: bool) -> Result<QueueReply, Error> {
        self.queue_request_for(queue, op, repeatable, QUEUE_RETRY_FOR).await
    }

    async fn queue_request_for(
        &self,
        queue: &str,
        op: QueueOp,
        repeatable: bool,
        retry_for: Duration,
    ) -> Result<QueueReply, Error> {
        let mut deadline: Option<tokio::time::Instant> = None;
        let mut wait = Duration::from_millis(50);
        let mut hops = 0;
        let trace = self.current_trace();
        loop {
            if self.tx.is_closed() {
                return Err(Error::Closed);
            }
            let (tx, rx) = oneshot::channel();
            // Publishes go through any node; the rest to the queue's leader.
            let via = if matches!(op, QueueOp::Publish { .. }) {
                self.clone()
            } else {
                self.via(proto::ROUTE_QUEUE, queue).await
            };
            let retry = match via.cmd(Cmd::Queue { queue: queue.to_string(), op: op.clone(), trace: trace.clone(), tx }).await {
                Err(_) if self.tx.is_closed() => return Err(Error::Closed),
                Err(_) => Error::Disconnected,
                Ok(()) => match rx.await {
                    Ok(Ok(QueueReply::Error { code: proto::KV_MOVED, message })) => {
                        self.moved(proto::ROUTE_QUEUE, queue, &message);
                        hops += 1;
                        if hops <= 3 && !message.is_empty() {
                            continue;
                        }
                        Error::Unavailable(format!("the queue moved to {message}"))
                    }
                    Ok(Ok(QueueReply::Error { code: proto::KV_UNAVAILABLE, message })) => Error::Unavailable(message),
                    // Repeatable requests try again, but only until the deadline.
                    Ok(Ok(QueueReply::Error { code: proto::KV_UNKNOWN, message })) if repeatable => {
                        Error::Unknown(message)
                    }
                    Ok(Ok(QueueReply::Error { code, message })) => {
                        return Err(Self::queue_error(code, message));
                    }
                    Ok(Ok(reply)) => return Ok(reply),
                    Ok(Err(_)) | Err(_) if !repeatable => return Err(Error::Unknown("disconnected".into())),
                    Ok(Err(_)) | Err(_) => Error::Disconnected,
                },
            };
            let now = tokio::time::Instant::now();
            let d = *deadline.get_or_insert_with(|| now + retry_for);
            if now + wait > d {
                return Err(retry);
            }
            tokio::time::sleep(wait).await;
            wait = (wait * 2).min(Duration::from_millis(500));
        }
    }

    #[inline]
    fn via_fast(&self, component: u8, name: &str) -> Option<FastTarget<'_>> {
        let routes = self.shared.routes.load();
        let Some(leader) = routes.get(&component).and_then(|m| m.get(name)).map(|r| r.leader.as_str()).filter(|l| !l.is_empty()) else {
            return self.shared.connected.load(Ordering::Acquire).then_some(FastTarget::Local(&self.shared));
        };
        if self.shared.info.load().as_ref().is_some_and(|c| c.node == leader) {
            return self.shared.connected.load(Ordering::Acquire).then_some(FastTarget::Local(&self.shared));
        }
        let peers = self.peers_snap.load();
        peers
            .get(leader)
            .filter(|p| p.shared.connected.load(Ordering::Acquire))
            .map(|p| FastTarget::Peer(Arc::clone(&p.shared)))
    }

    #[inline]
    fn via_reader_fast(&self, component: u8, name: &str) -> Option<FastTarget<'_>> {
        let routes = self.shared.routes.load();
        let Some(entry) = routes.get(&component).and_then(|m| m.get(name)) else {
            return self.shared.connected.load(Ordering::Acquire).then_some(FastTarget::Local(&self.shared));
        };
        if entry.readers.is_empty() {
            return self.via_fast(component, name);
        }
        let idx = entry.rr.fetch_add(1, Ordering::Relaxed) % entry.readers.len();
        let reader = &entry.readers[idx];
        if self.shared.info.load().as_ref().is_some_and(|local| local.node == *reader) {
            return self.shared.connected.load(Ordering::Acquire).then_some(FastTarget::Local(&self.shared));
        }
        let peers = self.peers_snap.load();
        peers
            .get(reader)
            .filter(|p| p.shared.connected.load(Ordering::Acquire))
            .map(|p| FastTarget::Peer(Arc::clone(&p.shared)))
    }

    async fn peer_for(&self, node: String, label: &str) -> Client {
        let Some(addrs) =
            self.shared.nodes.load().iter().find(|n| n.name == node && !n.addrs.is_empty()).map(|n| n.addrs.clone())
        else {
            let mut peers = self.peers.lock().await;
            if let Some(stale) = peers.remove(&node) {
                self.peers_snap.store(Arc::new(peers.clone()));
                tokio::spawn(async move { stale.close().await });
            }
            return self.clone();
        };
        let mut peers = self.peers.lock().await;
        if let Some(peer) = peers.get(&node) {
            if peer.opts.seeds == addrs {
                if peer.shared.connected.load(Ordering::Acquire) {
                    return peer.clone();
                }
                if !peer.tx.is_closed() {
                    // Still trying to reach it: this node answers meanwhile.
                    return self.clone();
                }
            } else if let Some(stale) = peers.remove(&node) {
                self.peers_snap.store(Arc::new(peers.clone()));
                tokio::spawn(async move { stale.close().await });
            }
        }
        let mut opts = (*self.opts).clone();
        opts.seeds = addrs;
        opts.pinned = true;
        match Client::connect(opts).await {
            Ok(peer) => {
                peers.insert(node, peer.clone());
                self.peers_snap.store(Arc::new(peers.clone()));
                peer
            }
            Err(e) => {
                tracing::debug!("ldp: cannot reach {node} for {label}: {e}");
                self.clone()
            }
        }
    }

    /// The connection to send a leader/primary request on: to the node that
    /// leads it, or this one when that is this node, unknown, or unreachable.
    async fn via(&self, component: u8, name: &str) -> Client {
        let leader = {
            let routes = self.shared.routes.load();
            let Some(leader) = routes
                .get(&component)
                .and_then(|m| m.get(name))
                .map(|r| r.leader.as_str())
                .filter(|l| !l.is_empty())
            else {
                return self.clone();
            };
            if self.shared.info.load().as_ref().is_some_and(|c| c.node == leader) {
                return self.clone();
            }
            leader.to_string()
        };
        self.peer_for(leader, name).await
    }

    /// The connection to send a stale read or search on: round-robin across
    /// `readers` (reusing this connection when it is the chosen reader),
    /// falling back to `via`.
    async fn via_reader(&self, component: u8, name: &str) -> Client {
        let reader = {
            let routes = self.shared.routes.load();
            let Some(entry) = routes.get(&component).and_then(|m| m.get(name)) else {
                return self.clone();
            };
            if entry.readers.is_empty() {
                None
            } else {
                let idx = entry.rr.fetch_add(1, Ordering::Relaxed) % entry.readers.len();
                let picked = &entry.readers[idx];
                if self.shared.info.load().as_ref().is_some_and(|c| c.node == *picked) {
                    return self.clone();
                }
                Some(picked.clone())
            }
        };
        match reader {
            Some(node) => self.peer_for(node, name).await,
            None => self.via(component, name).await,
        }
    }

    /// A node said another one leads: follow that until the routes change.
    fn moved(&self, component: u8, name: &str, leader: &str) {
        let _g = self.shared.routes_write.lock();
        let mut next = (**self.shared.routes.load()).clone();
        let entry = next.entry(component).or_default().entry(name.to_string()).or_default();
        entry.leader = leader.to_string();
        self.shared.routes.store(Arc::new(next));
    }

    /// Hand a command to the connection, after the publishes made before it.
    async fn cmd(&self, cmd: Cmd) -> Result<(), Error> {
        let permit = self.tx.reserve().await.map_err(|_| Error::Closed)?;
        send_after(permit, self.shared.out.lock(), cmd);
        Ok(())
    }

    pub async fn close(&self) {
        let peers: Vec<Client> = {
            let mut guard = self.peers.lock().await;
            let drained: Vec<Client> = guard.drain().map(|(_, p)| p).collect();
            self.peers_snap.store(Arc::default());
            drained
        };
        for peer in peers {
            Box::pin(peer.close()).await;
        }
        let _ = self.cmd(Cmd::Close).await;
        self.tx.closed().await;
    }
}

enum FastTarget<'a> {
    Local(&'a Shared),
    Peer(Arc<Shared>),
}

impl std::ops::Deref for FastTarget<'_> {
    type Target = Shared;

    #[inline]
    fn deref(&self) -> &Shared {
        match self {
            FastTarget::Local(s) => s,
            FastTarget::Peer(s) => s,
        }
    }
}

/// Result of an atomic [`KvStore::incr`] / [`KvStore::decr`] counter update.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IncrResult {
    /// The new counter value after applying the delta.
    pub value: i64,
    /// The shard version written for this update.
    pub version: u64,
}

/// A KV store: entries (a value and its version) under ordered keys.
#[derive(Clone)]
pub struct KvStore {
    client: Client,
    name: String,
}

/// One write of a [`KvStore::batch`]: a value for a key, or its delete.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvWrite {
    key: Bytes,
    value: Option<Bytes>,
    headers: Headers,
    expect: Option<u64>,
    ttl: Option<Duration>,
}

impl KvWrite {
    /// Write `value` to `key`.
    pub fn put(key: impl Into<Bytes>, value: impl Into<Bytes>) -> KvWrite {
        KvWrite { key: key.into(), value: Some(value.into()), headers: Headers::new(), expect: None, ttl: None }
    }

    /// Delete `key`.
    pub fn delete(key: impl Into<Bytes>) -> KvWrite {
        KvWrite { key: key.into(), value: None, headers: Headers::new(), expect: None, ttl: None }
    }

    /// Only write, and so only do the whole batch, if the key is at `version`
    /// (0: it must not exist).
    pub fn expect(mut self, version: u64) -> KvWrite {
        self.expect = Some(version);
        self
    }

    /// The value's time to live in whole seconds, instead of the KV store's
    /// own (zero: it never expires).
    pub fn ttl(mut self, ttl: Duration) -> KvWrite {
        self.ttl = Some(ttl);
        self
    }

    /// Headers kept with the value.
    pub fn headers(mut self, headers: Headers) -> KvWrite {
        self.headers = headers;
        self
    }
}

/// The older name of [`KvStore`].
#[deprecated(note = "use `KvStore`")]
pub type Kv = KvStore;

impl KvStore {
    fn unexpected<T>() -> Result<T, Error> {
        Err(Error::Invalid("unexpected reply".into()))
    }

    pub async fn get(&self, key: impl AsRef<[u8]>) -> Result<Option<Entry>, Error> {
        self.get_with(key.as_ref(), false).await
    }

    /// Read a key from any replica (including non-sync read replicas), accepting
    /// slightly stale values in exchange for scaling reads across every copy.
    pub async fn get_stale(&self, key: impl AsRef<[u8]>) -> Result<Option<Entry>, Error> {
        self.get_with(key.as_ref(), true).await
    }

    async fn get_with(&self, key_ref: &[u8], stale: bool) -> Result<Option<Entry>, Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::kv",
            "ldp.kv.get",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "db.collection.name" = %self.name,
            "db.operation.name" = "get",
        );
        async move {
            if self.name.len() > u16::MAX as usize || key_ref.len() > u16::MAX as usize {
                return Err(Error::Invalid("a key has 1 to 1024 bytes".into()));
            }
            if let Some(res) = self
                .client
                .kv_fast_call_with(&self.name, false, stale, |out, id| {
                    proto::encode_kv_get_with(out, id, &self.name, key_ref, stale);
                })
                .await
            {
                return match res? {
                    KvReply::Value(entry) => Ok(entry),
                    _ => Self::unexpected(),
                };
            }
            let key = Bytes::copy_from_slice(key_ref);
            match self.client.kv_request(&self.name, KvOp::Get { key, stale }).await? {
                KvReply::Value(entry) => Ok(entry),
                _ => Self::unexpected(),
            }
        }
        .instrument(span)
        .await
    }

    /// Write a value; returns its version.
    pub async fn put(&self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), Some(value.as_ref()), None, None, false).await
    }

    /// Write a value and wait until every durable replica has `fdatasync`ed
    /// it to disk before answering; returns its version.
    pub async fn put_sync(&self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), Some(value.as_ref()), None, None, true).await
    }

    /// Write a value that expires after `ttl` (whole seconds), instead of
    /// after the KV store's own time to live; `Duration::ZERO`: never.
    /// `expect` as for [`KvStore::put_if`].
    pub async fn put_for(
        &self,
        key: impl AsRef<[u8]>,
        value: impl AsRef<[u8]>,
        ttl: Duration,
        expect: Option<u64>,
    ) -> Result<u64, Error> {
        let seconds = whole_secs("ttl", ttl)?;
        self.write(key.as_ref(), &Headers::new(), Some(value.as_ref()), expect, Some(seconds), false).await
    }

    /// Write a value only if the key is at version `expect` (0: only if the
    /// key does not exist). Fails with [`Error::Conflict`] otherwise.
    pub async fn put_if(&self, key: impl AsRef<[u8]>, value: impl AsRef<[u8]>, expect: u64) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), Some(value.as_ref()), Some(expect), None, false).await
    }

    /// Write a value with headers (kept with this revision, and returned by
    /// reads and change feeds), optionally only if the key is at version
    /// `expect` and with a time to live of its own (as for [`KvStore::put_for`]);
    /// returns its version.
    pub async fn put_with(
        &self,
        key: impl AsRef<[u8]>,
        headers: &Headers,
        value: impl AsRef<[u8]>,
        expect: Option<u64>,
        ttl: Option<Duration>,
    ) -> Result<u64, Error> {
        let ttl = ttl.map(|t| whole_secs("ttl", t)).transpose()?;
        self.write(key.as_ref(), headers, Some(value.as_ref()), expect, ttl, false).await
    }

    /// Like [`KvStore::put_with`], waiting until every durable replica has
    /// `fdatasync`ed the write to disk before answering.
    pub async fn put_sync_with(
        &self,
        key: impl AsRef<[u8]>,
        headers: &Headers,
        value: impl AsRef<[u8]>,
        expect: Option<u64>,
        ttl: Option<Duration>,
    ) -> Result<u64, Error> {
        let ttl = ttl.map(|t| whole_secs("ttl", t)).transpose()?;
        self.write(key.as_ref(), headers, Some(value.as_ref()), expect, ttl, true).await
    }

    pub async fn delete(&self, key: impl AsRef<[u8]>) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), None, None, None, false).await
    }

    /// Delete a key and wait until every durable replica has `fdatasync`ed
    /// the delete to disk before answering.
    pub async fn delete_sync(&self, key: impl AsRef<[u8]>) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), None, None, None, true).await
    }

    pub async fn delete_if(&self, key: impl AsRef<[u8]>, expect: u64) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), None, Some(expect), None, false).await
    }

    /// Like [`KvStore::delete_if`], waiting until every durable replica has
    /// `fdatasync`ed the delete to disk before answering.
    pub async fn delete_sync_if(&self, key: impl AsRef<[u8]>, expect: u64) -> Result<u64, Error> {
        self.write(key.as_ref(), &Headers::new(), None, Some(expect), None, true).await
    }

    async fn write(
        &self,
        key: &[u8],
        headers: &Headers,
        value: Option<&[u8]>,
        expect: Option<u64>,
        ttl: Option<u32>,
        sync: bool,
    ) -> Result<u64, Error> {
        let op_name = if value.is_some() { "put" } else { "delete" };
        let span = tracing::debug_span!(
            target: "ldp_client::kv",
            "ldp.kv",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "db.collection.name" = %self.name,
            "db.operation.name" = op_name,
        );
        async move {
            headers.validate().map_err(|e| Error::Invalid(e.into()))?;
            if self.name.len() > u16::MAX as usize || key.len() > u16::MAX as usize {
                return Err(Error::Invalid("a key has 1 to 1024 bytes".into()));
            }
            if let Some(res) = self
                .client
                .kv_fast_call(&self.name, true, |out, id| match value {
                    Some(v) => proto::encode_kv_put_with(out, id, &self.name, key, expect, ttl, headers, v, sync),
                    None => proto::encode_kv_delete_with(out, id, &self.name, key, expect, sync),
                })
                .await
            {
                return match res? {
                    KvReply::Version(v) => Ok(v),
                    _ => Self::unexpected(),
                };
            }
            let key = Bytes::copy_from_slice(key);
            let op = match value {
                Some(v) => KvOp::Put {
                    key,
                    headers: headers.clone(),
                    value: Bytes::copy_from_slice(v),
                    expect,
                    ttl,
                    sync,
                },
                None => KvOp::Delete { key, expect, sync },
            };
            match self.client.kv_request(&self.name, op).await? {
                KvReply::Version(v) => Ok(v),
                _ => Self::unexpected(),
            }
        }
        .instrument(span)
        .await
    }

    /// Atomically add `delta` to a UTF-8 decimal `i64` counter stored at `key`.
    /// Missing or expired keys start at `0`. Returns the new value and write version.
    /// TTL follows the KV's default (`ttl = None`).
    pub async fn incr(&self, key: impl AsRef<[u8]>, delta: i64) -> Result<IncrResult, Error> {
        self.incr_inner(key.as_ref(), delta, None, false).await
    }

    /// Like [`KvStore::incr`], with an explicit per-write `ttl` in whole seconds (`Some(Duration::ZERO)`: forever;
    /// `None`: the KV store's default TTL).
    pub async fn incr_with(&self, key: impl AsRef<[u8]>, delta: i64, ttl: Option<Duration>) -> Result<IncrResult, Error> {
        self.incr_inner(key.as_ref(), delta, ttl, false).await
    }

    /// Like [`KvStore::incr`], waiting for durable `fdatasync` on leader and in-sync replicas.
    pub async fn incr_sync(&self, key: impl AsRef<[u8]>, delta: i64) -> Result<IncrResult, Error> {
        self.incr_inner(key.as_ref(), delta, None, true).await
    }

    /// Like [`KvStore::incr_with`], waiting for durable `fdatasync` on leader and in-sync replicas.
    pub async fn incr_with_sync(
        &self,
        key: impl AsRef<[u8]>,
        delta: i64,
        ttl: Option<Duration>,
    ) -> Result<IncrResult, Error> {
        self.incr_inner(key.as_ref(), delta, ttl, true).await
    }

    /// Atomically subtract `delta` from a UTF-8 decimal `i64` counter stored at `key`.
    /// Missing or expired keys start at `0`. Returns the new value and write version.
    pub async fn decr(&self, key: impl AsRef<[u8]>, delta: i64) -> Result<IncrResult, Error> {
        let neg = delta.checked_neg().ok_or_else(|| Error::Invalid("counter overflow".into()))?;
        self.incr_inner(key.as_ref(), neg, None, false).await
    }

    /// Like [`KvStore::decr`], with an explicit per-write `ttl` in whole seconds (`Some(Duration::ZERO)`: forever;
    /// `None`: the KV store's default TTL).
    pub async fn decr_with(&self, key: impl AsRef<[u8]>, delta: i64, ttl: Option<Duration>) -> Result<IncrResult, Error> {
        let neg = delta.checked_neg().ok_or_else(|| Error::Invalid("counter overflow".into()))?;
        self.incr_inner(key.as_ref(), neg, ttl, false).await
    }

    /// Like [`KvStore::decr`], waiting for durable `fdatasync` on leader and in-sync replicas.
    pub async fn decr_sync(&self, key: impl AsRef<[u8]>, delta: i64) -> Result<IncrResult, Error> {
        let neg = delta.checked_neg().ok_or_else(|| Error::Invalid("counter overflow".into()))?;
        self.incr_inner(key.as_ref(), neg, None, true).await
    }

    /// Like [`KvStore::decr_with`], waiting for durable `fdatasync` on leader and in-sync replicas.
    pub async fn decr_with_sync(
        &self,
        key: impl AsRef<[u8]>,
        delta: i64,
        ttl: Option<Duration>,
    ) -> Result<IncrResult, Error> {
        let neg = delta.checked_neg().ok_or_else(|| Error::Invalid("counter overflow".into()))?;
        self.incr_inner(key.as_ref(), neg, ttl, true).await
    }

    async fn incr_inner(&self, key: &[u8], delta: i64, ttl: Option<Duration>, sync: bool) -> Result<IncrResult, Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::kv",
            "ldp.kv.incr",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "db.collection.name" = %self.name,
            "db.operation.name" = "incr",
        );
        async move {
            let ttl = ttl.map(|t| whole_secs("ttl", t)).transpose()?;
            if self.name.len() > u16::MAX as usize || key.is_empty() || key.len() > proto::MAX_KEY {
                return Err(Error::Invalid("a key has 1 to 1024 bytes".into()));
            }
            let op = KvOp::Incr { key: Bytes::copy_from_slice(key), delta, ttl, sync };
            match self.client.kv_request(&self.name, op).await? {
                KvReply::Incr { value, version } => Ok(IncrResult { value, version }),
                _ => Self::unexpected(),
            }
        }
        .instrument(span)
        .await
    }

    /// Up to `limit` keys from `start` (inclusive) to `end` (exclusive; empty
    /// for no upper bound), in key order, and whether there are more.
    pub async fn scan(
        &self,
        start: impl AsRef<[u8]>,
        end: impl AsRef<[u8]>,
        limit: u32,
    ) -> Result<(Vec<(Bytes, Entry)>, bool), Error> {
        self.scan_with(start.as_ref(), end.as_ref(), limit, false).await
    }

    /// Scan keys from any replica (including non-sync read replicas), accepting
    /// slightly stale values.
    pub async fn scan_stale(
        &self,
        start: impl AsRef<[u8]>,
        end: impl AsRef<[u8]>,
        limit: u32,
    ) -> Result<(Vec<(Bytes, Entry)>, bool), Error> {
        self.scan_with(start.as_ref(), end.as_ref(), limit, true).await
    }

    async fn scan_with(
        &self,
        start_ref: &[u8],
        end_ref: &[u8],
        limit: u32,
        stale: bool,
    ) -> Result<(Vec<(Bytes, Entry)>, bool), Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::kv",
            "ldp.kv.scan",
            "otel.kind" = "client",
            "db.system.name" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "db.collection.name" = %self.name,
            "db.operation.name" = "scan",
        );
        async move {
            if self.name.len() > u16::MAX as usize
                || start_ref.len() > u16::MAX as usize
                || end_ref.len() > u16::MAX as usize
            {
                return Err(Error::Invalid("scan bound is too large".into()));
            }
            if let Some(res) = self
                .client
                .kv_fast_call_with(&self.name, false, stale, |out, id| {
                    proto::encode_kv_scan_with(out, id, &self.name, start_ref, end_ref, limit, stale);
                })
                .await
            {
                return match res? {
                    KvReply::Entries { items, more } => Ok((items, more)),
                    _ => Self::unexpected(),
                };
            }
            let op = KvOp::Scan {
                start: Bytes::copy_from_slice(start_ref),
                end: Bytes::copy_from_slice(end_ref),
                limit,
                stale,
            };
            match self.client.kv_request(&self.name, op).await? {
                KvReply::Entries { items, more } => Ok((items, more)),
                _ => Self::unexpected(),
            }
        }
        .instrument(span)
        .await
    }

    /// Write to several keys atomically: all of the writes happen or none.
    /// Returns the version each write got.
    pub async fn batch(&self, writes: impl IntoIterator<Item = KvWrite>) -> Result<Vec<u64>, Error> {
        self.batch_with(writes, false).await
    }

    /// Like [`KvStore::batch`], waiting until every durable replica has
    /// `fdatasync`ed the batch to disk before answering.
    pub async fn batch_sync(&self, writes: impl IntoIterator<Item = KvWrite>) -> Result<Vec<u64>, Error> {
        self.batch_with(writes, true).await
    }

    async fn batch_with(&self, writes: impl IntoIterator<Item = KvWrite>, sync: bool) -> Result<Vec<u64>, Error> {
        let items = writes
            .into_iter()
            .map(|KvWrite { key, value, headers, expect, ttl }| BatchItem {
                kv: self.name.clone(),
                key,
                headers,
                value,
                expect,
                ttl,
            })
            .collect();
        self.client.kv_batch_with(items, sync).await
    }

    /// Delete every key starting with `prefix` in batches; returns the total
    /// number of keys deleted. `prefix` must not be empty; use [`KvStore::clear`] to
    /// delete all keys in this key-value store.
    pub async fn delete_prefix(&self, prefix: impl AsRef<[u8]>) -> Result<u64, Error> {
        let prefix = prefix.as_ref();
        if prefix.is_empty() {
            return Err(Error::Invalid("prefix must not be empty; use clear() to delete all keys".into()));
        }
        self.delete_prefix_inner(prefix).await
    }

    async fn delete_prefix_inner(&self, prefix: &[u8]) -> Result<u64, Error> {
        let end = kv_prefix_end(prefix);
        let mut cursor = prefix.to_vec();
        let mut deleted: u64 = 0;
        loop {
            let (items, more) = self.scan(&cursor, &end, 256).await?;
            if items.is_empty() {
                break;
            }
            let last_key = items.last().unwrap().0.clone();
            let n = items.len() as u64;
            self.batch(items.into_iter().map(|(key, _)| KvWrite::delete(key))).await?;
            deleted += n;
            if !more {
                break;
            }
            cursor.clear();
            cursor.extend_from_slice(&last_key);
            cursor.push(0);
        }
        Ok(deleted)
    }

    /// Delete all keys in this key-value store; returns the number of keys deleted.
    pub async fn clear(&self) -> Result<u64, Error> {
        self.delete_prefix_inner(b"").await
    }
}

fn kv_prefix_end(prefix: &[u8]) -> Vec<u8> {
    let mut end = prefix.to_vec();
    while let Some(last) = end.pop() {
        if last < 0xff {
            end.push(last + 1);
            return end;
        }
    }
    Vec::new()
}

fn validate_path_segment(what: &str, s: &str) -> Result<(), Error> {
    if s.is_empty() || s == "." || s == ".." || s.contains(['/', '?', '#', '\0']) {
        return Err(Error::Invalid(format!("invalid {what} name '{s}'")));
    }
    Ok(())
}

/// Handle to one schedule: create or update it, inspect it, pause and resume
/// it, run it now, or delete it. From [`Client::schedule`].
#[derive(Clone)]
pub struct ScheduleHandle {
    client: Client,
    name: String,
}

impl ScheduleHandle {
    /// Schedule name this handle is bound to.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Declaratively ensure a schedule exists in this namespace with these
    /// settings (requires namespace `read_write` role): the cluster publishes to
    /// its subject once per tick, from one node. A change starts its ticks
    /// afresh.
    pub async fn ensure(&self, spec: ScheduleSpec) -> Result<AppliedSchedule, Error> {
        let answer = self.client.admin_request("PUT", &bound::admin_path(&["schedules", &self.name]), Bytes::from(spec.to_json()?)).await?;
        if answer.is_success() {
            resources::parse_applied_schedule(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// The schedule's settings and state (`None` if it does not exist).
    pub async fn info(&self) -> Result<Option<ScheduleInfo>, Error> {
        let answer = self.client.admin_request("GET", &bound::admin_path(&["schedules", &self.name]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_schedule(&answer.body).map(Some).map_err(Error::Invalid)
        } else if answer.status == 404 {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete the schedule (requires namespace `read_write` role): false if it did not exist.
    pub async fn delete(&self) -> Result<bool, Error> {
        let answer = self.client.admin_request("DELETE", &bound::admin_path(&["schedules", &self.name]), Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Pause the schedule (requires namespace `read_write` role).
    pub async fn pause(&self) -> Result<ScheduleInfo, Error> {
        self.action("pause").await
    }

    /// Resume the paused schedule, from its next tick (requires namespace `read_write` role).
    pub async fn resume(&self) -> Result<ScheduleInfo, Error> {
        self.action("resume").await
    }

    /// Publish the schedule's message now, outside its ticks (read-write access).
    pub async fn run(&self) -> Result<ScheduleInfo, Error> {
        self.action("run").await
    }

    async fn action(&self, action: &str) -> Result<ScheduleInfo, Error> {
        let answer = self.client.admin_request("POST", &bound::admin_path(&["schedules", &self.name, action]), Bytes::new()).await?;
        if answer.is_success() {
            resources::parse_schedule(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }
}

/// Handle to one queue for read-only inspection (`peek`/`get`), single/batch
/// message deletion, bounded purge, dead-letter requeue, and live controls
/// (`paused`, `rate_limit`, `max_in_flight`) at both the queue and consumer level.
#[derive(Clone)]
pub struct QueueHandle {
    client: Client,
    name: String,
}

impl QueueHandle {
    /// Queue name this handle is bound to.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Fetch queue metadata including live counts, health, controls, and consumer states.
    pub async fn info(&self) -> Result<Option<QueueInfo>, Error> {
        validate_path_segment("queue", &self.name)?;
        self.client.get_queue(&self.name).await
    }

    /// Inspect messages in the queue without creating or advancing any consumer lease.
    pub async fn peek(&self, opts: PeekOptions) -> Result<PeekResult, Error> {
        let op = QueueOp::Peek {
            after: opts.after.unwrap_or(0),
            before: opts.before.unwrap_or(0),
            limit: opts.limit.unwrap_or(50),
            subject_filter: opts.subject.unwrap_or_default(),
            newest_first: opts.newest_first,
            include_payload: opts.include_payload,
        };
        match self.client.queue_request(&self.name, op, true).await? {
            QueueReply::Peeked { first, last, total, bytes, more, messages } => {
                Ok(PeekResult { first, last, total, bytes, more, messages })
            }
            _ => Err(Error::Invalid("unexpected reply to queue peek".into())),
        }
    }

    /// Fetch a single queued message by exact sequence number (`None` if absent).
    pub async fn get(&self, seq: u64) -> Result<Option<PeekedMessage>, Error> {
        match self.client.queue_request(&self.name, QueueOp::Get { seq }, true).await? {
            QueueReply::Message { message } => Ok(message),
            _ => Err(Error::Invalid("unexpected reply to queue get".into())),
        }
    }

    /// Permanently delete a single kept message by sequence number.
    pub async fn delete(&self, seq: u64) -> Result<DeleteResult, Error> {
        self.delete_many(&[seq]).await
    }

    /// Permanently delete kept messages by sequence numbers.
    pub async fn delete_many(&self, seqs: &[u64]) -> Result<DeleteResult, Error> {
        if seqs.is_empty() {
            return Ok(DeleteResult::default());
        }
        match self.client.queue_request(&self.name, QueueOp::Delete { seqs: seqs.to_vec() }, true).await? {
            QueueReply::Deleted { deleted, freed_bytes } => Ok(DeleteResult { deleted, freed_bytes }),
            _ => Err(Error::Invalid("unexpected reply to queue delete".into())),
        }
    }

    /// Purge a bounded batch of kept messages matching `opts`.
    pub async fn purge(&self, opts: PurgeOptions) -> Result<PurgeResult, Error> {
        let op = QueueOp::Purge {
            before_seq: opts.before_seq.unwrap_or(0),
            subject_filter: opts.subject.unwrap_or_default(),
            limit: opts.limit.unwrap_or(0),
        };
        match self.client.queue_request(&self.name, op, false).await? {
            QueueReply::Purged { deleted, freed_bytes, more } => Ok(PurgeResult { deleted, freed_bytes, more }),
            _ => Err(Error::Invalid("unexpected reply to queue purge".into())),
        }
    }

    /// Requeue specific dead-lettered messages back to their original (or overridden) target.
    pub async fn requeue(&self, seqs: &[u64], opts: RequeueOptions) -> Result<RequeueResult, Error> {
        if seqs.is_empty() {
            return Ok(RequeueResult::default());
        }
        let op = QueueOp::Requeue {
            seqs: seqs.to_vec(),
            all: false,
            limit: opts.limit.unwrap_or(0),
            subject_filter: opts.subject.unwrap_or_default(),
            target_queue: opts.target_queue.unwrap_or_default(),
            target_subject: opts.target_subject.unwrap_or_default(),
            keep: opts.keep,
        };
        match self.client.queue_request(&self.name, op, false).await? {
            QueueReply::Requeued { requeued, deleted, skipped, more, errors } => Ok(RequeueResult {
                requeued,
                deleted,
                skipped,
                more,
                errors: errors.into_iter().map(|(seq, error)| RequeueError { seq, error }).collect(),
            }),
            _ => Err(Error::Invalid("unexpected reply to queue requeue".into())),
        }
    }

    /// Requeue a bounded batch of messages from the queue back to their original (or overridden) target.
    pub async fn requeue_all(&self, opts: RequeueOptions) -> Result<RequeueResult, Error> {
        let op = QueueOp::Requeue {
            seqs: Vec::new(),
            all: true,
            limit: opts.limit.unwrap_or(0),
            subject_filter: opts.subject.unwrap_or_default(),
            target_queue: opts.target_queue.unwrap_or_default(),
            target_subject: opts.target_subject.unwrap_or_default(),
            keep: opts.keep,
        };
        match self.client.queue_request(&self.name, op, false).await? {
            QueueReply::Requeued { requeued, deleted, skipped, more, errors } => Ok(RequeueResult {
                requeued,
                deleted,
                skipped,
                more,
                errors: errors.into_iter().map(|(seq, error)| RequeueError { seq, error }).collect(),
            }),
            _ => Err(Error::Invalid("unexpected reply to queue requeue".into())),
        }
    }

    /// Update live queue controls (`paused`, `rate_limit`, `max_in_flight`).
    pub async fn set_controls(&self, controls: QueueControls) -> Result<QueueInfo, Error> {
        validate_path_segment("queue", &self.name)?;
        let answer = self
            .client
            .admin_request("PATCH", &bound::admin_path(&["queues", &self.name, "controls"]), Bytes::from(controls.to_json()))
            .await?;
        if answer.is_success() {
            resources::parse_queue(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Pause all consumer deliveries on this queue.
    pub async fn pause(&self) -> Result<QueueInfo, Error> {
        validate_path_segment("queue", &self.name)?;
        let answer = self
            .client
            .admin_request("POST", &bound::admin_path(&["queues", &self.name, "pause"]), Bytes::new())
            .await?;
        if answer.is_success() {
            resources::parse_queue(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Resume consumer deliveries on this queue (individual consumer pauses stay in effect).
    pub async fn resume(&self) -> Result<QueueInfo, Error> {
        validate_path_segment("queue", &self.name)?;
        let answer = self
            .client
            .admin_request("POST", &bound::admin_path(&["queues", &self.name, "resume"]), Bytes::new())
            .await?;
        if answer.is_success() {
            resources::parse_queue(&answer.body).map_err(Error::Invalid)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Consume this queue under a consumer name. Clients using the same name
    /// share the messages between them; different names each get them all.
    pub fn consumer(&self, name: &str) -> Consumer {
        Consumer {
            client: self.client.clone(),
            queue: self.name.clone(),
            name: name.to_string(),
            ready: VecDeque::new(),
            batch: 64,
            from_new: false,
            filter: String::new(),
        }
    }

    /// The older way to write [`Consumer::set_controls`].
    #[deprecated(note = "use `consumer(name).set_controls(…)`")]
    pub async fn set_consumer_controls(
        &self,
        consumer: &str,
        controls: QueueControls,
    ) -> Result<Option<ConsumerInfo>, Error> {
        self.consumer(consumer).set_controls(controls).await
    }

    /// The older way to write [`Consumer::pause`].
    #[deprecated(note = "use `consumer(name).pause()`")]
    pub async fn pause_consumer(&self, consumer: &str) -> Result<Option<ConsumerInfo>, Error> {
        self.consumer(consumer).pause().await
    }

    /// The older way to write [`Consumer::resume`].
    #[deprecated(note = "use `consumer(name).resume()`")]
    pub async fn resume_consumer(&self, consumer: &str) -> Result<Option<ConsumerInfo>, Error> {
        self.consumer(consumer).resume().await
    }

    /// The older way to write [`Consumer::delete`].
    #[deprecated(note = "use `consumer(name).delete()`")]
    pub async fn delete_consumer(&self, consumer: &str) -> Result<bool, Error> {
        self.consumer(consumer).delete().await
    }
}

/// What a consumer gets next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// A message, leased to this consumer until it is acknowledged or the
    /// queue's acknowledgement time runs out (then it is delivered again).
    Message(Delivered),
    /// Messages `from..=to` were removed from the queue (by its retention
    /// limits) before this consumer got to them. It continues after them.
    Missed { from: u64, to: u64 },
}

/// A named consumer of a queue. Its position is kept by the cluster, under
/// its name: a consumer that comes back continues where the name left off.
pub struct Consumer {
    client: Client,
    queue: String,
    name: String,
    ready: VecDeque<Delivery>,
    batch: u16,
    from_new: bool,
    filter: String,
}

impl Consumer {
    /// How many messages to lease at a time (default 64).
    pub fn batch(mut self, max: u16) -> Self {
        self.batch = max.max(1);
        self
    }

    /// If this consumer name is new to the queue, start after the messages
    /// already in it instead of at the oldest.
    pub fn from_new(mut self) -> Self {
        self.from_new = true;
        self
    }

    /// Deliver only messages whose subject matches `pattern` (`*` for one
    /// token, final `>` for the rest). Fixed when the consumer is first
    /// created; fetching an existing consumer with a different filter fails
    /// with [`Error::Conflict`] (`filter_mismatch`).
    pub fn filter(mut self, pattern: impl Into<String>) -> Self {
        self.filter = pattern.into();
        self
    }

    /// The next delivery, waiting for one as long as it takes.
    pub async fn next(&mut self) -> Result<Delivery, Error> {
        loop {
            if let Some(delivery) = self.poll(Duration::from_secs(5)).await? {
                return Ok(delivery);
            }
        }
    }

    /// The next delivery, or `None` if there is none within `wait` (up to
    /// five seconds per call).
    pub async fn poll(&mut self, wait: Duration) -> Result<Option<Delivery>, Error> {
        if self.ready.is_empty() {
            let span = tracing::debug_span!(
                target: "ldp_client::queue",
                "ldp.queue.fetch",
                "otel.kind" = "client",
                "messaging.system" = "ldp",
                "db.namespace" = %self.client.opts.namespace,
                "messaging.destination.name" = %self.queue,
                "messaging.operation.name" = "fetch",
            );
            async {
                let wait_ms = wait.as_millis().min(5000) as u32;
                let fast = if self.queue.len() <= u16::MAX as usize
                    && self.name.len() <= u16::MAX as usize
                    && self.filter.len() <= u16::MAX as usize
                {
                    let queue = &self.queue;
                    let consumer = &self.name;
                    let max = self.batch;
                    let from_new = self.from_new;
                    let filter = &self.filter;
                    self.client
                        .queue_fast_leader_call(queue, |out, req_id| {
                            proto::encode_queue_fetch(out, req_id, queue, consumer, max, wait_ms, from_new, filter);
                        })
                        .await
                } else {
                    None
                };
                // Fetching again is harmless: a lease that was lost on the way
                // runs out and the message comes again.
                let reply = match fast {
                    Some(res) => res?,
                    None => {
                        let op = QueueOp::Fetch {
                            consumer: self.name.clone(),
                            max: self.batch,
                            wait_ms,
                            from_new: self.from_new,
                            filter: self.filter.clone(),
                        };
                        self.client.queue_request(&self.queue, op, true).await?
                    }
                };
                match reply {
                    QueueReply::Messages { missed, messages } => {
                        if let Some((from, to)) = missed {
                            self.ready.push_back(Delivery::Missed { from, to });
                        }
                        self.ready.extend(messages.into_iter().map(Delivery::Message));
                    }
                    _ => return Err(Error::Invalid("unexpected reply".into())),
                }
                Ok::<(), Error>(())
            }
            .instrument(span)
            .await?;
        }
        Ok(self.ready.pop_front())
    }

    /// Acknowledge messages: they are done and will not be delivered again.
    pub async fn ack(&self, seqs: &[u64]) -> Result<(), Error> {
        self.ack_with(seqs, false).await
    }

    /// Like [`Consumer::ack`], persisting the consumer's acknowledged floor
    /// across in-sync replicas (and `fdatasync`ing on durable queues) before
    /// answering.
    pub async fn ack_sync(&self, seqs: &[u64]) -> Result<(), Error> {
        self.ack_with(seqs, true).await
    }

    /// Negatively acknowledge leased messages so they become eligible for
    /// redelivery after `delay` (`Duration::ZERO` for immediate redelivery;
    /// at most 15 minutes).
    pub async fn nack(&self, seqs: &[u64], delay: Duration) -> Result<(), Error> {
        if seqs.is_empty() {
            return Ok(());
        }
        let span = tracing::debug_span!(
            target: "ldp_client::queue",
            "ldp.queue.nack",
            "otel.kind" = "client",
            "messaging.system" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "messaging.destination.name" = %self.queue,
            "messaging.operation.name" = "nack",
        );
        async move {
            let delay_ms = whole_ms("delay", delay)?;
            if self.queue.len() <= u16::MAX as usize
                && self.name.len() <= u16::MAX as usize
                && seqs.len() <= u16::MAX as usize
            {
                let queue = &self.queue;
                let consumer = &self.name;
                if let Some(res) = self
                    .client
                    .queue_fast_leader_call(queue, |out, req_id| {
                        proto::encode_queue_nack(out, req_id, queue, consumer, seqs, delay_ms);
                    })
                    .await
                {
                    return res.map(|_| ());
                }
            }
            let op = QueueOp::Nack { consumer: self.name.clone(), seqs: seqs.to_vec(), delay_ms };
            self.client.queue_request(&self.queue, op, true).await.map(|_| ())
        }
        .instrument(span)
        .await
    }

    /// Extend the ack lease on in-progress messages by `by` from now (`None`
    /// resets to the queue's default `ack_wait`; at most 1 hour).
    pub async fn extend(&self, seqs: &[u64], by: Option<Duration>) -> Result<(), Error> {
        if seqs.is_empty() {
            return Ok(());
        }
        let span = tracing::debug_span!(
            target: "ldp_client::queue",
            "ldp.queue.extend",
            "otel.kind" = "client",
            "messaging.system" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "messaging.destination.name" = %self.queue,
            "messaging.operation.name" = "extend",
        );
        async move {
            let extend_ms = by.map(|d| whole_ms("extend", d)).transpose()?.unwrap_or(0);
            if self.queue.len() <= u16::MAX as usize
                && self.name.len() <= u16::MAX as usize
                && seqs.len() <= u16::MAX as usize
            {
                let queue = &self.queue;
                let consumer = &self.name;
                if let Some(res) = self
                    .client
                    .queue_fast_leader_call(queue, |out, req_id| {
                        proto::encode_queue_extend(out, req_id, queue, consumer, seqs, extend_ms);
                    })
                    .await
                {
                    return res.map(|_| ());
                }
            }
            let op = QueueOp::Extend { consumer: self.name.clone(), seqs: seqs.to_vec(), extend_ms };
            self.client.queue_request(&self.queue, op, true).await.map(|_| ())
        }
        .instrument(span)
        .await
    }

    /// Periodically extend the ack lease on in-progress `seqs` in the
    /// background until the returned [`MessageLease`] is dropped (or
    /// [`MessageLease::stop`] is called).
    ///
    /// Renewals fire every `lease / 3` (minimum 250 ms) with `lease` clamped to
    /// `[1s, 1h]`, so fast messages that finish before the first tick incur
    /// zero extra RPCs. Pass a `lease` at or below the queue's `ack_wait` (or
    /// call [`Consumer::extend`] once first for a longer initial lease).
    /// Passing an empty slice returns an idle guard.
    pub fn keep_alive(&self, seqs: &[u64], lease: Duration) -> MessageLease {
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        if seqs.is_empty() {
            return MessageLease { stop: stop_tx, handle: None };
        }
        let lease = lease.clamp(Duration::from_secs(1), Duration::from_secs(3600));
        let every = (lease / 3).max(Duration::from_millis(250));
        let client = self.client.clone();
        let queue = self.queue.clone();
        let name = self.name.clone();
        let seqs = seqs.to_vec();
        let handle = tokio::spawn(async move {
            let consumer = client.queue(queue).consumer(&name);
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(every) => {}
                    _ = stop_rx.changed() => break,
                }
                if *stop_rx.borrow() {
                    break;
                }
                match consumer.extend(&seqs, Some(lease)).await {
                    Ok(()) => {}
                    Err(Error::Closed) => break,
                    Err(_) => {}
                }
            }
        });
        MessageLease { stop: stop_tx, handle: Some(handle) }
    }

    async fn ack_with(&self, seqs: &[u64], sync: bool) -> Result<(), Error> {
        let span = tracing::debug_span!(
            target: "ldp_client::queue",
            "ldp.queue.ack",
            "otel.kind" = "client",
            "messaging.system" = "ldp",
            "db.namespace" = %self.client.opts.namespace,
            "messaging.destination.name" = %self.queue,
            "messaging.operation.name" = "ack",
        );
        async move {
            if self.queue.len() <= u16::MAX as usize
                && self.name.len() <= u16::MAX as usize
                && seqs.len() <= u16::MAX as usize
            {
                let queue = &self.queue;
                let consumer = &self.name;
                if let Some(res) = self
                    .client
                    .queue_fast_leader_call(queue, |out, req_id| {
                        proto::encode_queue_ack(out, req_id, queue, consumer, seqs, sync);
                    })
                    .await
                {
                    return res.map(|_| ());
                }
            }
            let op = QueueOp::Ack { consumer: self.name.clone(), seqs: seqs.to_vec(), sync };
            self.client.queue_request(&self.queue, op, true).await.map(|_| ())
        }
        .instrument(span)
        .await
    }

    /// Pause deliveries for this consumer on its queue (`None` if the queue has
    /// no such consumer).
    pub async fn pause(&self) -> Result<Option<ConsumerInfo>, Error> {
        self.control("POST", "pause", Bytes::new()).await
    }

    /// Resume deliveries for this consumer on its queue (`None` if the queue has
    /// no such consumer).
    pub async fn resume(&self) -> Result<Option<ConsumerInfo>, Error> {
        self.control("POST", "resume", Bytes::new()).await
    }

    /// Update live controls (`paused`, `rate_limit`, `max_in_flight`) on this
    /// consumer (`None` if the queue has no such consumer).
    pub async fn set_controls(&self, controls: QueueControls) -> Result<Option<ConsumerInfo>, Error> {
        self.control("PATCH", "controls", Bytes::from(controls.to_json())).await
    }

    async fn control(&self, method: &str, action: &str, body: Bytes) -> Result<Option<ConsumerInfo>, Error> {
        validate_path_segment("queue", &self.queue)?;
        validate_path_segment("consumer", &self.name)?;
        let path = bound::admin_path(&["queues", &self.queue, "consumers", &self.name, action]);
        let answer = self.client.admin_request(method, &path, body).await?;
        if answer.is_success() {
            resources::parse_consumer_controls_reply(&answer.body).map_err(Error::Invalid)
        } else if answer.status == 404 && std::str::from_utf8(&answer.body).is_ok_and(|s| s.contains("has no consumer")) {
            Ok(None)
        } else {
            Err(admin_error(answer))
        }
    }

    /// Delete (forget) this consumer's state from its queue (`Ok(false)` if the
    /// queue did not exist).
    pub async fn delete(&self) -> Result<bool, Error> {
        validate_path_segment("queue", &self.queue)?;
        validate_path_segment("consumer", &self.name)?;
        let path = bound::admin_path(&["queues", &self.queue, "consumers", &self.name]);
        let answer = self.client.admin_request("DELETE", &path, Bytes::new()).await?;
        if answer.is_success() {
            Ok(true)
        } else if answer.status == 404 {
            Ok(false)
        } else {
            Err(admin_error(answer))
        }
    }
}

/// Guard returned by [`Consumer::keep_alive`] that periodically extends the ack
/// lease on in-progress queue messages in the background until dropped or
/// stopped via [`MessageLease::stop`].
pub struct MessageLease {
    stop: tokio::sync::watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl MessageLease {
    /// Stop renewing the lease immediately (also happens automatically on drop).
    pub fn stop(mut self) {
        let _ = self.stop.send(true);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

impl Drop for MessageLease {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        if let Some(h) = self.handle.take() {
            h.abort();
        }
    }
}

/// Send a command with the publishes waiting before it. Both happen under
/// the lock on `out`, which the connection also takes to collect commands
/// and publishes: whatever is in `out` later was made after the command.
fn send_after(permit: mpsc::Permit<'_, (Bytes, Cmd)>, mut out: parking_lot::MutexGuard<'_, BytesMut>, cmd: Cmd) {
    let before = if out.is_empty() { Bytes::new() } else { out.split().freeze() };
    permit.send((before, cmd));
}

type Subs = FxHashMap<u32, (String, mpsc::UnboundedSender<Message>)>;

enum SessionEnd {
    Lost,
    Closed,
}

async fn run(
    opts: Options,
    shared: Arc<Shared>,
    mut rx: mpsc::Receiver<(Bytes, Cmd)>,
    first: oneshot::Sender<Result<(), Error>>,
) {
    let mut first = Some(first);
    let subs: Mutex<Subs> = Mutex::new(FxHashMap::default());
    let mut backoff = Duration::from_millis(100);
    loop {
        let (stream, leftover) = match establish(&opts, &shared).await {
            Ok(s) => s,
            Err(e) => {
                if let Some(f) = first.take() {
                    let _ = f.send(Err(e));
                    return;
                }
                if matches!(e, Error::Refused(_) | Error::IncompatibleVersion(_)) {
                    tracing::warn!("ldp: giving up: {e}");
                    *shared.last_error.lock() = Some(e.to_string());
                    return;
                }
                if rx.is_closed() {
                    return;
                }
                if matches!(e, Error::RateLimited(_)) {
                    // The server's cooldown starts at 500 ms; spread the
                    // retries of connections that were refused together.
                    tracing::debug!("ldp: {e}; retrying");
                    backoff = backoff.max(Duration::from_millis(500));
                    backoff += backoff.mul_f64(rand::random::<f64>() * 0.5);
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(2));
                continue;
            }
        };
        backoff = Duration::from_millis(100);
        if let Some(f) = first.take() {
            let _ = f.send(Ok(()));
        }
        shared.connected.store(true, Ordering::Release);
        let end = session(stream, leftover, &mut rx, &subs, &shared).await;
        shared.connected.store(false, Ordering::Release);
        match end {
            SessionEnd::Closed => return,
            SessionEnd::Lost => tracing::debug!("ldp: connection lost; reconnecting"),
        }
    }
}

/// Connect and authenticate to one of the known nodes, tried in random
/// order (a pinned client: its seeds, one node's addresses, in order), each
/// node's addresses in the order it advertises them. The address that worked
/// last goes first.
async fn establish(opts: &Options, shared: &Shared) -> Result<(Stream, BytesMut), Error> {
    let candidates = connect_order(opts, &shared.nodes.load(), shared.last_good.lock().as_deref());
    let result = try_candidates(opts, shared, candidates).await;
    if let Ok((_, _, addr)) = &result {
        *shared.last_good.lock() = Some(addr.clone());
    }
    result.map(|(stream, buf, _)| (stream, buf))
}

/// The addresses to try, in order: see [`establish`].
fn connect_order(opts: &Options, nodes: &[NodeAddr], last_good: Option<&str>) -> Vec<String> {
    let mut groups: Vec<Vec<String>> = Vec::new();
    if opts.pinned {
        groups.push(opts.seeds.clone());
    } else {
        groups.extend(nodes.iter().map(|n| n.addrs.clone()));
        let mut seeds: Vec<Vec<String>> = opts
            .seeds
            .iter()
            .filter(|s| !groups.iter().flatten().any(|a| a == *s))
            .map(|s| vec![s.clone()])
            .collect();
        groups.append(&mut seeds);
        groups.shuffle(&mut rand::rng());
    }
    let mut out: Vec<String> = Vec::new();
    for a in groups.into_iter().flatten() {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    if let Some(good) = last_good
        && let Some(i) = out.iter().position(|a| a == good)
    {
        let good = out.remove(i);
        out.insert(0, good);
    }
    out
}

async fn try_candidates(
    opts: &Options,
    shared: &Shared,
    candidates: Vec<String>,
) -> Result<(Stream, BytesMut, String), Error> {
    let mut last = String::from("no nodes");
    let mut rate_limited = None;
    let mut incompatible = None;
    for addr in candidates {
        match tokio::time::timeout(opts.connect_timeout, handshake(&addr, opts)).await {
            Ok(Ok((stream, connected, mut buf))) => {
                let max_frame = connected.max_payload as usize + proto::FRAME_OVERHEAD;
                shared.nodes.store(Arc::new(connected.nodes.clone()));
                shared.info.store(Some(Arc::new(connected)));
                // The server sends initial `Frame::Routes` in the same flush as
                // `Frame::Connected`; apply it right away if already buffered so
                // the very first request after `Client::connect` routes at 0 hops.
                while let Ok(Some(_)) = proto::peek_frame(&buf, max_frame) {
                    if buf[4] != proto::T_ROUTES {
                        break;
                    }
                    if let Ok(Some(body)) = proto::split_frame(&mut buf, max_frame)
                        && let Ok(Frame::Routes(routes)) = Frame::decode(body)
                    {
                        let _g = shared.routes_write.lock();
                        let prev = shared.routes.load();
                        let mut map: FxHashMap<u8, FxHashMap<String, RouteEntry>> = FxHashMap::default();
                        for r in routes.routes {
                            let rr = prev
                                .get(&r.component)
                                .and_then(|m| m.get(&r.name))
                                .map(|old| Arc::clone(&old.rr))
                                .unwrap_or_default();
                            map.entry(r.component)
                                .or_default()
                                .insert(r.name, RouteEntry { leader: r.leader, readers: r.readers, rr });
                        }
                        shared.routes.store(Arc::new(map));
                    } else {
                        break;
                    }
                }
                return Ok((stream, buf, addr));
            }
            Ok(Err(e @ Error::Refused(_))) => return Err(e),
            // Not a verdict on the credentials: try the other nodes, then
            // back off (`run`) and connect again.
            Ok(Err(Error::RateLimited(m))) => rate_limited = Some(format!("{addr}: {m}")),
            // During a mixed-version rolling upgrade another node may still be
            // compatible; fail with IncompatibleVersion only if none succeed.
            Ok(Err(Error::IncompatibleVersion(m))) => incompatible = Some(format!("{addr}: {m}")),
            Ok(Err(e)) => last = format!("{addr}: {e}"),
            Err(_) => last = format!("{addr}: timed out"),
        }
    }
    Err(match (rate_limited, incompatible) {
        (Some(m), _) => Error::RateLimited(m),
        (None, Some(m)) => Error::IncompatibleVersion(m),
        (None, None) => Error::Unreachable(last),
    })
}

async fn handshake(addr: &str, opts: &Options) -> Result<(Stream, Connected, BytesMut), Error> {
    let io = |e: std::io::Error| Error::Unreachable(e.to_string());
    let pin = opts.pin.as_deref().ok_or_else(|| Error::Invalid(NO_PIN.into()))?;
    let tcp = TcpStream::connect(addr).await.map_err(io)?;
    tcp.set_nodelay(true).ok();
    let mut stream = crate::tls::connect(tcp, pin).await.map_err(io)?;
    let connect = Frame::Connect(Connect {
        min_version: proto::MIN_VERSION,
        max_version: proto::VERSION,
        features: proto::FEATURES,
        namespace: opts.namespace.clone(),
        auth: opts.auth.clone(),
        client_name: opts.name.clone(),
    });
    stream.write_all(&connect.to_bytes()).await.map_err(io)?;
    stream.flush().await.map_err(io)?;
    let mut buf = BytesMut::with_capacity(4096);
    match proto::read_frame(&mut stream, &mut buf, 1 << 20).await.map_err(io)? {
        Some(Frame::Connected(c)) => {
            if c.version < proto::MIN_VERSION || c.version > proto::VERSION {
                return Err(Error::IncompatibleVersion(format!(
                    "server negotiated unsupported protocol version {} (client supports {}..={})",
                    c.version,
                    proto::MIN_VERSION,
                    proto::VERSION
                )));
            }
            if c.features & !proto::FEATURES != 0 {
                return Err(Error::IncompatibleVersion(format!(
                    "server negotiated unsupported feature bits 0x{:x} (client supports 0x{:x})",
                    c.features,
                    proto::FEATURES
                )));
            }
            Ok((stream, c, buf))
        }
        Some(Frame::Err { code: proto::ERR_AUTH, message }) => Err(Error::Refused(message)),
        Some(Frame::Err { code: proto::ERR_RATE_LIMITED, message }) => Err(Error::RateLimited(message)),
        Some(Frame::Err { code: proto::ERR_VERSION, message }) => Err(Error::IncompatibleVersion(message)),
        Some(Frame::Err { message, .. }) => Err(Error::Unreachable(message)),
        _ => Err(Error::Unreachable("unexpected answer to CONNECT".into())),
    }
}

/// Write the commands and publishes waiting for the connection, in the order
/// they were made, then drain any `live.out` writes and release `live.wr`.
#[allow(clippy::too_many_arguments)]
async fn drain(
    first: Option<(Bytes, Cmd)>,
    rx: &mut mpsc::Receiver<(Bytes, Cmd)>,
    live: &LiveConn,
    subs: &Mutex<Subs>,
    shared: &Shared,
    flushes: &Mutex<VecDeque<oneshot::Sender<()>>>,
    queue_requests: &Mutex<FxHashMap<u32, Pending>>,
) -> Result<(), SessionEnd> {
    // Commands are sent under the lock on `out` (`send_after`): taken
    // together under it, every command comes before the publishes left.
    let (cmds, publishes) = {
        let mut out = shared.out.lock();
        let mut cmds: Vec<(Bytes, Cmd)> = first.into_iter().collect();
        while let Ok(cmd) = rx.try_recv() {
            cmds.push(cmd);
        }
        let publishes = if out.is_empty() { Bytes::new() } else { out.split().freeze() };
        (cmds, publishes)
    };
    shared.drained.notify_waiters();
    let send_pong = shared.pong_pending.swap(false, Ordering::AcqRel);
    let lost = |_| SessionEnd::Lost;
    let mut batch = BytesMut::with_capacity(cmds.len() * 64);
    let mut closing = false;
    if send_pong {
        Frame::Pong.encode(&mut batch);
    }
    for (before, cmd) in cmds {
        if !before.is_empty() {
            batch.extend_from_slice(&before);
        }
        match cmd {
            Cmd::Sub { sid, pattern, tx } => {
                Frame::Sub { sid, pattern: pattern.clone() }.encode(&mut batch);
                subs.lock().insert(sid, (pattern, tx));
            }
            Cmd::Unsub(sid) => {
                subs.lock().remove(&sid);
                Frame::Unsub { sid }.encode(&mut batch);
            }
            Cmd::UnsubKeep(sid) => {
                Frame::Unsub { sid }.encode(&mut batch);
            }
            Cmd::Forget(sid) => {
                subs.lock().remove(&sid);
            }
            Cmd::Flush(tx) => {
                flushes.lock().push_back(tx);
                Frame::Ping.encode(&mut batch);
            }
            Cmd::Kv { kv, op, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                if live.insert_kv_pending(req_id, tx) {
                    if live.supports_trace
                        && let Some(tc) = trace
                    {
                        proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                    }
                    Frame::KvReq { id: req_id, kv, op }.encode(&mut batch);
                }
            }
            Cmd::Queue { queue, op, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                if live.insert_queue_pending(req_id, tx) {
                    if live.supports_trace
                        && let Some(tc) = trace
                    {
                        proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                    }
                    Frame::QReq { id: req_id, queue, op }.encode(&mut batch);
                }
            }
            Cmd::Lock { op, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                queue_requests.lock().insert(req_id, Pending::Lock(tx));
                if live.supports_trace
                    && let Some(tc) = trace
                {
                    proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                }
                Frame::LockReq { id: req_id, op }.encode(&mut batch);
            }
            Cmd::Timer { op, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                queue_requests.lock().insert(req_id, Pending::Timer(tx));
                if live.supports_trace
                    && let Some(tc) = trace
                {
                    proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                }
                Frame::TimerReq { id: req_id, op }.encode(&mut batch);
            }
            Cmd::Search { body, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                if live.insert_search_pending(req_id, tx) {
                    if live.supports_trace
                        && let Some(tc) = trace
                    {
                        proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                    }
                    Frame::SearchReq { id: req_id, body }.encode(&mut batch);
                }
            }
            Cmd::Admin { method, path, body, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                queue_requests.lock().insert(req_id, Pending::Admin(tx));
                if live.supports_trace
                    && let Some(tc) = trace
                {
                    proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                }
                Frame::AdminReq { id: req_id, method, path, body }.encode(&mut batch);
            }
            Cmd::Sql { database, body, trace, tx } => {
                let req_id = next_req_id(&live.next_id);
                if live.insert_sql_pending(req_id, tx) {
                    if live.supports_trace
                        && let Some(tc) = trace
                    {
                        proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                    }
                    Frame::SqlReq { id: req_id, database, body }.encode(&mut batch);
                }
            }
            Cmd::SqlStream { database, body, trace, tx, req_id_out } => {
                let req_id = next_req_id(&live.next_id);
                req_id_out.store(req_id, Ordering::Release);
                if live.insert_sql_stream(req_id, tx) {
                    if live.supports_trace
                        && let Some(tc) = trace
                    {
                        proto::encode_trace_into(&mut batch, &tc.traceparent, tc.tracestate.as_deref().unwrap_or(""));
                    }
                    Frame::SqlReq { id: req_id, database, body }.encode(&mut batch);
                }
            }
            Cmd::Close => {
                closing = true;
            }
        }
    }
    let mut ws = live.wr.lock().await;
    if closing {
        let mut drained_live = {
            let mut out = live.out.lock();
            if out.buf.is_empty() { BytesMut::new() } else { out.buf.split() }
        };
        if !batch.is_empty() {
            let _ = ws.wr.write_all(&batch).await;
        }
        if !publishes.is_empty() {
            let _ = ws.wr.write_all(&publishes).await;
        }
        if !drained_live.is_empty() {
            let _ = ws.wr.write_all(&drained_live).await;
            drained_live.clear();
        }
        let _ = ws.wr.flush().await;
        drop(ws);
        live.flushed_notify.notify_waiters();
        return Err(SessionEnd::Closed);
    }
    let mut wrote = false;
    if !batch.is_empty() {
        ws.wr.write_all(&batch).await.map_err(lost)?;
        wrote = true;
    }
    if !publishes.is_empty() {
        ws.wr.write_all(&publishes).await.map_err(lost)?;
        wrote = true;
    }
    let flushed = live.drain_locked(&mut ws, shared).await.map_err(lost)?;
    if wrote && !flushed {
        ws.wr.flush().await.map_err(lost)?;
    }
    drop(ws);
    live.flushed_notify.notify_waiters();
    Ok(())
}

async fn session(
    stream: Stream,
    mut initial_buf: BytesMut,
    rx: &mut mpsc::Receiver<(Bytes, Cmd)>,
    subs: &Mutex<Subs>,
    shared: &Shared,
) -> SessionEnd {
    let info = shared.info.load();
    let max_frame = info.as_ref().map_or(proto::DEFAULT_MAX_PAYLOAD, |c| c.max_payload) as usize
        + proto::FRAME_OVERHEAD;
    let supports_trace = info.as_ref().is_some_and(|c| c.features & proto::FEAT_TRACE != 0);
    let (mut rd, wr) = stream.into_split();
    let next_id = Arc::new(AtomicU32::new(0));
    let live = LiveConn::new(wr, next_id, supports_trace);
    let flushes: Mutex<VecDeque<oneshot::Sender<()>>> = Mutex::new(VecDeque::new());
    // Requests waiting for their answer; dropped (and so failed) with the session.
    let queue_requests: Mutex<FxHashMap<u32, Pending>> = Mutex::new(FxHashMap::default());

    {
        let mut out = BytesMut::new();
        for (sid, (pattern, _)) in subs.lock().iter() {
            Frame::Sub { sid: *sid, pattern: pattern.clone() }.encode(&mut out);
        }
        if !out.is_empty() {
            let mut ws = live.wr.lock().await;
            if ws.wr.write_all(&out).await.is_err() || ws.wr.flush().await.is_err() {
                live.close();
                return SessionEnd::Lost;
            }
        }
    }
    // What was published while there was no connection.
    if let Err(end) = drain(None, rx, &live, subs, shared, &flushes, &queue_requests).await {
        live.close();
        return end;
    }

    shared.live.store(Some(Arc::clone(&live)));

    let writer_fut = async {
        loop {
            tokio::select! {
                first = rx.recv() => {
                    let Some(first) = first else { return SessionEnd::Closed };
                    if let Err(end) = drain(Some(first), rx, &live, subs, shared, &flushes, &queue_requests).await {
                        return end;
                    }
                }
                _ = shared.wake.notified() => {
                    if let Err(end) = drain(None, rx, &live, subs, shared, &flushes, &queue_requests).await {
                        return end;
                    }
                }
            }
        }
    };

    let reader_fut = async {
        if initial_buf.capacity() < 64 * 1024 {
            initial_buf.reserve(64 * 1024 - initial_buf.len());
        }
        let mut buf = initial_buf;
        loop {
            while let Some(len) = match proto::peek_frame(&buf, max_frame) {
                Ok(l) => l,
                Err(_) => return SessionEnd::Lost,
            } {
                if buf[4] == proto::T_KV_RESP {
                    match proto::decode_kv_resp(&buf[5..4 + len]) {
                        Ok((id, reply)) => live.complete_kv(id, reply),
                        Err(_) => return SessionEnd::Lost,
                    }
                    buf.advance(4 + len);
                    continue;
                }
                if buf[4] == proto::T_Q_RESP {
                    match proto::decode_queue_resp(&buf[5..4 + len]) {
                        Ok((id, reply)) => live.complete_queue(id, reply),
                        Err(_) => return SessionEnd::Lost,
                    }
                    buf.advance(4 + len);
                    continue;
                }
                if buf[4] == proto::T_SQL_RESP {
                    let (id, status, body_slice) = match proto::decode_sql_resp_ref(&buf[5..4 + len]) {
                        Ok(r) => r,
                        Err(_) => return SessionEnd::Lost,
                    };
                    live.handle_sql_resp(id, status, body_slice);
                    buf.advance(4 + len);
                    continue;
                }
                if buf[4] == proto::T_SQL_CHUNK {
                    let (id, kind, chunk_body) = match proto::decode_sql_chunk_ref(&buf[5..4 + len]) {
                        Ok(r) => r,
                        Err(_) => return SessionEnd::Lost,
                    };
                    live.handle_sql_chunk(id, kind, chunk_body, shared);
                    buf.advance(4 + len);
                    continue;
                }
                if buf[4] == proto::T_SEARCH_RESP {
                    let (id, body_slice) = match proto::decode_search_resp_ref(&buf[5..4 + len]) {
                        Ok(r) => r,
                        Err(_) => return SessionEnd::Lost,
                    };
                    live.handle_search_resp(id, body_slice);
                    buf.advance(4 + len);
                    continue;
                }
                if buf[4] == proto::T_SEARCH_CHUNK {
                    let (id, flags, chunk_body) = match proto::decode_search_chunk_ref(&buf[5..4 + len]) {
                        Ok(r) => r,
                        Err(_) => return SessionEnd::Lost,
                    };
                    live.handle_search_chunk(id, flags, chunk_body);
                    buf.advance(4 + len);
                    continue;
                }
                let Ok(Some(body)) = proto::split_frame(&mut buf, max_frame) else {
                    return SessionEnd::Lost;
                };
                let Ok(frame) = Frame::decode(body) else {
                    return SessionEnd::Lost;
                };
                match frame {
                    Frame::Msg { sid, subject, reply, headers, payload } => {
                        let tx = subs.lock().get(&sid).map(|(_, tx)| tx.clone());
                        if let Some(tx) = tx {
                            let _ = tx.send(Message { subject, reply, headers, payload });
                        }
                    }
                    Frame::Pong => {
                        if let Some(tx) = flushes.lock().pop_front() {
                            let _ = tx.send(());
                        }
                    }
                    Frame::Ping => {
                        shared.pong_pending.store(true, Ordering::Release);
                        shared.wake.notify_one();
                    }
                    Frame::KvResp { id, reply } => live.complete_kv(id, reply),
                    Frame::QResp { id, reply } => live.complete_queue(id, reply),
                    Frame::LockResp { id, reply } => {
                        if let Some(Pending::Lock(tx)) = queue_requests.lock().remove(&id) {
                            let _ = tx.send(reply);
                        }
                    }
                    Frame::TimerResp { id, reply } => {
                        if let Some(Pending::Timer(tx)) = queue_requests.lock().remove(&id) {
                            let _ = tx.send(reply);
                        }
                    }
                    Frame::SearchResp { id, body } => live.handle_search_resp(id, &body),
                    Frame::SearchChunk { id, flags, body } => live.handle_search_chunk(id, flags, &body),
                    Frame::AdminResp { id, status, body } => {
                        if let Some(Pending::Admin(tx)) = queue_requests.lock().remove(&id) {
                            let _ = tx.send(AdminAnswer { status, body });
                        }
                    }
                    Frame::Nodes(nodes) => shared.nodes.store(Arc::new(nodes)),
                    Frame::Routes(routes) => {
                        let _g = shared.routes_write.lock();
                        let prev = shared.routes.load();
                        let mut map: FxHashMap<u8, FxHashMap<String, RouteEntry>> = FxHashMap::default();
                        for r in routes.routes {
                            let rr = prev
                                .get(&r.component)
                                .and_then(|m| m.get(&r.name))
                                .map(|old| Arc::clone(&old.rr))
                                .unwrap_or_default();
                            map.entry(r.component)
                                .or_default()
                                .insert(r.name, RouteEntry { leader: r.leader, readers: r.readers, rr });
                        }
                        shared.routes.store(Arc::new(map));
                    }
                    Frame::Err { code, message } => {
                        *shared.last_error.lock() = Some(message.clone());
                        if code != proto::ERR_PERMISSION && code != proto::ERR_SUBJECT {
                            tracing::debug!("ldp: server closed the connection: {message}");
                            return SessionEnd::Lost;
                        }
                    }
                    _ => {}
                }
            }
            if buf.is_empty() {
                buf.clear();
            }
            let min_spare = if buf.len() >= 4 {
                let needed = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize + 4;
                needed.saturating_sub(buf.len()).max(16 * 1024)
            } else {
                16 * 1024
            };
            if buf.capacity() < buf.len() + min_spare {
                buf.reserve(min_spare.max(64 * 1024 - buf.len().min(64 * 1024)));
            }
            match rd.read_buf(&mut buf).await {
                Ok(0) | Err(_) => return SessionEnd::Lost,
                Ok(_) => {}
            }
        }
    };

    let end = tokio::select! {
        end = reader_fut => end,
        end = writer_fut => end,
    };
    shared.live.store(None);
    live.close();
    end
}

/// Handle for a search collection in a namespace (`client.collection("products")`).
/// Handle for a search catalog in a namespace (from [`Client::catalog`]).
#[derive(Clone)]
pub struct Catalog {
    client: Client,
    name: String,
}

impl Catalog {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Handle for a collection inside this catalog.
    pub fn collection(&self, name: impl Into<String>) -> Collection {
        Collection { client: self.client.clone(), catalog: self.name.clone(), name: name.into() }
    }

    /// Keep this catalog's collections as they are now, to read them over
    /// several searches that all see the same documents, whatever is written
    /// meanwhile. To read a whole collection, page through it by `id`
    /// (`where id > $1`, `sort: id asc`) until a page is empty.
    ///
    /// The snapshot lives in the memory of one node. It ends at
    /// [`CatalogSnapshot::close`], after 60 seconds without a search, when
    /// that node runs short of memory, and when it restarts; searches in it
    /// then answer [`Error::NotFound`], and the reading starts over in a new one.
    pub async fn snapshot(&self) -> Result<CatalogSnapshot, Error> {
        match self.client.search_op(SearchOp::CreateSnapshot { catalog: self.name.clone() }).await? {
            SearchReply::Snapshot { id, idle_timeout_ms } => Ok(CatalogSnapshot {
                catalog: self.clone(),
                id,
                idle_timeout: Duration::from_millis(idle_timeout_ms.into()),
            }),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Declaratively ensure a search collection exists with the given schema
    /// inside this catalog (requires namespace `read_write` role).
    pub async fn ensure_collection(&self, name: &str, spec: CollectionSpec) -> Result<AppliedCollection, Error> {
        match self
            .client
            .search_op(SearchOp::EnsureCollection {
                catalog: self.name.clone(),
                name: name.to_string(),
                fields: spec.fields,
            })
            .await?
        {
            SearchReply::Ensured { outcome, collection } => Ok(AppliedCollection { outcome, collection }),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Compare a desired schema against a collection without mutating anything.
    pub async fn diff_schema(&self, name: &str, spec: CollectionSpec) -> Result<SchemaDiff, Error> {
        match self
            .client
            .search_op(SearchOp::DiffSchema {
                catalog: self.name.clone(),
                name: name.to_string(),
                fields: spec.fields,
            })
            .await?
        {
            SearchReply::SchemaDiff(diff) => Ok(diff),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// List search collections in this catalog.
    pub async fn list_collections(&self) -> Result<Vec<CollectionInfo>, Error> {
        match self.client.search_op(SearchOp::ListCollections { catalog: self.name.clone() }).await? {
            SearchReply::Collections(cols) => Ok(cols),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Get metadata and stats for one search collection in this catalog, or `None` if missing.
    pub async fn get_collection(&self, name: &str) -> Result<Option<CollectionInfo>, Error> {
        match self
            .client
            .search_op(SearchOp::GetCollection { catalog: self.name.clone(), name: name.to_string() })
            .await?
        {
            SearchReply::Collection(c) => Ok(Some(c)),
            SearchReply::Error(e) if e.code == searchwire::SEARCH_NOT_FOUND => Ok(None),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Delete a search collection from this catalog (requires namespace `read_write` role).
    /// Returns `Ok(true)` if deleted, or `Ok(false)` if it did not exist.
    pub async fn delete_collection(&self, name: &str) -> Result<bool, Error> {
        match self
            .client
            .search_op(SearchOp::DeleteCollection { catalog: self.name.clone(), name: name.to_string() })
            .await?
        {
            SearchReply::Deleted { deleted } => Ok(deleted),
            SearchReply::Error(e) if e.code == searchwire::SEARCH_NOT_FOUND => Ok(false),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }
}

/// A catalog as it was at one moment (from [`Catalog::snapshot`]).
#[derive(Clone)]
pub struct CatalogSnapshot {
    catalog: Catalog,
    id: String,
    idle_timeout: Duration,
}

impl CatalogSnapshot {
    /// What [`SearchQuery::snapshot`] takes, to read it from elsewhere with
    /// the same token.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// How long it stays open without a search.
    pub fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Search `collection` as it was when the snapshot was taken.
    pub async fn search(&self, collection: &str, query: &SearchQuery) -> Result<SearchResult, Error> {
        let query = SearchQuery { snapshot: Some(self.id.clone()), ..query.clone() };
        self.catalog.collection(collection).search(&query).await
    }

    /// End it, freeing what it kept. `false` if it had ended already.
    pub async fn close(self) -> Result<bool, Error> {
        let op = SearchOp::CloseSnapshot { catalog: self.catalog.name.clone(), snapshot: self.id };
        match self.catalog.client.search_op(op).await? {
            SearchReply::Deleted { deleted } => Ok(deleted),
            SearchReply::Error(e) if e.code == searchwire::SEARCH_NOT_FOUND => Ok(false),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }
}

fn encode_path_segment(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

#[derive(Clone)]
pub struct Collection {
    client: Client,
    catalog: String,
    name: String,
}

impl Collection {
    pub fn catalog(&self) -> &str {
        &self.catalog
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Ensure this collection exists with the given schema.
    pub async fn ensure(&self, spec: CollectionSpec) -> Result<AppliedCollection, Error> {
        self.client.catalog(&self.catalog).ensure_collection(&self.name, spec).await
    }

    /// Compare a desired schema against this collection without mutating anything.
    pub async fn diff_schema(&self, spec: CollectionSpec) -> Result<SchemaDiff, Error> {
        self.client.catalog(&self.catalog).diff_schema(&self.name, spec).await
    }

    /// Fetch collection metadata and live stats, or `None` if it does not exist.
    pub async fn info(&self) -> Result<Option<CollectionInfo>, Error> {
        self.client.catalog(&self.catalog).get_collection(&self.name).await
    }

    /// Poll until this collection has finished any schema reindex (`!info.reindexing`).
    pub async fn wait_ready(&self, opts: &WaitReadyOptions) -> Result<CollectionInfo, Error> {
        let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(30_000));
        let poll = Duration::from_millis(opts.poll_interval_ms.unwrap_or(100).max(1));
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let Some(info) = self.info().await? else {
                return Err(Error::NotFound(format!(
                    "collection '{}.{}' does not exist",
                    self.catalog, self.name
                )));
            };
            if !info.reindexing {
                return Ok(info);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return Err(Error::Timeout);
            }
            tokio::time::sleep(poll.min(deadline - now)).await;
        }
    }

    /// Search this collection using a structured [`SearchQuery`].
    pub async fn search(&self, query: &SearchQuery) -> Result<SearchResult, Error> {
        match self
            .client
            .search_op(SearchOp::Search {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                query: query.clone(),
            })
            .await?
        {
            SearchReply::SearchResult(r) => Ok(r),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Fetch one stored document by `id`, or `None` if missing.
    pub async fn get(&self, id: &str) -> Result<Option<Bytes>, Error> {
        match self
            .client
            .search_op(SearchOp::GetDoc {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                id: id.to_string(),
            })
            .await?
        {
            SearchReply::Doc { found, doc } => Ok(if found { Some(doc) } else { None }),
            SearchReply::Error(e) if e.code == searchwire::SEARCH_NOT_FOUND => Ok(None),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Upsert one JSON document (if `"id"` is omitted, ldp generates one and returns the stored doc).
    pub async fn upsert(&self, doc: impl Into<Bytes>) -> Result<Bytes, Error> {
        match self
            .client
            .search_op(SearchOp::UpsertDoc {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                doc: doc.into(),
            })
            .await?
        {
            SearchReply::Doc { doc, .. } => Ok(doc),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Shallow-merge a JSON patch object onto an existing document (`null` removes a key).
    pub async fn patch(&self, id: &str, patch: impl Into<Bytes>) -> Result<Bytes, Error> {
        match self
            .client
            .search_op(SearchOp::PatchDoc {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                id: id.to_string(),
                patch: patch.into(),
            })
            .await?
        {
            SearchReply::Doc { doc, .. } => Ok(doc),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Delete one document by `id`. Returns `true` if deleted, `false` if missing.
    pub async fn delete(&self, id: &str) -> Result<bool, Error> {
        match self
            .client
            .search_op(SearchOp::DeleteDoc {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                id: id.to_string(),
            })
            .await?
        {
            SearchReply::Doc { found, .. } => Ok(found),
            SearchReply::Deleted { deleted } => Ok(deleted),
            SearchReply::Error(e) if e.code == searchwire::SEARCH_NOT_FOUND => Ok(false),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Delete every document matching a `where` filter and/or text query.
    pub async fn delete_where(
        &self,
        where_clause: Option<&str>,
        params: &[SearchParam],
        q: Option<&str>,
        query_by: &[String],
    ) -> Result<u64, Error> {
        match self
            .client
            .search_op(SearchOp::DeleteWhere {
                catalog: self.catalog.clone(),
                collection: self.name.clone(),
                where_clause: where_clause.map(str::to_string),
                params: params.to_vec(),
                q: q.map(str::to_string),
                query_by: query_by.to_vec(),
            })
            .await?
        {
            SearchReply::DeletedCount { num_deleted } => Ok(num_deleted),
            SearchReply::Error(e) => Err(search_wire_error(e)),
            _ => Err(Error::Invalid("unexpected search reply".into())),
        }
    }

    /// Delete every document matching `filter`, whose values are bound.
    pub async fn delete_matching(&self, filter: SearchFilter) -> Result<u64, Error> {
        self.delete_where(Some(&filter.text()), filter.params(), None, &[]).await
    }

    /// Bulk-upsert JSON documents, automatically chunking large batches to stay
    /// within the connection's payload limit.
    pub async fn import(&self, docs: Vec<Bytes>) -> Result<Vec<ImportItemResult>, Error> {
        if docs.is_empty() {
            return Ok(Vec::new());
        }
        let max_payload = self
            .client
            .shared
            .info
            .load()
            .as_ref()
            .map_or(proto::DEFAULT_MAX_PAYLOAD, |c| c.max_payload) as usize;
        let max_batch = max_payload.saturating_sub(64 * 1024).max(256 * 1024);
        let mut all = Vec::with_capacity(docs.len());
        let mut batch = Vec::new();
        let mut batch_bytes = 0usize;
        for doc in docs {
            let sz = doc.len() + 8;
            if !batch.is_empty() && batch_bytes + sz > max_batch {
                let chunk = std::mem::take(&mut batch);
                batch_bytes = 0;
                match self
                    .client
                    .search_op(SearchOp::ImportDocs {
                        catalog: self.catalog.clone(),
                        collection: self.name.clone(),
                        docs: chunk,
                    })
                    .await?
                {
                    SearchReply::ImportResult { results } => all.extend(results),
                    SearchReply::Error(e) => return Err(search_wire_error(e)),
                    _ => return Err(Error::Invalid("unexpected search reply".into())),
                }
            }
            batch_bytes += sz;
            batch.push(doc);
        }
        if !batch.is_empty() {
            match self
                .client
                .search_op(SearchOp::ImportDocs {
                    catalog: self.catalog.clone(),
                    collection: self.name.clone(),
                    docs: batch,
                })
                .await?
            {
                SearchReply::ImportResult { results } => all.extend(results),
                SearchReply::Error(e) => return Err(search_wire_error(e)),
                _ => return Err(Error::Invalid("unexpected search reply".into())),
            }
        }
        Ok(all)
    }
}

/// Convert a binary search wire error into a [`Client`] [`Error`].
pub fn search_wire_error(e: SearchWireError) -> Error {
    match e.code {
        searchwire::SEARCH_UNAUTHENTICATED | searchwire::SEARCH_PERMISSION => Error::Refused(e.message),
        searchwire::SEARCH_NOT_FOUND => Error::NotFound(e.message),
        searchwire::SEARCH_CONFLICT => Error::Conflict(e.message),
        searchwire::SEARCH_UNAVAILABLE => Error::Unavailable(e.message),
        searchwire::SEARCH_MEMORY_FULL => Error::Full(e.message),
        searchwire::SEARCH_UNKNOWN => Error::Unknown(e.message),
        _ => Error::Invalid(e.message),
    }
}

/// A failed SQL answer as an error.
/// The error for a failed [`sqlwire::SqlAnswer`], the same kinds every client
/// uses: `401`/`403` refused, `404` not found, `409` conflict (`40001`: run
/// the transaction again), `40003` unknown (the commit may or may not have
/// happened), `503` unavailable, `507` full, anything else invalid. The
/// message ends in the SQLSTATE in parentheses (`… (23505)`); see
/// [`Error::sqlstate`].
/// A duration the server keeps in whole seconds (TTLs, queue age limits and
/// ack waits). Anything finer is refused rather than rounded, so a value is
/// either sent exactly or not at all. `Duration::ZERO` is 0.
pub(crate) fn whole_secs<T: TryFrom<u64>>(what: &str, d: Duration) -> Result<T, Error> {
    if d.subsec_nanos() != 0 {
        return Err(Error::Invalid(format!("{what} must be whole seconds, got {d:?}")));
    }
    T::try_from(d.as_secs()).map_err(|_| Error::Invalid(format!("{what} is too long: {d:?}")))
}

/// A duration the server takes in whole milliseconds (leases, waits,
/// delays). Anything finer is refused rather than rounded.
pub(crate) fn whole_ms<T: TryFrom<u128>>(what: &str, d: Duration) -> Result<T, Error> {
    if d.subsec_nanos() % 1_000_000 != 0 {
        return Err(Error::Invalid(format!("{what} must be whole milliseconds, got {d:?}")));
    }
    T::try_from(d.as_millis()).map_err(|_| Error::Invalid(format!("{what} is too long: {d:?}")))
}

pub fn sql_error(a: &sqlwire::SqlAnswer) -> Error {
    let message = match &a.error {
        Some((code, m)) if !code.is_empty() => format!("{m} ({code})"),
        Some((_, m)) => m.clone(),
        None => format!("status {}", a.status),
    };
    if matches!(&a.error, Some((code, _)) if code == "40003") {
        return Error::Unknown(message);
    }
    match a.status {
        401 | 403 => Error::Refused(message),
        404 => Error::NotFound(message),
        409 => Error::Conflict(message),
        503 => Error::Unavailable(message),
        507 => Error::Full(message),
        _ => Error::Invalid(format!("{}: {message}", a.status)),
    }
}

pub fn admin_error(answer: AdminAnswer) -> Error {
    let text = String::from_utf8_lossy(&answer.body);
    let message = text
        .split_once("\"error\":\"")
        .and_then(|(_, rest)| rest.split_once('"').map(|(m, _)| m.to_string()))
        .unwrap_or_else(|| text.to_string());
    match answer.status {
        401 | 403 => Error::Refused(message),
        404 => Error::NotFound(message),
        409 => Error::Conflict(message),
        503 => Error::Unavailable(message),
        507 => Error::Full(message),
        _ => Error::Invalid(format!("{}: {message}", answer.status)),
    }
}

/// How to delay a message ([`Client::publish_delayed`]).
#[derive(Clone, Debug, Default)]
pub struct DelayOptions {
    /// Publish this long after the cluster has it (ignored with `at`).
    pub delay: Duration,
    /// Publish at this time instead.
    pub at: Option<Timestamp>,
    /// Replaces a delayed message waiting with this id; also its id when sent.
    pub msg_id: String,
    pub headers: proto::Headers,
    pub reply: Option<String>,
    /// Wait for durable `fdatasync` on every replica before answering.
    pub sync: bool,
}

impl DelayOptions {
    pub fn at(mut self, at: impl Into<Timestamp>) -> Self {
        self.at = Some(at.into());
        self
    }
}

/// A delayed message kept ([`Client::publish_delayed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delayed {
    /// When it goes out.
    pub at: Timestamp,
    /// It replaced a message waiting with its id.
    pub replaced: bool,
}

/// How to take a lock.
#[derive(Clone, Debug)]
pub struct LockOptions {
    /// How long the lock lasts without a renewal (renewed every third of it
    /// while held). Default 15 s.
    pub lease: Duration,
    /// How long to wait for it; zero: only if it is free now.
    pub wait: Duration,
    /// Shown to people looking at the lock.
    pub owner: String,
}

impl Default for LockOptions {
    fn default() -> Self {
        LockOptions { lease: Duration::from_secs(15), wait: Duration::ZERO, owner: String::new() }
    }
}

/// How to open a lock session.
#[derive(Clone, Debug)]
pub struct LockSessionOptions {
    /// How long the session and all locks held under it last without a
    /// renewal (renewed every third of it in one background task). Default 15 s.
    pub lease: Duration,
    /// Shown to people looking at the locks acquired through this session.
    pub owner: String,
}

impl Default for LockSessionOptions {
    fn default() -> Self {
        LockSessionOptions { lease: Duration::from_secs(15), owner: String::new() }
    }
}

/// Shared monotonic lease deadline and sticky lost flag for a [`Lock`] or [`LockSession`].
#[derive(Clone)]
pub(crate) struct LockLease {
    origin: tokio::time::Instant,
    expires_ms: Arc<std::sync::atomic::AtomicU64>,
    lost: Arc<std::sync::atomic::AtomicBool>,
}

impl LockLease {
    fn new(lease_ms: u32) -> Self {
        Self {
            origin: tokio::time::Instant::now(),
            expires_ms: Arc::new(std::sync::atomic::AtomicU64::new(u64::from(lease_ms))),
            lost: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    fn record_renewed(&self, attempt_at: tokio::time::Instant, lease_ms: u32) -> bool {
        if self.lost.load(Ordering::Relaxed) {
            return false;
        }
        let elapsed = attempt_at.saturating_duration_since(self.origin).as_millis().min(u64::MAX as u128) as u64;
        self.expires_ms.store(elapsed.saturating_add(u64::from(lease_ms)), Ordering::Relaxed);
        true
    }

    fn mark_lost(&self) {
        self.lost.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_lost(&self) -> bool {
        if self.lost.load(Ordering::Relaxed) {
            return true;
        }
        let elapsed = self.origin.elapsed().as_millis().min(u64::MAX as u128) as u64;
        if elapsed >= self.expires_ms.load(Ordering::Relaxed) {
            self.lost.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }
}

/// A lock session: one background task renews a shared lease for every lock
/// acquired through the session, and closing or dropping it releases all of
/// them together in bounded batches.
pub struct LockSession {
    client: Client,
    id: u64,
    lease_ms: u32,
    owner: String,
    lease: LockLease,
    renewer: tokio::task::JoinHandle<()>,
    closed: bool,
}

impl LockSession {
    fn start(client: Client, id: u64, lease_ms: u32, owner: String) -> LockSession {
        let lease_state = LockLease::new(lease_ms);
        let renewer = {
            let (client, lease_state) = (client.clone(), lease_state.clone());
            let lease = Duration::from_millis(u64::from(lease_ms));
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(lease / 3).await;
                    let attempt_at = tokio::time::Instant::now();
                    let op = LockOp::RenewSession { id };
                    match client.lock_request(op, true).await {
                        Ok(_) => {
                            if !lease_state.record_renewed(attempt_at, lease_ms) {
                                break;
                            }
                        }
                        Err(Error::NotFound(_)) | Err(Error::Closed) => break,
                        Err(e) => {
                            tracing::debug!("ldp: renewing lock session {id}: {e}");
                            if lease_state.is_lost() {
                                break;
                            }
                        }
                    }
                }
                lease_state.mark_lost();
            })
        };
        LockSession { client, id, lease_ms, owner, lease: lease_state, renewer, closed: false }
    }

    /// The session's cluster-assigned id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// True once the session was closed or could not be renewed for a whole
    /// lease; every [`Lock`] acquired through it reports `is_lost() == true`.
    pub fn is_lost(&self) -> bool {
        self.lease.is_lost()
    }

    /// Acquire a lock bound to this session (no per-lock renewal task).
    pub async fn lock(&self, name: &str, mode: LockMode, wait: Duration) -> Result<Option<Lock>, Error> {
        if self.is_lost() {
            return Err(Error::NotFound("the lock session is not active".into()));
        }
        let op = LockOp::Acquire {
            name: name.to_string(),
            mode,
            lease_ms: self.lease_ms,
            wait_ms: whole_ms("wait", wait)?,
            owner: self.owner.clone(),
            session: self.id,
        };
        match self.client.lock_request(op, false).await? {
            LockReply::Granted { token, .. } => {
                Ok(Some(Lock::from_session(self.client.clone(), name, token, self.lease.clone())))
            }
            LockReply::Busy => Ok(None),
            _ => Err(Error::Invalid("unexpected reply".into())),
        }
    }

    /// [`LockSession::lock`] for writing (alone), waiting up to `wait`.
    pub async fn lock_write(&self, name: &str, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::write(), wait).await
    }

    /// [`LockSession::lock`] for writing with up to `max_writers` writers at a time.
    pub async fn lock_writers(&self, name: &str, max_writers: u32, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::writers(max_writers), wait).await
    }

    /// [`LockSession::lock`] for reading, waiting up to `wait`.
    pub async fn lock_read(&self, name: &str, wait: Duration) -> Result<Option<Lock>, Error> {
        self.lock(name, LockMode::Read, wait).await
    }

    /// Close the session and release every lock held under it.
    pub async fn close(mut self) -> Result<(), Error> {
        self.closed = true;
        self.lease.mark_lost();
        self.renewer.abort();
        match self.client.lock_request(LockOp::CloseSession { id: self.id }, true).await {
            Ok(_) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl Drop for LockSession {
    fn drop(&mut self) {
        self.lease.mark_lost();
        self.renewer.abort();
        if self.closed {
            return;
        }
        let (client, op) = (self.client.clone(), LockOp::CloseSession { id: self.id });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client.lock_request(op, true).await;
            });
        }
    }
}

/// A held lock. It renews its lease in the background (or shares its
/// [`LockSession`]'s lease); [`Lock::release`] frees it, as does dropping it
/// (in the background). If renewing fails for a whole lease (the client was
/// cut off, or the lock's lease ended) the lock may be someone else's:
/// [`Lock::is_lost`] says so, and work done under it should carry
/// [`Lock::token`] so that what it writes to can refuse a stale holder.
pub struct Lock {
    client: Client,
    name: String,
    token: u64,
    lease: LockLease,
    renewer: Option<tokio::task::JoinHandle<()>>,
    released: bool,
}

impl Lock {
    fn start(client: Client, name: &str, token: u64, lease_ms: u32) -> Lock {
        let lease_state = LockLease::new(lease_ms);
        let renewer = {
            let (client, name, lease_state) = (client.clone(), name.to_string(), lease_state.clone());
            let lease = Duration::from_millis(u64::from(lease_ms));
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(lease / 3).await;
                    let attempt_at = tokio::time::Instant::now();
                    let op = LockOp::Renew { name: name.clone(), token };
                    match client.lock_request(op, true).await {
                        Ok(_) => {
                            if !lease_state.record_renewed(attempt_at, lease_ms) {
                                break;
                            }
                        }
                        Err(Error::NotFound(_)) | Err(Error::Closed) => break,
                        Err(e) => {
                            tracing::debug!("ldp: renewing lock {name}: {e}");
                            if lease_state.is_lost() {
                                break;
                            }
                        }
                    }
                }
                lease_state.mark_lost();
            })
        };
        Lock { client, name: name.to_string(), token, lease: lease_state, renewer: Some(renewer), released: false }
    }

    fn from_session(client: Client, name: &str, token: u64, lease: LockLease) -> Lock {
        Lock { client, name: name.to_string(), token, lease, renewer: None, released: false }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The fencing token: every grant of this name gets a higher one.
    pub fn token(&self) -> u64 {
        self.token
    }

    /// The lease ran out (or could not be renewed for a whole lease): the
    /// lock may be someone else's now.
    pub fn is_lost(&self) -> bool {
        self.lease.is_lost()
    }

    /// The monotonic lease state behind [`Lock::is_lost`], for code that outlives a borrow of the lock.
    #[cfg(feature = "workflows")]
    pub(crate) fn lease(&self) -> LockLease {
        self.lease.clone()
    }

    /// Free the lock.
    pub async fn release(mut self) -> Result<(), Error> {
        self.released = true;
        if let Some(renewer) = self.renewer.take() {
            renewer.abort();
        }
        let op = LockOp::Release { name: self.name.clone(), token: self.token };
        match self.client.lock_request(op, true).await {
            Ok(_) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        if let Some(renewer) = self.renewer.take() {
            renewer.abort();
        }
        if self.released || self.lease.is_lost() {
            return;
        }
        let (client, op) = (self.client.clone(), LockOp::Release { name: self.name.clone(), token: self.token });
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client.lock_request(op, true).await;
            });
        }
    }
}

const KV_RETRY_FOR: Duration = Duration::from_secs(8);
const QUEUE_RETRY_FOR: Duration = Duration::from_secs(8);

/// How long [`DatabaseHandle::sql_query`] keeps sending a statement the database
/// refused while its primary changes.
const SQL_RETRY_FOR: Duration = Duration::from_secs(8);

/// How long [`Client::search_request`] keeps retrying a `503` or read
/// disconnect while a search group member restarts or moves.
const SEARCH_RETRY_FOR: Duration = Duration::from_secs(8);

/// The database refused the request before running any of it: no primary
/// right now, this node's copy cannot serve, the target node is starting or
/// unreachable before send (`08006` with HTTP 503), or a commit could not reach
/// enough copies (and was not logged). `40003` and `502`/`08006` (outcome
/// unknown) are not this.
fn refused_not_run(a: &sqlwire::SqlAnswer) -> bool {
    a.status == 503 && a.error.as_ref().is_some_and(|(code, _)| code == "57P03" || code == "08006")
}

#[cfg(test)]
mod retry_tests {
    use super::*;

    fn mock_client() -> (Client, mpsc::Receiver<(Bytes, Cmd)>) {
        let (tx, rx) = mpsc::channel(16);
        let client = Client {
            tx,
            shared: Arc::new(Shared::default()),
            opts: Arc::new(Options::new(["127.0.0.1:1"], "ns", Auth::Token("tok".into()))),
            peers: Arc::new(tokio::sync::Mutex::new(FxHashMap::default())),
            peers_snap: Arc::new(ArcSwap::from_pointee(FxHashMap::default())),
        };
        (client, rx)
    }

    #[tokio::test]
    async fn queue_ack_sync_retries_after_slow_unavailable_reply() {
        let (client, mut rx) = mock_client();
        let server = tokio::spawn(async move {
            let mut attempts = 0u32;
            while let Some((_, cmd)) = rx.recv().await {
                if let Cmd::Queue { tx, .. } = cmd {
                    attempts += 1;
                    if attempts == 1 {
                        // First attempt takes longer than `retry_for` (modeling a server-side
                        // `flush_floor` 8 s timeout vs an 8 s client retry window).
                        tokio::time::sleep(Duration::from_millis(160)).await;
                        let _ = tx.send(Ok(QueueReply::error(proto::KV_UNAVAILABLE, "not confirmed in time")));
                    } else {
                        let _ = tx.send(Ok(QueueReply::Ok));
                        break;
                    }
                }
            }
            attempts
        });

        let op = QueueOp::Ack { consumer: "mailer".into(), seqs: vec![42], sync: true };
        let reply = client
            .queue_request_for("jobs", op, true, Duration::from_millis(120))
            .await
            .expect("ack_sync should retry after slow KV_UNAVAILABLE");
        assert!(matches!(reply, QueueReply::Ok));
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn kv_request_retries_after_slow_unavailable_reply() {
        let (client, mut rx) = mock_client();
        let server = tokio::spawn(async move {
            let mut attempts = 0u32;
            while let Some((_, cmd)) = rx.recv().await {
                if let Cmd::Kv { tx, .. } = cmd {
                    attempts += 1;
                    if attempts == 1 {
                        tokio::time::sleep(Duration::from_millis(160)).await;
                        let _ = tx.send(Ok(KvReply::error(proto::KV_UNAVAILABLE, "not confirmed in time")));
                    } else {
                        let _ = tx.send(Ok(KvReply::Value(None)));
                        break;
                    }
                }
            }
            attempts
        });

        let reply = client
            .kv_request_for("cache", KvOp::Get { key: Bytes::from_static(b"k"), stale: false }, Duration::from_millis(120))
            .await
            .expect("kv_request should retry after slow KV_UNAVAILABLE");
        assert!(matches!(reply, KvReply::Value(None)));
        assert_eq!(server.await.unwrap(), 2);
    }
}

#[cfg(test)]
mod connect_order_tests {
    use super::*;

    fn node(name: &str, addrs: &[&str]) -> NodeAddr {
        NodeAddr { name: name.into(), addrs: addrs.iter().map(|a| a.to_string()).collect(), roles: 0 }
    }

    fn opts(seeds: &[&str], pinned: bool) -> Options {
        let mut o = Options::new(seeds.iter().map(|s| s.to_string()), "ns", Auth::Token("t".into()));
        o.pinned = pinned;
        o
    }

    #[test]
    fn pinned_keeps_the_nodes_order() {
        let o = opts(&["10.0.0.1:7423", "203.0.113.1:7423"], true);
        assert_eq!(connect_order(&o, &[], None), vec!["10.0.0.1:7423", "203.0.113.1:7423"]);
        // The address that worked last goes first.
        assert_eq!(connect_order(&o, &[], Some("203.0.113.1:7423")), vec!["203.0.113.1:7423", "10.0.0.1:7423"]);
    }

    #[test]
    fn each_nodes_addresses_stay_together_in_order() {
        let nodes = [node("a", &["a1:1", "a2:1"]), node("b", &["b1:1", "b2:1"]), node("c", &["c1:1"])];
        let o = opts(&["seed:1", "a1:1"], false);
        for _ in 0..50 {
            let order = connect_order(&o, &nodes, None);
            assert_eq!(order.len(), 6, "{order:?}");
            let pos = |a: &str| order.iter().position(|x| x == a).unwrap();
            assert_eq!(pos("a2:1"), pos("a1:1") + 1, "{order:?}");
            assert_eq!(pos("b2:1"), pos("b1:1") + 1, "{order:?}");
        }
        assert_eq!(connect_order(&o, &nodes, Some("b2:1"))[0], "b2:1");
    }

    #[test]
    fn from_seeds_splits_and_trims_connection_string() {
        let o = Options::from_seeds(
            " 10.0.0.1:7423 , 10.0.0.2:7423?pin=kp4dakFLNsQvrfZOvKaXnNh9G1HVXBAPvV4NClGCNy8 ",
            "shop",
            Auth::Token("ldp_t_s".into()),
        )
        .database("main")
        .name("svc");
        assert_eq!(o.seeds, vec!["10.0.0.1:7423", "10.0.0.2:7423"]);
        assert_eq!(o.pin.as_deref(), Some("kp4dakFLNsQvrfZOvKaXnNh9G1HVXBAPvV4NClGCNy8"));
        assert_eq!(o.database.as_deref(), Some("main"));
        assert_eq!(o.name, "svc");
    }

    #[test]
    fn kv_prefix_end_handles_ascii_empty_and_0xff() {
        assert_eq!(kv_prefix_end(b""), Vec::<u8>::new());
        assert_eq!(kv_prefix_end(b"users/"), b"users0".to_vec());
        assert_eq!(kv_prefix_end(&[0x61, 0xff]), vec![0x62]);
        assert_eq!(kv_prefix_end(&[0xff, 0xff]), Vec::<u8>::new());
    }

    #[test]
    fn message_entry_delivered_text_and_json_helpers() {
        let m = Message {
            subject: "s".into(),
            reply: None,
            headers: Headers::new(),
            payload: Bytes::from_static(br#"{"n":42}"#),
        };
        assert_eq!(m.text().unwrap(), r#"{"n":42}"#);

        let e = Entry {
            version: 1,
            time: Timestamp::UNIX_EPOCH,
            headers: Headers::new(),
            value: Bytes::from_static(br#"{"n":7}"#),
        };
        assert_eq!(e.text().unwrap(), r#"{"n":7}"#);

        let d = Delivered {
            seq: 1,
            time: Timestamp::UNIX_EPOCH,
            deliveries: 1,
            subject: "s".into(),
            reply: None,
            headers: Headers::new(),
            payload: Bytes::from_static(br#"{"n":9}"#),
        };
        assert_eq!(d.text().unwrap(), r#"{"n":9}"#);

        #[cfg(feature = "json")]
        {
            assert_eq!(m.json::<serde_json::Value>().unwrap(), serde_json::json!({ "n": 42 }));
            assert_eq!(e.json::<serde_json::Value>().unwrap(), serde_json::json!({ "n": 7 }));
            assert_eq!(d.json::<serde_json::Value>().unwrap(), serde_json::json!({ "n": 9 }));
        }
    }

    #[test]
    fn trace_context_from_parts_and_options_builders() {
        let trace_id = [
            0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36,
        ];
        let span_id = [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7];
        let tc = TraceContext::from_parts(trace_id, span_id, 1, Some("congo=t61rcWkgMzE".into())).unwrap();
        assert_eq!(tc.traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
        assert_eq!(tc.tracestate.as_deref(), Some("congo=t61rcWkgMzE"));
        assert!(tc.is_sampled());

        assert!(TraceContext::from_parts([0u8; 16], span_id, 1, None).is_none());
        assert!(TraceContext::from_parts(trace_id, [0u8; 8], 1, None).is_none());

        for sampled in [
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-03",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F",
        ] {
            assert!(TraceContext::new(sampled, None).is_sampled(), "{sampled}");
        }
        for unsampled in [
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-02",
            "",
            "01",
            "00-abc-123-1",
            "00-abc-123-zz",
        ] {
            assert!(!TraceContext::new(unsampled, None).is_sampled(), "{unsampled}");
        }

        let o = Options::new(["127.0.0.1:7423"], "shop", Auth::Token("ldp_a_b".into()))
            .record_sql_text(true)
            .trace_context({
                let tc = tc.clone();
                move || Some(tc.clone())
            });
        assert!(o.record_sql_text);
        assert_eq!(o.trace_context.as_ref().unwrap()(), Some(tc));
        assert!(format!("{o:?}").contains("<fn>"));
    }

    #[test]
    fn validate_path_segment_rejects_traversal_and_null() {
        assert!(validate_path_segment("queue", "orders-1").is_ok());
        assert!(validate_path_segment("queue", "a..b").is_ok());
        for bad in ["", ".", "..", "a/b", "a?b", "a#b", "a\0b"] {
            assert!(matches!(validate_path_segment("queue", bad), Err(Error::Invalid(_))), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn lock_lease_expires_monotonically_and_stays_lost() {
        let lease = LockLease::new(20);
        assert!(!lease.is_lost());
        let attempt_at = tokio::time::Instant::now();
        tokio::time::sleep(Duration::from_millis(35)).await;
        assert!(lease.is_lost());
        assert!(!lease.record_renewed(attempt_at, 5_000));
        assert!(lease.is_lost());
    }
}
