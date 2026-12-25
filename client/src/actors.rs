//! Virtual actors built into the client (cargo feature `actors`).
//!
//! Implements the v1 wire contract in `ldp/docs/actors-workflows.md`, shared
//! with the Bun client's `ldp-bun/actors`: a Rust host serves Bun callers and
//! the other way around. Nothing here is server-side; it is built from locks,
//! request/reply, queues and delayed publishes.
//!
//! The host owns placement (shard locks), one turn at a time per actor,
//! deactivation and reminders. State is the application's: an actor kind is
//! registered with an activation function, which loads the actor with
//! whatever the application has (a database handle, a KV store, config) and
//! writes it back in `handle` or `flush`, carrying [`ActorCtx::fencing_token`]
//! into the write (`where fencing_token <= $token`) so a host that lost the
//! shard cannot overwrite a newer owner.
//!
//! ```no_run
//! use ldp_client::actors::{Actor, ActorCtx, ActorError, ActorHost, ActorMode, ActorRef, Reply};
//! use ldp_client::KvStore;
//! use serde::{Deserialize, Serialize};
//!
//! #[derive(Serialize, Deserialize)]
//! #[serde(rename_all = "camelCase")]
//! struct Add { by: i64 }
//!
//! #[derive(Serialize, Deserialize)]
//! #[serde(rename_all = "camelCase")]
//! struct Total { total: i64 }
//!
//! /// The kind's name and types, defined once: hosts register it, callers connect it.
//! const COUNTERS: ActorRef<Add, Total> = ActorRef::define("counters");
//!
//! struct Counter { totals: KvStore, total: i64 }
//!
//! impl Counter {
//!     async fn load(totals: KvStore, ctx: ActorCtx) -> Result<Self, ActorError> {
//!         let total = match totals.get(ctx.id()).await? {
//!             Some(entry) => serde_json::from_slice::<Total>(&entry.value)?.total,
//!             None => 0,
//!         };
//!         Ok(Counter { totals, total })
//!     }
//! }
//!
//! impl Actor for Counter {
//!     type Req = Add;
//!     type Res = Total;
//!     async fn handle(&mut self, ctx: &ActorCtx, req: Add) -> Result<Reply<Total>, ActorError> {
//!         self.total += req.by;
//!         self.totals.put(ctx.id(), serde_json::to_vec(&Total { total: self.total })?).await?;
//!         Ok(Reply::Send(Total { total: self.total }))
//!     }
//! }
//!
//! # async fn run(client: ldp_client::Client) -> Result<(), Box<dyn std::error::Error>> {
//! let totals = client.kv_store("counter_totals");
//! let host = ActorHost::new(client.clone())
//!     .register(&COUNTERS, ActorMode::Live, move |ctx| Counter::load(totals.clone(), ctx))
//!     .start()
//!     .await?;
//! let total = COUNTERS.connect(&client).call("c1", &Add { by: 2 }).await?;
//! host.stop().await;
//! # Ok(()) }
//! ```

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::resources::QueueSpec;
use crate::{Client, DelayOptions, Delivery, Error, Lock, LockMode, LockSessionOptions};

/// The contract's major version, part of every subject, lock and key below.
pub const VERSION: &str = "v1";
/// Shards per actor kind (fixed for v1).
pub const NUM_SHARDS: u32 = 64;
/// Default queue collecting durable mailboxes.
pub const DEFAULT_MAILBOX_QUEUE: &str = "actor_mailboxes";
/// Subjects the mailbox queue collects.
pub const MAILBOX_SUBJECTS: &str = "actors.v1.q.>";

const MAILBOX_POLL: Duration = Duration::from_secs(2);

// --- Names (the wire contract) ---

/// MurmurHash3 (x86, 32-bit, seed 0).
pub fn murmur3(data: &[u8]) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h: u32 = 0;
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        let mut k = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut k: u32 = 0;
        for (i, b) in tail.iter().enumerate() {
            k ^= u32::from(*b) << (8 * i);
        }
        h ^= k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

/// The shard of an actor id: MurmurHash3 of its UTF-8 bytes, mod 64.
pub fn shard_for(id: &str) -> u32 {
    murmur3(id.as_bytes()) % NUM_SHARDS
}

/// The live (`durable == false`) or durable subject of an actor.
pub fn actor_subject(kind: &str, id: &str, durable: bool) -> String {
    format!("actors.{VERSION}.{}.{kind}.{}.{id}", if durable { "q" } else { "s" }, shard_for(id))
}

/// The lock a host holds while it hosts shard `shard` of `kind`.
pub fn shard_lock_name(kind: &str, shard: u32) -> String {
    format!("actors/{VERSION}/{kind}/shard/{shard}")
}

/// The mailbox consumer of shard `shard` of `kind`.
pub fn mailbox_consumer(kind: &str, shard: u32) -> String {
    format!("actors_{VERSION}_{kind}_{shard}")
}

/// The delayed-message id of an actor's reminder `name`.
pub fn reminder_msg_id(kind: &str, id: &str, name: &str) -> String {
    format!("actors.{VERSION}:{kind}:{id}:{name}")
}

/// The stored message id of a durable command.
pub fn command_msg_id(kind: &str, id: &str, command_id: &str) -> String {
    format!("actors.{VERSION}:{kind}:{id}:cmd:{command_id}")
}

/// `Ok` if `kind` is 1–32 of `a-z 0-9 _`, starting with a letter.
pub fn validate_kind(kind: &str) -> Result<(), Error> {
    let ok = (1..=32).contains(&kind.len())
        && kind.as_bytes()[0].is_ascii_lowercase()
        && kind.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("invalid actor kind '{kind}': use 1-32 of a-z 0-9 _, starting with a letter")))
    }
}

/// `Ok` if `id` is a valid actor id (see the contract).
pub fn validate_actor_id(id: &str) -> Result<(), Error> {
    if id.is_empty() || id.len() > 128 {
        return Err(Error::Invalid("invalid actor id: must be 1-128 bytes".into()));
    }
    if id.chars().any(|c| c.is_whitespace() || c.is_control() || c == '*' || c == '>') {
        return Err(Error::Invalid(format!("invalid actor id '{id}': no whitespace, control characters, '*' or '>'")));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(Error::Invalid(format!("invalid actor id '{id}': no empty dot-separated part")));
    }
    Ok(())
}

/// Reply envelope on the wire.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum WireReply<R> {
    Ok { value: R },
    Retry,
    Error { message: String },
}

// --- Errors ---

/// What an actor's `activate`, `handle` or `flush` can fail with.
#[derive(Debug, thiserror::Error)]
pub enum ActorError {
    /// A newer host owns this actor (a fenced write found a newer token);
    /// this host stops serving its shard.
    #[error("fenced by a newer shard owner")]
    Fenced,
    /// Anything else: answered to the caller as an error, and the actor is
    /// deactivated (activated again on its next request).
    #[error("{0}")]
    Failed(String),
}

impl ActorError {
    pub fn failed(message: impl std::fmt::Display) -> Self {
        ActorError::Failed(message.to_string())
    }
}

impl From<Error> for ActorError {
    fn from(err: Error) -> Self {
        ActorError::Failed(err.to_string())
    }
}

impl From<serde_json::Error> for ActorError {
    fn from(err: serde_json::Error) -> Self {
        ActorError::Failed(err.to_string())
    }
}

/// What a call can fail with.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// The actor's handler (or activation) failed on its host.
    #[error("actor {kind}/{id} failed: {message}")]
    Failed { kind: String, id: String, message: String },
    /// The request could not be made or answered (no host in time:
    /// [`Error::Unavailable`]; no reply: [`Error::Timeout`]).
    #[error(transparent)]
    Ldp(#[from] Error),
}

// --- Actor definitions ---

/// What [`Actor::handle`] answers, and when it is sent.
pub enum Reply<R> {
    /// Send the reply now.
    Send(R),
    /// Send the reply once [`Actor::flush`] has saved this request's changes
    /// ([`ActorMode::WriteBehind`]; other modes flush at once).
    SendAfterFlush(R),
}

/// How a host runs an actor kind.
#[derive(Clone, Debug)]
pub enum ActorMode {
    /// Requests over the live subject only.
    Live,
    /// Also take requests through the durable mailbox (`call_durable`); reminders go there.
    Durable,
    /// Hold [`Reply::SendAfterFlush`] replies and call [`Actor::flush`] every
    /// `flush_interval` or every `batch_size` held replies.
    WriteBehind { flush_interval: Duration, batch_size: usize },
}

/// How a host runs one actor kind: its [`ActorMode`] and idle timeout.
/// An [`ActorMode`] converts into it with the default idle timeout.
#[derive(Clone, Debug)]
pub struct ActorOptions {
    pub mode: ActorMode,
    /// Deactivate (after a flush) an actor without turns for this long. Default 5 minutes.
    pub idle_timeout: Duration,
}

impl ActorOptions {
    pub fn new(mode: ActorMode) -> Self {
        ActorOptions { mode, idle_timeout: Duration::from_secs(300) }
    }

    pub fn idle_timeout(mut self, idle: Duration) -> Self {
        self.idle_timeout = idle;
        self
    }
}

impl From<ActorMode> for ActorOptions {
    fn from(mode: ActorMode) -> Self {
        ActorOptions::new(mode)
    }
}

/// An activated actor: one request at a time (a *turn*), in arrival order. The host makes
/// one with the activation function its kind was registered with
/// ([`ActorHost::register`]), on its first request or the first after it was
/// deactivated.
pub trait Actor: Sized + Send + 'static {
    type Req: DeserializeOwned + Send + 'static;
    type Res: Serialize + Send + 'static;

    fn handle(
        &mut self,
        ctx: &ActorCtx,
        req: Self::Req,
    ) -> impl Future<Output = Result<Reply<Self::Res>, ActorError>> + Send;

    /// Persist pending changes; held [`Reply::SendAfterFlush`] replies go out when it succeeds.
    fn flush(&mut self, _ctx: &ActorCtx) -> impl Future<Output = Result<(), ActorError>> + Send {
        async { Ok(()) }
    }
}

/// What an actor sees: its identity, its shard's fencing token, and reminders.
#[derive(Clone)]
pub struct ActorCtx {
    client: Client,
    kind: Arc<str>,
    id: String,
    shard: u32,
    durable: bool,
    lock: Arc<Lock>,
    fenced: Arc<AtomicBool>,
}

impl ActorCtx {
    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn shard(&self) -> u32 {
        self.shard
    }

    /// The shard lock's fencing token: carry it into writes
    /// (`where fencing_token <= $token`) and return [`ActorError::Fenced`]
    /// when a newer one is stored.
    pub fn fencing_token(&self) -> u64 {
        self.lock.token()
    }

    /// True once this host no longer owns the shard.
    pub fn is_lost(&self) -> bool {
        self.lock.is_lost() || self.fenced.load(Ordering::Relaxed)
    }

    /// Send `payload` to this actor after `delay`; scheduling `name` again replaces the pending one.
    pub async fn schedule_reminder<T: Serialize>(
        &self,
        name: &str,
        delay: Duration,
        payload: &T,
    ) -> Result<(), ActorError> {
        let body = serde_json::to_vec(payload)?;
        self.client
            .publish_delayed(
                &actor_subject(&self.kind, &self.id, self.durable),
                body,
                DelayOptions { delay, msg_id: reminder_msg_id(&self.kind, &self.id, name), ..Default::default() },
            )
            .await?;
        Ok(())
    }

    /// Cancel a pending reminder; true if one was waiting.
    pub async fn cancel_reminder(&self, name: &str) -> Result<bool, ActorError> {
        Ok(self.client.cancel_delayed(&reminder_msg_id(&self.kind, &self.id, name)).await?)
    }
}

// --- Calling ---

/// An actor kind by name and types, not connected yet: [`ActorRef::connect`]
/// gives the [`ConnectedActor`] that calls it. Needs only the types, not the
/// implementation.
///
/// Define it once as a constant and use it on both sides, so the kind's name
/// and types cannot drift apart: [`ActorHost::register`] takes it (and checks
/// that the actor's `Req` and `Res` are its types), callers
/// [`ActorRef::connect`] it.
///
/// ```ignore
/// pub const TICKETS: ActorRef<TicketReq, TicketRes> = ActorRef::define("tickets");
/// ```
pub struct ActorRef<Req, Res> {
    kind: Cow<'static, str>,
    _types: PhantomData<fn(Req) -> Res>,
}

impl<Req, Res> Clone for ActorRef<Req, Res> {
    fn clone(&self) -> Self {
        ActorRef { kind: self.kind.clone(), _types: PhantomData }
    }
}

const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// `validate_kind` for constants: 1–32 of `a-z 0-9 _`, starting with a letter.
pub(crate) const fn kind_is_valid(kind: &str) -> bool {
    let b = kind.as_bytes();
    if b.is_empty() || b.len() > 32 || !b[0].is_ascii_lowercase() {
        return false;
    }
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_lowercase() || b[i].is_ascii_digit() || b[i] == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

impl<Req, Res> ActorRef<Req, Res> {
    /// A kind by name, as a constant. An invalid kind fails to compile.
    pub const fn define(kind: &'static str) -> Self {
        assert!(kind_is_valid(kind), "invalid actor kind: use 1-32 of a-z 0-9 _, starting with a letter");
        ActorRef { kind: Cow::Borrowed(kind), _types: PhantomData }
    }

    /// A kind by a name known only at run time.
    ///
    /// # Panics
    /// If `kind` is not a valid actor kind.
    pub fn new(kind: impl Into<String>) -> Self {
        let kind = kind.into();
        if let Err(e) = validate_kind(&kind) {
            panic!("{e}");
        }
        ActorRef { kind: Cow::Owned(kind), _types: PhantomData }
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }
}

impl<Req: Serialize, Res: DeserializeOwned> ActorRef<Req, Res> {
    /// Calls this kind over `client`.
    pub fn connect(&self, client: &Client) -> ConnectedActor<Req, Res> {
        ConnectedActor { kind: self.kind.to_string(), client: client.clone(), _types: PhantomData }
    }
}

/// Actors of one kind, connected to a client: call them by id.
pub struct ConnectedActor<Req, Res> {
    kind: String,
    client: Client,
    _types: PhantomData<fn(Req) -> Res>,
}

impl<Req, Res> Clone for ConnectedActor<Req, Res> {
    fn clone(&self) -> Self {
        ConnectedActor { kind: self.kind.clone(), client: self.client.clone(), _types: PhantomData }
    }
}

impl<Req: Serialize, Res: DeserializeOwned> ConnectedActor<Req, Res> {
    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    /// Request/reply over the live subject, retrying while the shard is between owners (10 s).
    pub async fn call(&self, id: &str, req: &Req) -> Result<Res, CallError> {
        self.call_timeout(id, req, DEFAULT_CALL_TIMEOUT).await
    }

    /// [`ConnectedActor::call`] with an overall timeout, retries included.
    pub async fn call_timeout(&self, id: &str, req: &Req, timeout: Duration) -> Result<Res, CallError> {
        validate_actor_id(id)?;
        let subject = actor_subject(&self.kind, id, false);
        let body = serde_json::to_vec(req).map_err(|e| Error::Invalid(e.to_string()))?;
        let deadline = Instant::now() + timeout;
        let mut attempt = 0u32;
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            let reason = match self.client.request(&subject, &body, left).await {
                Ok(msg) => match self.unwrap(id, &msg.payload)? {
                    Some(value) => return Ok(value),
                    None => "the actor moved between hosts".to_string(),
                },
                Err(Error::NoResponders) => format!("no host serves actor {}/{id}", self.kind),
                Err(e) => return Err(e.into()),
            };
            let wait = Duration::from_millis((50u64 << attempt.min(4)).min(500));
            if Instant::now() + wait >= deadline {
                return Err(Error::Unavailable(format!("{reason} (gave up)")).into());
            }
            tokio::time::sleep(wait).await;
            attempt += 1;
        }
    }

    /// Stored request through the durable mailbox: kept until the actor took
    /// it, and stored once per `command_id`. The kind must run [`ActorMode::Durable`].
    /// Waits 10 s for the reply; a timeout does not mean the command is lost:
    /// it is stored and runs once.
    pub async fn call_durable(&self, id: &str, command_id: &str, req: &Req) -> Result<Res, CallError> {
        self.call_durable_timeout(id, command_id, req, DEFAULT_CALL_TIMEOUT).await
    }

    /// [`ConnectedActor::call_durable`] waiting up to `timeout` for the reply.
    pub async fn call_durable_timeout(
        &self,
        id: &str,
        command_id: &str,
        req: &Req,
        timeout: Duration,
    ) -> Result<Res, CallError> {
        validate_actor_id(id)?;
        let body = serde_json::to_vec(req).map_err(|e| Error::Invalid(e.to_string()))?;
        let msg = self
            .client
            .request_stored(
                &actor_subject(&self.kind, id, true),
                body,
                Some(&command_msg_id(&self.kind, id, command_id)),
                timeout,
            )
            .await?;
        match self.unwrap(id, &msg.payload)? {
            Some(value) => Ok(value),
            None => Err(Error::Unavailable("the actor moved between hosts".into()).into()),
        }
    }

    /// Fire-and-forget to the live subject (no reply, no retry).
    pub async fn send(&self, id: &str, req: &Req) -> Result<(), CallError> {
        validate_actor_id(id)?;
        let body = serde_json::to_vec(req).map_err(|e| Error::Invalid(e.to_string()))?;
        self.client.publish(&actor_subject(&self.kind, id, false), body).await?;
        Ok(())
    }

    fn unwrap(&self, id: &str, payload: &[u8]) -> Result<Option<Res>, CallError> {
        match serde_json::from_slice::<WireReply<Res>>(payload) {
            Ok(WireReply::Ok { value }) => Ok(Some(value)),
            Ok(WireReply::Retry) => Ok(None),
            Ok(WireReply::Error { message }) => {
                Err(CallError::Failed { kind: self.kind.clone(), id: id.to_string(), message })
            }
            Err(e) => Err(Error::Invalid(format!("unexpected actor reply: {e}")).into()),
        }
    }
}

// --- Hosting ---

struct TurnMsg {
    payload: Bytes,
    reply: Option<String>,
    /// Durable mailbox: told `true` once the turn finished (acknowledge),
    /// `false` when fenced (leave it for the next owner).
    done: Option<oneshot::Sender<bool>>,
}

enum ShardEvent {
    Idle { id: String, generation: u64 },
    Fenced,
}

struct Spawn {
    ctx: ActorCtx,
    mode: ActorMode,
    idle: Duration,
    rx: mpsc::UnboundedReceiver<TurnMsg>,
    events: mpsc::UnboundedSender<ShardEvent>,
    generation: u64,
    prev: Option<JoinHandle<()>>,
}

trait Kind: Send + Sync + 'static {
    fn name(&self) -> &str;
    fn mode(&self) -> &ActorMode;
    fn idle(&self) -> Duration;
    fn spawn(&self, s: Spawn) -> JoinHandle<()>;
}

struct KindOf<A, F> {
    name: String,
    opts: ActorOptions,
    activate: Arc<F>,
    _actor: PhantomData<fn() -> A>,
}

impl<A, F, Fut> Kind for KindOf<A, F>
where
    A: Actor,
    F: Fn(ActorCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
{
    fn name(&self) -> &str {
        &self.name
    }
    fn mode(&self) -> &ActorMode {
        &self.opts.mode
    }
    fn idle(&self) -> Duration {
        self.opts.idle_timeout
    }
    fn spawn(&self, s: Spawn) -> JoinHandle<()> {
        tokio::spawn(run_actor(s, Arc::clone(&self.activate)))
    }
}

/// Configures and starts an actor host.
pub struct ActorHost {
    client: Client,
    owner: String,
    mailbox_queue: String,
    max_shards_per_kind: u32,
    lease: Duration,
    acquire_interval: Duration,
    kinds: Vec<Arc<dyn Kind>>,
}

impl ActorHost {
    pub fn new(client: Client) -> Self {
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "host".into());
        ActorHost {
            client,
            owner: format!("{host}:{}", std::process::id()),
            mailbox_queue: DEFAULT_MAILBOX_QUEUE.into(),
            max_shards_per_kind: NUM_SHARDS,
            lease: Duration::from_secs(15),
            acquire_interval: Duration::from_secs(1),
            kinds: Vec::new(),
        }
    }

    /// Shown on the shard locks. Default `<HOSTNAME>:<pid>`.
    pub fn owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = owner.into();
        self
    }

    /// Queue collecting durable mailboxes. Default `actor_mailboxes`.
    pub fn mailbox_queue(mut self, queue: impl Into<String>) -> Self {
        self.mailbox_queue = queue.into();
        self
    }

    /// At most this many shards per kind on this host. Default all 64.
    pub fn max_shards_per_kind(mut self, n: u32) -> Self {
        self.max_shards_per_kind = n.min(NUM_SHARDS);
        self
    }

    /// Lock session lease. Default 15 s.
    pub fn lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// How often to try to take unowned shards. Default 1 s.
    pub fn acquire_interval(mut self, every: Duration) -> Self {
        self.acquire_interval = every;
        self
    }

    /// Host the actor kind `actor` (a constant [`ActorRef`]: its types must be
    /// the actor's `Req` and `Res`). `opts` is an [`ActorMode`] or
    /// [`ActorOptions`]. `activate` makes the actor on its first request (or
    /// the first after it was deactivated); it is a closure, so it can capture
    /// what the application loads state with:
    ///
    /// ```ignore
    /// let db = client.db("shop");
    /// host.register(&TICKETS, ActorMode::Live, move |ctx| TicketActor::load(db.clone(), ctx))
    /// ```
    ///
    /// # Panics
    /// If the kind is already registered.
    pub fn register<A, F, Fut>(
        mut self,
        actor: &ActorRef<A::Req, A::Res>,
        opts: impl Into<ActorOptions>,
        activate: F,
    ) -> Self
    where
        A: Actor,
        F: Fn(ActorCtx) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<A, ActorError>> + Send + 'static,
    {
        let kind = actor.kind();
        assert!(self.kinds.iter().all(|k| k.name() != kind), "actor kind '{kind}' registered twice");
        self.kinds.push(Arc::new(KindOf {
            name: kind.to_string(),
            opts: opts.into(),
            activate: Arc::new(activate),
            _actor: PhantomData,
        }));
        self
    }

    /// Check that durable kinds have their mailbox queue (see [`mailbox_queue_spec`]),
    /// then host in the background.
    pub async fn start(self) -> Result<RunningActorHost, Error> {
        if self.kinds.iter().any(|k| matches!(k.mode(), ActorMode::Durable)) {
            crate::check_queue_for(&self.client, &self.mailbox_queue, MAILBOX_SUBJECTS, false, "durable actors").await?;
        }
        let (stop_tx, stop_rx) = watch::channel(false);
        let owned = Arc::new(parking_lot::Mutex::new(BTreeSet::new()));
        let task = tokio::spawn(run_host(Arc::new(self), stop_rx, Arc::clone(&owned)));
        Ok(RunningActorHost { stop: stop_tx, owned, task })
    }

    /// Host until `shutdown` completes, then stop cleanly.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
        let host = self.start().await?;
        shutdown.await;
        host.stop().await;
        Ok(())
    }
}

/// The mailbox queue durable actors need: it collects `actors.v1.q.>` and
/// keeps every message (never `latest_per_subject`, which would drop commands).
/// `Provision::new().queue(actors::DEFAULT_MAILBOX_QUEUE, actors::mailbox_queue_spec())`.
pub fn mailbox_queue_spec() -> QueueSpec {
    QueueSpec::new([MAILBOX_SUBJECTS]).durable()
}

/// A running actor host.
pub struct RunningActorHost {
    stop: watch::Sender<bool>,
    owned: Arc<parking_lot::Mutex<BTreeSet<String>>>,
    task: JoinHandle<()>,
}

impl RunningActorHost {
    /// `kind/shard` of every shard this host owns now.
    pub fn owned_shards(&self) -> Vec<String> {
        self.owned.lock().iter().cloned().collect()
    }

    /// Stop taking requests, finish and flush running turns, then release every shard.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

async fn run_host(
    host: Arc<ActorHost>,
    mut stop: watch::Receiver<bool>,
    owned: Arc<parking_lot::Mutex<BTreeSet<String>>>,
) {
    while !*stop.borrow() {
        let opts = LockSessionOptions { lease: host.lease, owner: host.owner.clone() };
        let session = match host.client.lock_session(opts).await {
            Ok(s) => s,
            Err(e) => {
                tracing::debug!("ldp actors: opening a lock session: {e}");
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                continue;
            }
        };
        let mut shards: HashMap<String, (JoinHandle<()>, watch::Sender<bool>)> = HashMap::new();
        'session: while !*stop.borrow() && !session.is_lost() {
            shards.retain(|key, (task, _)| {
                let alive = !task.is_finished();
                if !alive {
                    owned.lock().remove(key);
                }
                alive
            });
            for kind in &host.kinds {
                let prefix = format!("{}/", kind.name());
                let mut count = shards.keys().filter(|k| k.starts_with(&prefix)).count() as u32;
                for shard in 0..NUM_SHARDS {
                    if count >= host.max_shards_per_kind {
                        break;
                    }
                    if *stop.borrow() || session.is_lost() {
                        break 'session;
                    }
                    let key = format!("{}/{shard}", kind.name());
                    if shards.contains_key(&key) {
                        continue;
                    }
                    let lock = match session
                        .lock(&shard_lock_name(kind.name(), shard), LockMode::write(), Duration::ZERO)
                        .await
                    {
                        Ok(Some(lock)) => lock,
                        Ok(None) => continue,
                        Err(_) => break 'session,
                    };
                    let (shard_stop, shard_stop_rx) = watch::channel(false);
                    let task = tokio::spawn(run_shard(Arc::clone(&host), Arc::clone(kind), shard, lock, shard_stop_rx));
                    owned.lock().insert(key.clone());
                    shards.insert(key, (task, shard_stop));
                    count += 1;
                }
            }
            tokio::select! {
                _ = stop.changed() => {}
                _ = tokio::time::sleep(host.acquire_interval) => {}
            }
        }
        // Stop every shard, flushing while the locks are still ours.
        for (_, shard_stop) in shards.values() {
            let _ = shard_stop.send(true);
        }
        for (key, (task, _)) in shards.drain() {
            let _ = task.await;
            owned.lock().remove(&key);
        }
        let _ = session.close().await;
        if !*stop.borrow() {
            tokio::select! {
                _ = stop.changed() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    }
}

/// Serializes now and publishes later, so the future holds only bytes.
fn answer<R: Serialize>(
    client: &Client,
    reply: Option<&str>,
    wire: WireReply<R>,
) -> impl Future<Output = ()> + Send + 'static {
    let job = reply.and_then(|r| serde_json::to_vec(&wire).ok().map(|body| (r.to_string(), body)));
    let client = client.clone();
    async move {
        if let Some((reply, body)) = job {
            let _ = client.publish(&reply, body).await;
        }
    }
}

fn answer_retry(client: &Client, reply: Option<&str>) -> impl Future<Output = ()> + Send + 'static {
    answer::<()>(client, reply, WireReply::Retry)
}

struct Handle {
    tx: mpsc::UnboundedSender<TurnMsg>,
    task: JoinHandle<()>,
    generation: u64,
}

async fn run_shard(host: Arc<ActorHost>, kind: Arc<dyn Kind>, shard: u32, lock: Lock, mut stop: watch::Receiver<bool>) {
    let client = host.client.clone();
    let lock = Arc::new(lock);
    let fenced = Arc::new(AtomicBool::new(false));
    let durable = matches!(kind.mode(), ActorMode::Durable);
    let live_prefix = format!("actors.{VERSION}.s.{}.{shard}.", kind.name());
    let durable_prefix = format!("actors.{VERSION}.q.{}.{shard}.", kind.name());
    let Ok(mut sub) = client.subscribe(&format!("{live_prefix}>")).await else { return };

    let (mail_tx, mut mail_rx) = mpsc::unbounded_channel::<(String, TurnMsg)>();
    let (mail_stop, mail_stop_rx) = watch::channel(false);
    let mailbox = durable.then(|| {
        tokio::spawn(run_mailbox(
            client.clone(),
            host.mailbox_queue.clone(),
            mailbox_consumer(kind.name(), shard),
            durable_prefix.clone(),
            Arc::clone(&lock),
            mail_tx,
            mail_stop_rx,
        ))
    });

    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<ShardEvent>();
    let mut actors: HashMap<String, Handle> = HashMap::new();
    let mut retiring: HashMap<String, JoinHandle<()>> = HashMap::new();
    let mut generation = 0u64;
    let mut lost_tick = tokio::time::interval(Duration::from_millis(100));

    let mut dispatch = |id: &str,
                        msg: TurnMsg,
                        actors: &mut HashMap<String, Handle>,
                        retiring: &mut HashMap<String, JoinHandle<()>>| {
        let mut msg = msg;
        if let Err(e) = validate_actor_id(id) {
            let (client, reply, message) = (client.clone(), msg.reply.take(), e.to_string());
            if let Some(done) = msg.done.take() {
                let _ = done.send(true);
            }
            tokio::spawn(async move {
                answer::<()>(&client, reply.as_deref(), WireReply::Error { message }).await;
            });
            return;
        }
        for _ in 0..2 {
            let handle = actors.entry(id.to_string()).or_insert_with(|| {
                generation += 1;
                let (tx, rx) = mpsc::unbounded_channel();
                let ctx = ActorCtx {
                    client: client.clone(),
                    kind: Arc::from(kind.name()),
                    id: id.to_string(),
                    shard,
                    durable,
                    lock: Arc::clone(&lock),
                    fenced: Arc::clone(&fenced),
                };
                let task = kind.spawn(Spawn {
                    ctx,
                    mode: kind.mode().clone(),
                    idle: kind.idle(),
                    rx,
                    events: ev_tx.clone(),
                    generation,
                    prev: retiring.remove(id),
                });
                Handle { tx, task, generation }
            });
            match handle.tx.send(msg) {
                Ok(()) => return,
                Err(mpsc::error::SendError(back)) => {
                    // Its task is gone (it panicked): start the actor again.
                    msg = back;
                    if let Some(old) = actors.remove(id) {
                        retiring.insert(id.to_string(), old.task);
                    }
                }
            }
        }
    };

    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = lost_tick.tick() => {
                if lock.is_lost() || fenced.load(Ordering::Relaxed) {
                    break;
                }
                retiring.retain(|_, t| !t.is_finished());
            }
            m = sub.recv() => {
                let Some(m) = m else { break };
                if let Some(id) = m.subject.strip_prefix(&live_prefix) {
                    dispatch(id, TurnMsg { payload: m.payload, reply: m.reply, done: None }, &mut actors, &mut retiring);
                }
            }
            Some((subject, msg)) = mail_rx.recv() => {
                if let Some(id) = subject.strip_prefix(&durable_prefix) {
                    dispatch(id, msg, &mut actors, &mut retiring);
                }
            }
            Some(ev) = ev_rx.recv() => match ev {
                ShardEvent::Idle { id, generation } => {
                    if actors.get(&id).is_some_and(|h| h.generation == generation)
                        && let Some(h) = actors.remove(&id)
                    {
                        retiring.insert(id, h.task);
                    }
                }
                ShardEvent::Fenced => {
                    fenced.store(true, Ordering::Relaxed);
                    break;
                }
            },
        }
    }

    // Stopping: the mailbox stops fetching (what it fetched and nobody took
    // comes again), every actor finishes its turns and flushes, and live
    // requests meanwhile are answered `retry`. The subscription stays until
    // then, so none is dropped unanswered.
    let _ = mail_stop.send(true);
    let mut tasks: Vec<JoinHandle<()>> = actors.drain().map(|(_, h)| h.task).collect();
    tasks.extend(retiring.drain().map(|(_, t)| t));
    drop(mail_rx);
    let (all_done_tx, mut all_done) = oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Some(m) = mailbox {
            let _ = m.await;
        }
        for t in tasks {
            let _ = t.await;
        }
        let _ = all_done_tx.send(());
    });
    loop {
        tokio::select! {
            _ = &mut all_done => break,
            m = sub.recv() => match m {
                Some(m) => answer_retry(&client, m.reply.as_deref()).await,
                None => break,
            },
        }
    }
    if sub.drain().await.is_ok() {
        while let Some(m) = sub.recv().await {
            answer_retry(&client, m.reply.as_deref()).await;
        }
    }
    if !lock.is_lost()
        && let Ok(lock) = Arc::try_unwrap(lock)
    {
        let _ = lock.release().await;
    }
}

async fn run_mailbox(
    client: Client,
    queue: String,
    name: String,
    prefix: String,
    lock: Arc<Lock>,
    out: mpsc::UnboundedSender<(String, TurnMsg)>,
    mut stop: watch::Receiver<bool>,
) {
    let mut consumer = client.queue(&queue).consumer(&name).filter(format!("{prefix}>")).batch(32);
    let acker = Arc::new(client.queue(&queue).consumer(&name).filter(format!("{prefix}>")));
    while !*stop.borrow() && !lock.is_lost() {
        let delivery = match consumer.poll(MAILBOX_POLL).await {
            Ok(Some(Delivery::Message(m))) => m,
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!("ldp actors: mailbox {name}: {e}");
                tokio::select! {
                    _ = stop.changed() => {}
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                }
                continue;
            }
        };
        let seq = delivery.seq;
        let (done_tx, done_rx) = oneshot::channel();
        let msg = TurnMsg { payload: delivery.payload, reply: delivery.reply, done: Some(done_tx) };
        if out.send((delivery.subject, msg)).is_err() {
            break;
        }
        let acker = Arc::clone(&acker);
        tokio::spawn(async move {
            // Fenced or never taken: not acknowledged, so the next owner gets it.
            if let Ok(true) = done_rx.await {
                let _ = acker.ack(&[seq]).await;
            }
        });
    }
}

async fn run_actor<A, F, Fut>(s: Spawn, activate: Arc<F>)
where
    A: Actor,
    F: Fn(ActorCtx) -> Fut,
    Fut: Future<Output = Result<A, ActorError>>,
{
    let Spawn { ctx, mode, idle, mut rx, events, generation, prev } = s;
    if let Some(prev) = prev {
        let _ = prev.await;
    }
    let client = ctx.client.clone();
    let (write_behind, flush_every, batch_size) = match mode {
        ActorMode::WriteBehind { flush_interval, batch_size } => (true, flush_interval, batch_size.max(1)),
        _ => (false, Duration::from_secs(3600), usize::MAX),
    };
    let mut actor: Option<A> = None;
    let mut held: Vec<(Option<String>, A::Res)> = Vec::new();
    let mut flush_tick = tokio::time::interval(flush_every);
    let mut idle_at = Instant::now() + idle;
    let mut idle_reported = false;
    let mut fenced = false;

    loop {
        tokio::select! {
            m = rx.recv() => {
                let Some(mut m) = m else { break };
                idle_at = Instant::now() + idle;
                if fenced || ctx.is_lost() {
                    fence(&client, &mut m, &events, &mut fenced).await;
                    continue;
                }
                let req: A::Req = match serde_json::from_slice(if m.payload.is_empty() { b"null" } else { &m.payload }) {
                    Ok(req) => req,
                    Err(e) => {
                        finish(&client, &mut m, WireReply::<()>::Error { message: format!("bad request: {e}") }).await;
                        continue;
                    }
                };
                if actor.is_none() {
                    match activate(ctx.clone()).await {
                        Ok(a) => actor = Some(a),
                        Err(ActorError::Fenced) => {
                            fence(&client, &mut m, &events, &mut fenced).await;
                            continue;
                        }
                        Err(ActorError::Failed(message)) => {
                            finish(&client, &mut m, WireReply::<()>::Error { message }).await;
                            continue;
                        }
                    }
                }
                let Some(a) = actor.as_mut() else { continue };
                match a.handle(&ctx, req).await {
                    Ok(Reply::Send(value)) => finish(&client, &mut m, WireReply::Ok { value }).await,
                    Ok(Reply::SendAfterFlush(value)) if write_behind => {
                        held.push((m.reply.take(), value));
                        if let Some(done) = m.done.take() {
                            let _ = done.send(true);
                        }
                        if held.len() >= batch_size {
                            flush::<A>(a, &ctx, &mut held, &events, &mut fenced).await;
                        }
                    }
                    Ok(Reply::SendAfterFlush(value)) => match a.flush(&ctx).await {
                        Ok(()) => finish(&client, &mut m, WireReply::Ok { value }).await,
                        Err(ActorError::Fenced) => fence(&client, &mut m, &events, &mut fenced).await,
                        Err(ActorError::Failed(message)) => {
                            finish(&client, &mut m, WireReply::<()>::Error { message }).await;
                            actor = None;
                        }
                    },
                    Err(ActorError::Fenced) => fence(&client, &mut m, &events, &mut fenced).await,
                    Err(ActorError::Failed(message)) => {
                        finish(&client, &mut m, WireReply::<()>::Error { message }).await;
                        // Its in-memory state may be half-changed: deactivate
                        // (after flushing what was confirmed).
                        flush::<A>(a, &ctx, &mut held, &events, &mut fenced).await;
                        actor = None;
                    }
                }
            }
            _ = flush_tick.tick(), if write_behind && !held.is_empty() => {
                if let Some(a) = actor.as_mut() {
                    flush::<A>(a, &ctx, &mut held, &events, &mut fenced).await;
                }
            }
            _ = tokio::time::sleep_until(idle_at), if !idle_reported => {
                idle_reported = true;
                let _ = events.send(ShardEvent::Idle { id: ctx.id.clone(), generation });
            }
        }
    }
    // The shard stopped or let this actor go idle: flush while still owned.
    if let Some(a) = actor.as_mut()
        && !fenced
        && !ctx.is_lost()
    {
        flush::<A>(a, &ctx, &mut held, &events, &mut fenced).await;
    }
    for (reply, _) in held.drain(..) {
        answer_retry(&client, reply.as_deref()).await;
    }
}

fn finish<R: Serialize>(
    client: &Client,
    m: &mut TurnMsg,
    wire: WireReply<R>,
) -> impl Future<Output = ()> + Send + 'static {
    let send = answer(client, m.reply.as_deref(), wire);
    let done = m.done.take();
    async move {
        send.await;
        if let Some(done) = done {
            let _ = done.send(true);
        }
    }
}

/// This host no longer owns the actor: live requests get `retry`, durable
/// ones are left unacknowledged for the next owner.
async fn fence(client: &Client, m: &mut TurnMsg, events: &mpsc::UnboundedSender<ShardEvent>, fenced: &mut bool) {
    if let Some(done) = m.done.take() {
        let _ = done.send(false);
    } else {
        answer_retry(client, m.reply.as_deref()).await;
    }
    if !*fenced {
        *fenced = true;
        let _ = events.send(ShardEvent::Fenced);
    }
}

async fn flush<A: Actor>(
    actor: &mut A,
    ctx: &ActorCtx,
    held: &mut Vec<(Option<String>, A::Res)>,
    events: &mpsc::UnboundedSender<ShardEvent>,
    fenced: &mut bool,
) {
    match actor.flush(ctx).await {
        Ok(()) => {
            for (reply, value) in held.drain(..) {
                answer(&ctx.client, reply.as_deref(), WireReply::Ok { value }).await;
            }
        }
        Err(ActorError::Fenced) => {
            for (reply, _) in held.drain(..) {
                answer_retry(&ctx.client, reply.as_deref()).await;
            }
            if !*fenced {
                *fenced = true;
                let _ = events.send(ShardEvent::Fenced);
            }
        }
        // Keep the held replies for the next flush.
        Err(ActorError::Failed(e)) => tracing::debug!("ldp actors: flushing {}/{}: {e}", ctx.kind, ctx.id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Vector {
        kind: String,
        id: String,
        murmur3: u32,
        shard: u32,
        live_subject: String,
        durable_subject: String,
        shard_lock: String,
        mailbox_consumer: String,
        reminder_msg_id: String,
        command_msg_id: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Golden {
        ids: Vec<Vector>,
        invalid_kinds: Vec<String>,
        invalid_ids: Vec<String>,
        replies: Vec<WireReply<serde_json::Value>>,
    }

    fn golden() -> (Golden, String) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../clients/contract/actors-v1.json");
        let text = std::fs::read_to_string(path).expect("clients/contract/actors-v1.json");
        (serde_json::from_str(&text).unwrap(), text)
    }

    #[test]
    fn names_match_the_golden_vectors() {
        let (g, _) = golden();
        for v in &g.ids {
            assert_eq!(murmur3(v.id.as_bytes()), v.murmur3, "{}", v.id);
            assert_eq!(shard_for(&v.id), v.shard);
            assert_eq!(actor_subject(&v.kind, &v.id, false), v.live_subject);
            assert_eq!(actor_subject(&v.kind, &v.id, true), v.durable_subject);
            assert_eq!(shard_lock_name(&v.kind, v.shard), v.shard_lock);
            assert_eq!(mailbox_consumer(&v.kind, v.shard), v.mailbox_consumer);
            assert_eq!(reminder_msg_id(&v.kind, &v.id, "idle"), v.reminder_msg_id);
            assert_eq!(command_msg_id(&v.kind, &v.id, "c1"), v.command_msg_id);
            validate_kind(&v.kind).unwrap();
            validate_actor_id(&v.id).unwrap();
        }
        for k in &g.invalid_kinds {
            assert!(validate_kind(k).is_err(), "{k}");
        }
        for id in &g.invalid_ids {
            assert!(validate_actor_id(id).is_err(), "{id}");
        }
    }

    #[test]
    fn envelopes_round_trip() {
        let (g, text) = golden();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert!(matches!(g.replies[0], WireReply::Ok { .. }));
        assert_eq!(g.replies[1], WireReply::Retry);
        assert_eq!(g.replies[2], WireReply::Error { message: "boom".into() });
        for (reply, json) in g.replies.iter().zip(doc["replies"].as_array().unwrap()) {
            assert_eq!(&serde_json::to_value(reply).unwrap(), json);
        }
    }
}
