//! Durable workflows built into the client (cargo feature `workflows`).
//!
//! Implements the v1 contract in `ldp/docs/actors-workflows.md`, shared with
//! the Bun client's `ldp-bun/workflows`: a Bun service can start and signal
//! runs that Rust workers execute and the other way around. Nothing here is
//! server-side; it is built from SQL (the `_workflows` journal and its
//! triggers), a `latest_per_subject` wake queue, SQL timers and locks.
//!
//! ```no_run
//! use ldp_client::workflows::{self, WfCtx, WfError, WorkflowRef, WorkflowWorker};
//! use ldp_client::Setup;
//! use serde::{Deserialize, Serialize};
//! use std::time::Duration;
//!
//! #[derive(Serialize, Deserialize)]
//! #[serde(rename_all = "camelCase")]
//! struct Order { order_id: String }
//!
//! #[derive(Deserialize)]
//! struct Approval { by: String }
//!
//! async fn order(ctx: WfCtx, input: Order) -> Result<serde_json::Value, WfError> {
//!     let charge: String = ctx.step("charge", || async { Ok(format!("ch_{}", input.order_id)) }).await?;
//!     let approval: Approval = ctx.wait_signal("approved").await?;
//!     ctx.sleep("cool_off", Duration::from_secs(600)).await?;
//!     Ok(serde_json::json!({ "chargeId": charge, "by": approval.by }))
//! }
//!
//! const ORDER: WorkflowRef<Order, serde_json::Value> = WorkflowRef::define("order");
//!
//! # async fn run(client: ldp_client::Client) -> Result<(), Box<dyn std::error::Error>> {
//! client.setup(Setup::new().queue("wf_wake").migration(workflows::migration_setup("main"))).await?;
//! let worker = WorkflowWorker::new(client.clone()).database("main").register(&ORDER, order).start().await?;
//! let orders = ORDER.connect(&client).database("main");
//! orders.start("o1", &Order { order_id: "o1".into() }).await?;
//! orders.signal("o1", "approved", &serde_json::json!({ "by": "ada" })).await?;
//! worker.stop().await;
//! # Ok(()) }
//! ```

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::marker::PhantomData;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::migrate::Migration;
use crate::resources::QueueSpec;
use crate::setup::MigrationSetup;
use crate::sqlwire::{SqlResult, SqlValue};
use crate::{Client, DatabaseHandle, Delivered, Delivery, Error, LockMode, LockSession, LockSessionOptions, TxHandle};

/// The contract's major version, part of every subject, lock and timer id below.
pub const VERSION: &str = "v1";
/// The SQL schema holding the journal, and the migration scope that creates it.
pub const SCHEMA: &str = "_workflows";
/// Default wake queue (`wf.v1.wake.>`, `latest_per_subject`).
pub const DEFAULT_WAKE_QUEUE: &str = "wf_wake";
/// Subjects the wake queue collects.
pub const WAKE_SUBJECTS: &str = "wf.v1.wake.>";
/// The highest `_workflows` migration this client ships; workers require at least this one applied.
pub const SCHEMA_VERSION: i64 = 1;

/// `0001_init.up.sql` of migration scope `_workflows` (byte-identical to `clients/contract/workflows-v1`).
pub const INIT_UP_SQL: &str = r#"-- ldp workflows v1: the `_workflows` schema (migration scope `_workflows`).
-- Contract: ldp/docs/actors-workflows.md. Both clients ship these exact bytes.
create schema _workflows;

create table _workflows.runs (
  id text primary key,
  kind text not null,
  status text not null default 'running'
    check (status in ('running', 'waiting', 'completed', 'failed', 'cancelled')),
  input json not null,
  output json,
  error text,
  -- The run lock's token of the worker that last claimed the run (fencing).
  fencing_token int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table _workflows.steps (
  run_id text not null references _workflows.runs (id) on delete cascade,
  step_key text not null,
  output json not null,
  created_at timestamptz not null default now(),
  primary key (run_id, step_key)
);

create table _workflows.signals (
  run_id text not null references _workflows.runs (id) on delete cascade,
  kind text not null,
  name text not null,
  payload json not null,
  created_at timestamptz not null default now(),
  primary key (run_id, name)
);

-- Wake a run after the transaction that starts it commits.
create trigger _workflows_runs_wake after insert on _workflows.runs
  select kind, id as "runId" from new
  into subject 'wf.v1.wake.' || kind || '.' || "runId";

-- Wake a run after the transaction that signals it commits.
create trigger _workflows_signals_wake after insert on _workflows.signals
  select kind, run_id as "runId", name from new
  into subject 'wf.v1.wake.' || kind || '.' || "runId";

-- A signal cancels the pending timeout of a wait for it, in the same transaction.
create trigger _workflows_signals_cancel_timeout after insert on _workflows.signals
  delete delayed where id = 'wf.v1:' || new.run_id || ':timeout:' || new.name;
"#;

/// `0001_init.down.sql` of migration scope `_workflows`.
pub const INIT_DOWN_SQL: &str = "-- @destructive: drops every workflow run, step and signal
drop trigger _workflows_signals_cancel_timeout on _workflows.signals;
drop trigger _workflows_signals_wake on _workflows.signals;
drop trigger _workflows_runs_wake on _workflows.runs;
drop table _workflows.signals;
drop table _workflows.steps;
drop table _workflows.runs;
drop schema _workflows;
";

/// The wake queue workers need: it collects `wf.v1.wake.>` and keeps only the
/// latest wake per run (`latest_per_subject`), so a burst of signals is one wake.
/// `Provision::new().queue(workflows::DEFAULT_WAKE_QUEUE, workflows::wake_queue_spec())`.
pub fn wake_queue_spec() -> QueueSpec {
    QueueSpec::new([WAKE_SUBJECTS]).latest_per_subject(true)
}

/// The migrations of scope `_workflows`, for [`migration_setup`] or your own migration runner.
pub fn migrations() -> Vec<Migration> {
    vec![
        Migration::from_sql_owned("0001_init", INIT_UP_SQL, INIT_DOWN_SQL).expect("valid built-in migration"),
    ]
}

/// The [`crate::Setup::migration`] entry applying the `_workflows` schema to `database`.
pub fn migration_setup(database: impl Into<String>) -> MigrationSetup {
    MigrationSetup::embedded(database, migrations()).scope(SCHEMA)
}

// --- Names (the wire contract) ---

/// Errs unless `kind` is 1–32 of `a-z 0-9 _`, starting with a letter.
pub fn validate_kind(kind: &str) -> Result<(), Error> {
    let b = kind.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_');
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("invalid workflow kind '{kind}': use 1-32 of a-z 0-9 _, starting with a letter")))
    }
}

/// Errs unless `run_id` is a valid run id (the actor id rules: 1–128 bytes, a valid subject tail).
pub fn validate_run_id(run_id: &str) -> Result<(), Error> {
    if run_id.is_empty() || run_id.len() > 128 {
        return Err(Error::Invalid("invalid workflow run id: must be 1-128 bytes".into()));
    }
    if run_id.chars().any(|c| c.is_whitespace() || c.is_control() || c == '*' || c == '>') {
        return Err(Error::Invalid(format!(
            "invalid workflow run id '{run_id}': no whitespace, control characters, '*' or '>'"
        )));
    }
    if run_id.starts_with('.') || run_id.ends_with('.') || run_id.contains("..") {
        return Err(Error::Invalid(format!("invalid workflow run id '{run_id}': no empty dot-separated part")));
    }
    Ok(())
}

/// Errs unless `name` is 1–64 of `A-Z a-z 0-9 _ . -`.
pub fn validate_signal_name(name: &str) -> Result<(), Error> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!("invalid signal name '{name}': use 1-64 of A-Z a-z 0-9 _ . -")))
    }
}

/// Errs unless `key` is a valid step or sleep key: 1–256 bytes, not starting with `$` (reserved).
pub fn validate_step_key(key: &str) -> Result<(), Error> {
    if key.is_empty() || key.len() > 256 {
        return Err(Error::Invalid("invalid step key: must be 1-256 bytes".into()));
    }
    if key.starts_with('$') {
        return Err(Error::Invalid(format!("invalid step key '{key}': keys starting with '$' are reserved")));
    }
    Ok(())
}

/// The subject that wakes run `run_id` of `kind`.
pub fn wake_subject(kind: &str, run_id: &str) -> String {
    format!("wf.{VERSION}.wake.{kind}.{run_id}")
}

/// The wake-queue consumer of the workers of `kind`.
pub fn worker_consumer(kind: &str) -> String {
    format!("workflows_{VERSION}_{kind}")
}

/// The lock a worker holds while it executes run `run_id`.
pub fn run_lock_name(run_id: &str) -> String {
    format!("workflows/{VERSION}/runs/{run_id}")
}

/// The SQL timer id of [`WfCtx::sleep`].
pub fn sleep_timer_id(run_id: &str, key: &str) -> String {
    format!("wf.{VERSION}:{run_id}:sleep:{key}")
}

/// The SQL timer id of [`WfCtx::wait_signal_or_timeout`].
pub fn timeout_timer_id(run_id: &str, name: &str) -> String {
    format!("wf.{VERSION}:{run_id}:timeout:{name}")
}

/// The idempotency key of step `step_key` of run `run_id`, for external APIs.
pub fn idempotency_key(run_id: &str, step_key: &str) -> String {
    format!("{run_id}:{step_key}")
}

// --- Errors ---

/// How a workflow (or a step in it) stops short of an output.
#[derive(Debug, thiserror::Error)]
pub enum WfError {
    /// The run waits for its next wake (a sleep, a signal). Propagate it with `?`; never swallow it.
    #[error("workflow suspended until its next wake")]
    Suspended,
    /// Fail the run for good (no retry).
    #[error("{0}")]
    Failed(String),
    /// Retry the run later, with backoff.
    #[error("{0}")]
    Retry(String),
    /// This worker lost the run's lock and another one took the run over: stop at once.
    /// Raised by the context; propagate it with `?` like [`WfError::Suspended`].
    #[error("workflow run taken over by another worker")]
    Fenced,
}

impl From<Error> for WfError {
    fn from(err: Error) -> Self {
        WfError::Retry(err.to_string())
    }
}

impl From<serde_json::Error> for WfError {
    fn from(err: serde_json::Error) -> Self {
        WfError::Failed(err.to_string())
    }
}

// --- Runs ---

/// One row of `_workflows.runs`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkflowRun<I, O> {
    pub id: String,
    pub kind: String,
    /// `running`, `waiting`, `completed`, `failed` or `cancelled`.
    pub status: String,
    pub input: I,
    /// Set once `completed`.
    pub output: Option<O>,
    /// Why it `failed` or was `cancelled`; while `running`, the last retried error.
    pub error: Option<String>,
}

impl<I, O> WorkflowRun<I, O> {
    /// `completed`, `failed` or `cancelled`.
    pub fn is_ended(&self) -> bool {
        matches!(self.status.as_str(), "completed" | "failed" | "cancelled")
    }
}

/// A workflow kind by name; [`WorkflowRef::connect`] it to start and signal runs.
///
/// Define it once as a constant and use it on both sides, so the kind's name
/// and types cannot drift apart: [`WorkflowWorker::register`] takes it (and
/// checks that the function's input and output are its types), callers
/// [`WorkflowRef::connect`] it.
///
/// ```ignore
/// pub const ORDERS: WorkflowRef<OrderInput, OrderOutput> = WorkflowRef::define("order");
/// ```
pub struct WorkflowRef<I, O> {
    kind: Cow<'static, str>,
    _types: PhantomData<fn(I) -> O>,
}

impl<I, O> Clone for WorkflowRef<I, O> {
    fn clone(&self) -> Self {
        WorkflowRef { kind: self.kind.clone(), _types: PhantomData }
    }
}

/// [`validate_kind`] for constants.
const fn kind_is_valid(kind: &str) -> bool {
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

impl<I, O> WorkflowRef<I, O> {
    /// A kind by name, as a constant. An invalid kind fails to compile.
    pub const fn define(kind: &'static str) -> Self {
        assert!(kind_is_valid(kind), "invalid workflow kind: use 1-32 of a-z 0-9 _, starting with a letter");
        WorkflowRef { kind: Cow::Borrowed(kind), _types: PhantomData }
    }

    /// A kind by a name known only at run time. Panics if `kind` is invalid (see [`validate_kind`]).
    pub fn new(kind: impl Into<String>) -> Self {
        let kind = kind.into();
        validate_kind(&kind).expect("valid workflow kind");
        WorkflowRef { kind: Cow::Owned(kind), _types: PhantomData }
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Bind to `client`, on its default database until [`ConnectedWorkflow::database`].
    pub fn connect(&self, client: &Client) -> ConnectedWorkflow<I, O> {
        ConnectedWorkflow { kind: self.kind.to_string(), client: client.clone(), database: None, _types: PhantomData }
    }
}

/// A workflow kind bound to a client: start, signal, inspect and cancel runs.
pub struct ConnectedWorkflow<I, O> {
    kind: String,
    client: Client,
    database: Option<String>,
    _types: PhantomData<fn(I) -> O>,
}

impl<I, O> Clone for ConnectedWorkflow<I, O> {
    fn clone(&self) -> Self {
        ConnectedWorkflow {
            kind: self.kind.clone(),
            client: self.client.clone(),
            database: self.database.clone(),
            _types: PhantomData,
        }
    }
}

fn json_text<T: Serialize + ?Sized>(value: &T) -> Result<String, Error> {
    serde_json::to_string(value).map_err(|e| Error::Invalid(e.to_string()))
}

fn json_cell<T: DeserializeOwned>(cell: &SqlValue) -> Result<T, serde_json::Error> {
    match cell {
        SqlValue::Null => serde_json::from_str("null"),
        other => serde_json::from_str(other.as_str().unwrap_or("null")),
    }
}

fn sql_code(err: &Error, code: &str) -> bool {
    err.to_string().contains(&format!("({code})"))
}

fn affected(res: &[SqlResult]) -> u64 {
    res.first().map_or(0, |r| r.rows_affected)
}

impl<I: Serialize + DeserializeOwned, O: DeserializeOwned> ConnectedWorkflow<I, O> {
    /// Use the `_workflows` schema in `database` instead of the client's default database.
    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn db(&self) -> Result<DatabaseHandle, Error> {
        match &self.database {
            Some(name) => Ok(self.client.db(name.clone())),
            None => self.client.default_db(),
        }
    }

    fn check_tx(&self, tx: &TxHandle) -> Result<(), Error> {
        let db = self.db()?;
        if tx.database() != db.database() {
            return Err(Error::Invalid(format!(
                "the transaction is on database '{}' but the workflows are on '{}'",
                tx.database(),
                db.database()
            )));
        }
        Ok(())
    }

    const START: &'static str =
        "insert into _workflows.runs (id, kind, input) values ($1, $2, $3::json) on conflict do nothing";
    const SIGNAL: &'static str = "insert into _workflows.signals (run_id, kind, name, payload) values ($1, $2, $3, $4::json) on conflict do nothing";
    const GET: &'static str =
        "select id, kind, status, input, output, error from _workflows.runs where id = $1 and kind = $2";
    const CANCEL: &'static str = "update _workflows.runs set status = 'cancelled', error = $3, updated_at = now() \
         where id = $1 and kind = $2 and status in ('running', 'waiting')";

    fn start_params(&self, run_id: &str, input: &I) -> Result<Vec<SqlValue>, Error> {
        validate_run_id(run_id)?;
        Ok(vec![run_id.into(), self.kind.as_str().into(), SqlValue::Text(json_text(input)?)])
    }

    /// Start run `run_id`. `false` if a run with that id already exists (then nothing changed).
    pub async fn start(&self, run_id: &str, input: &I) -> Result<bool, Error> {
        let params = self.start_params(run_id, input)?;
        Ok(affected(&self.db()?.sql(Self::START, &params).await?) == 1)
    }

    /// [`ConnectedWorkflow::start`] inside `tx`: the run starts only if `tx` commits.
    pub async fn start_in(&self, tx: &TxHandle, run_id: &str, input: &I) -> Result<bool, Error> {
        self.check_tx(tx)?;
        let params = self.start_params(run_id, input)?;
        Ok(affected(&tx.sql(Self::START, &params).await?) == 1)
    }

    fn signal_params<P: Serialize + ?Sized>(
        &self,
        run_id: &str,
        name: &str,
        payload: &P,
    ) -> Result<Vec<SqlValue>, Error> {
        validate_run_id(run_id)?;
        validate_signal_name(name)?;
        Ok(vec![run_id.into(), self.kind.as_str().into(), name.into(), SqlValue::Text(json_text(payload)?)])
    }

    fn signal_result(run_id: &str, res: Result<Vec<SqlResult>, Error>) -> Result<bool, Error> {
        match res {
            Ok(res) => Ok(affected(&res) == 1),
            Err(e) if sql_code(&e, "23503") => Err(Error::NotFound(format!("no workflow run '{run_id}' to signal"))),
            Err(e) => Err(e),
        }
    }

    /// Record signal `name` for `run_id` and wake it. `false` if that signal was already recorded.
    pub async fn signal<P: Serialize + ?Sized>(&self, run_id: &str, name: &str, payload: &P) -> Result<bool, Error> {
        let params = self.signal_params(run_id, name, payload)?;
        Self::signal_result(run_id, self.db()?.sql(Self::SIGNAL, &params).await)
    }

    /// [`ConnectedWorkflow::signal`] inside `tx`.
    pub async fn signal_in<P: Serialize + ?Sized>(
        &self,
        tx: &TxHandle,
        run_id: &str,
        name: &str,
        payload: &P,
    ) -> Result<bool, Error> {
        self.check_tx(tx)?;
        let params = self.signal_params(run_id, name, payload)?;
        Self::signal_result(run_id, tx.sql(Self::SIGNAL, &params).await)
    }

    /// The run, or `None` if there is no run of this kind with that id.
    pub async fn get(&self, run_id: &str) -> Result<Option<WorkflowRun<I, O>>, Error> {
        validate_run_id(run_id)?;
        Self::run_from(run_id, self.db()?.sql(Self::GET, &[run_id.into(), self.kind.as_str().into()]).await?)
    }

    /// [`ConnectedWorkflow::get`] inside `tx`.
    pub async fn get_in(&self, tx: &TxHandle, run_id: &str) -> Result<Option<WorkflowRun<I, O>>, Error> {
        self.check_tx(tx)?;
        validate_run_id(run_id)?;
        Self::run_from(run_id, tx.sql(Self::GET, &[run_id.into(), self.kind.as_str().into()]).await?)
    }

    fn run_from(run_id: &str, res: Vec<SqlResult>) -> Result<Option<WorkflowRun<I, O>>, Error> {
        let Some(row) = res.first().and_then(|r| r.first_row()) else { return Ok(None) };
        let bad = |e: serde_json::Error| Error::Invalid(format!("workflow run '{run_id}': {e}"));
        Ok(Some(WorkflowRun {
            id: row[0].as_str().unwrap_or_default().to_string(),
            kind: row[1].as_str().unwrap_or_default().to_string(),
            status: row[2].as_str().unwrap_or_default().to_string(),
            input: json_cell(&row[3]).map_err(bad)?,
            output: if row[4].is_null() { None } else { Some(json_cell(&row[4]).map_err(bad)?) },
            error: row[5].as_str().map(str::to_string),
        }))
    }

    /// Cancel a `running` or `waiting` run. `false` if it had already ended (or does not exist).
    pub async fn cancel(&self, run_id: &str, reason: &str) -> Result<bool, Error> {
        validate_run_id(run_id)?;
        let res = self.db()?.sql(Self::CANCEL, &[run_id.into(), self.kind.as_str().into(), reason.into()]).await?;
        Ok(affected(&res) == 1)
    }

    /// [`ConnectedWorkflow::cancel`] inside `tx`: the run is cancelled only if `tx` commits.
    pub async fn cancel_in(&self, tx: &TxHandle, run_id: &str, reason: &str) -> Result<bool, Error> {
        self.check_tx(tx)?;
        validate_run_id(run_id)?;
        let res = tx.sql(Self::CANCEL, &[run_id.into(), self.kind.as_str().into(), reason.into()]).await?;
        Ok(affected(&res) == 1)
    }
}

// --- The context a run executes with ---

/// What a workflow sees while it runs.
///
/// There is deliberately no database or client handle here: everything a
/// workflow does goes through a step, so that a replay never repeats it.
/// Domain SQL belongs in [`WfCtx::step_tx`], which hands you the transaction.
#[derive(Clone)]
pub struct WfCtx {
    db: DatabaseHandle,
    kind: String,
    run_id: String,
    attempt: u32,
    /// The run lock's fencing token, written to `runs.fencing_token` when the run was claimed.
    token: i64,
    lease: crate::LockLease,
    /// Every step row of the run, read once per wake and kept up to date.
    steps: Arc<parking_lot::Mutex<HashMap<String, serde_json::Value>>>,
    /// Step and sleep keys this execution used, to catch one used twice.
    used: Arc<parking_lot::Mutex<HashSet<String>>>,
}

#[derive(Serialize, Deserialize)]
struct Outcome {
    signaled: bool,
}

impl WfCtx {
    pub fn kind(&self) -> &str {
        &self.kind
    }

    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Delivery attempt of the current wake (1 on the first).
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// The run lock's fencing token. Steps are fenced already; carry it into
    /// external systems that accept one.
    pub fn fencing_token(&self) -> u64 {
        u64::try_from(self.token).unwrap_or_default()
    }

    /// [`WfError::Fenced`] once this worker's run lock is lost: another worker may own the run now.
    fn check_lock(&self) -> Result<(), WfError> {
        if self.lease.is_lost() { Err(WfError::Fenced) } else { Ok(()) }
    }

    /// Errs if this execution already used `key` (a step key, or `$sleep:<key>`):
    /// the second step would silently get the first one's result.
    fn claim_key(&self, key: &str) -> Result<(), WfError> {
        if self.used.lock().insert(key.to_string()) {
            Ok(())
        } else {
            Err(WfError::Retry(format!(
                "step key '{key}' is used twice in one run: give each step its own key (in a loop, include the index)"
            )))
        }
    }

    /// `<run_id>:<step_key>`: pass it to external APIs a step calls.
    pub fn idempotency_key(&self, step_key: &str) -> String {
        idempotency_key(&self.run_id, step_key)
    }

    /// Run `f` once per run and remember its JSON result; replays return the remembered result.
    pub async fn step<T, F, Fut>(&self, key: &str, f: F) -> Result<T, WfError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, WfError>>,
    {
        validate_step_key(key).map_err(|e| WfError::Failed(e.to_string()))?;
        self.claim_key(key)?;
        self.memo(key, f).await
    }

    /// Run `f` in a serializable transaction that also records the step: exactly once.
    pub async fn step_tx<T, F, Fut>(&self, key: &str, mut f: F) -> Result<T, WfError>
    where
        T: Serialize + DeserializeOwned,
        F: FnMut(TxHandle) -> Fut,
        Fut: Future<Output = Result<T, Error>>,
    {
        validate_step_key(key).map_err(|e| WfError::Failed(e.to_string()))?;
        self.claim_key(key)?;
        if let Some(v) = self.load_step(key) {
            return Ok(serde_json::from_value(v)?);
        }
        self.check_lock()?;
        let run_id = self.run_id.as_str();
        let token = self.token;
        let res = self
            .db
            .transaction(|tx| {
                let fut = f(tx.clone());
                async move {
                    // Serializable: a newer worker claiming the run conflicts with this transaction.
                    let owner = tx
                        .sql("select fencing_token from _workflows.runs where id = $1", &[run_id.into()])
                        .await?;
                    if owner.first().and_then(|r| r.scalar()).and_then(SqlValue::as_i64) != Some(token) {
                        return Ok(None);
                    }
                    let prev = tx
                        .sql(
                            "select output from _workflows.steps where run_id = $1 and step_key = $2",
                            &[run_id.into(), key.into()],
                        )
                        .await?;
                    if let Some(cell) = prev.first().and_then(|r| r.scalar()) {
                        return Ok(Some(cell.as_str().unwrap_or("null").to_string()));
                    }
                    let value = fut.await?;
                    let json = json_text(&value)?;
                    tx.sql(
                        "insert into _workflows.steps (run_id, step_key, output) values ($1, $2, $3::json)",
                        &[run_id.into(), key.into(), SqlValue::Text(json.clone())],
                    )
                    .await?;
                    Ok(Some(json))
                }
            })
            .await?;
        let Some(json) = res else { return Err(WfError::Fenced) };
        let value: serde_json::Value = serde_json::from_str(&json)?;
        self.steps.lock().insert(key.to_string(), value.clone());
        Ok(serde_json::from_value(value)?)
    }

    /// Suspend the run for `dur` (database time) using a SQL timer (up to 100 years).
    pub async fn sleep(&self, key: &str, dur: Duration) -> Result<(), WfError> {
        validate_step_key(key).map_err(|e| WfError::Failed(e.to_string()))?;
        let sleep_key = format!("$sleep:{key}");
        self.claim_key(&sleep_key)?;
        let now = self.db_now_ms().await?;
        let ms = i64::try_from(dur.as_millis()).unwrap_or(i64::MAX / 2);
        let wake_at: i64 = self.memo(&sleep_key, || async move { Ok(now.saturating_add(ms)) }).await?;
        if now >= wake_at {
            return Ok(());
        }
        self.schedule_wake(wake_at.saturating_sub(now), &sleep_timer_id(&self.run_id, key)).await?;
        Err(WfError::Suspended)
    }

    /// The payload of signal `name`; suspends the run until it arrives.
    pub async fn wait_signal<T: DeserializeOwned>(&self, name: &str) -> Result<T, WfError> {
        validate_signal_name(name).map_err(|e| WfError::Failed(e.to_string()))?;
        match self.load_signal(name).await? {
            Some(v) => Ok(serde_json::from_value(v)?),
            None => Err(WfError::Suspended),
        }
    }

    /// The payload of signal `name`, or `None` once `timeout` passed without it.
    pub async fn wait_signal_or_timeout<T: DeserializeOwned>(
        &self,
        name: &str,
        timeout: Duration,
    ) -> Result<Option<T>, WfError> {
        validate_signal_name(name).map_err(|e| WfError::Failed(e.to_string()))?;
        let outcome_key = format!("$signal:{name}:outcome");
        if let Some(v) = self.load_step(&outcome_key) {
            let outcome: Outcome = serde_json::from_value(v)?;
            if !outcome.signaled {
                return Ok(None);
            }
            return match self.load_signal(name).await? {
                Some(v) => Ok(Some(serde_json::from_value(v)?)),
                None => Err(WfError::Failed(format!("signal '{name}' was recorded as received but is gone"))),
            };
        }
        if let Some(v) = self.load_signal(name).await? {
            self.save_step(&outcome_key, &Outcome { signaled: true }).await?;
            return Ok(Some(serde_json::from_value(v)?));
        }
        let now = self.db_now_ms().await?;
        let ms = i64::try_from(timeout.as_millis()).unwrap_or(i64::MAX / 2);
        let deadline: i64 =
            self.memo(&format!("$signal:{name}:deadline"), || async move { Ok(now.saturating_add(ms)) }).await?;
        if now >= deadline {
            // The signal may have committed since we looked: the outcome row decides.
            let late = self.load_signal(name).await?;
            self.save_step(&outcome_key, &Outcome { signaled: late.is_some() }).await?;
            let decided: Option<Outcome> = self.load_step(&outcome_key).map(serde_json::from_value).transpose()?;
            return match (decided, late) {
                (Some(Outcome { signaled: true }), Some(v)) => Ok(Some(serde_json::from_value(v)?)),
                _ => Ok(None),
            };
        }
        self.schedule_wake(deadline.saturating_sub(now), &timeout_timer_id(&self.run_id, name)).await?;
        Err(WfError::Suspended)
    }

    async fn memo<T, F, Fut>(&self, key: &str, f: F) -> Result<T, WfError>
    where
        T: Serialize + DeserializeOwned,
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, WfError>>,
    {
        if let Some(v) = self.load_step(key) {
            return Ok(serde_json::from_value(v)?);
        }
        self.check_lock()?;
        let value = f().await?;
        self.save_step(key, &value).await?;
        // The first recorded value wins: save_step leaves it in the cache.
        match self.load_step(key) {
            Some(v) => Ok(serde_json::from_value(v)?),
            None => Ok(value),
        }
    }

    async fn db_now_ms(&self) -> Result<i64, Error> {
        let res = self.db.sql("select (extract(epoch from now()) * 1000)::int", &[]).await?;
        Ok(res.first().and_then(|r| r.scalar()).and_then(SqlValue::as_i64).unwrap_or(0))
    }

    async fn schedule_wake(&self, remaining_ms: i64, timer_id: &str) -> Result<(), WfError> {
        self.check_lock()?;
        let delay_secs = (remaining_ms.saturating_add(999) / 1000).max(1);
        let res = self
            .db
            .sql(
                r#"select $1 as "runId", $2 as kind from _workflows.runs where id = $1 and fencing_token = $5 into subject 'wf.v1.wake.' || kind || '.' || "runId" delay $3 id $4"#,
                &[
                    self.run_id.as_str().into(),
                    self.kind.as_str().into(),
                    delay_secs.into(),
                    timer_id.into(),
                    self.token.into(),
                ],
            )
            .await?;
        if affected(&res) == 0 {
            return Err(WfError::Fenced);
        }
        Ok(())
    }

    /// The recorded value of step `key`, from the rows read when the run was claimed.
    fn load_step(&self, key: &str) -> Option<serde_json::Value> {
        self.steps.lock().get(key).cloned()
    }

    /// Record step `key` unless it is recorded already, leaving the recorded
    /// value in the cache. [`WfError::Fenced`] if another worker has claimed
    /// the run since: then nothing is written.
    async fn save_step<T: Serialize + ?Sized>(&self, key: &str, value: &T) -> Result<(), WfError> {
        let json = serde_json::to_value(value)?;
        let res = self
            .db
            .sql(
                "insert into _workflows.steps (run_id, step_key, output) \
                 select $1, $2, $3::json from _workflows.runs where id = $1 and fencing_token = $4 \
                 on conflict do nothing",
                &[self.run_id.as_str().into(), key.into(), SqlValue::Text(json_text(value)?), self.token.into()],
            )
            .await?;
        if affected(&res) == 1 {
            self.steps.lock().insert(key.to_string(), json);
            return Ok(());
        }
        if !self.owns_run().await? {
            return Err(WfError::Fenced);
        }
        // Recorded already (not by this execution): the first value wins.
        let res = self
            .db
            .sql(
                "select output from _workflows.steps where run_id = $1 and step_key = $2",
                &[self.run_id.as_str().into(), key.into()],
            )
            .await?;
        if let Some(cell) = res.first().and_then(|r| r.scalar()) {
            self.steps.lock().insert(key.to_string(), json_cell(cell)?);
        }
        Ok(())
    }

    async fn owns_run(&self) -> Result<bool, Error> {
        let res = self
            .db
            .sql("select fencing_token from _workflows.runs where id = $1", &[self.run_id.as_str().into()])
            .await?;
        Ok(res.first().and_then(|r| r.scalar()).and_then(SqlValue::as_i64) == Some(self.token))
    }

    async fn load_signal(&self, name: &str) -> Result<Option<serde_json::Value>, WfError> {
        let res = self
            .db
            .sql(
                "select payload from _workflows.signals where run_id = $1 and name = $2",
                &[self.run_id.as_str().into(), name.into()],
            )
            .await?;
        match res.first().and_then(|r| r.first_row()) {
            Some(row) => Ok(Some(json_cell(&row[0])?)),
            None => Ok(None),
        }
    }
}

// --- Workers ---

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type WorkflowFn = Arc<dyn Fn(WfCtx, serde_json::Value) -> BoxFuture<Result<serde_json::Value, WfError>> + Send + Sync>;

/// Runs registered workflow kinds: build with [`WorkflowWorker::new`], then [`WorkflowWorker::start`].
pub struct WorkflowWorker {
    client: Client,
    database: Option<String>,
    queue: String,
    owner: String,
    concurrency: usize,
    lease: Duration,
    retry_base: Duration,
    retry_max: Duration,
    workflows: Vec<(String, WorkflowFn)>,
}

impl WorkflowWorker {
    pub fn new(client: Client) -> Self {
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "rust".into());
        WorkflowWorker {
            client,
            database: None,
            queue: DEFAULT_WAKE_QUEUE.into(),
            owner: format!("{host}:{}", std::process::id()),
            concurrency: 16,
            lease: Duration::from_secs(15),
            retry_base: Duration::from_secs(1),
            retry_max: Duration::from_secs(300),
            workflows: Vec::new(),
        }
    }

    /// Database holding `_workflows`. Default: the client's default database.
    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    /// Wake queue. Default `wf_wake`.
    pub fn queue(mut self, queue: impl Into<String>) -> Self {
        self.queue = queue.into();
        self
    }

    /// Shown on run locks. Default `<hostname>:<pid>`.
    pub fn owner(mut self, owner: impl Into<String>) -> Self {
        self.owner = owner.into();
        self
    }

    /// Runs executing at once on this worker, across kinds. Default 16.
    pub fn concurrency(mut self, n: usize) -> Self {
        self.concurrency = n.max(1);
        self
    }

    /// Lock session lease. Default 15 s.
    pub fn lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// Backoff after [`WfError::Retry`]: `min(max, base * 2^(attempt-1))`. Default 1 s / 300 s.
    pub fn retry(mut self, base: Duration, max: Duration) -> Self {
        self.retry_base = base;
        self.retry_max = max;
        self
    }

    /// Run `workflow` (a constant [`WorkflowRef`]) with `f`, whose input and
    /// output must be its types. Panics if the kind is registered twice.
    pub fn register<I, O, F, Fut>(mut self, workflow: &WorkflowRef<I, O>, f: F) -> Self
    where
        I: DeserializeOwned + Send + 'static,
        O: Serialize + 'static,
        F: Fn(WfCtx, I) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<O, WfError>> + Send + 'static,
    {
        let kind = workflow.kind().to_string();
        assert!(self.workflows.iter().all(|(k, _)| *k != kind), "workflow kind '{kind}' registered twice");
        let f = Arc::new(f);
        let wrapped: WorkflowFn = Arc::new(move |ctx, input| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let input: I = serde_json::from_value(input)?;
                let out = f(ctx, input).await?;
                Ok(serde_json::to_value(out)?)
            })
        });
        self.workflows.push((kind, wrapped));
        self
    }

    /// Check the `_workflows` schema version and the wake queue (see
    /// [`wake_queue_spec`]), then run until [`RunningWorkflowWorker::stop`].
    pub async fn start(self) -> Result<RunningWorkflowWorker, Error> {
        let db = match &self.database {
            Some(name) => self.client.db(name.clone()),
            None => self.client.default_db()?,
        };
        check_schema(&db).await?;
        crate::check_queue_for(&self.client, &self.queue, WAKE_SUBJECTS, true, "workflow workers").await?;
        let (stop_tx, stop_rx) = watch::channel(false);
        let shared = Arc::new(Shared {
            slots: Arc::new(Semaphore::new(self.concurrency)),
            running: parking_lot::Mutex::new(HashSet::new()),
            session: tokio::sync::Mutex::new(None),
            worker: self,
            db,
        });
        let mut tasks = Vec::new();
        for (kind, f) in shared.worker.workflows.clone() {
            tasks.push(tokio::spawn(consume(Arc::clone(&shared), kind, f, stop_rx.clone())));
        }
        Ok(RunningWorkflowWorker { stop: stop_tx, tasks, shared })
    }

    /// Run until `shutdown` completes, then stop cleanly.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), Error> {
        let worker = self.start().await?;
        shutdown.await;
        worker.stop().await;
        Ok(())
    }
}

struct Shared {
    worker: WorkflowWorker,
    db: DatabaseHandle,
    slots: Arc<Semaphore>,
    running: parking_lot::Mutex<HashSet<String>>,
    session: tokio::sync::Mutex<Option<Arc<LockSession>>>,
}

impl Shared {
    async fn session(&self) -> Result<Arc<LockSession>, Error> {
        let mut slot = self.session.lock().await;
        if let Some(s) = slot.as_ref()
            && !s.is_lost()
        {
            return Ok(Arc::clone(s));
        }
        let opts = LockSessionOptions { lease: self.worker.lease, owner: self.worker.owner.clone() };
        let s = Arc::new(self.worker.client.lock_session(opts).await?);
        *slot = Some(Arc::clone(&s));
        Ok(s)
    }
}

/// A running workflow worker.
pub struct RunningWorkflowWorker {
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    shared: Arc<Shared>,
}

impl RunningWorkflowWorker {
    /// Stop taking wakes, let running runs finish, then release their locks.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        for t in self.tasks {
            let _ = t.await;
        }
        // Every run holds a slot while it executes: taking them all waits for them.
        let n = u32::try_from(self.shared.worker.concurrency).unwrap_or(u32::MAX);
        let _ = self.shared.slots.acquire_many(n).await;
        if let Some(s) = self.shared.session.lock().await.take()
            && let Ok(s) = Arc::try_unwrap(s)
        {
            let _ = s.close().await;
        }
    }
}

async fn check_schema(db: &DatabaseHandle) -> Result<(), Error> {
    let version = match db.sql("select id from _migrations where scope = $1", &[SCHEMA.into()]).await {
        Ok(res) => res
            .first()
            .map(|r| {
                r.rows
                    .iter()
                    .filter_map(|row| {
                        let id =
                            row[0].as_str().map(str::to_string).or_else(|| row[0].as_i64().map(|i| i.to_string()))?;
                        let digits: String = id.chars().take_while(char::is_ascii_digit).collect();
                        digits.parse::<i64>().ok()
                    })
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0),
        Err(e) if sql_code(&e, "42P01") => 0,
        Err(e) => return Err(e),
    };
    if version < SCHEMA_VERSION {
        return Err(Error::Invalid(format!(
            "database '{}' has _workflows schema version {version}, this worker needs {SCHEMA_VERSION}: apply it \
             with client.setup(Setup::new().migration(workflows::migration_setup(..))) or copy workflows::migrations() \
             into your migrations",
            db.database()
        )));
    }
    Ok(())
}

async fn consume(shared: Arc<Shared>, kind: String, f: WorkflowFn, mut stop: watch::Receiver<bool>) {
    let prefix = format!("wf.{VERSION}.wake.{kind}.");
    let name = worker_consumer(&kind);
    // One wake at a time, and only once a slot is free: nothing waits leased in a buffer.
    let mut consumer = shared.worker.client.queue(&shared.worker.queue).consumer(&name).filter(format!("{prefix}>")).batch(1);
    while !*stop.borrow() {
        let permit = tokio::select! {
            p = Arc::clone(&shared.slots).acquire_owned() => match p { Ok(p) => p, Err(_) => break },
            _ = stop.changed() => break,
        };
        // Not cancelled on stop: a fetch dropped mid-flight could lease a wake to nobody.
        let delivery = consumer.poll(Duration::from_millis(500)).await;
        let m = match delivery {
            Ok(Some(Delivery::Message(m))) if *stop.borrow() => {
                let _ = consumer.nack(&[m.seq], Duration::ZERO).await;
                break;
            }
            Ok(Some(Delivery::Message(m))) => m,
            Ok(_) => continue,
            Err(e) => {
                tracing::debug!("ldp workflows: polling {name}: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };
        let shared = Arc::clone(&shared);
        let f = Arc::clone(&f);
        let kind = kind.clone();
        let prefix = prefix.clone();
        tokio::spawn(async move {
            let acker = shared.worker.client.queue(&shared.worker.queue).consumer(&worker_consumer(&kind));
            let seq = m.seq;
            if let Err(e) = handle(&shared, &kind, &f, &acker, &prefix, m).await {
                tracing::debug!("ldp workflows: handling a wake of {kind}: {e}");
                let _ = acker.nack(&[seq], Duration::from_secs(1)).await;
            }
            drop(permit);
        });
    }
}

async fn handle(
    shared: &Shared,
    kind: &str,
    f: &WorkflowFn,
    acker: &crate::Consumer,
    prefix: &str,
    m: Delivered,
) -> Result<(), Error> {
    let run_id = m.subject.strip_prefix(prefix).unwrap_or_default().to_string();
    if run_id.is_empty() {
        return acker.ack(&[m.seq]).await;
    }
    // A newer wake for a run this worker is executing: look again once it is done.
    if !shared.running.lock().insert(run_id.clone()) {
        return acker.nack(&[m.seq], Duration::from_millis(250)).await;
    }
    struct Running<'a>(&'a Shared, String);
    impl Drop for Running<'_> {
        fn drop(&mut self) {
            self.0.running.lock().remove(&self.1);
        }
    }
    let _running = Running(shared, run_id.clone());
    let session = shared.session().await?;
    let Some(lock) = session.lock(&run_lock_name(&run_id), LockMode::write(), Duration::ZERO).await? else {
        return acker.nack(&[m.seq], Duration::from_secs(1)).await;
    };
    let lease = acker.keep_alive(&[m.seq], Duration::from_secs(30));
    let outcome = execute(shared, kind, f, &run_id, m.deliveries, &lock).await;
    drop(lease);
    let res = match outcome {
        Ok(Next::Ack) => acker.ack(&[m.seq]).await,
        // The lock was lost mid-run: look again shortly, under whoever holds the lock then.
        Ok(Next::Recheck) => acker.nack(&[m.seq], Duration::from_secs(1)).await,
        Ok(Next::Retry) => {
            let attempt = m.deliveries.saturating_sub(1).min(20);
            let delay = shared.worker.retry_base.saturating_mul(1u32 << attempt).min(shared.worker.retry_max);
            acker.nack(&[m.seq], delay).await
        }
        Err(e) => Err(e),
    };
    let _ = lock.release().await;
    res
}

/// What to do with the wake once a run was executed.
enum Next {
    Ack,
    /// Retry with backoff ([`WfError::Retry`]).
    Retry,
    /// Fenced: deliver the wake again soon.
    Recheck,
}

/// Runs the workflow once.
async fn execute(
    shared: &Shared,
    kind: &str,
    f: &WorkflowFn,
    run_id: &str,
    attempt: u32,
    lock: &crate::Lock,
) -> Result<Next, Error> {
    let db = &shared.db;
    let token = i64::try_from(lock.token()).map_err(|_| Error::Invalid("fencing token out of range".into()))?;
    let res = db.sql("select kind, status, input from _workflows.runs where id = $1", &[run_id.into()]).await?;
    let Some(row) = res.first().and_then(|r| r.first_row()) else { return Ok(Next::Ack) };
    let status = row[1].as_str().unwrap_or_default().to_string();
    if row[0].as_str() != Some(kind) || !matches!(status.as_str(), "running" | "waiting") {
        return Ok(Next::Ack);
    }
    let input: serde_json::Value = json_cell(&row[2]).unwrap_or(serde_json::Value::Null);
    // Claim the run with this lock's token. Every later write of this worker
    // checks it, so a worker that lost the lock can no longer change the run.
    // A smaller token than the stored one means a newer worker has the run.
    let claimed = db
        .sql(
            "update _workflows.runs set fencing_token = $2, \
             status = case when status = 'waiting' then 'running' else status end, updated_at = now() \
             where id = $1 and status in ('running', 'waiting') and fencing_token <= $2",
            &[run_id.into(), token.into()],
        )
        .await?;
    if affected(&claimed) == 0 {
        // Ended meanwhile, or a newer token: this worker's lock is already gone.
        return Ok(Next::Recheck);
    }
    // Every step of the run in one read: replays then cost no round trip per step.
    let rows = db
        .sql("select step_key, output from _workflows.steps where run_id = $1", &[run_id.into()])
        .await?;
    let mut steps = HashMap::new();
    if let Some(r) = rows.first() {
        for row in &r.rows {
            if let (Some(key), Ok(v)) = (row[0].as_str(), json_cell::<serde_json::Value>(&row[1])) {
                steps.insert(key.to_string(), v);
            }
        }
    }
    let ctx = WfCtx {
        steps: Arc::new(parking_lot::Mutex::new(steps)),
        used: Arc::default(),
        db: db.clone(),
        kind: kind.to_string(),
        run_id: run_id.to_string(),
        attempt,
        token,
        lease: lock.lease(),
    };
    // Every outcome is written only while this worker's token still owns the run.
    match f(ctx, input).await {
        Ok(output) => {
            db.sql(
                "update _workflows.runs set status = 'completed', output = $2::json, error = null, updated_at = now() \
                 where id = $1 and status in ('running', 'waiting') and fencing_token = $3",
                &[run_id.into(), SqlValue::Text(output.to_string()), token.into()],
            )
            .await?;
            Ok(Next::Ack)
        }
        Err(WfError::Suspended) => {
            db.sql(
                "update _workflows.runs set status = 'waiting', updated_at = now() \
                 where id = $1 and status = 'running' and fencing_token = $2",
                &[run_id.into(), token.into()],
            )
            .await?;
            Ok(Next::Ack)
        }
        Err(WfError::Fenced) => Ok(Next::Recheck),
        Err(WfError::Failed(msg)) => {
            db.sql(
                "update _workflows.runs set status = 'failed', error = $2, updated_at = now() \
                 where id = $1 and status in ('running', 'waiting') and fencing_token = $3",
                &[run_id.into(), msg.as_str().into(), token.into()],
            )
            .await?;
            Ok(Next::Ack)
        }
        Err(WfError::Retry(msg)) => {
            let _ = db
                .sql(
                    "update _workflows.runs set error = $2, updated_at = now() \
                     where id = $1 and status in ('running', 'waiting') and fencing_token = $3",
                    &[run_id.into(), msg.as_str().into(), token.into()],
                )
                .await;
            Ok(Next::Retry)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contract_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../clients/contract/workflows-v1")
    }

    #[test]
    fn migration_matches_the_contract() {
        let dir = contract_dir();
        assert_eq!(INIT_UP_SQL, std::fs::read_to_string(dir.join("0001_init.up.sql")).unwrap());
        assert_eq!(INIT_DOWN_SQL, std::fs::read_to_string(dir.join("0001_init.down.sql")).unwrap());
        let ids: Vec<_> = migrations().iter().map(|m| m.id().to_string()).collect();
        assert_eq!(ids, ["0001_init"]);
    }

    #[test]
    fn names_match_the_contract() {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(contract_dir().join("vectors.json")).unwrap()).unwrap();
        for n in v["names"].as_array().unwrap() {
            let s = |k: &str| n[k].as_str().unwrap().to_string();
            assert_eq!(wake_subject(&s("kind"), &s("runId")), s("wakeSubject"));
            assert_eq!(worker_consumer(&s("kind")), s("workerConsumer"));
            assert_eq!(run_lock_name(&s("runId")), s("runLock"));
            assert_eq!(sleep_timer_id(&s("runId"), &s("stepKey")), s("sleepTimerId"));
            assert_eq!(timeout_timer_id(&s("runId"), &s("signal")), s("timeoutTimerId"));
            assert_eq!(idempotency_key(&s("runId"), &s("stepKey")), s("idempotencyKey"));
            validate_kind(&s("kind")).unwrap();
            validate_run_id(&s("runId")).unwrap();
            validate_signal_name(&s("signal")).unwrap();
            validate_step_key(&s("stepKey")).unwrap();
        }
        let all =
            |k: &str| v[k].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>();
        for k in all("invalidKinds") {
            assert!(validate_kind(&k).is_err(), "{k}");
        }
        for k in all("invalidRunIds") {
            assert!(validate_run_id(&k).is_err(), "{k}");
        }
        for k in all("invalidSignals") {
            assert!(validate_signal_name(&k).is_err(), "{k}");
        }
        for k in all("invalidStepKeys") {
            assert!(validate_step_key(&k).is_err(), "{k}");
        }
    }
}
