//! Testing harness for `ldp-client` (`feature = "testing"`).
//!
//! Starts or attaches to `ldp simulate` — either a local `ldp` binary or an
//! ephemeral Docker container — and wraps its `/_sim/*` control endpoints for
//! deterministic time travel, KV cache busting, stale-read lag, outbox
//! control, token management, fault injection, declarative `provision`/`setup`
//! bootstrap, automatic re-bootstrap on `reset()`, and isolated namespaces.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use rand::RngExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

use crate::proto::Auth;
use crate::setup::{Provision, ProvisionReport, Setup, SetupReport};
use crate::{Client, Error, Options};

/// Default container image used when starting `ldp simulate` via Docker.
pub const DEFAULT_SIM_IMAGE: &str = concat!("ghcr.io/lowercase-ab/ldp:", env!("CARGO_PKG_VERSION"));

/// Default development token accepted by `ldp simulate` unless `--token` / `--strict-auth` is set.
pub const DEFAULT_SIM_TOKEN: &str = "ldp_sim_localdevtoken";

/// How [`SimHarness::start`] / [`SimHarness::use_sim`] launches `ldp simulate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SimRuntime {
    /// Use a local `ldp` binary if found (`bin`, `LDP_BIN`, or `PATH`);
    /// otherwise launch an ephemeral Docker container with ephemeral host ports.
    #[default]
    Auto,
    /// Require a local `ldp` binary.
    Binary,
    /// Always launch an ephemeral Docker container.
    Docker,
}

/// Configuration for [`SimHarness::start`], [`SimHarness::connect`], and [`SimHarness::use_sim`].
#[derive(Debug, Clone)]
pub struct SimOptions {
    pub runtime: SimRuntime,
    pub bin: Option<PathBuf>,
    pub image: Option<String>,
    pub docker_bin: String,
    pub namespace: String,
    pub namespaces: Vec<String>,
    pub database: Option<String>,
    pub provision: Option<Provision>,
    pub setup: Option<Setup>,
    pub token: Option<String>,
    pub strict_auth: bool,
    pub frozen: bool,
    pub max_payload: Option<u32>,
    pub startup_timeout: Option<Duration>,
    /// Attach to an already-running simulator HTTP URL in [`SimHarness::use_sim`].
    pub http_url: Option<String>,
    /// Override binary client `host:port` when attaching (e.g. manually port-mapped Docker).
    pub client_addr: Option<String>,
    /// Override binary client port when attaching.
    pub client_port: Option<u16>,
}

impl Default for SimOptions {
    fn default() -> Self {
        Self {
            runtime: SimRuntime::Auto,
            bin: None,
            image: None,
            docker_bin: "docker".into(),
            namespace: "default".into(),
            namespaces: Vec::new(),
            database: None,
            provision: None,
            setup: None,
            token: None,
            strict_auth: false,
            frozen: false,
            max_payload: None,
            startup_timeout: None,
            http_url: None,
            client_addr: None,
            client_port: None,
        }
    }
}

impl SimOptions {
    /// Create options targeting `namespace`.
    pub fn new(namespace: impl Into<String>) -> Self {
        Self { namespace: namespace.into(), ..Self::default() }
    }

    pub fn runtime(mut self, runtime: SimRuntime) -> Self {
        self.runtime = runtime;
        self
    }

    pub fn bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.bin = Some(path.into());
        self
    }

    pub fn image(mut self, image: impl Into<String>) -> Self {
        self.image = Some(image.into());
        self
    }

    pub fn docker_bin(mut self, docker_bin: impl Into<String>) -> Self {
        self.docker_bin = docker_bin.into();
        self
    }

    pub fn namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = namespace.into();
        self
    }

    pub fn namespaces<S: Into<String>>(mut self, namespaces: impl IntoIterator<Item = S>) -> Self {
        self.namespaces.extend(namespaces.into_iter().map(Into::into));
        self
    }

    pub fn database(mut self, database: impl Into<String>) -> Self {
        self.database = Some(database.into());
        self
    }

    pub fn provision(mut self, plan: Provision) -> Self {
        self.provision = Some(plan);
        self
    }

    pub fn setup(mut self, plan: Setup) -> Self {
        self.setup = Some(plan);
        self
    }

    pub fn token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    pub fn strict_auth(mut self, strict: bool) -> Self {
        self.strict_auth = strict;
        self
    }

    pub fn frozen(mut self, frozen: bool) -> Self {
        self.frozen = frozen;
        self
    }

    pub fn max_payload(mut self, max_payload: u32) -> Self {
        self.max_payload = Some(max_payload);
        self
    }

    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = Some(timeout);
        self
    }

    pub fn http_url(mut self, url: impl Into<String>) -> Self {
        self.http_url = Some(url.into());
        self
    }

    pub fn client_addr(mut self, addr: impl Into<String>) -> Self {
        self.client_addr = Some(addr.into());
        self
    }

    pub fn client_port(mut self, port: u16) -> Self {
        self.client_port = Some(port);
        self
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClockStatus {
    pub unix_ms: i64,
    pub frozen: bool,
    pub offset_ms: i64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdvanceReport {
    pub unix_ms: i64,
    pub fired_delayed: u64,
    pub fired_schedules: u64,
    pub expired_locks: u64,
    pub redelivered_queue_msgs: u64,
    pub expired_sessions: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    Conflict,
    Unavailable,
    Unknown,
    Full,
    Timeout,
    RateLimited,
    Permission,
    NotFound,
    Internal,
    Disconnect,
    Delay,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaultRule {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default = "default_star")]
    pub component: String,
    #[serde(default = "default_star")]
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub kind: FaultKind,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub delay_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sqlstate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u32>,
}

fn default_star() -> String {
    "*".into()
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

impl FaultRule {
    pub fn new(component: impl Into<String>, kind: FaultKind) -> Self {
        Self {
            id: String::new(),
            component: component.into(),
            op: "*".into(),
            namespace: None,
            target: None,
            kind,
            delay_ms: 0,
            message: None,
            sqlstate: None,
            remaining: None,
        }
    }

    pub fn op(mut self, op: impl Into<String>) -> Self {
        self.op = op.into();
        self
    }

    pub fn namespace(mut self, namespace: impl Into<String>) -> Self {
        self.namespace = Some(namespace.into());
        self
    }

    pub fn target(mut self, target: impl Into<String>) -> Self {
        self.target = Some(target.into());
        self
    }

    pub fn times(mut self, n: u32) -> Self {
        self.remaining = Some(n);
        self
    }

    pub fn delay_ms(mut self, ms: u64) -> Self {
        self.delay_ms = ms;
        self
    }

    pub fn message(mut self, msg: impl Into<String>) -> Self {
        self.message = Some(msg.into());
        self
    }

    pub fn sqlstate(mut self, state: impl Into<String>) -> Self {
        self.sqlstate = Some(state.into());
        self
    }

    pub fn sql_conflict(db: impl Into<String>) -> Self {
        Self::new("sql", FaultKind::Conflict).target(db)
    }
}

/// Report returned by [`SimHarness::bootstrap`].
#[derive(Debug, Default)]
pub struct BootstrapReport {
    pub provision: Option<ProvisionReport>,
    pub setup: Option<SetupReport>,
}

#[derive(Debug, Clone)]
struct BootstrapRecipe {
    namespace: String,
    database: Option<String>,
    provision: Option<Provision>,
    setup: Option<Setup>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ReadyPayload {
    client_addr: String,
    #[serde(default)]
    pin: Option<String>,
    connection_string: String,
    http_url: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    namespaces: Vec<String>,
}

enum ManagedBackend {
    None,
    Child(Child),
    Docker { container_id: String, docker_bin: String },
}

/// Handle to a running or attached `ldp simulate` instance.
///
/// Dropping a harness created by [`SimHarness::start`] stops the managed
/// subprocess or removes the ephemeral Docker container. Attached harnesses
/// ([`SimHarness::connect`], [`SimHarness::isolated_namespace`]) never stop
/// the remote simulator on drop.
pub struct SimHarness {
    client_addr: String,
    connection_string: String,
    http_url: String,
    sim_url: String,
    http_host_port: String,
    token: String,
    default_namespace: String,
    default_database: Option<String>,
    bootstrap_recipes: Vec<BootstrapRecipe>,
    backend: ManagedBackend,
}

impl SimHarness {
    /// Start an isolated `ldp simulate` instance (local binary or ephemeral
    /// Docker container according to `opts.runtime`).
    pub async fn start(opts: SimOptions) -> Result<Self, Error> {
        let mut namespaces = BTreeSet::new();
        namespaces.insert(opts.namespace.clone());
        for ns in &opts.namespaces {
            namespaces.insert(ns.clone());
        }

        let mode = match opts.runtime {
            SimRuntime::Auto if opts.bin.is_some() => SimRuntime::Binary,
            other => other,
        };

        match mode {
            SimRuntime::Binary => {
                let bin = resolve_ldp_bin(opts.bin.as_deref())?;
                start_sim_binary(&bin, &opts, &namespaces).await
            }
            SimRuntime::Docker => start_sim_docker(&opts.docker_bin, &opts, &namespaces).await,
            SimRuntime::Auto => {
                if let Some(bin) = find_ldp_bin(opts.bin.as_deref()) {
                    start_sim_binary(&bin, &opts, &namespaces).await
                } else if let Some(docker) = find_in_path(&opts.docker_bin) {
                    start_sim_docker(&docker.to_string_lossy(), &opts, &namespaces).await
                } else {
                    Err(Error::Invalid(
                        "could not find 'ldp' binary or 'docker' on PATH; install Docker, set LDP_BIN, or pass SimOptions::bin()"
                            .into(),
                    ))
                }
            }
        }
    }

    /// Attach to an already-running `ldp simulate` instance by its HTTP base URL
    /// (e.g. `http://127.0.0.1:7422`). Dropping the harness does not stop it.
    pub async fn connect(http_url: &str, opts: SimOptions) -> Result<Self, Error> {
        let base = normalize_sim_base_url(http_url);
        let http_host_port = parse_http_host_port(&base)?;
        let info: ReadyPayload = http_json(&http_host_port, "GET", "/_sim/status", None).await?;

        let client_addr = if let Some(addr) = opts.client_addr.as_deref() {
            addr.to_string()
        } else if let Some(port) = opts.client_port {
            let host = http_host_port.split(':').next().unwrap_or("127.0.0.1");
            format!("{host}:{port}")
        } else {
            info.client_addr.clone()
        };

        let connection_string = if client_addr != info.client_addr {
            rewrite_connection_string(&info.connection_string, &client_addr, info.pin.as_deref())
        } else {
            info.connection_string.clone()
        };

        let default_namespace = if opts.namespace != "default" || info.namespaces.is_empty() {
            opts.namespace.clone()
        } else {
            info.namespaces[0].clone()
        };
        let token = opts
            .token
            .clone()
            .or(info.token)
            .unwrap_or_else(|| DEFAULT_SIM_TOKEN.to_string());

        let mut sim = Self {
            client_addr,
            connection_string,
            http_url: base.clone(),
            sim_url: format!("{base}/_sim"),
            http_host_port,
            token,
            default_namespace,
            default_database: opts.database.clone(),
            bootstrap_recipes: Vec::new(),
            backend: ManagedBackend::None,
        };

        if opts.provision.is_some() || opts.setup.is_some() {
            sim.bootstrap(opts.provision, opts.setup).await?;
        }
        Ok(sim)
    }

    /// Attach to an already-running simulator configured via `LDP_SIM_URL`
    /// (and optional `LDP_SIM_CLIENT_ADDR`, `LDP_NAMESPACE`, `LDP_TOKEN`, `LDP_DATABASE`).
    pub async fn connect_from_env(mut opts: SimOptions) -> Result<Self, Error> {
        let url = opts
            .http_url
            .clone()
            .or_else(|| env_opt("LDP_SIM_URL"))
            .ok_or_else(|| Error::Invalid("LDP_SIM_URL environment variable is required".into()))?;
        apply_env_defaults(&mut opts);
        Self::connect(&url, opts).await
    }

    /// Return `true` when `SimHarness::use_sim` has a usable simulator available
    /// (`LDP_SIM_URL`, a local `ldp` binary via `LDP_BIN` or `PATH`, or `docker` on `PATH`).
    pub fn is_available() -> bool {
        is_sim_available()
    }

    /// Attach if `opts.http_url` or `LDP_SIM_URL` is set; otherwise spawn one
    /// via [`SimHarness::start`].
    pub async fn use_sim(mut opts: SimOptions) -> Result<Self, Error> {
        if let Some(url) = opts.http_url.clone().or_else(|| env_opt("LDP_SIM_URL")) {
            apply_env_defaults(&mut opts);
            return Self::connect(&url, opts).await;
        }
        Self::start(opts).await
    }

    pub fn client_addr(&self) -> &str {
        &self.client_addr
    }

    pub fn connection_string(&self) -> &str {
        &self.connection_string
    }

    pub fn http_url(&self) -> &str {
        &self.http_url
    }

    /// The web UI on the simulator's HTTP port: open it in a browser to look
    /// at and change the data (SQL editor, KV stores, queues, search). No
    /// sign-in.
    pub fn ui_url(&self) -> String {
        format!("{}/", self.http_url.trim_end_matches('/'))
    }

    pub fn sim_url(&self) -> &str {
        &self.sim_url
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn default_namespace(&self) -> &str {
        &self.default_namespace
    }

    pub fn default_database(&self) -> Option<&str> {
        self.default_database.as_deref()
    }

    /// Build the standard `LDP_*` environment variables for this simulator
    /// (ready to pass to `std::process::Command::envs(sim.env())`).
    pub fn env(&self) -> BTreeMap<String, String> {
        self.env_for(&self.default_namespace, self.default_database.as_deref())
    }

    /// Build `LDP_*` environment variables targeting a specific namespace and optional database.
    pub fn env_for(&self, namespace: &str, database: Option<&str>) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("LDP_SEEDS".into(), self.connection_string.clone());
        map.insert("LDP_NAMESPACE".into(), namespace.to_string());
        map.insert("LDP_TOKEN".into(), self.token.clone());
        map.insert("LDP_ADMIN_TOKEN".into(), self.token.clone());
        map.insert("LDP_URL".into(), self.http_url.clone());
        map.insert("LDP_SIM_URL".into(), self.sim_url.clone());
        if let Some(db) = database {
            map.insert("LDP_DATABASE".into(), db.to_string());
        }
        map
    }

    /// Connect a real [`Client`] to `default_namespace` (and `default_database` if set).
    pub async fn connect_client(&self) -> Result<Client, Error> {
        self.connect_namespace(&self.default_namespace).await
    }

    /// Connect a real [`Client`] to a specific namespace using the simulator token.
    pub async fn connect_namespace(&self, namespace: &str) -> Result<Client, Error> {
        let mut opts = Options::from_seeds(
            &self.connection_string,
            namespace,
            Auth::Token(self.token.clone()),
        );
        if let Some(db) = &self.default_database {
            opts = opts.database(db.clone());
        }
        Client::connect(opts).await
    }

    /// Idempotently provision admin-level containers on `default_namespace`
    /// and remember the plan so [`SimHarness::reset`] re-applies it automatically.
    pub async fn provision(&mut self, plan: Provision) -> Result<ProvisionReport, Error> {
        let report = self.bootstrap(Some(plan), None).await?;
        Ok(report.provision.expect("provision requested"))
    }

    /// Run a declarative [`Setup`] plan on `default_namespace` and remember it
    /// so [`SimHarness::reset`] re-applies it automatically.
    pub async fn setup(&mut self, plan: Setup) -> Result<SetupReport, Error> {
        let report = self.bootstrap(None, Some(plan)).await?;
        Ok(report.setup.expect("setup requested"))
    }

    /// Provision containers and/or run [`Setup`] in one call on `default_namespace`,
    /// remembering the recipe for automatic re-application on [`SimHarness::reset`].
    pub async fn bootstrap(
        &mut self,
        provision: Option<Provision>,
        setup: Option<Setup>,
    ) -> Result<BootstrapReport, Error> {
        let ns = self.default_namespace.clone();
        let db = self.default_database.clone();
        self.bootstrap_in(ns, db, provision, setup, true).await
    }

    async fn bootstrap_in(
        &mut self,
        namespace: String,
        database: Option<String>,
        provision: Option<Provision>,
        setup: Option<Setup>,
        remember: bool,
    ) -> Result<BootstrapReport, Error> {
        let mut report = BootstrapReport::default();
        if provision.is_none() && setup.is_none() {
            return Ok(report);
        }
        self.create_namespace(&namespace).await?;
        let mut opts = Options::from_seeds(
            &self.connection_string,
            &namespace,
            Auth::Token(self.token.clone()),
        );
        if let Some(db) = &database {
            opts = opts.database(db.clone());
        }
        let client = Client::connect(opts).await?;
        if let Some(plan) = &provision {
            report.provision = Some(client.admin().provision(plan.clone()).await?);
        }
        if let Some(plan) = &setup {
            report.setup = Some(client.setup(plan.clone()).await?);
        }
        client.close().await;
        if remember {
            self.bootstrap_recipes.push(BootstrapRecipe {
                namespace,
                database,
                provision,
                setup,
            });
        }
        Ok(report)
    }

    /// Create a fresh, unique namespace on this running simulator (optionally
    /// provisioned and/or set up) and return a scoped non-owning [`SimHarness`].
    pub async fn isolated_namespace(
        &self,
        prefix: &str,
        provision: Option<Provision>,
        setup: Option<Setup>,
    ) -> Result<Self, Error> {
        let mut bytes = [0u8; 6];
        rand::rng().fill(&mut bytes);
        let suffix: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let ns = format!("{prefix}_{suffix}");
        self.create_namespace(&ns).await?;

        let mut scoped = Self {
            client_addr: self.client_addr.clone(),
            connection_string: self.connection_string.clone(),
            http_url: self.http_url.clone(),
            sim_url: self.sim_url.clone(),
            http_host_port: self.http_host_port.clone(),
            token: self.token.clone(),
            default_namespace: ns,
            default_database: self.default_database.clone(),
            bootstrap_recipes: Vec::new(),
            backend: ManagedBackend::None,
        };
        if provision.is_some() || setup.is_some() {
            scoped.bootstrap(provision, setup).await?;
        }
        Ok(scoped)
    }

    // --- Control endpoints (`/_sim/*`) -------------------------------------

    pub async fn create_namespace(&self, name: &str) -> Result<(), Error> {
        let _: Value = self.control("POST", "/namespaces", Some(json!({ "name": name }))).await?;
        Ok(())
    }

    pub async fn clock_get(&self) -> Result<ClockStatus, Error> {
        self.control("GET", "/clock", None).await
    }

    pub async fn clock_advance(&self, delta: Duration) -> Result<AdvanceReport, Error> {
        let ms = i64::try_from(delta.as_millis()).unwrap_or(i64::MAX);
        self.control("POST", "/clock/advance", Some(json!({ "ms": ms }))).await
    }

    pub async fn clock_set(&self, unix_ms: i64) -> Result<AdvanceReport, Error> {
        self.control("POST", "/clock/set", Some(json!({ "unixMs": unix_ms }))).await
    }

    pub async fn clock_freeze(&self, unix_ms: Option<i64>) -> Result<ClockStatus, Error> {
        let body = match unix_ms {
            Some(ms) => json!({ "unixMs": ms }),
            None => json!({}),
        };
        self.control("POST", "/clock/freeze", Some(body)).await
    }

    pub async fn clock_unfreeze(&self) -> Result<ClockStatus, Error> {
        self.control("POST", "/clock/unfreeze", None).await
    }

    pub async fn evict_kv_keys(
        &self,
        kv: &str,
        keys: &[&str],
        emit_events: bool,
    ) -> Result<u64, Error> {
        #[derive(Deserialize)]
        struct R {
            evicted: u64,
        }
        let path = format!("/namespaces/{}/kv-stores/{kv}/evict", self.default_namespace);
        let r: R = self
            .control("POST", &path, Some(json!({ "keys": keys, "emitEvents": emit_events })))
            .await?;
        Ok(r.evicted)
    }

    pub async fn evict_kv_prefix(
        &self,
        kv: &str,
        prefix: &str,
        emit_events: bool,
    ) -> Result<u64, Error> {
        #[derive(Deserialize)]
        struct R {
            evicted: u64,
        }
        let path = format!("/namespaces/{}/kv-stores/{kv}/evict", self.default_namespace);
        let r: R = self
            .control("POST", &path, Some(json!({ "prefix": prefix, "emitEvents": emit_events })))
            .await?;
        Ok(r.evicted)
    }

    pub async fn evict_kv_all(&self, kv: &str, emit_events: bool) -> Result<u64, Error> {
        #[derive(Deserialize)]
        struct R {
            evicted: u64,
        }
        let path = format!("/namespaces/{}/kv-stores/{kv}/evict", self.default_namespace);
        let r: R = self
            .control("POST", &path, Some(json!({ "all": true, "emitEvents": emit_events })))
            .await?;
        Ok(r.evicted)
    }

    pub async fn set_kv_full(&self, kv: &str, full: bool) -> Result<(), Error> {
        let path = format!("/namespaces/{}/kv-stores/{kv}/full", self.default_namespace);
        let _: Value = self.control("POST", &path, Some(json!({ "full": full }))).await?;
        Ok(())
    }

    pub async fn set_kv_stale_lag(&self, kv: &str, enabled: bool) -> Result<(), Error> {
        let path = format!("/namespaces/{}/kv-stores/{kv}/stale_lag", self.default_namespace);
        let _: Value = self.control("POST", &path, Some(json!({ "enabled": enabled }))).await?;
        Ok(())
    }

    pub async fn set_db_stale_lag(&self, db: &str, enabled: bool) -> Result<(), Error> {
        let path = format!("/namespaces/{}/databases/{db}/stale_lag", self.default_namespace);
        let _: Value = self.control("POST", &path, Some(json!({ "enabled": enabled }))).await?;
        Ok(())
    }

    pub async fn outbox_pause(&self) -> Result<(), Error> {
        let path = format!("/namespaces/{}/outbox/pause", self.default_namespace);
        let _: Value = self.control("POST", &path, Some(json!({ "paused": true }))).await?;
        Ok(())
    }

    pub async fn outbox_resume(&self) -> Result<(), Error> {
        let path = format!("/namespaces/{}/outbox/pause", self.default_namespace);
        let _: Value = self.control("POST", &path, Some(json!({ "paused": false }))).await?;
        Ok(())
    }

    pub async fn outbox_flush(&self) -> Result<u64, Error> {
        #[derive(Deserialize)]
        struct R {
            delivered: u64,
        }
        let path = format!("/namespaces/{}/outbox/flush", self.default_namespace);
        let r: R = self.control("POST", &path, None).await?;
        Ok(r.delivered)
    }

    pub async fn list_faults(&self) -> Result<Vec<FaultRule>, Error> {
        #[derive(Deserialize)]
        struct R {
            faults: Vec<FaultRule>,
        }
        let r: R = self.control("GET", "/faults", None).await?;
        Ok(r.faults)
    }

    pub async fn add_fault(&self, rule: FaultRule) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct R {
            id: String,
        }
        let val = serde_json::to_value(rule).map_err(|e| Error::Invalid(e.to_string()))?;
        let r: R = self.control("POST", "/faults", Some(val)).await?;
        Ok(r.id)
    }

    pub async fn fail_next(&self, rule: FaultRule) -> Result<String, Error> {
        self.add_fault(rule.times(1)).await
    }

    pub async fn remove_fault(&self, id: &str) -> Result<bool, Error> {
        #[derive(Deserialize)]
        struct R {
            removed: bool,
        }
        let r: R = self.control("DELETE", &format!("/faults/{id}"), None).await?;
        Ok(r.removed)
    }

    pub async fn clear_faults(&self) -> Result<(), Error> {
        let _: Value = self.control("DELETE", "/faults", None).await?;
        Ok(())
    }

    pub async fn set_token(&self, token: &str, grants: BTreeMap<String, String>) -> Result<(), Error> {
        let _: Value = self
            .control("POST", "/tokens", Some(json!({ "token": token, "grants": grants })))
            .await?;
        Ok(())
    }

    pub async fn revoke_token(&self, token: &str) -> Result<bool, Error> {
        #[derive(Deserialize)]
        struct R {
            revoked: bool,
        }
        let r: R = self.control("DELETE", &format!("/tokens/{token}"), None).await?;
        Ok(r.revoked)
    }

    pub async fn disconnect(&self, namespace: Option<&str>, reason: Option<u16>) -> Result<u64, Error> {
        #[derive(Deserialize)]
        struct R {
            disconnected: u64,
        }
        let mut body = serde_json::Map::new();
        if let Some(ns) = namespace {
            body.insert("namespace".into(), Value::String(ns.to_string()));
        }
        if let Some(code) = reason {
            body.insert("reason".into(), Value::Number(code.into()));
        }
        let r: R = self.control("POST", "/disconnect", Some(Value::Object(body))).await?;
        Ok(r.disconnected)
    }

    /// Wipe all stored data, clear faults, and reset the virtual clock, then
    /// automatically re-apply any remembered `provision` / `setup` plans.
    pub async fn reset(&mut self, disconnect: bool) -> Result<(), Error> {
        self.reset_clean(disconnect).await?;
        let recipes = self.bootstrap_recipes.clone();
        for r in recipes {
            self.bootstrap_in(r.namespace, r.database, r.provision, r.setup, false).await?;
        }
        Ok(())
    }

    /// Wipe all stored data, clear faults, and reset the virtual clock without
    /// re-applying remembered bootstrap plans.
    pub async fn reset_clean(&self, disconnect: bool) -> Result<(), Error> {
        let _: Value = self
            .control("POST", "/reset", Some(json!({ "disconnect": disconnect })))
            .await?;
        Ok(())
    }

    /// Stop the managed `ldp simulate` subprocess or Docker container (no-op if attached).
    pub async fn close(mut self) {
        self.stop_backend_async().await;
    }

    async fn stop_backend_async(&mut self) {
        match std::mem::replace(&mut self.backend, ManagedBackend::None) {
            ManagedBackend::None => {}
            ManagedBackend::Child(mut child) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
            ManagedBackend::Docker { container_id, docker_bin } => {
                let _ = Command::new(&docker_bin)
                    .args(["rm", "-f", &container_id])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .await;
            }
        }
    }

    async fn control<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, Error> {
        http_json(&self.http_host_port, method, &format!("/_sim{path}"), body).await
    }
}

impl Drop for SimHarness {
    fn drop(&mut self) {
        match std::mem::replace(&mut self.backend, ManagedBackend::None) {
            ManagedBackend::None => {}
            ManagedBackend::Child(mut child) => {
                let _ = child.start_kill();
            }
            ManagedBackend::Docker { container_id, docker_bin } => {
                let _ = std::process::Command::new(&docker_bin)
                    .args(["rm", "-f", &container_id])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Launchers & helpers
// ---------------------------------------------------------------------------

fn env_opt(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn apply_env_defaults(opts: &mut SimOptions) {
    if opts.namespace == "default"
        && let Some(ns) = env_opt("LDP_NAMESPACE")
    {
        opts.namespace = ns;
    }
    if opts.token.is_none() {
        opts.token = env_opt("LDP_TOKEN");
    }
    if opts.database.is_none() {
        opts.database = env_opt("LDP_DATABASE");
    }
    if opts.client_addr.is_none() {
        opts.client_addr = env_opt("LDP_SIM_CLIENT_ADDR");
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let p = Path::new(name);
    if p.components().count() > 1 {
        return p.is_file().then(|| p.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Return `true` when [`SimHarness::use_sim`] has a usable simulator available
/// (`LDP_SIM_URL`, a local `ldp` binary via `LDP_BIN` or `PATH`, or `docker` on `PATH`).
pub fn is_sim_available() -> bool {
    if env_opt("LDP_SIM_URL").is_some() {
        return true;
    }
    if find_ldp_bin(None).is_some_and(|p| bin_available(&p)) {
        return true;
    }
    find_in_path("docker").is_some()
}

fn bin_available(p: &Path) -> bool {
    if p.as_os_str().is_empty() {
        return false;
    }
    let is_bare = p.parent().is_none_or(|parent| parent.as_os_str().is_empty());
    if is_bare {
        p.to_str().is_some_and(|name| find_in_path(name).is_some()) || p.exists()
    } else {
        p.exists()
    }
}

fn find_ldp_bin(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Some(env_p) = env_opt("LDP_BIN") {
        return Some(PathBuf::from(env_p));
    }
    find_in_path("ldp")
}

fn resolve_ldp_bin(explicit: Option<&Path>) -> Result<PathBuf, Error> {
    find_ldp_bin(explicit).ok_or_else(|| {
        Error::Invalid(
            "could not find 'ldp' binary on PATH; pass SimOptions::bin(), set LDP_BIN, or use SimRuntime::Docker"
                .into(),
        )
    })
}

fn build_sim_cli_args(opts: &SimOptions, namespaces: &BTreeSet<String>, for_docker: bool) -> Vec<String> {
    let mut args = vec!["simulate".to_string()];
    if for_docker {
        args.extend([
            "--client-listen".into(),
            "0.0.0.0:7423".into(),
            "--http-listen".into(),
            "0.0.0.0:7422".into(),
        ]);
    } else {
        args.extend([
            "--client-listen".into(),
            "127.0.0.1:0".into(),
            "--http-listen".into(),
            "127.0.0.1:0".into(),
            "--print-json".into(),
        ]);
    }
    for ns in namespaces {
        args.push("--namespace".into());
        args.push(ns.clone());
    }
    if let Some(tok) = &opts.token {
        args.push("--token".into());
        args.push(tok.clone());
    }
    if opts.strict_auth {
        args.push("--strict-auth".into());
    }
    if opts.frozen {
        args.push("--frozen".into());
    }
    if let Some(max) = opts.max_payload {
        args.push("--max-payload".into());
        args.push(max.to_string());
    }
    args
}

async fn start_sim_binary(
    bin: &Path,
    opts: &SimOptions,
    namespaces: &BTreeSet<String>,
) -> Result<SimHarness, Error> {
    let args = build_sim_cli_args(opts, namespaces, false);
    let mut child = Command::new(bin)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| Error::Invalid(format!("failed to spawn '{}': {e}", bin.display())))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| Error::Invalid("failed to capture ldp simulate stdout".into()))?;
    let timeout = opts.startup_timeout.unwrap_or(Duration::from_secs(10));

    let line = match tokio::time::timeout(timeout, async {
        let mut reader = BufReader::new(stdout);
        let mut buf = String::new();
        reader.read_line(&mut buf).await.map(|_| buf)
    })
    .await
    {
        Ok(Ok(s)) if !s.trim().is_empty() => s.trim().to_string(),
        Ok(Ok(_)) => {
            let mut err_buf = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err_buf).await;
            }
            let _ = child.kill().await;
            return Err(Error::Invalid(format!(
                "ldp simulate exited before printing readiness JSON: {}",
                err_buf.trim()
            )));
        }
        Ok(Err(e)) => {
            let _ = child.kill().await;
            return Err(Error::Invalid(format!("reading ldp simulate stdout: {e}")));
        }
        Err(_) => {
            let _ = child.kill().await;
            return Err(Error::Invalid(format!(
                "ldp simulate did not become ready within {}ms",
                timeout.as_millis()
            )));
        }
    };

    let info: ReadyPayload = serde_json::from_str(&line).map_err(|e| {
        let _ = child.start_kill();
        Error::Invalid(format!("invalid readiness JSON from ldp simulate: {e}"))
    })?;
    let http_url = info.http_url.trim_end_matches('/').to_string();
    let http_host_port = parse_http_host_port(&http_url)?;
    let token = opts
        .token
        .clone()
        .or(info.token)
        .unwrap_or_else(|| DEFAULT_SIM_TOKEN.to_string());

    let mut sim = SimHarness {
        client_addr: info.client_addr,
        connection_string: info.connection_string,
        http_url: http_url.clone(),
        sim_url: format!("{http_url}/_sim"),
        http_host_port,
        token,
        default_namespace: opts.namespace.clone(),
        default_database: opts.database.clone(),
        bootstrap_recipes: Vec::new(),
        backend: ManagedBackend::Child(child),
    };

    if opts.provision.is_some() || opts.setup.is_some() {
        sim.bootstrap(opts.provision.clone(), opts.setup.clone()).await?;
    }
    Ok(sim)
}

async fn run_cmd_capture(program: &str, args: &[String], label: &str) -> Result<String, Error> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .map_err(|e| Error::Invalid(format!("{label}: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        let detail = if !stderr.trim().is_empty() { stderr.trim() } else { stdout.trim() };
        return Err(Error::Invalid(format!(
            "{label} failed (exit {:?}): {detail}",
            out.status.code()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn start_sim_docker(
    docker_bin: &str,
    opts: &SimOptions,
    namespaces: &BTreeSet<String>,
) -> Result<SimHarness, Error> {
    let image = opts
        .image
        .clone()
        .or_else(|| env_opt("LDP_SIM_IMAGE"))
        .unwrap_or_else(|| DEFAULT_SIM_IMAGE.to_string());

    let mut run_args = vec![
        "run".into(),
        "--rm".into(),
        "-d".into(),
        "-p".into(),
        "127.0.0.1:0:7422".into(),
        "-p".into(),
        "127.0.0.1:0:7423".into(),
        image,
    ];
    run_args.extend(build_sim_cli_args(opts, namespaces, true));

    let stdout = run_cmd_capture(docker_bin, &run_args, "docker run ldp simulate").await?;
    let container_id = stdout
        .lines()
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Invalid("docker run did not return a container ID".into()))?
        .to_string();

    let cleanup = |docker_bin: &str, id: &str| {
        let _ = std::process::Command::new(docker_bin)
            .args(["rm", "-f", id])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };

    let http_port_out = match run_cmd_capture(
        docker_bin,
        &["port".into(), container_id.clone(), "7422/tcp".into()],
        "docker port 7422/tcp",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            cleanup(docker_bin, &container_id);
            return Err(e);
        }
    };
    let client_port_out = match run_cmd_capture(
        docker_bin,
        &["port".into(), container_id.clone(), "7423/tcp".into()],
        "docker port 7423/tcp",
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            cleanup(docker_bin, &container_id);
            return Err(e);
        }
    };

    let http_addr = match parse_docker_port_output(&http_port_out) {
        Ok(a) => a,
        Err(e) => {
            cleanup(docker_bin, &container_id);
            return Err(e);
        }
    };
    let client_addr = match parse_docker_port_output(&client_port_out) {
        Ok(a) => a,
        Err(e) => {
            cleanup(docker_bin, &container_id);
            return Err(e);
        }
    };

    let timeout = opts.startup_timeout.unwrap_or(Duration::from_secs(30));
    let status = match wait_for_sim_status(&http_addr, timeout).await {
        Ok(s) => s,
        Err(e) => {
            cleanup(docker_bin, &container_id);
            return Err(e);
        }
    };

    let connection_string =
        rewrite_connection_string(&status.connection_string, &client_addr, status.pin.as_deref());
    let http_url = format!("http://{http_addr}");
    let token = opts
        .token
        .clone()
        .or(status.token)
        .unwrap_or_else(|| DEFAULT_SIM_TOKEN.to_string());

    let mut sim = SimHarness {
        client_addr,
        connection_string,
        http_url: http_url.clone(),
        sim_url: format!("{http_url}/_sim"),
        http_host_port: http_addr,
        token,
        default_namespace: opts.namespace.clone(),
        default_database: opts.database.clone(),
        bootstrap_recipes: Vec::new(),
        backend: ManagedBackend::Docker {
            container_id,
            docker_bin: docker_bin.to_string(),
        },
    };

    if opts.provision.is_some() || opts.setup.is_some() {
        sim.bootstrap(opts.provision.clone(), opts.setup.clone()).await?;
    }
    Ok(sim)
}

async fn wait_for_sim_status(http_host_port: &str, timeout: Duration) -> Result<ReadyPayload, Error> {
    let deadline = Instant::now() + timeout;
    let mut delay = Duration::from_millis(25);
    loop {
        let last_err = match http_json::<ReadyPayload>(http_host_port, "GET", "/_sim/status", None).await {
            Ok(info) => return Ok(info),
            Err(e) => e.to_string(),
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::Invalid(format!(
                "ldp simulate at http://{http_host_port} did not become ready within {}ms ({last_err})",
                timeout.as_millis()
            )));
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = (delay * 2).min(Duration::from_millis(150));
    }
}

/// Rewrite the `host:port` portion of a simulator connection string while preserving `?pin=…`.
pub fn rewrite_connection_string(
    connection_string: &str,
    client_addr: &str,
    fallback_pin: Option<&str>,
) -> String {
    if let Some(q) = connection_string.find('?') {
        format!("{client_addr}{}", &connection_string[q..])
    } else if let Some(pin) = fallback_pin {
        format!("{client_addr}?pin={pin}")
    } else {
        client_addr.to_string()
    }
}

/// Parse `docker port <id> <port>/tcp` output into a dialable `host:port` address.
pub fn parse_docker_port_output(stdout: &str) -> Result<String, Error> {
    let lines: Vec<&str> = stdout.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return Err(Error::Invalid("docker port returned no mapped host port".into()));
    }
    let chosen = lines.iter().copied().find(|l| !l.starts_with('[')).unwrap_or(lines[0]);
    if let Some(port) = chosen.strip_prefix("0.0.0.0:") {
        Ok(format!("127.0.0.1:{port}"))
    } else if let Some(port) = chosen.strip_prefix("[::]:") {
        Ok(format!("127.0.0.1:{port}"))
    } else {
        Ok(chosen.to_string())
    }
}

fn normalize_sim_base_url(url: &str) -> String {
    let trimmed = url.trim().trim_end_matches('/');
    trimmed.strip_suffix("/_sim").unwrap_or(trimmed).to_string()
}

fn parse_http_host_port(url: &str) -> Result<String, Error> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| Error::Invalid(format!("simulator URL must start with http://: '{url}'")))?;
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(Error::Invalid(format!("invalid simulator URL: '{url}'")));
    }
    Ok(host_port.to_string())
}

async fn http_json<T: serde::de::DeserializeOwned>(
    host_port: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<T, Error> {
    let mut stream = TcpStream::connect(host_port)
        .await
        .map_err(|e| Error::Unreachable(format!("connecting to simulator at {host_port}: {e}")))?;

    let payload = match body {
        Some(v) => Some(serde_json::to_vec(&v).map_err(|e| Error::Invalid(e.to_string()))?),
        None => None,
    };

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    if let Some(bytes) = &payload {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            bytes.len()
        ));
    } else {
        req.push_str("\r\n");
    }

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| Error::Unreachable(format!("writing simulator HTTP request: {e}")))?;
    if let Some(bytes) = &payload {
        stream
            .write_all(bytes)
            .await
            .map_err(|e| Error::Unreachable(format!("writing simulator HTTP body: {e}")))?;
    }

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| Error::Unreachable(format!("reading simulator HTTP response: {e}")))?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::Invalid("malformed HTTP response from simulator".into()))?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut body_bytes = &raw[split + 4..];

    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Invalid(format!("malformed HTTP status line: '{status_line}'")))?;

    let is_chunked = head.lines().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let decoded_chunked;
    if is_chunked {
        decoded_chunked = decode_chunked_body(body_bytes)?;
        body_bytes = &decoded_chunked;
    }

    if !(200..300).contains(&status) {
        let text = String::from_utf8_lossy(body_bytes);
        return Err(Error::Invalid(format!(
            "ldp simulator control {method} {path} failed ({status}): {}",
            text.trim()
        )));
    }

    serde_json::from_slice(body_bytes)
        .map_err(|e| Error::Invalid(format!("decoding simulator JSON response for {method} {path}: {e}")))
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let nl = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::Invalid("truncated chunked HTTP body from simulator".into()))?;
        let size_str = std::str::from_utf8(&input[..nl])
            .map_err(|e| Error::Invalid(e.to_string()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(size_str, 16)
            .map_err(|e| Error::Invalid(format!("invalid chunk length '{size_str}': {e}")))?;
        input = &input[nl + 2..];
        if len == 0 {
            break;
        }
        if input.len() < len + 2 {
            return Err(Error::Invalid("truncated chunk payload from simulator".into()));
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_connection_string_preserves_pin() {
        assert_eq!(
            rewrite_connection_string("127.0.0.1:7423?pin=abc123", "127.0.0.1:54321", None),
            "127.0.0.1:54321?pin=abc123"
        );
        assert_eq!(
            rewrite_connection_string("127.0.0.1:7423", "127.0.0.1:54321", Some("xyz")),
            "127.0.0.1:54321?pin=xyz"
        );
    }

    #[test]
    fn parse_docker_port_prefers_ipv4_and_rewrites_wildcard() {
        assert_eq!(parse_docker_port_output("0.0.0.0:51234\n[::]:51234\n").unwrap(), "127.0.0.1:51234");
        assert_eq!(parse_docker_port_output("[::1]:51234\n127.0.0.1:51235\n").unwrap(), "127.0.0.1:51235");
        assert_eq!(parse_docker_port_output("[::]:51236\n").unwrap(), "127.0.0.1:51236");
        assert!(parse_docker_port_output("  \n ").is_err());
    }

    #[test]
    fn decode_chunked_roundtrip() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"hello world");
    }

    #[test]
    fn bin_available_checks_paths_and_commands() {
        assert!(!bin_available(Path::new("")));
        assert!(!bin_available(Path::new("/definitely/missing/ldp-binary")));
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(bin_available(&manifest));
        assert!(bin_available(Path::new("sh")));
        assert!(!bin_available(Path::new("ldp-definitely-missing-cmd-xyz")));
        assert_eq!(SimHarness::is_available(), is_sim_available());
    }
}
