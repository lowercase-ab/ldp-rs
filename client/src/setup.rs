//! Declarative `read_write` application startup helper ([`Setup`] / [`Client::setup`]).
//!
//! Designed for applications running with a namespace `read_write` API token:
//!
//! 1. **Verifies** that every required admin-provisioned container (databases,
//!    catalogs, KV stores, queues — including databases referenced by
//!    migrations and catalogs referenced by collections) already exists. Fails
//!    fast with a single actionable error listing every missing container and
//!    the `ldp admin` command to create it; never calls admin creation APIs.
//! 2. **Applies** declared SQL migrations (supporting multiple databases and
//!    multiple scopes per database).
//! 3. **Ensures** declared search collections inside their catalogs (`read_write`).
//! 4. **Ensures** declared schedules (`read_write`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use crate::migrate::{DEFAULT_SCOPE, MigrateReport, Migration, Migrator, load_sql_dir};
use crate::{
    AppliedCatalog, AppliedCollection, AppliedDatabase, AppliedKvStore, AppliedQueue, AppliedSchedule,
    CatalogSpec, Client, CollectionSpec, DatabaseSpec, Error, KvStoreSpec, QueueSpec, ScheduleSpec,
};

/// Where a [`MigrationSetup`] loads its paired `.up.sql` / `.down.sql` files from.
#[derive(Debug, Clone)]
pub enum MigrationSource {
    /// Load `.up.sql` / `.down.sql` files from a directory on disk at runtime.
    Dir(PathBuf),
    /// Use pre-loaded or compile-time embedded migrations (e.g. `ldp_client::migrations!`).
    Embedded(Vec<Migration>),
}

/// One SQL migration target (a database + optional scope + source).
#[derive(Debug, Clone)]
pub struct MigrationSetup {
    pub database: String,
    pub source: MigrationSource,
    pub scope: Option<String>,
    pub lock_wait: Option<Duration>,
    pub lock_lease: Option<Duration>,
    pub lock_owner: Option<String>,
}

impl MigrationSetup {
    /// Create a migration target loading paired SQL files from `dir` on disk.
    pub fn dir(database: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        MigrationSetup {
            database: database.into(),
            source: MigrationSource::Dir(dir.into()),
            scope: None,
            lock_wait: None,
            lock_lease: None,
            lock_owner: None,
        }
    }

    /// Create a migration target from pre-loaded or compile-time embedded migrations.
    pub fn embedded(database: impl Into<String>, migrations: impl AsRef<[Migration]>) -> Self {
        MigrationSetup {
            database: database.into(),
            source: MigrationSource::Embedded(migrations.as_ref().to_vec()),
            scope: None,
            lock_wait: None,
            lock_lease: None,
            lock_owner: None,
        }
    }

    /// Set the migration scope inside the database (default: `"default"`).
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }

    /// Override how long to wait for the distributed migration lock (default: 30 s).
    pub fn lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = Some(wait);
        self
    }

    /// Override the distributed migration lock lease duration (default: 15 s).
    pub fn lock_lease(mut self, lease: Duration) -> Self {
        self.lock_lease = Some(lease);
        self
    }

    /// Override the lock owner label shown in cluster diagnostics.
    pub fn lock_owner(mut self, owner: impl Into<String>) -> Self {
        self.lock_owner = Some(owner.into());
        self
    }
}

/// One search collection to ensure inside a catalog at startup.
#[derive(Debug, Clone)]
pub struct CollectionSetup {
    pub catalog: String,
    pub name: String,
    pub spec: CollectionSpec,
}

/// One schedule to ensure at startup.
#[derive(Debug, Clone)]
pub struct ScheduleSetup {
    pub name: String,
    pub spec: ScheduleSpec,
}

/// Declarative `read_write` startup plan passed to [`Client::setup`].
#[derive(Debug, Clone, Default)]
pub struct Setup {
    /// SQL databases that must already exist (created by an admin).
    pub databases: Vec<String>,
    /// Search catalogs that must already exist (created by an admin).
    pub catalogs: Vec<String>,
    /// Key-value stores that must already exist (created by an admin).
    #[deprecated(note = "use `kv_store()` or `kv_stores()`")]
    pub kvs: Vec<String>,
    /// Queues that must already exist (created by an admin).
    pub queues: Vec<String>,
    /// SQL migrations to apply (supports multiple databases and multiple scopes).
    pub migrations: Vec<MigrationSetup>,
    /// Search collections to ensure inside their catalogs (`read_write`).
    pub collections: Vec<CollectionSetup>,
    /// Recurring schedules to ensure (`read_write`).
    pub schedules: Vec<ScheduleSetup>,
}

#[allow(deprecated)]
impl Setup {
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a [`Setup`] pre-populated with every container declared in a shared
    /// [`Provision`] manifest (verifying they exist without calling admin APIs).
    pub fn from_provision(plan: &Provision) -> Self {
        Self::new().require_containers(plan)
    }

    /// Require that every database, catalog, KV store, and queue declared in
    /// `plan` already exists. Lets an application define its containers once in
    /// a [`Provision`] manifest and reuse it across admin bootstrap and
    /// `read_write` startup.
    pub fn require_containers(mut self, plan: &Provision) -> Self {
        self.databases.extend(plan.databases.iter().map(|(n, _)| n.clone()));
        self.catalogs.extend(plan.catalogs.iter().map(|(n, _)| n.clone()));
        self.kvs.extend(plan.kvs.iter().map(|(n, _)| n.clone()));
        self.queues.extend(plan.queues.iter().map(|(n, _)| n.clone()));
        self
    }

    /// Require that SQL database `name` already exists.
    pub fn database(mut self, name: impl Into<String>) -> Self {
        self.databases.push(name.into());
        self
    }

    /// Require that all listed SQL databases already exist.
    pub fn databases<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.databases.extend(names.into_iter().map(Into::into));
        self
    }

    /// Require that search catalog `name` already exists.
    pub fn catalog(mut self, name: impl Into<String>) -> Self {
        self.catalogs.push(name.into());
        self
    }

    /// Require that all listed search catalogs already exist.
    pub fn catalogs<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.catalogs.extend(names.into_iter().map(Into::into));
        self
    }

    /// Require that key-value store `name` already exists.
    pub fn kv_store(mut self, name: impl Into<String>) -> Self {
        self.kvs.push(name.into());
        self
    }

    /// The older name of [`Setup::kv_store`].
    #[deprecated(note = "use `kv_store`")]
    pub fn kv(self, name: impl Into<String>) -> Self {
        self.kv_store(name)
    }

    /// Require that all listed key-value stores already exist.
    pub fn kv_stores<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.kvs.extend(names.into_iter().map(Into::into));
        self
    }

    /// The older name of [`Setup::kv_stores`].
    #[deprecated(note = "use `kv_stores`")]
    pub fn kvs<S: Into<String>>(self, names: impl IntoIterator<Item = S>) -> Self {
        self.kv_stores(names)
    }

    /// Require that queue `name` already exists.
    pub fn queue(mut self, name: impl Into<String>) -> Self {
        self.queues.push(name.into());
        self
    }

    /// Require that all listed queues already exist.
    pub fn queues<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.queues.extend(names.into_iter().map(Into::into));
        self
    }

    /// Apply SQL migrations from a filesystem directory on `database` (default scope).
    pub fn migrations_dir(mut self, database: impl Into<String>, dir: impl Into<PathBuf>) -> Self {
        self.migrations.push(MigrationSetup::dir(database, dir));
        self
    }

    /// Apply SQL migrations from a filesystem directory on `database` under `scope`.
    pub fn migrations_dir_in_scope(
        mut self,
        database: impl Into<String>,
        scope: impl Into<String>,
        dir: impl Into<PathBuf>,
    ) -> Self {
        self.migrations.push(MigrationSetup::dir(database, dir).scope(scope));
        self
    }

    /// Apply compile-time or pre-loaded SQL migrations on `database` (default scope).
    pub fn migrations(mut self, database: impl Into<String>, migrations: impl AsRef<[Migration]>) -> Self {
        self.migrations.push(MigrationSetup::embedded(database, migrations));
        self
    }

    /// Apply compile-time or pre-loaded SQL migrations on `database` under `scope`.
    pub fn migrations_in_scope(
        mut self,
        database: impl Into<String>,
        scope: impl Into<String>,
        migrations: impl AsRef<[Migration]>,
    ) -> Self {
        self.migrations.push(MigrationSetup::embedded(database, migrations).scope(scope));
        self
    }

    /// Add a fully configured [`MigrationSetup`].
    pub fn migration(mut self, entry: MigrationSetup) -> Self {
        self.migrations.push(entry);
        self
    }

    /// Declaratively ensure search collection `name` inside `catalog` (`read_write`).
    pub fn collection(
        mut self,
        catalog: impl Into<String>,
        name: impl Into<String>,
        spec: CollectionSpec,
    ) -> Self {
        self.collections.push(CollectionSetup { catalog: catalog.into(), name: name.into(), spec });
        self
    }

    /// Declaratively ensure recurring schedule `name` (`read_write`).
    pub fn schedule(mut self, name: impl Into<String>, spec: ScheduleSpec) -> Self {
        self.schedules.push(ScheduleSetup { name: name.into(), spec });
        self
    }
}

/// Outcome of one migration target run by [`Client::setup`].
#[derive(Debug, Clone)]
pub struct AppliedMigrationTarget {
    pub database: String,
    pub scope: String,
    pub report: MigrateReport,
}

/// Outcome of one collection ensured by [`Client::setup`].
#[derive(Debug, Clone)]
pub struct AppliedCollectionTarget {
    pub catalog: String,
    pub name: String,
    pub applied: AppliedCollection,
}

/// Outcome of one schedule ensured by [`Client::setup`].
#[derive(Debug, Clone)]
pub struct AppliedScheduleTarget {
    pub name: String,
    pub applied: AppliedSchedule,
}

/// Summary returned by [`Client::setup`].
#[derive(Debug, Clone, Default)]
pub struct SetupReport {
    pub migrations: Vec<AppliedMigrationTarget>,
    pub collections: Vec<AppliedCollectionTarget>,
    pub schedules: Vec<AppliedScheduleTarget>,
}

#[allow(deprecated)]
pub(crate) async fn run_setup(client: &Client, setup: Setup) -> Result<SetupReport, Error> {
    let ns = client.namespace();

    // 1. Collect all required admin-provisioned containers (explicit + implied).
    let mut need_dbs: BTreeSet<String> = setup.databases.into_iter().collect();
    for m in &setup.migrations {
        need_dbs.insert(m.database.clone());
    }
    let mut need_catalogs: BTreeSet<String> = setup.catalogs.into_iter().collect();
    for c in &setup.collections {
        need_catalogs.insert(c.catalog.clone());
    }
    let need_kvs: BTreeSet<String> = setup.kvs.into_iter().collect();
    let need_queues: BTreeSet<String> = setup.queues.into_iter().collect();

    // 2. Verify all required containers exist (read_only+ list calls) and fail fast
    //    with one actionable error listing every missing container.
    let mut missing: Vec<String> = Vec::new();

    if !need_dbs.is_empty() {
        let existing: BTreeSet<String> = client.list_databases().await?.into_iter().map(|d| d.name).collect();
        for name in &need_dbs {
            if !existing.contains(name) {
                missing.push(format!("database '{name}' (`ldp admin db create {name} -n {ns}`)"));
            }
        }
    }
    if !need_catalogs.is_empty() {
        let existing: BTreeSet<String> = client.list_catalogs().await?.into_iter().map(|c| c.name).collect();
        for name in &need_catalogs {
            if !existing.contains(name) {
                missing.push(format!("catalog '{name}' (`ldp admin catalog create {name} -n {ns}`)"));
            }
        }
    }
    if !need_kvs.is_empty() {
        let existing: BTreeSet<String> = client.list_kv_stores().await?.into_iter().map(|k| k.name).collect();
        for name in &need_kvs {
            if !existing.contains(name) {
                missing.push(format!("KV store '{name}' (`ldp admin kv-store create {name} -n {ns}`)"));
            }
        }
    }
    if !need_queues.is_empty() {
        let existing: BTreeSet<String> = client.list_queues().await?.into_iter().map(|q| q.name).collect();
        for name in &need_queues {
            if !existing.contains(name) {
                missing.push(format!("queue '{name}' (`ldp admin queue create {name} -n {ns}`)"));
            }
        }
    }

    if !missing.is_empty() {
        let list = missing.into_iter().map(|m| format!("  - {m}")).collect::<Vec<_>>().join("\n");
        return Err(Error::NotFound(format!(
            "missing namespace resources in '{ns}' (ask a namespace admin to create them in the web UI or via `ldp admin`):\n{list}"
        )));
    }

    let mut report = SetupReport::default();

    // 3. Apply SQL migrations (multi-database & multi-scope).
    for entry in setup.migrations {
        let migrations = match entry.source {
            MigrationSource::Dir(dir) => load_sql_dir(&dir)
                .map_err(|e| Error::Invalid(format!("failed to load migrations from '{}': {e}", dir.display())))?,
            MigrationSource::Embedded(list) => list,
        };
        let scope = entry.scope.clone().unwrap_or_else(|| DEFAULT_SCOPE.to_string());
        let mut migrator = Migrator::new(client, &entry.database, migrations).scope(&scope);
        if let Some(wait) = entry.lock_wait {
            migrator = migrator.lock_wait(wait);
        }
        if let Some(lease) = entry.lock_lease {
            migrator = migrator.lock_lease(lease);
        }
        if let Some(owner) = entry.lock_owner {
            migrator = migrator.lock_owner(owner);
        }
        let mig_report = migrator
            .up()
            .await
            .map_err(|e| Error::Invalid(format!("migration failed for '{}' (scope '{scope}'): {e}", entry.database)))?;
        report.migrations.push(AppliedMigrationTarget {
            database: entry.database,
            scope,
            report: mig_report,
        });
    }

    // 4. Ensure search collections inside their catalogs (read_write).
    for col in setup.collections {
        let applied = client.catalog(&col.catalog).ensure_collection(&col.name, col.spec).await?;
        report.collections.push(AppliedCollectionTarget {
            catalog: col.catalog,
            name: col.name,
            applied,
        });
    }

    // 5. Ensure recurring schedules (read_write).
    for sched in setup.schedules {
        let applied = client.schedule(&sched.name).ensure(sched.spec).await?;
        report.schedules.push(AppliedScheduleTarget { name: sched.name, applied });
    }

    Ok(report)
}

// --- Explicit admin container provisioning -----------------------------------

/// Declarative namespace infrastructure manifest passed to
/// [`NamespaceAdmin::provision`] (requires a namespace `admin` token).
///
/// Define this once in your application so your explicit bootstrap step
/// (`admin.admin().provision(containers())`) and your `read_write` runtime
/// startup (`client.setup(Setup::from_provision(&containers())...)`) stay in
/// sync with zero duplication.
#[derive(Debug, Clone, Default)]
pub struct Provision {
    pub databases: Vec<(String, DatabaseSpec)>,
    pub catalogs: Vec<(String, CatalogSpec)>,
    #[deprecated(note = "use `kv_store()` or `kv_stores()`")]
    pub kvs: Vec<(String, KvStoreSpec)>,
    pub queues: Vec<(String, QueueSpec)>,
}

#[allow(deprecated)]
impl Provision {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare a SQL database with explicit settings.
    pub fn database(mut self, name: impl Into<String>, spec: DatabaseSpec) -> Self {
        self.databases.push((name.into(), spec));
        self
    }

    /// Declare one or more SQL databases with default settings.
    pub fn databases<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.databases.extend(names.into_iter().map(|n| (n.into(), DatabaseSpec::new())));
        self
    }

    /// Declare a search catalog with explicit settings.
    pub fn catalog(mut self, name: impl Into<String>, spec: CatalogSpec) -> Self {
        self.catalogs.push((name.into(), spec));
        self
    }

    /// Declare one or more search catalogs with default settings.
    pub fn catalogs<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.catalogs.extend(names.into_iter().map(|n| (n.into(), CatalogSpec::new())));
        self
    }

    /// Declare a key-value store with explicit settings.
    pub fn kv_store(mut self, name: impl Into<String>, spec: KvStoreSpec) -> Self {
        self.kvs.push((name.into(), spec));
        self
    }

    /// The older name of [`Provision::kv_store`].
    #[deprecated(note = "use `kv_store`")]
    pub fn kv(self, name: impl Into<String>, spec: KvStoreSpec) -> Self {
        self.kv_store(name, spec)
    }

    /// Declare one or more key-value stores with default durable settings.
    pub fn kv_stores<S: Into<String>>(mut self, names: impl IntoIterator<Item = S>) -> Self {
        self.kvs.extend(names.into_iter().map(|n| (n.into(), KvStoreSpec::new())));
        self
    }

    /// The older name of [`Provision::kv_stores`].
    #[deprecated(note = "use `kv_stores`")]
    pub fn kvs<S: Into<String>>(self, names: impl IntoIterator<Item = S>) -> Self {
        self.kv_stores(names)
    }

    /// Declare a queue with explicit settings (`QueueSpec::new(subjects)`).
    pub fn queue(mut self, name: impl Into<String>, spec: QueueSpec) -> Self {
        self.queues.push((name.into(), spec));
        self
    }
}

/// Summary returned by [`NamespaceAdmin::provision`].
#[derive(Debug, Clone, Default)]
pub struct ProvisionReport {
    pub databases: Vec<AppliedDatabase>,
    pub catalogs: Vec<AppliedCatalog>,
    #[deprecated(note = "use `kv_stores()`")]
    pub kvs: Vec<AppliedKvStore>,
    pub queues: Vec<AppliedQueue>,
}

#[allow(deprecated)]
impl ProvisionReport {
    /// The KV stores the plan declares.
    pub fn kv_stores(&self) -> &[AppliedKvStore] {
        &self.kvs
    }
}

/// Explicit namespace-admin handle obtained via [`Client::admin`].
///
/// Groups infrastructure container mutations (databases, catalogs, KV stores,
/// queues) separately from everyday `read_write` application operations so
/// bootstrap/provisioning code is visually and structurally distinct.
#[derive(Clone, Copy)]
pub struct NamespaceAdmin<'a> {
    client: &'a Client,
}

impl<'a> NamespaceAdmin<'a> {
    pub(crate) fn new(client: &'a Client) -> Self {
        NamespaceAdmin { client }
    }

    /// Namespace this admin handle targets.
    pub fn namespace(&self) -> &'a str {
        self.client.namespace()
    }

    /// Idempotently create or update every container in `plan` (requires a
    /// namespace `admin` token; fails fast with `Error::Refused` otherwise).
    #[allow(deprecated)]
    pub async fn provision(&self, plan: Provision) -> Result<ProvisionReport, Error> {
        let mut report = ProvisionReport::default();
        for (name, spec) in plan.databases {
            report.databases.push(self.client.ensure_database(&name, spec).await?);
        }
        for (name, spec) in plan.catalogs {
            report.catalogs.push(self.client.ensure_catalog(&name, spec).await?);
        }
        for (name, spec) in plan.kvs {
            report.kvs.push(self.client.ensure_kv_store(&name, spec).await?);
        }
        for (name, spec) in plan.queues {
            report.queues.push(self.client.ensure_queue(&name, spec).await?);
        }
        Ok(report)
    }


    /// Delete a SQL database (`false` if already absent; namespace `admin`).
    pub async fn delete_database(&self, name: &str) -> Result<bool, Error> {
        self.client.delete_database(name).await
    }


    /// Delete a search catalog and all its collections (`false` if absent; namespace `admin`).
    pub async fn delete_catalog(&self, name: &str) -> Result<bool, Error> {
        self.client.delete_catalog(name).await
    }


    /// Delete a key-value store (`false` if already absent; namespace `admin`).
    pub async fn delete_kv_store(&self, name: &str) -> Result<bool, Error> {
        self.client.delete_kv_store(name).await
    }

    /// The older name of [`NamespaceAdmin::delete_kv_store`].
    #[deprecated(note = "use `delete_kv_store`")]
    pub async fn delete_kv(&self, name: &str) -> Result<bool, Error> {
        self.delete_kv_store(name).await
    }


    /// Delete a queue (`false` if already absent; namespace `admin`).
    pub async fn delete_queue(&self, name: &str) -> Result<bool, Error> {
        self.client.delete_queue(name).await
    }
}
