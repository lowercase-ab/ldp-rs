//! Database migration framework for ldp.
//!
//! Opt-in SQL migrations backed by ldp's built-in distributed locks
//! (`migrations/<database>`) and a `_migrations` table inside the target
//! database, partitioned by `scope` (`primary key (scope, id)`).
//!
//! Supports paired `.up.sql` / `.down.sql` files loaded either at compile time
//! via [`migrations!`] or from disk via [`load_sql_dir`].
//!
//! - **Scopes:** independent migration streams sharing one database (for
//!   example `"service"` and `"management"`) each pass `.scope("<name>")` and
//!   maintain isolated histories while sharing the database-level DDL lock
//!   (`migrations/<database>`). Omitting `.scope(...)` uses [`DEFAULT_SCOPE`]
//!   (`"default"`).
//! - **Ordering:** leading ASCII digits are compared as arbitrary-size
//!   integers (forbidding duplicate integers such as `0001_a` and `1_b`),
//!   followed by non-numeric IDs in alphanumeric order.
//! - **Write-only history:** strict raw-file SHA-256 checksums (identical in
//!   Rust and Bun, including `ldp-bun migrate`) are verified on every run.
//! - **Destructive rollbacks:** every migration must declare both `.up.sql` and
//!   `.down.sql`; rollbacks marked `-- @destructive` are refused by default
//!   (`allow_destructive_down(false)`) and warn when explicitly enabled.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

pub use ldp_client_macros::migrations;

use crate::sqlwire::{SqlAnswer, SqlValue};
use crate::{Client, LockOptions};

/// Default migration scope when none is specified.
pub const DEFAULT_SCOPE: &str = "default";

const CREATE_TABLE_SQL: &str = "\
create table if not exists _migrations (\
  scope text not null default 'default', \
  id text not null, \
  name text not null, \
  checksum text not null, \
  applied_at timestamptz not null default now(), \
  duration_ms int not null, \
  primary key (scope, id)\
)";

/// Error returned by the migration runner.
#[derive(Debug, thiserror::Error)]
pub enum MigrateError {
    #[error("invalid migration: {0}")]
    Invalid(String),

    #[error("duplicate migration number {number}: '{first}' and '{second}' share the same leading integer")]
    DuplicateNumber { number: String, first: String, second: String },

    #[error("duplicate migration id '{0}'")]
    DuplicateId(String),

    #[error("applied migration '{id}' is missing from the local migrations list")]
    MissingApplied { id: String },

    #[error("migration '{id}' was modified after being applied (stored checksum {expected}, current {actual})")]
    ChecksumMismatch { id: String, expected: String, actual: String },

    #[error("migration '{id}' sorts before already-applied migration '{applied_after}'")]
    OutOfOrder { id: String, applied_after: String },

    #[error("refusing destructive down migration '{id}'{}: pass allow_destructive_down(true) to override", reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default())]
    DestructiveDown { id: String, reason: Option<String> },

    #[error("could not acquire migration lock '{lock}' within {waited:?}")]
    LockBusy { lock: String, waited: Duration },

    #[error("migration lock '{lock}' was lost before running '{before}'")]
    LockLost { lock: String, before: String },

    #[error("SQL error{} ({code}, HTTP {status}): {message}", migration.as_deref().map(|m| format!(" in migration '{m}'")).unwrap_or_default())]
    Sql { migration: Option<String>, code: String, message: String, status: u16 },

    #[error(transparent)]
    Client(#[from] crate::Error),
}

pub type Result<T> = std::result::Result<T, MigrateError>;

/// A single paired (`.up.sql` + `.down.sql`) SQL migration with its strict
/// raw-file SHA-256 checksum.
#[derive(Clone)]
pub struct Migration {
    id: Cow<'static, str>,
    checksum: Cow<'static, str>,
    up: Cow<'static, str>,
    up_transactional: bool,
    down: Cow<'static, str>,
    down_transactional: bool,
    down_destructive: bool,
    down_destructive_reason: Option<Cow<'static, str>>,
}

impl Migration {
    /// Construct a compile-time SQL pair migration (used by [`migrations!`]).
    #[allow(clippy::too_many_arguments)]
    pub const fn from_sql(
        id: &'static str,
        checksum: &'static str,
        up_sql: &'static str,
        up_transactional: bool,
        down_sql: &'static str,
        down_transactional: bool,
        down_destructive: bool,
        down_destructive_reason: Option<&'static str>,
    ) -> Self {
        Migration {
            id: Cow::Borrowed(id),
            checksum: Cow::Borrowed(checksum),
            up: Cow::Borrowed(up_sql),
            up_transactional,
            down: Cow::Borrowed(down_sql),
            down_transactional,
            down_destructive,
            down_destructive_reason: match down_destructive_reason {
                Some(r) => Some(Cow::Borrowed(r)),
                None => None,
            },
        }
    }

    /// Construct an owned SQL pair migration at runtime, computing its canonical
    /// raw-byte SHA-256 checksum and parsing leading `@transactional` / `@destructive`
    /// directives.
    pub fn from_sql_owned(id: impl Into<String>, up_sql: impl Into<String>, down_sql: impl Into<String>) -> Result<Self> {
        let id = id.into();
        if id.is_empty() {
            return Err(MigrateError::Invalid("migration id cannot be empty".into()));
        }
        let up_sql = up_sql.into();
        let down_sql = down_sql.into();
        let up_dir = parse_sql_directives(&up_sql, false)?;
        let down_dir = parse_sql_directives(&down_sql, true)?;
        let checksum = hash_sql_pair(up_sql.as_bytes(), down_sql.as_bytes());
        Ok(Migration {
            id: Cow::Owned(id),
            checksum: Cow::Owned(checksum),
            up: Cow::Owned(up_sql),
            up_transactional: up_dir.transactional,
            down: Cow::Owned(down_sql),
            down_transactional: down_dir.transactional,
            down_destructive: down_dir.destructive,
            down_destructive_reason: down_dir.destructive_reason.map(Cow::Owned),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn checksum(&self) -> &str {
        &self.checksum
    }

    pub fn up_sql(&self) -> &str {
        &self.up
    }

    pub fn down_sql(&self) -> &str {
        &self.down
    }

    pub fn up_transactional(&self) -> bool {
        self.up_transactional
    }

    pub fn down_transactional(&self) -> bool {
        self.down_transactional
    }

    pub fn is_down_destructive(&self) -> bool {
        self.down_destructive
    }

    pub fn down_destructive_reason(&self) -> Option<&str> {
        self.down_destructive_reason.as_deref()
    }
}

impl std::fmt::Debug for Migration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Migration")
            .field("id", &self.id)
            .field("checksum", &self.checksum)
            .field("down_destructive", &self.down_destructive)
            .finish()
    }
}

// --- Pure sorting, hashing, directive parsing, and SQL dir loading -----------

/// Leading SQL comment directives (`-- @transactional: false`, `-- @destructive: reason`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqlDirectives {
    pub transactional: bool,
    pub destructive: bool,
    pub destructive_reason: Option<String>,
}

/// Parse leading `-- @...` directives at the top of a `.up.sql` or `.down.sql` file.
pub fn parse_sql_directives(sql: &str, is_down: bool) -> Result<SqlDirectives> {
    let mut transactional = true;
    let mut destructive = false;
    let mut destructive_reason = None;

    for (line_idx, raw_line) in sql.lines().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(comment) = trimmed.strip_prefix("--") else {
            break;
        };
        let body = comment.trim();
        let Some(directive) = body.strip_prefix('@') else {
            continue;
        };
        let line_no = line_idx + 1;
        let (name, value) = match directive.split_once(':') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
            None => match directive.split_once(char::is_whitespace) {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim())),
                None => (directive.trim().to_ascii_lowercase(), None),
            },
        };
        match name.as_str() {
            "transactional" => match value.map(|v| v.to_ascii_lowercase()).as_deref() {
                Some("true") => transactional = true,
                Some("false") => transactional = false,
                _ => {
                    return Err(MigrateError::Invalid(format!(
                        "line {line_no}: expected `-- @transactional: true` or `-- @transactional: false`"
                    )));
                }
            },
            "destructive" => {
                if !is_down {
                    return Err(MigrateError::Invalid(format!(
                        "line {line_no}: `-- @destructive` is only valid in `.down.sql` files"
                    )));
                }
                destructive = true;
                if let Some(v) = value
                    && !v.is_empty()
                {
                    destructive_reason = Some(v.to_string());
                }
            }
            other => {
                return Err(MigrateError::Invalid(format!(
                    "line {line_no}: unknown migration directive `@{other}` (supported: `@transactional`, `@destructive`)"
                )));
            }
        }
    }

    Ok(SqlDirectives { transactional, destructive, destructive_reason })
}

/// Extract the canonical arbitrary-precision non-negative leading integer from a
/// migration ID (leading zeros stripped, keeping `"0"` for all-zero prefixes),
/// or `None` if the ID does not start with an ASCII digit.
pub fn numeric_prefix(id: &str) -> Option<&str> {
    let n = id.bytes().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let digits = &id[..n];
    let trimmed = digits.trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed })
}

/// Canonical primary key stored in `_migrations.id`: the unpadded leading
/// integer when present (`"01_init"` and `"001_init"` both yield `"1"`), or
/// the full ID for non-numeric migrations. Allows re-padding or renaming
/// migration files without breaking history as long as file bytes stay identical.
pub fn canonical_migration_key(id: &str) -> &str {
    numeric_prefix(id).unwrap_or(id)
}

/// Compare two migration IDs using arbitrary-size integer prefix ordering
/// followed by alphanumeric ordering.
pub fn compare_migration_ids(a: &str, b: &str) -> std::cmp::Ordering {
    match (numeric_prefix(a), numeric_prefix(b)) {
        (Some(na), Some(nb)) => na.len().cmp(&nb.len()).then_with(|| na.cmp(nb)).then_with(|| a.cmp(b)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
}

/// Validate uniqueness (forbidding duplicate IDs and duplicate leading integers)
/// and sort migrations in canonical execution order.
pub fn validate_and_sort(migrations: &mut [Migration]) -> Result<()> {
    let mut seen_ids: HashMap<String, ()> = HashMap::with_capacity(migrations.len());
    let mut seen_nums: HashMap<String, String> = HashMap::with_capacity(migrations.len());

    for m in migrations.iter() {
        let id = m.id();
        if id.is_empty() {
            return Err(MigrateError::Invalid("migration id cannot be empty".into()));
        }
        if seen_ids.insert(id.to_string(), ()).is_some() {
            return Err(MigrateError::DuplicateId(id.to_string()));
        }
        if let Some(num) = numeric_prefix(id)
            && let Some(prev) = seen_nums.insert(num.to_string(), id.to_string())
        {
            return Err(MigrateError::DuplicateNumber {
                number: num.to_string(),
                first: prev,
                second: id.to_string(),
            });
        }
    }

    migrations.sort_by(|a, b| compare_migration_ids(a.id(), b.id()));
    Ok(())
}

fn validate_scope(scope: &str) -> Result<()> {
    if scope.trim().is_empty() {
        return Err(MigrateError::Invalid("migration scope cannot be empty".into()));
    }
    if scope.trim() != scope {
        return Err(MigrateError::Invalid(format!(
            "migration scope '{scope}' must not have leading or trailing whitespace"
        )));
    }
    Ok(())
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict raw-byte SHA-256 checksum for a paired `.up.sql` / `.down.sql` migration.
/// Matches `hashSqlPair` in `clients/bun` bit-for-bit.
pub fn hash_sql_pair(up: &[u8], down: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"ldp-migration-sql-v1\0");
    h.update((up.len() as u64).to_be_bytes());
    h.update(up);
    h.update((down.len() as u64).to_be_bytes());
    h.update(down);
    hex_lower(&h.finalize())
}

/// Load a folder of paired `.up.sql` / `.down.sql` migrations at runtime.
///
/// Subfolders are walked recursively, so migrations can be grouped however
/// suits the project (`2025/`, `old/`, `billing/`, ...). Only the file name
/// matters: the ID is the name without `.up.sql` / `.down.sql` and the
/// checksum covers the file bytes, so moving a file between folders keeps its
/// history. Each pair must sit in one folder, an ID may appear only once in
/// the whole tree, and names starting with `.` (files or folders) are skipped.
pub fn load_sql_dir(dir: impl AsRef<Path>) -> Result<Vec<Migration>> {
    let dir = dir.as_ref();
    let mut ups: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut downs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut visited = Vec::new();
    collect_sql_files(dir, dir, &mut ups, &mut downs, &mut visited)?;

    for (id, up) in &ups {
        if let Some(down) = downs.get(id)
            && up.parent() != down.parent()
        {
            return Err(MigrateError::Invalid(format!(
                "SQL migration '{id}' must keep '{}' and '{}' in the same folder",
                rel_display(dir, up),
                rel_display(dir, down)
            )));
        }
    }

    for id in ups.keys() {
        if !downs.contains_key(id) {
            return Err(MigrateError::Invalid(format!(
                "SQL migration '{id}.up.sql' is missing its paired '{id}.down.sql'"
            )));
        }
    }
    for id in downs.keys() {
        if !ups.contains_key(id) {
            return Err(MigrateError::Invalid(format!(
                "SQL migration '{id}.down.sql' is missing its paired '{id}.up.sql'"
            )));
        }
    }

    let mut out = Vec::with_capacity(ups.len());
    for (id, up_path) in ups {
        let down_path = downs.remove(&id).unwrap();
        let up_sql = fs::read_to_string(&up_path)
            .map_err(|e| MigrateError::Invalid(format!("cannot read '{}': {e}", up_path.display())))?;
        let down_sql = fs::read_to_string(&down_path)
            .map_err(|e| MigrateError::Invalid(format!("cannot read '{}': {e}", down_path.display())))?;
        out.push(Migration::from_sql_owned(id, up_sql, down_sql)?);
    }

    validate_and_sort(&mut out)?;
    Ok(out)
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).display().to_string()
}

/// Recursively collect `<id>.up.sql` / `<id>.down.sql` files under `dir`,
/// skipping dot-names and symlinked folders already walked (loop guard).
fn collect_sql_files(
    root: &Path,
    dir: &Path,
    ups: &mut BTreeMap<String, PathBuf>,
    downs: &mut BTreeMap<String, PathBuf>,
    visited: &mut Vec<PathBuf>,
) -> Result<()> {
    let canon = fs::canonicalize(dir)
        .map_err(|e| MigrateError::Invalid(format!("cannot read migrations directory '{}': {e}", dir.display())))?;
    if visited.contains(&canon) {
        return Ok(());
    }
    visited.push(canon);
    let entries = fs::read_dir(dir)
        .map_err(|e| MigrateError::Invalid(format!("cannot read migrations directory '{}': {e}", dir.display())))?;
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| MigrateError::Invalid(format!("reading '{}': {e}", dir.display())))?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if path.is_dir() {
            collect_sql_files(root, &path, ups, downs, visited)?;
            continue;
        }
        let (id, map) = if let Some(id) = name.strip_suffix(".up.sql") {
            (id, &mut *ups)
        } else if let Some(id) = name.strip_suffix(".down.sql") {
            (id, &mut *downs)
        } else if name.ends_with(".sql") {
            return Err(MigrateError::Invalid(format!(
                "SQL migration '{}' must come in paired '<id>.up.sql' and '<id>.down.sql' files",
                rel_display(root, &path)
            )));
        } else {
            continue;
        };
        if id.is_empty() {
            return Err(MigrateError::Invalid(format!("empty migration id for '{}'", rel_display(root, &path))));
        }
        if let Some(prev) = map.get(id) {
            return Err(MigrateError::Invalid(format!(
                "duplicate migration file '{name}': '{}' and '{}'",
                rel_display(root, prev),
                rel_display(root, &path)
            )));
        }
        map.insert(id.to_string(), path);
    }
    Ok(())
}
/// Returns `true` if `sql` contains at least one non-whitespace token outside `--`
/// and nested `/* ... */` comments (so comment-only no-op `.down.sql` files don't send empty SQL).
fn has_sql_statements(sql: &str) -> bool {
    let b = sql.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 < b.len() && b[i] == b'-' && b[i + 1] == b'-' {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i + 1 < b.len() && depth > 0 {
                if b[i] == b'/' && b[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if b[i] == b'*' && b[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            if depth > 0 {
                i = b.len();
            }
            continue;
        }
        return true;
    }
    false
}

/// Split a SQL script on top-level `;` boundaries (respecting `'...'`, `E'...'`,
/// `"..."`, `$tag$...$tag$`, `--` comments, and nested `/* ... */` comments) so
/// `-- @transactional: false` migrations execute each statement outside an
/// implicit multi-statement transaction (required for `create index concurrently`).
fn split_sql_statements(sql: &str) -> Vec<&str> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'-' if i + 1 < b.len() && b[i + 1] == b'-' => {
                i += 2;
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => {
                let mut depth = 1usize;
                i += 2;
                while i + 1 < b.len() && depth > 0 {
                    if b[i] == b'/' && b[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                if depth > 0 {
                    i = b.len();
                }
            }
            b'\'' => {
                let is_escape = i > 0
                    && matches!(b[i - 1], b'e' | b'E')
                    && (i < 2 || !(b[i - 2].is_ascii_alphanumeric() || b[i - 2] == b'_'));
                i += 1;
                while i < b.len() {
                    if is_escape && b[i] == b'\\' && i + 1 < b.len() {
                        i += 2;
                    } else if b[i] == b'\'' {
                        if i + 1 < b.len() && b[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < b.len() {
                    if b[i] == b'"' {
                        if i + 1 < b.len() && b[i + 1] == b'"' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'$' => {
                // Dollar-quoted string `$tag$...$tag$` (tag is empty or ident).
                let mut j = i + 1;
                if j < b.len() && (b[j].is_ascii_alphabetic() || b[j] == b'_') {
                    j += 1;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                }
                if j < b.len() && b[j] == b'$' {
                    let tag = &b[i..=j];
                    i = j + 1;
                    let mut closed = false;
                    while i + tag.len() <= b.len() {
                        if &b[i..i + tag.len()] == tag {
                            i += tag.len();
                            closed = true;
                            break;
                        }
                        i += 1;
                    }
                    if !closed {
                        i = b.len();
                    }
                } else {
                    i += 1;
                }
            }
            b';' => {
                let part = &sql[start..i];
                if has_sql_statements(part) {
                    out.push(part.trim());
                }
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if start < sql.len() {
        let tail = &sql[start..];
        if has_sql_statements(tail) {
            out.push(tail.trim());
        }
    }
    out
}

// --- Reports & status types --------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedMigration {
    pub id: String,
    pub checksum: String,
    pub duration_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateReport {
    pub applied: Vec<AppliedMigration>,
    pub already_applied: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertedMigration {
    pub id: String,
    pub destructive: bool,
    pub duration_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrateDownReport {
    pub reverted: Vec<RevertedMigration>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MigrationState {
    Applied,
    Pending,
    Modified,
    Missing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationStatus {
    pub id: String,
    pub checksum: String,
    pub state: MigrationState,
    pub destructive_down: bool,
    pub applied_at: Option<String>,
    pub duration_ms: Option<i64>,
}

#[derive(Clone, Debug)]
struct AppliedRow {
    id: String,
    name: String,
    checksum: String,
    applied_at: String,
    duration_ms: i64,
}

// --- Migrator ----------------------------------------------------------------

/// Opt-in SQL database migration runner using ldp's distributed locks and
/// `_migrations` table (partitioned by `scope`).
pub struct Migrator {
    client: Client,
    database: String,
    scope: String,
    migrations: Vec<Migration>,
    lock_wait: Duration,
    lock_lease: Duration,
    lock_owner: String,
    allow_destructive_down: bool,
}

impl Migrator {
    /// Create a migrator for `database` using compiled [`migrations!`] or runtime SQL migrations.
    /// Defaults to [`DEFAULT_SCOPE`] (`"default"`); call [`Migrator::scope`] for
    /// independent migration streams sharing the same database.
    pub fn new(client: &Client, database: impl Into<String>, migrations: impl AsRef<[Migration]>) -> Self {
        Migrator {
            client: client.clone(),
            database: database.into(),
            scope: DEFAULT_SCOPE.into(),
            migrations: migrations.as_ref().to_vec(),
            lock_wait: Duration::from_secs(30),
            lock_lease: Duration::from_secs(15),
            lock_owner: "ldp-migrate".into(),
            allow_destructive_down: false,
        }
    }

    /// Migration scope within the target database (default: `"default"`).
    ///
    /// Multiple services or layers sharing a database can each own a distinct
    /// scope (for example `"service"` and `"management"`), keeping independent
    /// numbering, history, and rollbacks inside `_migrations` while serializing
    /// DDL under the database lock `migrations/<database>`.
    pub fn scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = scope.into();
        self
    }

    /// How long to wait to acquire the distributed lock `migrations/<database>` (default: 30 s).
    pub fn lock_wait(mut self, wait: Duration) -> Self {
        self.lock_wait = wait;
        self
    }

    /// Distributed lock lease duration, auto-renewed in the background (default: 15 s).
    pub fn lock_lease(mut self, lease: Duration) -> Self {
        self.lock_lease = lease;
        self
    }

    /// Diagnostic owner tag shown on the distributed lock (default: `"ldp-migrate"`).
    pub fn lock_owner(mut self, owner: impl Into<String>) -> Self {
        self.lock_owner = owner.into();
        self
    }

    /// Whether destructive `down` migrations are allowed to execute (default: `false`, fail-closed).
    ///
    /// When `false`, attempting to roll back any migration marked `-- @destructive` fails immediately
    /// before executing any rollback. When `true`, logs a `tracing::warn!` and proceeds.
    pub fn allow_destructive_down(mut self, allow: bool) -> Self {
        self.allow_destructive_down = allow;
        self
    }

    fn lock_name(&self) -> String {
        format!("migrations/{}", self.database)
    }

    /// Acquire the distributed lock, verify write-only history for `scope`, and apply all pending migrations.
    pub async fn up(&self) -> Result<MigrateReport> {
        validate_scope(&self.scope)?;
        let mut migrations = self.migrations.clone();
        validate_and_sort(&mut migrations)?;

        let lock_name = self.lock_name();
        let Some(lock) = self
            .client
            .lock(
                &lock_name,
                crate::LockMode::write(),
                LockOptions { lease: self.lock_lease, wait: self.lock_wait, owner: self.lock_owner.clone() },
            )
            .await?
        else {
            return Err(MigrateError::LockBusy { lock: lock_name, waited: self.lock_wait });
        };

        let result = self.run_up(&migrations, &lock_name, &lock).await;
        let _ = lock.release().await;
        result
    }

    /// Roll back the latest `steps` applied migrations in `scope` in reverse order.
    pub async fn down(&self, steps: usize) -> Result<MigrateDownReport> {
        self.down_impl(DownTarget::Steps(steps)).await
    }

    /// Roll back all applied migrations in `scope` strictly newer than `target_id` (keeping `target_id` applied).
    /// Matches by canonical key, so `"01_init"`, `"001_init"`, and `"1"` all target migration 1.
    pub async fn down_to(&self, target_id: &str) -> Result<MigrateDownReport> {
        self.down_impl(DownTarget::To(target_id.to_string())).await
    }

    /// Roll back every applied migration in `scope` in reverse order.
    pub async fn down_all(&self) -> Result<MigrateDownReport> {
        self.down_impl(DownTarget::All).await
    }

    /// Inspect applied, pending, modified, and missing migrations in `scope` without modifying the database.
    pub async fn status(&self) -> Result<Vec<MigrationStatus>> {
        validate_scope(&self.scope)?;
        let mut migrations = self.migrations.clone();
        validate_and_sort(&mut migrations)?;

        let applied_rows = self.fetch_applied_if_exists().await?;
        let mut applied_map: HashMap<String, AppliedRow> =
            applied_rows.into_iter().map(|r| (r.id.clone(), r)).collect();

        let mut out = Vec::with_capacity(migrations.len() + applied_map.len());
        for m in &migrations {
            let key = canonical_migration_key(m.id());
            if let Some(row) = applied_map.remove(key) {
                let state = if row.checksum == m.checksum() {
                    MigrationState::Applied
                } else {
                    MigrationState::Modified
                };
                out.push(MigrationStatus {
                    id: m.id().to_string(),
                    checksum: m.checksum().to_string(),
                    state,
                    destructive_down: m.is_down_destructive(),
                    applied_at: Some(row.applied_at),
                    duration_ms: Some(row.duration_ms),
                });
            } else {
                out.push(MigrationStatus {
                    id: m.id().to_string(),
                    checksum: m.checksum().to_string(),
                    state: MigrationState::Pending,
                    destructive_down: m.is_down_destructive(),
                    applied_at: None,
                    duration_ms: None,
                });
            }
        }

        let mut missing: Vec<AppliedRow> = applied_map.into_values().collect();
        missing.sort_by(|a, b| compare_migration_ids(&a.id, &b.id));
        for row in missing {
            out.push(MigrationStatus {
                id: row.name,
                checksum: row.checksum,
                state: MigrationState::Missing,
                destructive_down: false,
                applied_at: Some(row.applied_at),
                duration_ms: Some(row.duration_ms),
            });
        }

        Ok(out)
    }

    async fn down_impl(&self, target: DownTarget) -> Result<MigrateDownReport> {
        validate_scope(&self.scope)?;
        let mut migrations = self.migrations.clone();
        validate_and_sort(&mut migrations)?;

        let lock_name = self.lock_name();
        let Some(lock) = self
            .client
            .lock(
                &lock_name,
                crate::LockMode::write(),
                LockOptions { lease: self.lock_lease, wait: self.lock_wait, owner: self.lock_owner.clone() },
            )
            .await?
        else {
            return Err(MigrateError::LockBusy { lock: lock_name, waited: self.lock_wait });
        };

        let result = self.run_down(&migrations, &target, &lock_name, &lock).await;
        let _ = lock.release().await;
        result
    }

    async fn run_up(
        &self,
        migrations: &[Migration],
        lock_name: &str,
        lock: &crate::Lock,
    ) -> Result<MigrateReport> {
        self.ensure_table().await?;
        let applied_rows = self.fetch_applied().await?;
        let applied_map = verify_history(migrations, &applied_rows, true)?;
        let already_applied = applied_map.len();

        let mut newly_applied = Vec::new();
        for m in migrations {
            let key = canonical_migration_key(m.id());
            if applied_map.contains_key(key) {
                continue;
            }
            if lock.is_lost() {
                return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
            }

            let started = Instant::now();
            if m.up_transactional() {
                let session = self.begin().await?;
                if let Err(err) = self.exec_sql_step(m.up_sql(), m.id(), Some(&session), None).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
                let duration_ms = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
                if let Err(err) = self.record_applied(key, m.id(), m.checksum(), duration_ms, Some(&session)).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
                if lock.is_lost() {
                    let _ = self.rollback(&session).await;
                    return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
                }
                if let Err(err) = self.commit(&session, Some(m.id())).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
                newly_applied.push(AppliedMigration {
                    id: m.id().to_string(),
                    checksum: m.checksum().to_string(),
                    duration_ms,
                });
            } else {
                self.exec_sql_step(m.up_sql(), m.id(), None, Some((lock_name, lock))).await?;
                if lock.is_lost() {
                    return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
                }
                let duration_ms = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
                self.record_applied(key, m.id(), m.checksum(), duration_ms, None).await?;
                newly_applied.push(AppliedMigration {
                    id: m.id().to_string(),
                    checksum: m.checksum().to_string(),
                    duration_ms,
                });
            }
        }

        Ok(MigrateReport { applied: newly_applied, already_applied })
    }

    async fn run_down(
        &self,
        migrations: &[Migration],
        target: &DownTarget,
        lock_name: &str,
        lock: &crate::Lock,
    ) -> Result<MigrateDownReport> {
        self.ensure_table().await?;
        let applied_rows = self.fetch_applied().await?;
        let applied_map = verify_history(migrations, &applied_rows, false)?;

        let applied_in_order: Vec<&Migration> =
            migrations.iter().filter(|m| applied_map.contains_key(canonical_migration_key(m.id()))).collect();

        let to_revert: Vec<&Migration> = match target {
            DownTarget::Steps(n) => applied_in_order.into_iter().rev().take(*n).collect(),
            DownTarget::All => applied_in_order.into_iter().rev().collect(),
            DownTarget::To(target_id) => {
                let target_key = canonical_migration_key(target_id);
                let Some(pos) = applied_in_order
                    .iter()
                    .position(|m| canonical_migration_key(m.id()) == target_key)
                else {
                    return Err(MigrateError::Invalid(format!(
                        "target migration '{target_id}' is not currently applied"
                    )));
                };
                applied_in_order[pos + 1..].iter().copied().rev().collect()
            }
        };

        // Pre-flight check: refuse ANY destructive rollback before modifying the DB when disallowed.
        if !self.allow_destructive_down {
            for m in &to_revert {
                if m.is_down_destructive() {
                    return Err(MigrateError::DestructiveDown {
                        id: m.id().to_string(),
                        reason: m.down_destructive_reason().map(ToString::to_string),
                    });
                }
            }
        }

        let mut reverted = Vec::with_capacity(to_revert.len());
        for m in to_revert {
            if lock.is_lost() {
                return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
            }
            if m.is_down_destructive() {
                let reason = m.down_destructive_reason().unwrap_or("marked destructive");
                tracing::warn!(
                    database = %self.database,
                    scope = %self.scope,
                    migration = %m.id(),
                    reason = %reason,
                    "running destructive down migration (allow_destructive_down = true)"
                );
            }

            let key = canonical_migration_key(m.id());
            let started = Instant::now();
            if m.down_transactional() {
                let session = self.begin().await?;
                if let Err(err) = self.exec_sql_step(m.down_sql(), m.id(), Some(&session), None).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
                if let Err(err) = self.delete_applied(key, m.id(), Some(&session)).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
                if lock.is_lost() {
                    let _ = self.rollback(&session).await;
                    return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
                }
                if let Err(err) = self.commit(&session, Some(m.id())).await {
                    let _ = self.rollback(&session).await;
                    return Err(err);
                }
            } else {
                self.exec_sql_step(m.down_sql(), m.id(), None, Some((lock_name, lock))).await?;
                if lock.is_lost() {
                    return Err(MigrateError::LockLost { lock: lock_name.to_string(), before: m.id().to_string() });
                }
                self.delete_applied(key, m.id(), None).await?;
            }

            let duration_ms = started.elapsed().as_millis().min(i64::MAX as u128) as i64;
            reverted.push(RevertedMigration {
                id: m.id().to_string(),
                destructive: m.is_down_destructive(),
                duration_ms,
            });
        }

        Ok(MigrateDownReport { reverted })
    }

    async fn exec_sql_step(
        &self,
        sql: &str,
        migration_id: &str,
        session: Option<&str>,
        lock_check: Option<(&str, &crate::Lock)>,
    ) -> Result<()> {
        if session.is_some() {
            if has_sql_statements(sql) {
                let ans = self.client.sql_query(&self.database, sql, &[], session).await?;
                check_sql_answer(ans, Some(migration_id))?;
            }
        } else {
            for stmt in split_sql_statements(sql) {
                if let Some((lock_name, lock)) = lock_check
                    && lock.is_lost()
                {
                    return Err(MigrateError::LockLost {
                        lock: lock_name.to_string(),
                        before: migration_id.to_string(),
                    });
                }
                let ans = self.client.sql_query(&self.database, stmt, &[], None).await?;
                check_sql_answer(ans, Some(migration_id))?;
            }
        }
        Ok(())
    }

    async fn ensure_table(&self) -> Result<()> {
        let ans = self.client.sql_query(&self.database, CREATE_TABLE_SQL, &[], None).await?;
        check_sql_answer(ans, None)?;
        Ok(())
    }

    async fn fetch_applied(&self) -> Result<Vec<AppliedRow>> {
        let ans = self
            .client
            .sql_query(
                &self.database,
                "select id, name, checksum, applied_at::text, duration_ms from _migrations where scope = $1",
                &[SqlValue::Text(self.scope.clone())],
                None,
            )
            .await?;
        let ans = check_sql_answer(ans, None)?;
        Ok(parse_applied_rows(ans))
    }

    async fn fetch_applied_if_exists(&self) -> Result<Vec<AppliedRow>> {
        let ans = self
            .client
            .sql_query(
                &self.database,
                "select id, name, checksum, applied_at::text, duration_ms from _migrations where scope = $1",
                &[SqlValue::Text(self.scope.clone())],
                None,
            )
            .await?;
        if !ans.is_success() {
            if ans.error.as_ref().map(|(c, _)| c.as_str()) == Some("42P01") {
                return Ok(Vec::new());
            }
            check_sql_answer(ans, None)?;
            unreachable!();
        }
        Ok(parse_applied_rows(ans))
    }

    async fn begin(&self) -> Result<String> {
        let ans = self.client.sql_query(&self.database, "begin", &[], None).await?;
        let ans = check_sql_answer(ans, None)?;
        ans.session
            .ok_or_else(|| MigrateError::Invalid("BEGIN did not return a transaction session".into()))
    }

    async fn commit(&self, session: &str, migration: Option<&str>) -> Result<()> {
        let ans = self.client.sql_query(&self.database, "commit", &[], Some(session)).await?;
        check_sql_answer(ans, migration)?;
        Ok(())
    }

    async fn rollback(&self, session: &str) -> Result<()> {
        let _ = self.client.sql_query(&self.database, "rollback", &[], Some(session)).await;
        Ok(())
    }

    async fn record_applied(
        &self,
        key: &str,
        name: &str,
        checksum: &str,
        duration_ms: i64,
        session: Option<&str>,
    ) -> Result<()> {
        let ans = self
            .client
            .sql_query(
                &self.database,
                "insert into _migrations (scope, id, name, checksum, duration_ms) values ($1, $2, $3, $4, $5)",
                &[
                    SqlValue::Text(self.scope.clone()),
                    SqlValue::Text(key.to_string()),
                    SqlValue::Text(name.to_string()),
                    SqlValue::Text(checksum.to_string()),
                    SqlValue::Int(duration_ms),
                ],
                session,
            )
            .await?;
        check_sql_answer(ans, Some(name))?;
        Ok(())
    }

    async fn delete_applied(&self, key: &str, name: &str, session: Option<&str>) -> Result<()> {
        let ans = self
            .client
            .sql_query(
                &self.database,
                "delete from _migrations where scope = $1 and id = $2",
                &[SqlValue::Text(self.scope.clone()), SqlValue::Text(key.to_string())],
                session,
            )
            .await?;
        check_sql_answer(ans, Some(name))?;
        Ok(())
    }
}

enum DownTarget {
    Steps(usize),
    To(String),
    All,
}

fn check_sql_answer(ans: SqlAnswer, migration: Option<&str>) -> Result<SqlAnswer> {
    if ans.is_success() {
        Ok(ans)
    } else {
        let (code, message) = ans
            .error
            .unwrap_or_else(|| ("08P01".into(), format!("HTTP {}", ans.status)));
        Err(MigrateError::Sql {
            migration: migration.map(ToString::to_string),
            code,
            message,
            status: ans.status,
        })
    }
}

fn parse_applied_rows(ans: SqlAnswer) -> Vec<AppliedRow> {
    let Some(res) = ans.results.into_iter().next() else {
        return Vec::new();
    };
    let mut rows = Vec::with_capacity(res.rows.len());
    for row in res.rows {
        let id = row.first().and_then(SqlValue::as_str).unwrap_or_default().to_string();
        let name = row.get(1).and_then(SqlValue::as_str).unwrap_or_default().to_string();
        let checksum = row.get(2).and_then(SqlValue::as_str).unwrap_or_default().to_string();
        let applied_at = row.get(3).and_then(SqlValue::as_str).unwrap_or_default().to_string();
        let duration_ms = row.get(4).and_then(SqlValue::as_i64).unwrap_or(0);
        rows.push(AppliedRow { id, name, checksum, applied_at, duration_ms });
    }
    rows
}

fn verify_history(
    migrations: &[Migration],
    applied_rows: &[AppliedRow],
    check_out_of_order: bool,
) -> Result<HashMap<String, AppliedRow>> {
    let by_key: HashMap<&str, &Migration> =
        migrations.iter().map(|m| (canonical_migration_key(m.id()), m)).collect();
    let mut applied_map = HashMap::with_capacity(applied_rows.len());

    for row in applied_rows {
        let Some(m) = by_key.get(row.id.as_str()) else {
            return Err(MigrateError::MissingApplied { id: row.name.clone() });
        };
        if row.checksum != m.checksum() {
            return Err(MigrateError::ChecksumMismatch {
                id: m.id().to_string(),
                expected: row.checksum.clone(),
                actual: m.checksum().to_string(),
            });
        }
        applied_map.insert(row.id.clone(), row.clone());
    }

    if check_out_of_order && !applied_map.is_empty() {
        let last_applied_idx = migrations
            .iter()
            .rposition(|m| applied_map.contains_key(canonical_migration_key(m.id())));
        if let Some(last_idx) = last_applied_idx {
            let last_id = migrations[last_idx].id();
            for m in &migrations[..last_idx] {
                if !applied_map.contains_key(canonical_migration_key(m.id())) {
                    return Err(MigrateError::OutOfOrder {
                        id: m.id().to_string(),
                        applied_after: last_id.to_string(),
                    });
                }
            }
        }
    }

    Ok(applied_map)
}
