use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use proc_macro::TokenStream;
use proc_macro2::Span;
use quote::quote;
use sha2::{Digest, Sha256};
use syn::{Error, LitStr, parse_macro_input};

mod query;

// --- Directory macro: migrations!("./migrations") ----------------------------

#[derive(Debug)]
struct SqlDirectives {
    transactional: bool,
    destructive: bool,
    destructive_reason: Option<String>,
}

fn parse_sql_directives(sql: &str, is_down: bool, path: &Path) -> Result<SqlDirectives, String> {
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
                    return Err(format!(
                        "{}:{line_no}: expected `-- @transactional: true` or `-- @transactional: false`",
                        path.display()
                    ));
                }
            },
            "destructive" => {
                if !is_down {
                    return Err(format!(
                        "{}:{line_no}: `-- @destructive` is only valid in `.down.sql` files",
                        path.display()
                    ));
                }
                destructive = true;
                if let Some(v) = value
                    && !v.is_empty()
                {
                    destructive_reason = Some(v.to_string());
                }
            }
            other => {
                return Err(format!(
                    "{}:{line_no}: unknown migration directive `@{other}` (supported: `@transactional`, `@destructive`)",
                    path.display()
                ));
            }
        }
    }

    Ok(SqlDirectives { transactional, destructive, destructive_reason })
}

fn numeric_prefix(id: &str) -> Option<&str> {
    let n = id.bytes().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    let digits = &id[..n];
    let trimmed = digits.trim_start_matches('0');
    Some(if trimmed.is_empty() { "0" } else { trimmed })
}

fn cmp_migration_ids(a: &str, b: &str) -> std::cmp::Ordering {
    match (numeric_prefix(a), numeric_prefix(b)) {
        (Some(na), Some(nb)) => na.len().cmp(&nb.len()).then_with(|| na.cmp(nb)).then_with(|| a.cmp(b)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.cmp(b),
    }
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

fn hash_sql_pair(up: &[u8], down: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"ldp-migration-sql-v1\0");
    h.update((up.len() as u64).to_be_bytes());
    h.update(up);
    h.update((down.len() as u64).to_be_bytes());
    h.update(down);
    hex_lower(&h.finalize())
}

struct DiscoveredSql {
    id: String,
    up_path: PathBuf,
    down_path: PathBuf,
    up_tx: bool,
    down_tx: bool,
    down_destructive: bool,
    down_destructive_reason: Option<String>,
    checksum: String,
}

fn rel_display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).unwrap_or(path).display().to_string()
}

/// Recursively collect `<id>.up.sql` / `<id>.down.sql` files under `dir`
/// (same rules as `ldp_client::migrate::load_sql_dir`).
fn collect_sql_files(
    root: &Path,
    dir: &Path,
    ups: &mut BTreeMap<String, PathBuf>,
    downs: &mut BTreeMap<String, PathBuf>,
    visited: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let canon =
        fs::canonicalize(dir).map_err(|e| format!("cannot read migrations directory '{}': {e}", dir.display()))?;
    if visited.contains(&canon) {
        return Ok(());
    }
    visited.push(canon);
    let entries =
        fs::read_dir(dir).map_err(|e| format!("cannot read migrations directory '{}': {e}", dir.display()))?;
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(|e| format!("reading '{}': {e}", dir.display()))?.path());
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
            return Err(format!(
                "SQL migration '{}' must come in paired '<id>.up.sql' and '<id>.down.sql' files",
                rel_display(root, &path)
            ));
        } else {
            continue;
        };
        if id.is_empty() {
            return Err(format!("empty migration id for '{}'", path.display()));
        }
        if let Some(prev) = map.get(id) {
            return Err(format!(
                "duplicate migration file '{name}': '{}' and '{}'",
                rel_display(root, prev),
                rel_display(root, &path)
            ));
        }
        map.insert(id.to_string(), path);
    }
    Ok(())
}

/// Compile-time SQL migration loader for a directory containing paired
/// `.up.sql` / `.down.sql` files. Subfolders are walked recursively; only file
/// names matter, so migrations can be grouped into folders freely.
///
/// Produces `&'static [ldp_client::migrate::Migration]`, sorted by arbitrary-size
/// leading integer prefix (forbidding duplicate integers) followed by alphanumeric order.
///
/// Example:
/// ```ignore
/// static MIGRATIONS: &[ldp_client::migrate::Migration] = ldp_client::migrations!("./migrations");
/// ```
#[proc_macro]
pub fn migrations(input: TokenStream) -> TokenStream {
    let lit = parse_macro_input!(input as LitStr);
    match expand_migrations(&lit.value(), lit.span()) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

fn expand_migrations(rel_dir: &str, span: Span) -> syn::Result<proc_macro2::TokenStream> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .map_err(|_| Error::new(span, "CARGO_MANIFEST_DIR is not set"))?;
    let dir = Path::new(&manifest_dir).join(rel_dir);
    let dir = dir
        .canonicalize()
        .map_err(|e| Error::new(span, format!("cannot read migrations directory '{}': {e}", dir.display())))?;

    let mut sql_ups: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut sql_downs: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut visited = Vec::new();
    collect_sql_files(&dir, &dir, &mut sql_ups, &mut sql_downs, &mut visited).map_err(|m| Error::new(span, m))?;

    for (id, up) in &sql_ups {
        if let Some(down) = sql_downs.get(id)
            && up.parent() != down.parent()
        {
            return Err(Error::new(
                span,
                format!(
                    "SQL migration '{id}' must keep '{}' and '{}' in the same folder",
                    rel_display(&dir, up),
                    rel_display(&dir, down)
                ),
            ));
        }
    }

    // Verify every SQL migration has both .up.sql and .down.sql.
    for id in sql_ups.keys() {
        if !sql_downs.contains_key(id) {
            return Err(Error::new(
                span,
                format!("SQL migration '{id}.up.sql' is missing its paired '{id}.down.sql'"),
            ));
        }
    }
    for id in sql_downs.keys() {
        if !sql_ups.contains_key(id) {
            return Err(Error::new(
                span,
                format!("SQL migration '{id}.down.sql' is missing its paired '{id}.up.sql'"),
            ));
        }
    }

    let mut discovered: Vec<DiscoveredSql> = Vec::with_capacity(sql_ups.len());

    for (id, up_path) in sql_ups {
        let down_path = sql_downs.remove(&id).unwrap();
        let up_bytes = fs::read(&up_path)
            .map_err(|e| Error::new(span, format!("cannot read '{}': {e}", up_path.display())))?;
        let down_bytes = fs::read(&down_path)
            .map_err(|e| Error::new(span, format!("cannot read '{}': {e}", down_path.display())))?;
        let up_str = std::str::from_utf8(&up_bytes)
            .map_err(|e| Error::new(span, format!("'{}' is not valid UTF-8: {e}", up_path.display())))?;
        let down_str = std::str::from_utf8(&down_bytes)
            .map_err(|e| Error::new(span, format!("'{}' is not valid UTF-8: {e}", down_path.display())))?;

        let up_dir = parse_sql_directives(up_str, false, &up_path).map_err(|m| Error::new(span, m))?;
        let down_dir = parse_sql_directives(down_str, true, &down_path).map_err(|m| Error::new(span, m))?;
        let checksum = hash_sql_pair(&up_bytes, &down_bytes);

        discovered.push(DiscoveredSql {
            id,
            up_path,
            down_path,
            up_tx: up_dir.transactional,
            down_tx: down_dir.transactional,
            down_destructive: down_dir.destructive,
            down_destructive_reason: down_dir.destructive_reason,
            checksum,
        });
    }

    // Forbid duplicate leading integers (e.g. `0001_a` and `1_b`).
    let mut seen_numbers: HashMap<String, String> = HashMap::new();
    for item in &discovered {
        let id = item.id.as_str();
        if let Some(num) = numeric_prefix(id)
            && let Some(prev) = seen_numbers.insert(num.to_string(), id.to_string())
        {
            return Err(Error::new(
                span,
                format!("duplicate migration number {num}: '{prev}' and '{id}' share the same leading integer"),
            ));
        }
    }

    discovered.sort_by(|a, b| cmp_migration_ids(&a.id, &b.id));

    let mut items = Vec::new();
    let mut entries = Vec::new();

    for item in discovered {
        let up_str_path = item
            .up_path
            .to_str()
            .ok_or_else(|| Error::new(span, format!("non-UTF-8 path '{}'", item.up_path.display())))?;
        let down_str_path = item
            .down_path
            .to_str()
            .ok_or_else(|| Error::new(span, format!("non-UTF-8 path '{}'", item.down_path.display())))?;
        let reason_tokens = match item.down_destructive_reason {
            Some(r) => quote! { ::std::option::Option::Some(#r) },
            None => quote! { ::std::option::Option::None },
        };
        let id = item.id;
        let checksum = item.checksum;
        let up_tx = item.up_tx;
        let down_tx = item.down_tx;
        let down_destructive = item.down_destructive;
        items.push(quote! {
            const _: &[u8] = ::std::include_bytes!(#up_str_path);
            const _: &[u8] = ::std::include_bytes!(#down_str_path);
        });
        entries.push(quote! {
            ::ldp_client::migrate::Migration::from_sql(
                #id,
                #checksum,
                ::std::include_str!(#up_str_path),
                #up_tx,
                ::std::include_str!(#down_str_path),
                #down_tx,
                #down_destructive,
                #reason_tokens,
            )
        });
    }

    Ok(quote! {
        {
            #(#items)*
            const __LDP_ALL_MIGRATIONS: &[::ldp_client::migrate::Migration] = &[
                #(#entries),*
            ];
            __LDP_ALL_MIGRATIONS
        }
    })
}

// --- Compile-time verified SQL query macros ----------------------------------

/// Compile-time verified inline SQL query returning an anonymous typed record
/// struct (or `()` when the statement returns no columns).
///
/// Syntax:
/// - `query!("select id, email from users where id = $1", user_id)` (uses default database from `ldp.toml` / `LDP_DATABASE`)
/// - `query!(db = "billing", "select id, total from invoices where org_id = $1", org_id)`
#[proc_macro]
pub fn query(input: TokenStream) -> TokenStream {
    query::query(input)
}

/// Compile-time verified inline SQL query mapped directly into a named Rust struct.
///
/// Syntax:
/// - `query_as!(User, "select id, email from users where id = $1", user_id)`
/// - `query_as!(Invoice, db = "billing", "select id, total from invoices where id = $1", id)`
#[proc_macro]
pub fn query_as(input: TokenStream) -> TokenStream {
    query::query_as(input)
}

/// Compile-time verified inline SQL query returning a single scalar column.
///
/// Syntax:
/// - `query_scalar!("select count(*) from users where active = $1", true)`
/// - `query_scalar!(db = "billing", "select sum(total) from invoices")`
#[proc_macro]
pub fn query_scalar(input: TokenStream) -> TokenStream {
    query::query_scalar(input)
}

/// Compile-time verified SQL query loaded from a `.sql` file relative to `CARGO_MANIFEST_DIR`.
///
/// Supports optional `-- @db: <name>` header directive inside the `.sql` file or `db = "..."` at the call site.
#[proc_macro]
pub fn query_file(input: TokenStream) -> TokenStream {
    query::query_file(input)
}

/// Compile-time verified `.sql` file query mapped directly into a named Rust struct.
#[proc_macro]
pub fn query_file_as(input: TokenStream) -> TokenStream {
    query::query_file_as(input)
}

/// Compile-time verified `.sql` file query returning a single scalar column.
#[proc_macro]
pub fn query_file_scalar(input: TokenStream) -> TokenStream {
    query::query_file_scalar(input)
}
