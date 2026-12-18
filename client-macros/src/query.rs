use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as TokenStream2};
use quote::{format_ident, quote};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use syn::parse::{Parse, ParseStream};
use syn::{Error, Expr, Ident, LitStr, Token, Type};

// --- DescribedQuery & offline cache schema (shared with `ldp-bun types`) -----

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct DescribedParam {
    index: usize,
    #[serde(rename = "type")]
    sql_type: String,
    #[serde(default = "default_true")]
    nullable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DescribedColumn {
    name: String,
    #[serde(rename = "type")]
    sql_type: String,
    nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    type_override: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DescribedQuery {
    sql: String,
    params: Vec<DescribedParam>,
    columns: Vec<DescribedColumn>,
    read_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct QueryCacheFile {
    version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_database: Option<String>,
    #[serde(default)]
    queries: BTreeMap<String, BTreeMap<String, DescribedQuery>>,
}

impl Default for QueryCacheFile {
    fn default() -> Self {
        Self { version: 1, default_database: None, queries: BTreeMap::new() }
    }
}

// --- Configuration (`ldp.toml` + `LDP_*` env vars) ---------------------------

#[derive(Debug, Clone, Default)]
struct Config {
    /// The connection string (`LDP_SEEDS`, `seeds` in ldp.toml): describe
    /// goes over the client protocol to a node it names.
    seeds: Vec<String>,
    /// The data port's HTTP URL (`LDP_URL`, `url` in ldp.toml): no longer
    /// needed; used when no seeds are set, or when the node is too old to
    /// describe over the client protocol.
    url: Option<String>,

    namespace: Option<String>,
    token: Option<String>,
    database: Option<String>,
    cache_path: PathBuf,
    offline: bool,
    prepare: bool,
    toml_path: Option<PathBuf>,
}

fn env_non_empty(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn truthy(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
}

/// `LDP_*` settings: the process environment first, then `.env.local` and
/// `.env` (in the folder of ldp.toml, then the crate's), the same files
/// `ldp-bun` reads, so one `.env.local` serves both and nothing needs
/// `source`-ing before a build.
struct Env {
    files: HashMap<String, String>,
}

impl Env {
    fn load(dirs: &[&Path]) -> Self {
        let mut files = HashMap::new();
        let mut seen = HashSet::new();
        for dir in dirs {
            if !seen.insert(dir.to_path_buf()) {
                continue;
            }
            for name in [".env", ".env.local"] {
                if let Ok(text) = fs::read_to_string(dir.join(name)) {
                    parse_dotenv_into(&text, &mut files);
                }
            }
        }
        Env { files }
    }

    fn get(&self, name: &str) -> Option<String> {
        env_non_empty(name).or_else(|| self.files.get(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()))
    }

    fn truthy(&self, name: &str) -> Option<bool> {
        self.get(name).map(|v| truthy(&v))
    }
}

/// `KEY=value` lines (optionally `export KEY=value`, quoted values, `#`
/// comments); later files override earlier ones.
fn parse_dotenv_into(text: &str, out: &mut HashMap<String, String>) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let v = v.trim();
        let quoted =
            v.chars().next().filter(|c| matches!(c, '"' | '\'')).and_then(|q| v[1..].find(q).map(|end| &v[1..1 + end]));
        let value = match quoted {
            Some(inner) => inner.to_string(),
            None => strip_toml_comment(v).trim().to_string(),
        };
        out.insert(key.to_string(), value);
    }
}

/// A connection string as a list: `"a:7423,b:7423?pin=…"` or a TOML array
/// `["a:7423", "b:7423?pin=…"]`.
fn seed_list(v: &str) -> Vec<String> {
    let v = v.trim();
    let inner = v.strip_prefix('[').and_then(|r| r.strip_suffix(']')).unwrap_or(v);
    inner
        .split(',')
        .map(|s| unquote_toml_value(s.trim()))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn find_ldp_toml(start: &Path) -> Option<PathBuf> {
    if let Some(explicit) = env_non_empty("LDP_CONFIG") {
        let p = PathBuf::from(explicit);
        return Some(if p.is_absolute() { p } else { start.join(p) });
    }
    let mut cur = Some(start);
    while let Some(dir) = cur {
        let candidate = dir.join("ldp.toml");
        if candidate.is_file() {
            return Some(candidate);
        }
        cur = dir.parent();
    }
    None
}

/// Parse top-level key = value pairs from `ldp.toml` (zero external deps).
fn parse_ldp_toml_top_level(text: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut in_top = true;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_top = false;
            continue;
        }
        if !in_top {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_string();
        let val = unquote_toml_value(v.trim());
        out.insert(key, val);
    }
    out
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

fn unquote_toml_value(v: &str) -> String {
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
        return v[1..v.len() - 1].to_string();
    }
    v.to_string()
}

fn load_config(manifest_dir: &Path) -> Result<Config, String> {
    let toml_path = find_ldp_toml(manifest_dir);
    let base_dir = toml_path
        .as_deref()
        .and_then(Path::parent)
        .unwrap_or(manifest_dir)
        .to_path_buf();

    let mut cfg = Config {
        cache_path: base_dir.join(".ldp").join("queries.json"),
        toml_path: toml_path.clone(),
        ..Default::default()
    };

    if let Some(path) = &toml_path {
        let content = fs::read_to_string(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let map = parse_ldp_toml_top_level(&content);
        if let Some(v) = map.get("url").filter(|s| !s.is_empty()) {
            cfg.url = Some(v.clone());
        }
        if let Some(v) = map.get("seeds").or_else(|| map.get("server")) {
            cfg.seeds = seed_list(v);
        }
        if let Some(v) = map.get("namespace").filter(|s| !s.is_empty()) {
            cfg.namespace = Some(v.clone());
        }
        if let Some(v) = map.get("token").filter(|s| !s.is_empty()) {
            cfg.token = Some(v.clone());
        }
        if let Some(v) = map.get("database").filter(|s| !s.is_empty()) {
            cfg.database = Some(v.clone());
        }
        if let Some(v) = map.get("cache").filter(|s| !s.is_empty()) {
            let p = PathBuf::from(v);
            cfg.cache_path = if p.is_absolute() { p } else { base_dir.join(p) };
        }
        if let Some(v) = map.get("offline") {
            cfg.offline = matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes");
        }
    }

    let env = Env::load(&[base_dir.as_path(), manifest_dir]);
    if let Some(v) = env.get("LDP_SEEDS") {
        cfg.seeds = seed_list(&v);
    }
    if let Some(v) = env.get("LDP_URL") {
        cfg.url = Some(v);
    }
    if let Some(v) = env.get("LDP_NAMESPACE") {
        cfg.namespace = Some(v);
    }
    if let Some(v) = env.get("LDP_TOKEN") {
        cfg.token = Some(v);
    } else if cfg.token.is_none() {
        cfg.token = env.get("LDP_BOOTSTRAP_TOKEN");
    }
    if let Some(v) = env.get("LDP_DATABASE") {
        cfg.database = Some(v);
    }
    if let Some(v) = env.get("LDP_QUERY_CACHE") {
        let p = PathBuf::from(v);
        cfg.cache_path = if p.is_absolute() { p } else { base_dir.join(p) };
    }
    if let Some(v) = env.truthy("LDP_OFFLINE") {
        cfg.offline = v;
    }
    if let Some(v) = env.truthy("LDP_PREPARE") {
        cfg.prepare = v;
    }

    Ok(cfg)
}

// --- Process-wide cache + live HTTP /describe + offline cache IO -------------

static MEM_CACHE: OnceLock<Mutex<HashMap<(String, String, String), DescribedQuery>>> = OnceLock::new();
static FILE_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Collapse runs of ASCII whitespace (`[ \t\r\n]+`) to a single space and trim.
/// Matches `normalizeSql()` / `NormalizeSql<S>` in `ldp-bun`. Used only for
/// `.ldp/queries.json` cache keys — raw SQL is always sent verbatim to `/describe`
/// and at runtime.
fn normalize_sql(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn sha256_hex(s: &str) -> String {
    let digest = Sha256::digest(s.as_bytes());
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn describe_via_cache_or_server(
    cfg: &Config,
    database: &str,
    raw_sql: &str,
) -> Result<(DescribedQuery, Option<PathBuf>), String> {
    let hash = sha256_hex(&normalize_sql(raw_sql));
    let mode_key = if cfg.offline {
        format!("offline:{}", cfg.cache_path.display())
    } else {
        format!(
            "live:{}:{}:{}:{}",
            cfg.seeds.join(","),
            cfg.url.as_deref().unwrap_or(""),
            cfg.namespace.as_deref().unwrap_or(""),
            cfg.prepare
        )
    };
    let cache_key = (mode_key, database.to_string(), hash.clone());
    if !cfg.prepare {
        let mem = MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = mem.lock()
            && let Some(hit) = guard.get(&cache_key)
        {
            let dep = if cfg.offline && cfg.cache_path.is_file() {
                Some(cfg.cache_path.clone())
            } else {
                None
            };
            return Ok((hit.clone(), dep));
        }
    }

    if cfg.offline {
        let content = fs::read_to_string(&cfg.cache_path).map_err(|e| {
            format!(
                "LDP_OFFLINE is enabled, but offline query cache '{}' could not be read: {e}. \
                 Run against a dev server with LDP_PREPARE=1 (or `ldp-bun types --prepare`) to generate it.",
                cfg.cache_path.display()
            )
        })?;
        let file: QueryCacheFile = serde_json::from_str(&content)
            .map_err(|e| format!("invalid offline query cache '{}': {e}", cfg.cache_path.display()))?;
        let raw_hash = sha256_hex(raw_sql);
        let hit = file
            .queries
            .get(database)
            .and_then(|m| m.get(&hash).or_else(|| m.get(&raw_hash)))
            .cloned()
            .ok_or_else(|| {
                format!(
                    "query not found in offline cache '{}' (database '{database}', hash '{hash}'). \
                     Run with a live ldp server and LDP_PREPARE=1 (or `ldp-bun types --prepare`) to update it.",
                    cfg.cache_path.display()
                )
            })?;
        if let Ok(mut guard) = MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock() {
            guard.insert(cache_key, hit.clone());
        }
        return Ok((hit, Some(cfg.cache_path.clone())));
    }

    if cfg.seeds.is_empty() && cfg.url.is_none() {
        return Err("ldp query verification needs the connection string: LDP_SEEDS (in the environment, .env or \
                    .env.local) or `seeds` in ldp.toml (or set LDP_OFFLINE=1 to use .ldp/queries.json)"
            .to_string());
    }
    let namespace = cfg.namespace.as_deref().ok_or_else(|| {
        "ldp query verification requires `namespace` in ldp.toml or LDP_NAMESPACE (or set LDP_OFFLINE=1)".to_string()
    })?;
    let token = cfg.token.as_deref().ok_or_else(|| {
        "ldp query verification requires `token` in ldp.toml or LDP_TOKEN (or set LDP_OFFLINE=1)".to_string()
    })?;

    let described = live_describe(cfg, namespace, database, token, raw_sql)?;

    if cfg.prepare {
        write_cache_entry(&cfg.cache_path, cfg.database.as_deref(), database, &hash, &described)?;
    }
    if let Ok(mut guard) = MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new())).lock() {
        guard.insert(cache_key, described.clone());
    }
    Ok((described, None))
}

fn write_cache_entry(
    cache_path: &Path,
    default_db: Option<&str>,
    database: &str,
    hash: &str,
    described: &DescribedQuery,
) -> Result<(), String> {
    let lock = FILE_WRITE_LOCK.get_or_init(|| Mutex::new(()));
    let _guard = lock.lock().map_err(|_| "query cache mutex poisoned".to_string())?;
    let mut file = if cache_path.is_file() {
        let text = fs::read_to_string(cache_path)
            .map_err(|e| format!("failed to read {}: {e}", cache_path.display()))?;
        serde_json::from_str::<QueryCacheFile>(&text).unwrap_or_default()
    } else {
        QueryCacheFile::default()
    };
    file.version = 1;
    if let Some(d) = default_db {
        file.default_database = Some(d.to_string());
    }
    file.queries
        .entry(database.to_string())
        .or_default()
        .insert(hash.to_string(), described.clone());

    if let Some(parent) = cache_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let mut json = serde_json::to_string_pretty(&file).map_err(|e| e.to_string())?;
    json.push('\n');
    let tmp = cache_path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, json).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, cache_path)
        .map_err(|e| format!("failed to update {}: {e}", cache_path.display()))?;
    Ok(())
}

fn percent_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), String> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.starts_with("https://") {
        return Err(
            "compile-time /describe over https:// is not supported directly in proc-macros; \
             point LDP_URL to a local http:// dev server or use LDP_OFFLINE=1 with .ldp/queries.json"
                .into(),
        );
    } else {
        url
    };
    let (authority, prefix) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{}", p.trim_end_matches('/'))),
        None => (rest, String::new()),
    };
    let (host, port) = if authority.starts_with('[') {
        // IPv6 `[::1]:7421`
        let end = authority.find(']').ok_or_else(|| format!("invalid URL authority '{authority}'"))?;
        let h = &authority[1..end];
        let p = match authority[end + 1..].strip_prefix(':') {
            Some(ps) => ps.parse::<u16>().map_err(|_| format!("invalid port in '{authority}'"))?,
            None => 80,
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| format!("invalid port in '{authority}'"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    if host.is_empty() {
        return Err(format!("empty host in URL '{url}'"));
    }
    let prefix = if prefix == "/" { String::new() } else { prefix };
    Ok((host, port, prefix))
}

/// Describe `sql` on a live node: over the client protocol to a node the
/// connection string names, or, with no seeds set (or a node from before
/// describe joined the client protocol), over HTTP to `url`.
fn live_describe(
    cfg: &Config,
    namespace: &str,
    database: &str,
    token: &str,
    sql: &str,
) -> Result<DescribedQuery, String> {
    if cfg.seeds.is_empty() {
        let url = cfg.url.as_deref().unwrap_or_default();
        return http_describe(url, namespace, database, token, sql);
    }
    let path = if database.is_empty() {
        "describe".to_string()
    } else {
        format!("databases/{}/describe", percent_encode_segment(database))
    };
    let target = ldp_wire::oneshot::Target {
        seeds: cfg.seeds.clone(),
        namespace: namespace.to_string(),
        token: token.to_string(),
        client_name: "ldp-client-macros".to_string(),
        timeout: Duration::from_secs(15),
    };
    let body = serde_json::json!({ "sql": sql }).to_string();
    let answer = ldp_wire::oneshot::request(&target, "POST", &path, body.as_bytes()).map_err(|e| {
        format!(
            "cannot reach ldp at {} to verify SQL query: {e}. Start your dev server or build offline with LDP_OFFLINE=1.",
            cfg.seeds.join(",")
        )
    })?;
    // A node older than describe over the client protocol answers 404 for the
    // path: use the data port when one is configured (a 404 from describe
    // itself, such as a missing database, comes back the same way over HTTP).
    if answer.status == 404
        && let Some(url) = cfg.url.as_deref()
    {
        return http_describe(url, namespace, database, token, sql);
    }
    describe_answer(answer.status, &answer.body, database)
}

/// A describe answer (the same body over HTTP and the client protocol).
fn describe_answer(status: u16, body_bytes: &[u8], database: &str) -> Result<DescribedQuery, String> {
    if status == 200 {
        serde_json::from_slice::<DescribedQuery>(body_bytes).map_err(|e| format!("invalid describe JSON response: {e}"))
    } else {
        let text = String::from_utf8_lossy(body_bytes);
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
            && let Some(err) = v.get("error").and_then(|e| e.as_str())
        {
            let code = v.get("code").and_then(|c| c.as_str());
            let hint = match code {
                Some("42P01") | Some("42703") => {
                    " (hint: if you added new migrations, apply them first, e.g. with `Migrator::up`)"
                }
                _ => "",
            };
            return Err(match code {
                Some(c) if !c.is_empty() => format!("SQL error [{c}] on database '{database}': {err}{hint}"),
                _ => format!("ldp describe error (status {status}) on database '{database}': {err}"),
            });
        }
        Err(format!("ldp describe failed (status {status}) on database '{database}': {text}"))
    }
}

fn http_describe(
    url: &str,
    namespace: &str,
    database: &str,
    token: &str,
    sql: &str,
) -> Result<DescribedQuery, String> {
    let (host, port, prefix) = parse_http_url(url)?;
    let path = if database.is_empty() {
        format!("{prefix}/v1/namespaces/{}/describe", percent_encode_segment(namespace))
    } else {
        format!(
            "{prefix}/v1/namespaces/{}/databases/{}/describe",
            percent_encode_segment(namespace),
            percent_encode_segment(database)
        )
    };
    let body = serde_json::json!({ "sql": sql }).to_string();
    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_header}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {body}",
        body.len()
    );

    let mut stream = TcpStream::connect((host.as_str(), port)).map_err(|e| {
        format!(
            "cannot reach ldp server at {url} to verify SQL query: {e}. \
             Start your dev server or build offline with LDP_OFFLINE=1."
        )
    })?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("failed to send /describe request to {url}: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed to read /describe response from {url}: {e}"))?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from ldp /describe".to_string())?;
    let header_str = std::str::from_utf8(&raw[..split])
        .map_err(|_| "non-UTF-8 HTTP response headers from ldp /describe".to_string())?;
    let mut lines = header_str.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("unreadable HTTP status line from ldp /describe: '{status_line}'"))?;

    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let body_bytes = if is_chunked {
        decode_chunked(&raw[split + 4..])?
    } else {
        raw[split + 4..].to_vec()
    };

    describe_answer(status, &body_bytes, database)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let len_str = std::str::from_utf8(&data[..pos])
            .map_err(|_| "invalid chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let len = usize::from_str_radix(len_str, 16)
            .map_err(|_| format!("invalid chunk size '{len_str}'"))?;
        data = &data[pos + 2..];
        if len == 0 {
            break;
        }
        if data.len() < len {
            return Err("truncated chunked HTTP response".into());
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    Ok(out)
}

// --- Macro input parsing -----------------------------------------------------

struct QueryInput {
    as_type: Option<Type>,
    db_override: Option<LitStr>,
    sql_or_path: LitStr,
    args: Vec<Expr>,
}

fn parse_query_input(input: ParseStream<'_>, expect_type: bool) -> syn::Result<QueryInput> {
    let as_type = if expect_type {
        let ty: Type = input.parse()?;
        input.parse::<Token![,]>()?;
        Some(ty)
    } else {
        None
    };

    let mut db_override = None;
    if input.peek(Ident) && input.peek2(Token![=]) {
        let key: Ident = input.parse()?;
        if key != "db" {
            return Err(Error::new(
                key.span(),
                format!("unexpected option `{key}`; only `db = \"...\"` is supported"),
            ));
        }
        input.parse::<Token![=]>()?;
        let lit: LitStr = input.parse()?;
        input.parse::<Token![,]>()?;
        db_override = Some(lit);
    }

    let sql_or_path: LitStr = input.parse()?;
    let mut args = Vec::new();
    while !input.is_empty() {
        input.parse::<Token![,]>()?;
        if input.is_empty() {
            break;
        }
        args.push(input.parse::<Expr>()?);
    }

    Ok(QueryInput { as_type, db_override, sql_or_path, args })
}

struct QueryInputNoType(QueryInput);
impl Parse for QueryInputNoType {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        parse_query_input(input, false).map(Self)
    }
}

struct QueryInputWithType(QueryInput);
impl Parse for QueryInputWithType {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        parse_query_input(input, true).map(Self)
    }
}

/// Extract optional leading `-- @db: <name>` directive from a `.sql` file.
fn parse_sql_db_directive(sql: &str) -> Option<String> {
    for raw_line in sql.lines() {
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
        let (name, value) = match directive.split_once(':') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
            None => match directive.split_once(char::is_whitespace) {
                Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim()),
                None => continue,
            },
        };
        if name == "db" && !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

// --- Type & code generation --------------------------------------------------

#[derive(Clone, Copy)]
enum QueryMode {
    Record,
    AsStruct,
    Scalar,
}

fn param_tag_tokens(sql_type: &str) -> Result<TokenStream2, String> {
    if let Some(elem) = sql_type.strip_suffix("[]") {
        let inner = param_tag_tokens(elem)?;
        return Ok(quote! { ::ldp_client::typed::tags::ArrayTag<#inner> });
    }
    Ok(match sql_type {
        "bool" => quote! { ::ldp_client::typed::tags::BoolTag },
        "int" => quote! { ::ldp_client::typed::tags::IntTag },
        "float" => quote! { ::ldp_client::typed::tags::FloatTag },
        "text" => quote! { ::ldp_client::typed::tags::TextTag },
        "bytes" => quote! { ::ldp_client::typed::tags::BytesTag },
        "uuid" => quote! { ::ldp_client::typed::tags::UuidTag },
        "decimal" => quote! { ::ldp_client::typed::tags::DecimalTag },
        "date" => quote! { ::ldp_client::typed::tags::DateTag },
        "time" => quote! { ::ldp_client::typed::tags::TimeTag },
        "timestamp" => quote! { ::ldp_client::typed::tags::TimestampTag },
        "timestamptz" => quote! { ::ldp_client::typed::tags::TimestampTzTag },
        "interval" => quote! { ::ldp_client::typed::tags::IntervalTag },
        "json" => quote! { ::ldp_client::typed::tags::JsonTag },
        other => return Err(format!("unsupported SQL parameter type '{other}'")),
    })
}

fn column_base_type_tokens(sql_type: &str) -> Result<TokenStream2, String> {
    if let Some(elem) = sql_type.strip_suffix("[]") {
        let inner = column_base_type_tokens(elem)?;
        return Ok(quote! { ::std::vec::Vec<#inner> });
    }
    Ok(match sql_type {
        "bool" => quote! { bool },
        "int" => quote! { i64 },
        "float" => quote! { f64 },
        "text" | "interval" => quote! { ::std::string::String },
        "bytes" => quote! { ::std::vec::Vec<u8> },
        "uuid" => {
            if cfg!(feature = "uuid") {
                quote! { ::ldp_client::types::Uuid }
            } else {
                quote! { ::std::string::String }
            }
        }
        "decimal" => {
            if cfg!(feature = "decimal") {
                quote! { ::ldp_client::types::Decimal }
            } else {
                quote! { ::std::string::String }
            }
        }
        "date" => {
            if cfg!(feature = "jiff") {
                quote! { ::ldp_client::types::Date }
            } else {
                quote! { ::std::string::String }
            }
        }
        "time" => {
            if cfg!(feature = "jiff") {
                quote! { ::ldp_client::types::Time }
            } else {
                quote! { ::std::string::String }
            }
        }
        "timestamp" => {
            if cfg!(feature = "jiff") {
                quote! { ::ldp_client::types::DateTime }
            } else {
                quote! { ::std::string::String }
            }
        }
        "timestamptz" => {
            if cfg!(feature = "jiff") {
                quote! { ::ldp_client::types::Timestamp }
            } else {
                quote! { ::std::string::String }
            }
        }
        "json" => {
            if cfg!(feature = "json") {
                quote! { ::ldp_client::types::JsonValue }
            } else {
                quote! { ::std::string::String }
            }
        }
        other => return Err(format!("unsupported SQL column type '{other}'")),
    })
}

fn column_type_tokens(col: &DescribedColumn, span: Span) -> Result<TokenStream2, Error> {
    let base = if let Some(ovr) = &col.type_override {
        match ovr.as_str() {
            // Cross-client Bun int shorthands work cleanly in shared `.sql` files too.
            "bigint" => quote! { i64 },
            "string" => quote! { ::std::string::String },
            "number" => {
                if col.sql_type == "float" {
                    quote! { f64 }
                } else {
                    quote! { i64 }
                }
            }
            _ => {
                let ty: Type = syn::parse_str(ovr).map_err(|e| {
                    Error::new(
                        span,
                        format!("invalid Rust type override `{ovr}` on column '{}': {e}", col.name),
                    )
                })?;
                // If user already wrote `Option<...>` explicitly, don't double-wrap.
                let already_opt = ovr.trim_start().starts_with("Option<")
                    || ovr.trim_start().starts_with("::core::option::Option<")
                    || ovr.trim_start().starts_with("std::option::Option<");
                if already_opt {
                    return Ok(quote! { #ty });
                }
                quote! { #ty }
            }
        }
    } else {
        column_base_type_tokens(&col.sql_type).map_err(|e| Error::new(span, e))?
    };

    if col.nullable {
        Ok(quote! { ::core::option::Option<#base> })
    } else {
        Ok(base)
    }
}

fn column_ident(name: &str, span: Span) -> Result<Ident, Error> {
    if name.is_empty() {
        return Err(Error::new(span, "unnamed output column; add an `AS <name>` alias"));
    }
    if let Ok(id) = syn::parse_str::<Ident>(name) {
        return Ok(id);
    }
    // Check if it is a valid raw identifier (e.g. `type`, `match`, `in`, `ref`).
    let raw_candidate = format!("r#{name}");
    if let Ok(id) = syn::parse_str::<Ident>(&raw_candidate) {
        return Ok(id);
    }
    Err(Error::new(
        span,
        format!(
            "column name '{name}' is not a valid Rust identifier; rename it with `AS <alias>`"
        ),
    ))
}

fn expand_query_macro(input: QueryInput, mode: QueryMode, from_file: bool) -> TokenStream {
    match expand_query_inner(input, mode, from_file) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

fn expand_query_inner(input: QueryInput, mode: QueryMode, from_file: bool) -> syn::Result<TokenStream2> {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .map_err(|_| Error::new(Span::call_site(), "CARGO_MANIFEST_DIR is not set"))?;
    let sql_span = input.sql_or_path.span();

    let mut tracked_files: Vec<String> = Vec::new();
    let (raw_sql, file_db_directive) = if from_file {
        let rel = input.sql_or_path.value();
        let abs = manifest_dir.join(&rel);
        let content = fs::read_to_string(&abs).map_err(|e| {
            Error::new(sql_span, format!("failed to read SQL file '{}': {e}", abs.display()))
        })?;
        tracked_files.push(abs.to_string_lossy().into_owned());
        let dir_db = parse_sql_db_directive(&content);
        (content, dir_db)
    } else {
        (input.sql_or_path.value(), None)
    };

    let cfg = load_config(&manifest_dir).map_err(|e| Error::new(sql_span, e))?;
    if let Some(toml_path) = &cfg.toml_path {
        tracked_files.push(toml_path.to_string_lossy().into_owned());
    }

    let (database, explicit_db) = if let Some(db_lit) = &input.db_override {
        (db_lit.value(), true)
    } else if let Some(db_dir) = file_db_directive {
        (db_dir, true)
    } else if let Some(default_db) = &cfg.database {
        (default_db.clone(), false)
    } else {
        return Err(Error::new(
            sql_span,
            "no default database configured: set `database = \"...\"` in ldp.toml, set LDP_DATABASE, or pass `db = \"...\"`",
        ));
    };

    let (described, cache_dep) =
        describe_via_cache_or_server(&cfg, &database, &raw_sql).map_err(|e| Error::new(sql_span, e))?;
    if let Some(p) = cache_dep {
        tracked_files.push(p.to_string_lossy().into_owned());
    }

    // Verify parameter count matches `$1..$N`.
    if input.args.len() != described.params.len() {
        let expected_list: Vec<String> = described
            .params
            .iter()
            .map(|p| format!("${}: {}", p.index, p.sql_type))
            .collect();
        return Err(Error::new(
            sql_span,
            format!(
                "query expects {} parameter(s) ({}), got {}",
                described.params.len(),
                if expected_list.is_empty() { "none".into() } else { expected_list.join(", ") },
                input.args.len()
            ),
        ));
    }

    // Build compile-time type-checked parameter vector expression.
    let mut param_exprs = Vec::with_capacity(input.args.len());
    for (arg, p) in input.args.iter().zip(&described.params) {
        let tag = param_tag_tokens(&p.sql_type).map_err(|e| Error::new(sql_span, e))?;
        param_exprs.push(quote! {
            ::ldp_client::typed::encode_param::<#tag, _>(&(#arg))?
        });
    }
    let params_block = if param_exprs.is_empty() {
        quote! { ::core::result::Result::Ok(::std::vec::Vec::new()) }
    } else {
        quote! {
            (|| -> ::core::result::Result<::std::vec::Vec<::ldp_client::sqlwire::SqlValue>, ::ldp_client::Error> {
                ::core::result::Result::Ok(::std::vec![#(#param_exprs),*])
            })()
        }
    };

    let clean_sql = &described.sql;
    let read_only = described.read_only;
    let col_count = described.columns.len();

    let track_consts: Vec<TokenStream2> = tracked_files
        .iter()
        .map(|p| quote! { const _: &[u8] = ::core::include_bytes!(#p); })
        .collect();

    match mode {
        QueryMode::Scalar => {
            if col_count != 1 {
                return Err(Error::new(
                    sql_span,
                    format!("query_scalar! expects exactly 1 output column, got {col_count}"),
                ));
            }
            let col = &described.columns[0];
            let col_ty = column_type_tokens(col, sql_span)?;
            let col_name = &col.name;
            Ok(quote! {
                {
                    #(#track_consts)*
                    ::ldp_client::TypedQuery::<#col_ty, #read_only>::__new(
                        #database,
                        #explicit_db,
                        #clean_sql,
                        #params_block,
                        |__row: ::std::vec::Vec<::ldp_client::sqlwire::SqlValue>| -> ::core::result::Result<#col_ty, ::ldp_client::Error> {
                            if __row.len() != 1usize {
                                return ::core::result::Result::Err(::ldp_client::Error::Invalid(
                                    ::std::format!("expected 1 column, got {}", __row.len())
                                ));
                            }
                            let mut __it = __row.into_iter();
                            ::ldp_client::typed::decode_column::<#col_ty>(#col_name, __it.next().unwrap())
                        },
                    )
                }
            })
        }
        QueryMode::AsStruct => {
            let target_ty = input.as_type.expect("AsStruct mode has type");
            if col_count == 0 {
                return Err(Error::new(
                    sql_span,
                    "query_as! requires a statement that returns columns (e.g. SELECT or RETURNING)",
                ));
            }
            let mut seen = HashSet::new();
            let mut field_inits = Vec::with_capacity(col_count);
            for col in &described.columns {
                if !seen.insert(col.name.clone()) {
                    return Err(Error::new(
                        sql_span,
                        format!("duplicate output column '{}'; rename one with `AS`", col.name),
                    ));
                }
                let ident = column_ident(&col.name, sql_span)?;
                let col_ty = column_type_tokens(col, sql_span)?;
                let col_name = &col.name;
                field_inits.push(quote! {
                    #ident: ::ldp_client::typed::decode_column::<#col_ty>(#col_name, __it.next().unwrap())?
                });
            }
            Ok(quote! {
                {
                    #(#track_consts)*
                    ::ldp_client::TypedQuery::<#target_ty, #read_only>::__new(
                        #database,
                        #explicit_db,
                        #clean_sql,
                        #params_block,
                        |__row: ::std::vec::Vec<::ldp_client::sqlwire::SqlValue>| -> ::core::result::Result<#target_ty, ::ldp_client::Error> {
                            if __row.len() != #col_count {
                                return ::core::result::Result::Err(::ldp_client::Error::Invalid(
                                    ::std::format!("expected {} columns, got {}", #col_count, __row.len())
                                ));
                            }
                            let mut __it = __row.into_iter();
                            ::core::result::Result::Ok(#target_ty {
                                #(#field_inits),*
                            })
                        },
                    )
                }
            })
        }
        QueryMode::Record => {
            if col_count == 0 {
                return Ok(quote! {
                    {
                        #(#track_consts)*
                        ::ldp_client::TypedQuery::<(), #read_only>::__new(
                            #database,
                            #explicit_db,
                            #clean_sql,
                            #params_block,
                            |__row: ::std::vec::Vec<::ldp_client::sqlwire::SqlValue>| -> ::core::result::Result<(), ::ldp_client::Error> {
                                let _ = __row;
                                ::core::result::Result::Ok(())
                            },
                        )
                    }
                });
            }
            let record_ident = format_ident!("__LdpRecord");
            let mut seen = HashSet::new();
            let mut field_defs = Vec::with_capacity(col_count);
            let mut field_inits = Vec::with_capacity(col_count);
            for col in &described.columns {
                if !seen.insert(col.name.clone()) {
                    return Err(Error::new(
                        sql_span,
                        format!("duplicate output column '{}'; rename one with `AS`", col.name),
                    ));
                }
                let ident = column_ident(&col.name, sql_span)?;
                let col_ty = column_type_tokens(col, sql_span)?;
                let col_name = &col.name;
                field_defs.push(quote! { pub #ident: #col_ty });
                field_inits.push(quote! {
                    #ident: ::ldp_client::typed::decode_column::<#col_ty>(#col_name, __it.next().unwrap())?
                });
            }
            Ok(quote! {
                {
                    #(#track_consts)*
                    #[derive(::core::fmt::Debug)]
                    #[allow(non_snake_case)]
                    struct #record_ident {
                        #(#field_defs),*
                    }
                    ::ldp_client::TypedQuery::<#record_ident, #read_only>::__new(
                        #database,
                        #explicit_db,
                        #clean_sql,
                        #params_block,
                        |__row: ::std::vec::Vec<::ldp_client::sqlwire::SqlValue>| -> ::core::result::Result<#record_ident, ::ldp_client::Error> {
                            if __row.len() != #col_count {
                                return ::core::result::Result::Err(::ldp_client::Error::Invalid(
                                    ::std::format!("expected {} columns, got {}", #col_count, __row.len())
                                ));
                            }
                            let mut __it = __row.into_iter();
                            ::core::result::Result::Ok(#record_ident {
                                #(#field_inits),*
                            })
                        },
                    )
                }
            })
        }
    }
}

pub fn query(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputNoType);
    expand_query_macro(parsed.0, QueryMode::Record, false)
}

pub fn query_as(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputWithType);
    expand_query_macro(parsed.0, QueryMode::AsStruct, false)
}

pub fn query_scalar(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputNoType);
    expand_query_macro(parsed.0, QueryMode::Scalar, false)
}

pub fn query_file(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputNoType);
    expand_query_macro(parsed.0, QueryMode::Record, true)
}

pub fn query_file_as(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputWithType);
    expand_query_macro(parsed.0, QueryMode::AsStruct, true)
}

pub fn query_file_scalar(input: TokenStream) -> TokenStream {
    let parsed = syn::parse_macro_input!(input as QueryInputNoType);
    expand_query_macro(parsed.0, QueryMode::Scalar, true)
}

#[cfg(test)]
mod config_tests {
    use super::*;

    #[test]
    fn seeds_come_as_a_string_or_a_toml_array() {
        assert_eq!(seed_list("a:7423,b:7423?pin=X"), vec!["a:7423", "b:7423?pin=X"]);
        assert_eq!(seed_list(r#"["a:7423", "b:7423?pin=X"]"#), vec!["a:7423", "b:7423?pin=X"]);
        assert!(seed_list("").is_empty());
    }

    #[test]
    fn dotenv_lines_parse_and_later_files_win() {
        let mut out = HashMap::new();
        parse_dotenv_into("# c\nLDP_SEEDS=127.0.0.1:7423?pin=A\nexport LDP_TOKEN=\"ldp_1_x\"\nbad line\n", &mut out);
        parse_dotenv_into("LDP_SEEDS='127.0.0.1:27423?pin=B' # local\nLDP_NAMESPACE=shop # trailing\n", &mut out);
        assert_eq!(out["LDP_SEEDS"], "127.0.0.1:27423?pin=B");
        assert_eq!(out["LDP_TOKEN"], "ldp_1_x");
        assert_eq!(out["LDP_NAMESPACE"], "shop");
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn normalize_sql_collapses_ascii_whitespace_and_trims() {
        assert_eq!(
            normalize_sql("  SELECT\n\tid,   email\r\n  FROM users\n  WHERE id = $1  "),
            "SELECT id, email FROM users WHERE id = $1"
        );
        assert_eq!(
            sha256_hex(&normalize_sql("SELECT id FROM users")),
            sha256_hex(&normalize_sql("\n  SELECT\n    id\n  FROM   users\t\n"))
        );
        assert_eq!(normalize_sql("   \t\r\n  "), "");
    }
}
