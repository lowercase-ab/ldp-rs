//! Export the agent skill (the Markdown that teaches a coding agent to use
//! ldp) from a running server into a folder, without the `ldp` binary.
//!
//! [`export_from`] asks over a connected [`Client`](crate::Client), so the
//! connection string (`LDP_SEEDS`) is all it needs, the same as migrations:
//!
//! ```no_run
//! // src/bin/skill.rs
//! #[tokio::main(flavor = "current_thread")]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // LDP_SEEDS, LDP_NAMESPACE, LDP_TOKEN:
//!     let client = ldp_client::Client::connect(ldp_client::Options::from_env()?).await?;
//!     let written = ldp_client::skill::export_from(&client, ".claude/skills/ldp").await?;
//!     println!("wrote {} files of the ldp skill", written.len());
//!     Ok(())
//! }
//! ```
//!
//! [`export`] fetches the same files from a node's data port (`http://…:7422`)
//! without a token, for when only that port is reachable.
//!
//! The files match what `ldp skill export` writes for the server's release:
//! `SKILL.md`, one file per client and topic, and `index.json`, with links
//! relative to the folder. Nothing is secret.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The longest any one request may take.
const TIMEOUT: Duration = Duration::from_secs(15);

/// Write the skill served by the node at `url` (its data port, e.g.
/// `http://127.0.0.1:7422`) into `dir`, creating it if missing and replacing
/// files with the same names. Returns the paths written.
///
/// Only plain `http://` URLs are supported; an ldp node's data port speaks
/// plain HTTP unless a proxy fronts it.
pub async fn export(url: &str, dir: impl AsRef<Path>) -> io::Result<Vec<PathBuf>> {
    let dir = dir.as_ref();
    let target = Target::parse(url)?;
    let names = target.get("/skill/index.txt").await?;
    let names: Vec<String> = String::from_utf8(names)
        .map_err(|_| invalid(format!("{url}/skill/index.txt is not text")))?
        .lines()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect();
    if names.is_empty() {
        return Err(invalid(format!("{url}/skill/index.txt lists no files")));
    }
    for name in &names {
        if !safe_name(name) {
            return Err(invalid(format!("{url}/skill/index.txt lists an unsafe file name {name:?}")));
        }
    }
    std::fs::create_dir_all(dir)?;
    let mut written = Vec::with_capacity(names.len());
    for name in names {
        let body = target.get(&format!("/skill/{name}?export")).await?;
        let path = dir.join(&name);
        std::fs::write(&path, body)
            .map_err(|e| io::Error::new(e.kind(), format!("writing {}: {e}", path.display())))?;
        written.push(path);
    }
    Ok(written)
}

/// Write the skill of the node `client` is connected to into `dir`,
/// creating it if missing and replacing files with the same names. Returns
/// the paths written. Needs a node that serves the skill over the client
/// protocol; with an older one, use [`export`] with its data port.
pub async fn export_from(client: &crate::Client, dir: impl AsRef<Path>) -> Result<Vec<PathBuf>, crate::Error> {
    let get = |name: String| async move {
        let answer = client.admin_request("GET", &format!("skill/{name}"), bytes::Bytes::new()).await?;
        if answer.status != 200 {
            return Err(crate::Error::Invalid(format!(
                "the node answered {} for skill/{name}{}",
                answer.status,
                if answer.status == 404 {
                    " (older nodes: use ldp_client::skill::export with the data port)"
                } else {
                    ""
                }
            )));
        }
        Ok(answer.body)
    };
    let names = get("index.txt".into()).await?;
    let names: Vec<String> =
        String::from_utf8_lossy(&names).lines().map(str::trim).filter(|n| !n.is_empty()).map(str::to_string).collect();
    if names.is_empty() {
        return Err(crate::Error::Invalid("the node's skill index lists no files".into()));
    }
    if let Some(bad) = names.iter().find(|n| !safe_name(n)) {
        return Err(crate::Error::Invalid(format!("the node's skill index lists an unsafe file name {bad:?}")));
    }
    let dir = dir.as_ref();
    let io = |e: io::Error| crate::Error::Invalid(e.to_string());
    std::fs::create_dir_all(dir).map_err(io)?;
    let mut written = Vec::with_capacity(names.len());
    for name in names {
        let body = get(name.clone()).await?;
        let path = dir.join(&name);
        std::fs::write(&path, &body).map_err(|e| crate::Error::Invalid(format!("writing {}: {e}", path.display())))?;
        written.push(path);
    }
    Ok(written)
}

/// A plain file name: no folders, no `..`, nothing a server could use to
/// write outside the folder.
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Target {
    url: String,
    host: String,
    port: u16,
    /// Path prefix of the URL, without a trailing slash.
    prefix: String,
}

impl Target {
    fn parse(url: &str) -> io::Result<Self> {
        let url = url.trim().trim_end_matches('/');
        let rest = url.strip_prefix("http://").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, format!("{url}: only http:// data-port URLs are supported"))
        })?;
        let (authority, prefix) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, String::new()),
        };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (h, p) = v6.split_once(']').ok_or_else(|| bad_url(url))?;
            (h.to_string(), p.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), Some(p)),
                None => (authority.to_string(), None),
            }
        };
        let port = match port {
            Some(p) => p.parse().map_err(|_| bad_url(url))?,
            None => 80,
        };
        if host.is_empty() {
            return Err(bad_url(url));
        }
        Ok(Self { url: url.to_string(), host, port, prefix })
    }

    async fn get(&self, path: &str) -> io::Result<Vec<u8>> {
        tokio::time::timeout(TIMEOUT, self.get_inner(path)).await.map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, format!("{}{path}: no answer in {}s", self.url, TIMEOUT.as_secs()))
        })?
    }

    async fn get_inner(&self, path: &str) -> io::Result<Vec<u8>> {
        let where_ = format!("{}{path}", self.url);
        let host_header = if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        };
        // HTTP/1.0: the answer is never chunked and ends when the server closes.
        let req = format!("GET {}{path} HTTP/1.0\r\nHost: {host_header}\r\nAccept: */*\r\n\r\n", self.prefix);
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| io::Error::new(e.kind(), format!("cannot reach ldp at {}: {e}", self.url)))?;
        stream.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| invalid(format!("{where_}: malformed HTTP response")))?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let body = raw[split + 4..].to_vec();
        if status != 200 {
            let hint = if status == 404 { " (is this the data port of an ldp node with the skill on it?)" } else { "" };
            return Err(io::Error::other(format!("{where_}: HTTP {status}{hint}")));
        }
        Ok(body)
    }
}

fn bad_url(url: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, format!("{url} is not an http://host:port URL"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_parse() {
        let t = Target::parse("http://127.0.0.1:7422/").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.prefix.as_str()), ("127.0.0.1", 7422, ""));
        let t = Target::parse("http://[::1]:7422/ldp").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.prefix.as_str()), ("::1", 7422, "/ldp"));
        let t = Target::parse("http://ldp.internal").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("ldp.internal", 80));
        assert!(Target::parse("https://ldp.example.com").is_err());
        assert!(Target::parse("http://:7422").is_err());
    }

    #[test]
    fn only_plain_names_are_written() {
        assert!(safe_name("SKILL.md"));
        assert!(safe_name("index.json"));
        assert!(!safe_name("../x.md"));
        assert!(!safe_name("a/b.md"));
        assert!(!safe_name(".bashrc"));
        assert!(!safe_name(""));
    }

    /// A one-shot HTTP server answering each request from `files`.
    async fn serve(files: Vec<(&'static str, &'static str)>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else { return };
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                let path = line.split_whitespace().nth(1).unwrap_or("");
                let answer = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, body)) => format!("HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
                    None => "HTTP/1.0 404 Not Found\r\n\r\n".to_string(),
                };
                s.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn export_writes_every_listed_file() {
        let url = serve(vec![
            ("/skill/index.txt", "SKILL.md\nbun.md\nindex.json\n"),
            ("/skill/SKILL.md?export", "root"),
            ("/skill/bun.md?export", "bun"),
            ("/skill/index.json?export", "{}\n"),
        ])
        .await;
        let dir = std::env::temp_dir().join(format!("ldp-client-skill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let written = export(&url, dir.join("nested")).await.unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(std::fs::read_to_string(dir.join("nested/SKILL.md")).unwrap(), "root");
        assert_eq!(std::fs::read_to_string(dir.join("nested/index.json")).unwrap(), "{}\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_missing_skill_is_an_error() {
        let url = serve(vec![]).await;
        let err = export(&url, std::env::temp_dir().join("ldp-client-skill-none")).await.unwrap_err();
        assert!(err.to_string().contains("HTTP 404"), "{err}");
    }
}
