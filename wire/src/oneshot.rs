//! One blocking request over the client protocol: dial a seed, open pinned
//! TLS, `CONNECT` to a namespace with a token, send one `ADMIN_REQ` and wait
//! for its `ADMIN_RESP`. For build tools (the compile-time query macros),
//! which run without an async runtime and make a handful of requests.
//!
//! The frames are encoded here by hand, byte for byte as `ldp_client::proto`
//! encodes them; `ldp-client`'s tests check the two stay the same.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// The newest protocol version spoken here (`ldp_client::proto::VERSION`).
pub const VERSION: u16 = 21;
/// The oldest protocol version spoken here (`ldp_client::proto::MIN_VERSION`).
pub const MIN_VERSION: u16 = 21;

pub const T_CONNECT: u8 = 0x01;
pub const T_PING: u8 = 0x05;
pub const T_PONG: u8 = 0x06;
pub const T_CONNECTED: u8 = 0x10;
pub const T_ERR: u8 = 0x13;
pub const T_ADMIN_REQ: u8 = 0x2c;
pub const T_ADMIN_RESP: u8 = 0x2d;

/// Largest frame accepted from the server.
const MAX_FRAME: usize = 64 * 1024 * 1024;

/// Where and as whom to send a request.
#[derive(Clone, Debug)]
pub struct Target {
    /// The connection string, split on commas: `host:7423`, …, the last with
    /// `?pin=…` (see [`crate::tls::split_pin`]).
    pub seeds: Vec<String>,
    pub namespace: String,
    /// An API token (`ldp_<id>_<secret>`).
    pub token: String,
    /// The name the node logs for this connection.
    pub client_name: String,
    /// How long dialing, the handshake and the answer may each take.
    pub timeout: Duration,
}

/// A node's answer: an HTTP-like status and the body (JSON for most paths).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Send `method path` with `body` to the namespace, trying each seed in turn
/// until one answers. The error names every seed tried and why it failed.
pub fn request(target: &Target, method: &str, path: &str, body: &[u8]) -> Result<Answer, String> {
    let (addrs, pin) = crate::tls::split_pin(&target.seeds)?;
    let pin = pin.ok_or_else(|| {
        "the connection string has no ?pin= (copy it from the ldp UI's Connect page or `ldp token create`)".to_string()
    })?;
    if addrs.is_empty() {
        return Err("the connection string names no address".into());
    }
    let config = Arc::new(crate::tls::pinned_config(&pin));
    let mut errors = Vec::new();
    for addr in &addrs {
        match request_one(addr, &config, target, method, path, body) {
            Ok(answer) => return Ok(answer),
            // Refused by the cluster itself: another seed answers the same.
            Err(Failure::Refused(msg)) => return Err(format!("{addr}: {msg}")),
            Err(Failure::Io(msg)) => errors.push(format!("{addr}: {msg}")),
        }
    }
    Err(format!("no ldp node answered ({})", errors.join("; ")))
}

enum Failure {
    /// The node could not be reached or spoke nonsense: try the next seed.
    Io(String),
    /// The node refused the connection (token, namespace, version).
    Refused(String),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Failure::Io(e.to_string())
    }
}

fn request_one(
    addr: &str,
    config: &Arc<rustls::ClientConfig>,
    target: &Target,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Answer, Failure> {
    let sock = addr
        .to_socket_addrs()
        .map_err(|e| Failure::Io(format!("cannot resolve: {e}")))?
        .next()
        .ok_or_else(|| Failure::Io("resolves to no address".into()))?;
    let tcp = TcpStream::connect_timeout(&sock, target.timeout)?;
    tcp.set_nodelay(true).ok();
    tcp.set_read_timeout(Some(target.timeout))?;
    tcp.set_write_timeout(Some(target.timeout))?;
    let conn = rustls::ClientConnection::new(config.clone(), crate::tls::server_name())
        .map_err(|e| Failure::Io(e.to_string()))?;
    let mut stream = rustls::StreamOwned::new(conn, tcp);

    let mut out = Vec::with_capacity(256 + body.len());
    encode_connect(&mut out, &target.namespace, &target.token, &target.client_name);
    stream.write_all(&out)?;
    stream.flush()?;
    let (t, frame) = read_frame(&mut stream)?;
    match t {
        T_CONNECTED => {
            let version = frame.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
            match version {
                Some(v) if (MIN_VERSION..=VERSION).contains(&v) => {}
                Some(v) => {
                    return Err(Failure::Refused(format!(
                        "the node negotiated protocol version {v}, this build speaks {MIN_VERSION}..={VERSION}"
                    )));
                }
                None => return Err(Failure::Io("truncated CONNECTED frame".into())),
            }
        }
        T_ERR => return Err(decode_err(&frame)),
        other => return Err(Failure::Io(format!("unexpected frame {other:#04x} in answer to CONNECT"))),
    }

    const ID: u32 = 1;
    out.clear();
    encode_admin_req(&mut out, ID, method, path, body);
    stream.write_all(&out)?;
    stream.flush()?;
    loop {
        let (t, frame) = read_frame(&mut stream)?;
        match t {
            T_ADMIN_RESP => {
                let (id, answer) =
                    decode_admin_resp(&frame).ok_or_else(|| Failure::Io("truncated ADMIN_RESP".into()))?;
                if id == ID {
                    return Ok(answer);
                }
            }
            T_ERR => return Err(decode_err(&frame)),
            T_PING => {
                out.clear();
                out.extend_from_slice(&1u32.to_be_bytes());
                out.push(T_PONG);
                stream.write_all(&out)?;
                stream.flush()?;
            }
            // NODES, ROUTES and the like: not for this request.
            _ => {}
        }
    }
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let len = s.len().min(u16::MAX as usize);
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(&s.as_bytes()[..len]);
}

fn begin(out: &mut Vec<u8>, t: u8) -> usize {
    let at = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, t]);
    at
}

fn end(out: &mut [u8], at: usize) {
    let len = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&len.to_be_bytes());
}

/// A `CONNECT` frame with token auth and no optional features.
pub fn encode_connect(out: &mut Vec<u8>, namespace: &str, token: &str, client_name: &str) {
    let at = begin(out, T_CONNECT);
    out.extend_from_slice(&MIN_VERSION.to_be_bytes());
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    put_str(out, namespace);
    out.push(1); // token auth
    put_str(out, token);
    put_str(out, client_name);
    end(out, at);
}

/// An `ADMIN_REQ` frame.
pub fn encode_admin_req(out: &mut Vec<u8>, id: u32, method: &str, path: &str, body: &[u8]) {
    let at = begin(out, T_ADMIN_REQ);
    out.extend_from_slice(&id.to_be_bytes());
    put_str(out, method);
    put_str(out, path);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    end(out, at);
}

/// `(id, answer)` of an `ADMIN_RESP` frame's body (after its type byte).
pub fn decode_admin_resp(b: &[u8]) -> Option<(u32, Answer)> {
    let id = u32::from_be_bytes(b.get(..4)?.try_into().ok()?);
    let status = u16::from_be_bytes(b.get(4..6)?.try_into().ok()?);
    let n = u32::from_be_bytes(b.get(6..10)?.try_into().ok()?) as usize;
    let body = b.get(10..10usize.checked_add(n)?)?.to_vec();
    Some((id, Answer { status, body }))
}

/// An `ERR` frame: refused (wrong token, namespace, permission or version,
/// which every node answers alike) or a node that cannot serve now.
fn decode_err(b: &[u8]) -> Failure {
    let code = b.get(..2).map(|c| u16::from_be_bytes([c[0], c[1]])).unwrap_or(0);
    let msg = b
        .get(2..4)
        .map(|n| u16::from_be_bytes([n[0], n[1]]) as usize)
        .and_then(|n| b.get(4..4 + n))
        .map(|m| String::from_utf8_lossy(m).into_owned())
        .unwrap_or_else(|| "the node refused the connection".into());
    // ERR_AUTH, ERR_PERMISSION, ERR_VERSION (`ldp_client::proto`).
    if matches!(code, 1 | 2 | 9) { Failure::Refused(msg) } else { Failure::Io(msg) }
}

/// One frame: its type and the body after it.
fn read_frame(r: &mut impl Read) -> Result<(u8, Vec<u8>), Failure> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(Failure::Io(format!("invalid frame length {len}")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let t = buf[0];
    buf.remove(0);
    Ok((t, buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_resp_round_trips_and_rejects_truncation() {
        let mut b = Vec::new();
        b.extend_from_slice(&7u32.to_be_bytes());
        b.extend_from_slice(&200u16.to_be_bytes());
        b.extend_from_slice(&2u32.to_be_bytes());
        b.extend_from_slice(b"{}");
        assert_eq!(decode_admin_resp(&b), Some((7, Answer { status: 200, body: b"{}".to_vec() })));
        assert_eq!(decode_admin_resp(&b[..b.len() - 1]), None);
    }

    #[test]
    fn a_connection_string_without_a_pin_is_refused_before_dialing() {
        let target = Target {
            seeds: vec!["127.0.0.1:1".into()],
            namespace: "ns".into(),
            token: "t".into(),
            client_name: "test".into(),
            timeout: Duration::from_millis(10),
        };
        let err = request(&target, "GET", "kvs", b"").unwrap_err();
        assert!(err.contains("pin="), "{err}");
    }
}
