//! The ldp client wire protocol: length-prefixed binary frames over TCP.
//!
//! ```text
//! frame   = u32 length (big endian, of everything after it) | u8 type | body
//! str     = u16 length | UTF-8 bytes
//! nodes   = u16 count | (str name | u8 n | (str client host:port)*n | u8 roles)*
//!           roles: bits 1 key-values, 2 queues, 4 search, 8 db
//! headers = u16 count | (str name | str value)*
//! reply   = str subject to reply to, empty for none
//!
//! client -> server
//!   CONNECT   0x01  u16 min_version | u16 max_version | u64 features
//!                   | str namespace | u8 auth kind
//!                   | (1: str token) or (2: str user | str password) | str client name
//!   PUB       0x02  str subject | reply | headers | payload (rest of the frame)
//!   SUB       0x03  u32 sid | str pattern
//!   UNSUB     0x04  u32 sid
//! server -> client
//!   CONNECTED 0x10  u16 version | u64 features
//!                   | str cluster | str node | u8 role | u32 max payload | nodes
//!   MSG       0x11  u32 sid | str subject | reply | headers | payload (rest of the frame)
//!   NODES     0x12  nodes
//!   ROUTES    0x14  u64 epoch | u16 count | (u8 component | str name | str leader node | u16 reader count | str reader node*)*
//!                   component: 1 key-value, 2 queue, 3 locks, 4 database, 5 search;
//!                   leader empty: none right now (or search, which spreads reads across readers)
//!   ERR       0x13  u16 code | str message
//! both ways
//!   PING      0x05
//!   PONG      0x06
//!
//! key-values (request and answer, matched by request id)
//!   KV_REQ    0x20  u32 request id | str key-value name | op
//!   KV_RESP   0x21  u32 request id | reply
//!
//!   bytes = u16 length | bytes          (keys)
//!   blob  = u32 length | bytes          (values)
//!   expect = u8 present | u64 version   (0: the key must not exist)
//!   ttl    = u8 present | u32 seconds   (absent: the key-value's own; 0: forever)
//!
//!   op    1 GET      bytes key (7: stale read from any replica)
//!         2 PUT      bytes key | expect | ttl | headers | blob value (bit 0x80: sync to disk before ack)
//!         3 DELETE   bytes key | expect (bit 0x80: sync to disk before ack)
//!         5 SCAN     bytes start | bytes end | u32 limit   (empty end: no upper bound; 8: stale)
//!         6 BATCH    u16 count | (str key-value | bytes key | u8 delete | expect | ttl | headers | blob value)* (bit 0x80: sync)
//!   reply 0 ERROR    u8 code | str message
//!         1 VALUE    u8 found | (u64 version | u64 time | headers | blob value)
//!         2 VERSION  u64 version
//!         3 VERSIONS u16 count | u64 version*
//!         5 ENTRIES  u8 more | u32 count | (bytes key | u64 version | u64 time | headers | blob value)*
//!
//! queues (request and answer, matched by request id; errors as for key-values)
//!   Q_REQ     0x22  u32 request id | str queue name | op
//!   Q_RESP    0x23  u32 request id | reply
//!
//!   op    1 PUBLISH  str subject | reply | str message id | headers | blob payload (bit 0x80: sync to disk before ack)
//!                    (queue name unused: publishes to the subject and waits
//!                    until every queue collecting it has stored the message)
//!         2 FETCH    str consumer | u16 max | u32 wait ms | u8 from new | str filter
//!         3 ACK      str consumer | u16 count | u64 seq* (bit 0x80: persist and sync floor before ack)
//!         4 NACK     str consumer | u32 delay ms | u16 count | u64 seq*
//!         5 EXTEND   str consumer | u32 extend ms (0: queue ack_wait) | u16 count | u64 seq*
//!   reply 0 ERROR    u8 code | str message
//!         1 STORED   u16 queues that stored it | u32 subscribers and nodes reached
//!         2 MESSAGES u8 missed | (u64 from | u64 to)
//!                    | u16 count | (u64 seq | u64 time | u32 deliveries | str subject | reply | headers | blob payload)*
//!         3 OK
//!
//! search (request and answer, matched by request id): native binary search
//! operations (`SearchOp` / `SearchReply`, see [`crate::searchwire`]), for
//! the connection's namespace and as its credentials
//!   SEARCH_REQ   0x24  u32 request id | body (`SearchOp` binary bytes)
//!   SEARCH_RESP  0x25  u32 request id | body (`SearchReply` binary bytes; single-frame fast path)
//!   SEARCH_CHUNK 0x2e  u32 request id | u8 flags (1: final) | body slice (chunked `SearchReply`)
//!
//! sql (request and answer, matched by request id): what the HTTP SQL API
//! (`POST /v1/namespaces/<namespace>/databases/<database>/sql`) does, for
//! the connection's namespace and as its credentials, with binary bodies
//! (typed parameters and rows; see [`crate::sqlwire`])
//!   SQL_REQ     0x28  u32 request id | str database | blob body (flags,
//!               session, sql, parameters; flag 2: stale read)
//!   SQL_RESP    0x29  u32 request id | u16 HTTP status | blob body (results
//!               and session, or SQLSTATE and message; single-frame fast path)
//!   SQL_CHUNK   0x2a  u32 request id | u8 kind | body (row-batch streaming
//!               chunk for large answers; see [`crate::sqlwire`])
//!   SQL_CANCEL  0x2b  u32 request id (client hint to abort an in-flight
//!               chunked SQL stream)
//!
//! namespace admin (request and answer, matched by request id): the namespace
//! resource endpoints on the data HTTP API (`/v1/namespaces/<namespace>/kvs`,
//! `/queues`, `/databases`) in a frame, for the connection's namespace and as
//! its credentials (GET needs any role; PUT/DELETE need Admin)
//!   ADMIN_REQ   0x2c  u32 request id | str method | str path | blob body
//!               path: under `/v1/namespaces/<namespace>`, e.g. `/kvs`,
//!               `/kvs/users`, `/queues/jobs`, `/databases/main`; body: JSON
//!   ADMIN_RESP  0x2d  u32 request id | u16 HTTP status | blob body (JSON)
//!
//! locks (request and answer, matched by request id; errors as for
//! key-values): read/write locks on names, one scope per namespace, led by
//! the node ROUTES names for component 3
//!   LOCK_REQ    0x26  u32 request id | op
//!   LOCK_RESP   0x27  u32 request id | reply
//!
//!   op    1 ACQUIRE       str name | u8 mode (1 read, 2 write + u32 max_writers)
//!                         | u32 lease ms | u32 wait ms | str owner | u64 session (0: standalone)
//!         2 RENEW         str name | u64 token
//!         3 RELEASE       str name | u64 token
//!         4 OPEN_SESSION  u32 lease ms | str owner
//!         5 RENEW_SESSION u64 id
//!         6 CLOSE_SESSION u64 id
//!   reply 0 ERROR    u8 code | str message   (NOT_FOUND: the lock or session is not held)
//!         1 GRANTED  u64 token (the fencing token: higher for every grant of the name) | u32 lease ms
//!         2 BUSY     (not granted within the wait)
//!         3 OK
//!         4 SESSION  u64 id | u32 lease ms
//! ```
//!
//! A connection is bound to one namespace by its CONNECT frame, which must be
//! the first frame. The server answers CONNECTED (with the live node list) or
//! ERR. NODES is pushed whenever the cluster's node list changes.
//!
//! **Routing.** Right after CONNECTED, and whenever placement changes, the
//! server sends ROUTES: the leader/primary and caught-up `readers` for every
//! key-value, queue, lock space, database and search group of the namespace,
//! with the epoch of the cluster state it was read from. Smart clients pin
//! direct 0-hop connections to the leader for writes and strong reads, and
//! round-robin across `readers` for stale KV reads, stale SQL reads and
//! searches. Any node still accepts any request and forwards it at most one
//! hop over the mesh (so simple clients work against any endpoint); [`KV_MOVED`]
//! is retained for explicit non-forwarding paths. Queue publishes go to any
//! node. An ERR whose code is not [`ERR_PERMISSION`] or [`ERR_SUBJECT`] closes
//! the connection.
//!
//! **Versions & features.** The client sends its supported protocol version
//! range (`min_version..=max_version`) and optional capability bitmask
//! (`features`) in CONNECT. The server picks the highest common version
//! ([`negotiate_version`]) and intersects the capability bits
//! (`client & server`), returning both at the start of CONNECTED. When the
//! ranges do not overlap, the server answers [`ERR_VERSION`] naming both
//! ranges and closes the connection. CONNECT and CONNECTED ignore trailing
//! bytes so future versions can append fields without breaking older peers
//! negotiating down to a shared version.
//!
//! **Headers** are metadata of a message, a queue message or a key-value
//! write: name/value pairs, kept in order. Names are compared without regard
//! to case; by convention they are lower case (`content-type`). A name may
//! repeat. See [`Headers::validate`] for the limits.
//!
//! **Request and reply.** A message may name a subject to reply to: the
//! receiver answers by publishing there. Requesters use an *inbox*, a subject
//! under [`INBOX_PREFIX`] unique to the connection, so that only they get the
//! answers. A reply subject travels with a message through subscriptions and
//! queues alike, so a queue consumer can answer the message it was handed.
//! When nobody subscribes to the subject and no queue collects it, the server
//! immediately sends an empty reply with [`STATUS_HEADER`] set to
//! [`STATUS_NO_RESPONDERS`] (`"503"`).

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The newest protocol version this crate speaks.
pub const VERSION: u16 = 21;
/// The oldest protocol version this crate still speaks.
pub const MIN_VERSION: u16 = 19;
/// First protocol version encoding wire timestamps as `i64` UTC microseconds.
pub const VERSION_TIMESTAMPS_US: u16 = 21;

/// Convert a legacy stored/forwarded Unix-seconds-or-microseconds `u64` into
/// a [`crate::Timestamp`]. Values `>= 100_000_000_000` (after ~5138 AD in
/// seconds) are treated as microseconds; smaller values as whole Unix seconds.
#[inline]
pub const fn timestamp_from_secs_or_us(v: u64) -> crate::Timestamp {
    if v >= 100_000_000_000 {
        crate::Timestamp::from_micros(v as i64)
    } else {
        crate::Timestamp::from_secs(v as i64)
    }
}

/// Convert a legacy stored/forwarded Unix-milliseconds-or-microseconds `u64`
/// into a [`crate::Timestamp`]. Values `>= 100_000_000_000_000` (after ~5138 AD
/// in milliseconds / after ~1973 in microseconds) are treated as microseconds;
/// smaller values as Unix milliseconds.
#[inline]
pub const fn timestamp_from_ms_or_us(v: u64) -> crate::Timestamp {
    if v >= 100_000_000_000_000 {
        crate::Timestamp::from_micros(v as i64)
    } else {
        crate::Timestamp::from_millis(v as i64)
    }
}

/// Normalize a timestamp received over inter-node mesh when an `0.1.16` node at
/// `format < 68` encoded Unix seconds into a slot decoded as `v21` microseconds
/// during the brief cluster-wide `67 -> 68` Raft apply window.
#[inline]
pub const fn normalize_transition_secs_ts(ts: crate::Timestamp) -> crate::Timestamp {
    let us = ts.as_micros();
    if us >= 1_000_000_000 && us < 100_000_000_000 {
        crate::Timestamp::from_secs(us)
    } else {
        ts
    }
}

/// Normalize mesh-decoded timestamps inside a [`KvReply`] across the `67 -> 68`
/// format cutover.
pub fn normalize_transition_kv_reply(reply: &mut KvReply) {
    match reply {
        KvReply::Value(Some(e)) => e.time = normalize_transition_secs_ts(e.time),
        KvReply::Entries { items, .. } => {
            for (_, e) in items {
                e.time = normalize_transition_secs_ts(e.time);
            }
        }
        _ => {}
    }
}

/// Normalize mesh-decoded timestamps inside a [`LockReply`] across the `67 -> 68`
/// format cutover.
pub fn normalize_transition_lock_reply(reply: &mut LockReply) {
    if let LockReply::List(locks) = reply {
        for lock in locks {
            for h in &mut lock.holders {
                h.since = normalize_transition_secs_ts(h.since);
            }
        }
    }
}

/// Normalize mesh-decoded timestamps inside a [`QueueReply`] across the `67 -> 68`
/// format cutover.
pub fn normalize_transition_queue_reply(reply: &mut QueueReply) {
    match reply {
        QueueReply::Messages { messages, .. } => {
            for m in messages {
                m.time = normalize_transition_secs_ts(m.time);
            }
        }
        QueueReply::Peeked { messages, .. } => {
            for m in messages {
                m.time = normalize_transition_secs_ts(m.time);
            }
        }
        QueueReply::Message { message: Some(m) } => {
            m.time = normalize_transition_secs_ts(m.time);
        }
        _ => {}
    }
}

#[inline]
fn put_ts_secs(out: &mut BytesMut, ts: crate::Timestamp, proto_version: u16) {
    if proto_version >= VERSION_TIMESTAMPS_US {
        out.put_i64(ts.as_micros());
    } else {
        out.put_u64(ts.as_secs().max(0) as u64);
    }
}

#[inline]
fn get_ts_secs(b: &mut Bytes, proto_version: u16) -> Result<crate::Timestamp, ProtoError> {
    let raw = get_u64(b)?;
    Ok(if proto_version >= VERSION_TIMESTAMPS_US {
        crate::Timestamp::from_micros(raw as i64)
    } else {
        timestamp_from_secs_or_us(raw)
    })
}

#[inline]
fn take_ts_secs_slice(body: &mut &[u8], proto_version: u16) -> Result<crate::Timestamp, ProtoError> {
    let raw = take_u64_slice(body)?;
    Ok(if proto_version >= VERSION_TIMESTAMPS_US {
        crate::Timestamp::from_micros(raw as i64)
    } else {
        timestamp_from_secs_or_us(raw)
    })
}

#[inline]
fn put_ts_ms(out: &mut BytesMut, ts: crate::Timestamp, proto_version: u16) {
    if proto_version >= VERSION_TIMESTAMPS_US {
        out.put_i64(ts.as_micros());
    } else {
        out.put_u64(ts.as_millis().max(0) as u64);
    }
}

#[inline]
fn get_ts_ms(b: &mut Bytes, proto_version: u16) -> Result<crate::Timestamp, ProtoError> {
    let raw = get_u64(b)?;
    Ok(if proto_version >= VERSION_TIMESTAMPS_US {
        crate::Timestamp::from_micros(raw as i64)
    } else {
        crate::Timestamp::from_millis(raw as i64)
    })
}
/// Optional capability flags this crate supports.
/// Capability bit: server understands `sqlwire::FLAG_BEGIN` (piggybacked `BEGIN` on first SQL statement).
pub const FEAT_SQL_BEGIN: u64 = 1;
/// Capability bit: server understands `T_TRACE` (`0x07`) prefix frames carrying
/// W3C `traceparent` / `tracestate` context for the immediately following request.
pub const FEAT_TRACE: u64 = 1 << 1;

pub const FEATURES: u64 = FEAT_SQL_BEGIN | FEAT_TRACE;

/// Pick the highest protocol version both ends support, or `None` if their
/// ranges do not overlap (or either range is inverted).
pub const fn negotiate_version(client_min: u16, client_max: u16, server_min: u16, server_max: u16) -> Option<u16> {
    if client_min > client_max || server_min > server_max {
        return None;
    }
    let lo = if client_min > server_min { client_min } else { server_min };
    let hi = if client_max < server_max { client_max } else { server_max };
    if lo <= hi { Some(hi) } else { None }
}

/// Capability flags active for a connection: only bits both ends support.
pub const fn negotiate_features(client_features: u64, server_features: u64) -> u64 {
    client_features & server_features
}
/// High bit on a KV or Queue write op byte: wait for durable `fdatasync` on
/// the leader and every in-sync replica before acknowledging.
pub const OP_SYNC: u8 = 0x80;
/// Largest payload a server accepts by default (4 MiB).
pub const DEFAULT_MAX_PAYLOAD: u32 = 4 * 1024 * 1024;
/// Room for the frame type, subject, sid and headers on top of the payload.
pub const FRAME_OVERHEAD: usize = 1024 + MAX_HEADERS_SIZE;

/// At most this many headers per message.
pub const MAX_HEADERS: usize = 64;
/// At most this many bytes of headers per message, as encoded.
pub const MAX_HEADERS_SIZE: usize = 16 * 1024;
/// The header that names the payload's media type (MIME type).
pub const CONTENT_TYPE: &str = "content-type";
/// Synthetic status header sent on a reply subject when a request fails
/// immediately on the broker (e.g. `503` for no responders).
pub const STATUS_HEADER: &str = "ldp-status";
/// Value of [`STATUS_HEADER`] when no live subscriber or collecting queue
/// receives the published request subject.
pub const STATUS_NO_RESPONDERS: &str = "503";
/// Where inboxes live: `_INBOX.<unique>.` and a token per request.
pub const INBOX_PREFIX: &str = "_INBOX.";

/// A new inbox prefix, unique to its caller: `_INBOX.<22 random characters>`.
/// Subscribe to `<inbox>.*` and use `<inbox>.<token>` as reply subjects.
pub fn new_inbox() -> String {
    use rand::RngExt as _;
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    let unique: String = (0..22).map(|_| CHARS[rng.random_range(0..CHARS.len())] as char).collect();
    format!("{INBOX_PREFIX}{unique}")
}

pub const T_CONNECT: u8 = 0x01;
pub const T_PUB: u8 = 0x02;
pub const T_SUB: u8 = 0x03;
pub const T_UNSUB: u8 = 0x04;
pub const T_PING: u8 = 0x05;
pub const T_PONG: u8 = 0x06;
pub const T_TRACE: u8 = 0x07;
pub const T_CONNECTED: u8 = 0x10;
pub const T_MSG: u8 = 0x11;
pub const T_NODES: u8 = 0x12;
pub const T_ERR: u8 = 0x13;
pub const T_ROUTES: u8 = 0x14;
pub const T_KV_REQ: u8 = 0x20;
pub const T_KV_RESP: u8 = 0x21;
pub const T_Q_REQ: u8 = 0x22;
pub const T_Q_RESP: u8 = 0x23;
pub const T_SEARCH_REQ: u8 = 0x24;
pub const T_SEARCH_RESP: u8 = 0x25;
pub const T_LOCK_REQ: u8 = 0x26;
pub const T_LOCK_RESP: u8 = 0x27;
pub const T_SQL_REQ: u8 = 0x28;
pub const T_SQL_RESP: u8 = 0x29;
pub const T_SQL_CHUNK: u8 = 0x2a;
pub const T_SQL_CANCEL: u8 = 0x2b;
pub const T_ADMIN_REQ: u8 = 0x2c;
pub const T_ADMIN_RESP: u8 = 0x2d;
pub const T_SEARCH_CHUNK: u8 = 0x2e;
pub const T_TIMER_REQ: u8 = 0x2f;
pub const T_TIMER_RESP: u8 = 0x30;

/// There is no such key-value in the namespace.
pub const KV_NOT_FOUND: u8 = 1;
/// The connection's role does not allow the operation.
pub const KV_PERMISSION: u8 = 2;
/// An expected version did not match; nothing was written.
pub const KV_CONFLICT: u8 = 3;
/// Nothing was done and it is safe to try again (the key-value has no
/// leader right now, for example during a failover).
pub const KV_UNAVAILABLE: u8 = 4;
/// The write may or may not have happened (its confirmation was lost).
pub const KV_UNKNOWN: u8 = 5;
pub const KV_INVALID: u8 = 6;
/// The key-value is at its size limit and refuses writes that need more
/// room; nothing was written.
pub const KV_FULL: u8 = 7;
/// This node does not lead the key-value or queue: the message names the
/// node that does (empty when none does right now). Nothing was done.
pub const KV_MOVED: u8 = 8;

/// Node roles, as bits of a node's `roles`.
pub const ROLE_KV: u8 = 1;
pub const ROLE_QUEUE: u8 = 2;
pub const ROLE_SEARCH: u8 = 4;
pub const ROLE_DB: u8 = 8;

/// Components in ROUTES.
pub const ROUTE_KV: u8 = 1;
pub const ROUTE_QUEUE: u8 = 2;
/// The namespace's lock space (route name empty).
pub const ROUTE_LOCKS: u8 = 3;
/// A SQL database (`leader` is primary; `readers` serve stale reads).
pub const ROUTE_DB: u8 = 4;
/// The namespace's search group (route name empty; `readers` serve searches).
pub const ROUTE_SEARCH: u8 = 5;

pub const MAX_KEY: usize = 1024;

/// Wrong or revoked credentials, or no access to the namespace.
pub const ERR_AUTH: u16 = 1;
/// The connection's role does not allow the operation. Not fatal.
pub const ERR_PERMISSION: u16 = 2;
/// Invalid subject, pattern, payload size or headers. Not fatal.
pub const ERR_SUBJECT: u16 = 3;
/// Malformed or unexpected frame.
pub const ERR_PROTOCOL: u16 = 4;
/// The client did not read its messages fast enough.
pub const ERR_SLOW_CONSUMER: u16 = 5;
/// The connection's access changed (namespace deleted, token revoked, role
/// changed). Reconnecting re-evaluates it.
pub const ERR_ACCESS_CHANGED: u16 = 6;
/// The node is not serving (not set up yet, or leaving the cluster).
pub const ERR_UNAVAILABLE: u16 = 7;
/// Login refused before checking the credentials: too many failed logins
/// from this user or address. Not a verdict on the credentials: back off and
/// connect again.
pub const ERR_RATE_LIMITED: u16 = 8;
/// Client and server share no supported protocol version.
pub const ERR_VERSION: u16 = 9;

/// What a connection may do in its namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Role {
    ReadOnly = 1,
    ReadWrite = 2,
    Admin = 3,
}

impl Role {
    pub fn from_u8(v: u8) -> Option<Role> {
        match v {
            1 => Some(Role::ReadOnly),
            2 => Some(Role::ReadWrite),
            3 => Some(Role::Admin),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Auth {
    /// An API token: `ldp_<id>_<secret>`.
    Token(String),
    Password {
        user: String,
        password: String,
    },
}

/// Metadata of a message: name/value pairs, in order. Names are compared
/// without regard to case and kept as given; a name may repeat.
///
/// ```
/// use ldp_client::proto::Headers;
/// let headers = Headers::new().with("content-type", "application/json").with("trace-id", "abc");
/// assert_eq!(headers.content_type(), Some("application/json"));
/// assert_eq!(headers.get("Trace-Id"), Some("abc"));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn new() -> Headers {
        Headers::default()
    }

    /// These headers and one more.
    pub fn with(mut self, name: impl Into<String>, value: impl Into<String>) -> Headers {
        self.append(name, value);
        self
    }

    /// Add a header, after any others of the same name.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }

    /// Set a header, replacing every other of the same name.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let name = name.into();
        self.remove(&name);
        self.0.push((name, value.into()));
    }

    pub fn remove(&mut self, name: &str) {
        self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    }

    /// The first value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// Every value of `name`, in order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0.iter().filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    /// The payload's media type, from the `content-type` header.
    pub fn content_type(&self) -> Option<&str> {
        self.get(CONTENT_TYPE)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Build owned [`Headers`] from an already-validated wire headers slice
    /// (`[u16 BE count | ...]`), returning empty without allocating when `count == 0`
    /// or `raw` is empty.
    pub fn from_validated_slice(raw: &[u8]) -> Headers {
        if raw.len() <= 2 {
            return Headers::new();
        }
        parse_headers(raw).unwrap_or_default()
    }

    /// The bytes these headers take on the wire.
    pub fn encoded_len(&self) -> usize {
        2 + self.0.iter().map(|(n, v)| 4 + n.len() + v.len()).sum::<usize>()
    }

    /// Whether a server accepts these headers: at most [`MAX_HEADERS`] of
    /// them, [`MAX_HEADERS_SIZE`] bytes in all; names of 1 to 255 visible
    /// ASCII characters other than `:`; values without control characters
    /// other than tab.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.0.len() > MAX_HEADERS {
            return Err("too many headers");
        }
        if self.encoded_len() > MAX_HEADERS_SIZE {
            return Err("the headers are too large");
        }
        for (name, value) in &self.0 {
            if name.is_empty() || name.len() > 255 || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
                return Err("a header name has 1 to 255 visible ASCII characters, and no ':'");
            }
            if value.chars().any(|c| c.is_control() && c != '\t') {
                return Err("a header value has no control characters");
            }
        }
        Ok(())
    }

    pub fn into_vec(self) -> Vec<(String, String)> {
        self.0
    }

    pub fn as_slice(&self) -> &[(String, String)] {
        &self.0
    }
}

impl From<Vec<(String, String)>> for Headers {
    fn from(pairs: Vec<(String, String)>) -> Headers {
        Headers(pairs)
    }
}

impl<N: Into<String>, V: Into<String>> FromIterator<(N, V)> for Headers {
    fn from_iter<I: IntoIterator<Item = (N, V)>>(iter: I) -> Headers {
        Headers(iter.into_iter().map(|(n, v)| (n.into(), v.into())).collect())
    }
}

impl IntoIterator for Headers {
    type Item = (String, String);
    type IntoIter = std::vec::IntoIter<(String, String)>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Where clients reach a node.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NodeAddr {
    pub name: String,
    /// Its client protocol addresses (`host:port`), in order of preference:
    /// try them in turn (a private address and a public one, say).
    pub addrs: Vec<String>,
    /// What the node runs: [`ROLE_KV`], [`ROLE_QUEUE`], [`ROLE_SEARCH`] and [`ROLE_DB`] bits.
    pub roles: u8,
}

impl NodeAddr {
    /// The preferred address.
    pub fn addr(&self) -> String {
        self.addrs.first().cloned().unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connect {
    /// Oldest protocol version the client speaks: [`MIN_VERSION`].
    pub min_version: u16,
    /// Newest protocol version the client speaks: [`VERSION`].
    pub max_version: u16,
    /// Optional capability flags the client supports: [`FEATURES`].
    pub features: u64,
    pub namespace: String,
    pub auth: Auth,
    pub client_name: String,
}

/// Which node leads a key-value, queue, lock space, or database, and which
/// nodes can serve stale reads or searches (`readers`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// [`ROUTE_KV`], [`ROUTE_QUEUE`], [`ROUTE_LOCKS`], [`ROUTE_DB`], or [`ROUTE_SEARCH`].
    pub component: u8,
    pub name: String,
    /// The leading/primary node's name; empty when none leads (or for search).
    pub leader: String,
    /// Live nodes holding a readable copy (in-sync replicas, voting/read
    /// replicas, or search group serving members).
    pub readers: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Routes {
    /// The cluster state the routes were read from; a higher one is newer.
    pub epoch: u64,
    pub routes: Vec<Route>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Connected {
    /// Protocol version negotiated for this connection.
    pub version: u16,
    /// Capability flags enabled for this connection (`client & server`).
    pub features: u64,
    pub cluster: String,
    pub node: String,
    pub role: Role,
    pub max_payload: u32,
    pub nodes: Vec<NodeAddr>,
    /// Cluster-wide active format generation (`0` when talking to an older
    /// server that does not send it).
    pub active_format: u32,
}

/// A value and the version that wrote it. Versions grow with every write
/// to the key-value's replication group; they are not counted per key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub version: u64,
    /// When it was written, by the leader's clock.
    pub time: crate::Timestamp,
    /// The headers it was written with.
    pub headers: Headers,
    pub value: Bytes,
}

impl Entry {
    /// Decode the value as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.value)
    }

    /// Deserialize the value as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::Error> {
        serde_json::from_slice(&self.value).map_err(|e| crate::Error::Invalid(e.to_string()))
    }
}

/// One write of an atomic batch. `value: None` deletes the key. With
/// `expect`, the write (and so the whole batch) only happens if the key is
/// at that version; `Some(0)` means the key must not exist. `ttl` is the
/// value's time to live in whole seconds, instead of the key-value's own
/// (`Some(Duration::ZERO)`: it never expires); a fraction of a second is refused.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BatchItem {
    pub kv: String,
    pub key: Bytes,
    /// Kept with the value; ignored for a delete.
    pub headers: Headers,
    pub value: Option<Bytes>,
    pub expect: Option<u64>,
    pub ttl: Option<std::time::Duration>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvOp {
    Get {
        key: Bytes,
        stale: bool,
    },
    /// `ttl`: seconds the value lives, instead of the key-value's own
    /// (`Some(0)`: forever). `sync`: wait for durable `fdatasync` before acking.
    Put {
        key: Bytes,
        headers: Headers,
        value: Bytes,
        expect: Option<u64>,
        ttl: Option<u32>,
        sync: bool,
    },
    Delete {
        key: Bytes,
        expect: Option<u64>,
        sync: bool,
    },
    /// Keys in `start..end` in order (`end` empty: no upper bound), at most `limit`.
    Scan {
        start: Bytes,
        end: Bytes,
        limit: u32,
        stale: bool,
    },
    /// All of the writes or none, all to one key-value (each item names it).
    Batch {
        items: Vec<BatchItem>,
        sync: bool,
    },
    /// Atomically add `delta` to a UTF-8 decimal `i64` counter (absent/expired starts at `0`).
    /// `ttl` follows the same rule as `Put` (`None`: KV default; `Some(0)`: forever; `Some(s)`: `s` seconds).
    Incr {
        key: Bytes,
        delta: i64,
        ttl: Option<u32>,
        sync: bool,
    },
}

impl KvOp {
    pub fn is_write(&self) -> bool {
        matches!(self, KvOp::Put { .. } | KvOp::Delete { .. } | KvOp::Batch { .. } | KvOp::Incr { .. })
    }

    pub fn is_stale(&self) -> bool {
        matches!(self, KvOp::Get { stale: true, .. } | KvOp::Scan { stale: true, .. })
    }

    pub fn is_sync(&self) -> bool {
        matches!(
            self,
            KvOp::Put { sync: true, .. }
                | KvOp::Delete { sync: true, .. }
                | KvOp::Batch { sync: true, .. }
                | KvOp::Incr { sync: true, .. }
        )
    }
}

/// How a lock is taken. Readers share a lock with each other; up to
/// `max_writers` writers hold it together (1: exclusive, like `RwLock`), and
/// never with a reader. Every writer of a lock names the same `max_writers`
/// while the lock is held or waited for by a writer; a reader names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    Read,
    Write { max_writers: u32 },
}

impl LockMode {
    /// Shared with other readers.
    pub const fn read() -> LockMode {
        LockMode::Read
    }

    /// One writer at a time.
    pub const fn write() -> LockMode {
        LockMode::Write { max_writers: 1 }
    }

    /// Up to `max_writers` writers at a time.
    pub const fn writers(max_writers: u32) -> LockMode {
        LockMode::Write { max_writers }
    }

    pub fn is_write(self) -> bool {
        matches!(self, LockMode::Write { .. })
    }
}

/// A lock request. Locks are leased: a holder renews within `lease_ms`, or
/// the lock is freed. Locks may also be bound to a session (`session != 0`),
/// where renewing the session keeps all its locks alive and closing or
/// expiring the session frees them together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockOp {
    Acquire {
        name: String,
        mode: LockMode,
        lease_ms: u32,
        wait_ms: u32,
        owner: String,
        /// 0: standalone lock; non-zero: bound to that lock session.
        session: u64,
    },
    Renew { name: String, token: u64 },
    Release { name: String, token: u64 },
    OpenSession { lease_ms: u32, owner: String },
    RenewSession { id: u64 },
    CloseSession { id: u64 },
    /// List held or waited locks whose name starts with `prefix` (empty: all).
    List { prefix: String },
}

impl LockOp {
    pub fn name(&self) -> &str {
        match self {
            LockOp::Acquire { name, .. } | LockOp::Renew { name, .. } | LockOp::Release { name, .. } => name,
            LockOp::OpenSession { .. }
            | LockOp::RenewSession { .. }
            | LockOp::CloseSession { .. }
            | LockOp::List { .. } => "",
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            LockOp::Acquire { name, mode, lease_ms, wait_ms, owner, session } => {
                out.put_u8(1);
                put_str(out, name);
                match mode {
                    LockMode::Read => out.put_u8(1),
                    LockMode::Write { max_writers } => {
                        out.put_u8(2);
                        out.put_u32(*max_writers);
                    }
                }
                out.put_u32(*lease_ms);
                out.put_u32(*wait_ms);
                put_str(out, owner);
                out.put_u64(*session);
            }
            LockOp::Renew { name, token } => {
                out.put_u8(2);
                put_str(out, name);
                out.put_u64(*token);
            }
            LockOp::Release { name, token } => {
                out.put_u8(3);
                put_str(out, name);
                out.put_u64(*token);
            }
            LockOp::OpenSession { lease_ms, owner } => {
                out.put_u8(4);
                out.put_u32(*lease_ms);
                put_str(out, owner);
            }
            LockOp::RenewSession { id } => {
                out.put_u8(5);
                out.put_u64(*id);
            }
            LockOp::CloseSession { id } => {
                out.put_u8(6);
                out.put_u64(*id);
            }
            LockOp::List { prefix } => {
                out.put_u8(7);
                put_str(out, prefix);
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<LockOp, ProtoError> {
        Ok(match get_u8(b)? {
            1 => LockOp::Acquire {
                name: get_str(b)?,
                mode: match get_u8(b)? {
                    1 => LockMode::Read,
                    2 => LockMode::Write { max_writers: get_u32(b)? },
                    _ => return Err(ProtoError::Invalid("lock mode")),
                },
                lease_ms: get_u32(b)?,
                wait_ms: get_u32(b)?,
                owner: get_str(b)?,
                session: get_u64(b)?,
            },
            2 => LockOp::Renew { name: get_str(b)?, token: get_u64(b)? },
            3 => LockOp::Release { name: get_str(b)?, token: get_u64(b)? },
            4 => LockOp::OpenSession { lease_ms: get_u32(b)?, owner: get_str(b)? },
            5 => LockOp::RenewSession { id: get_u64(b)? },
            6 => LockOp::CloseSession { id: get_u64(b)? },
            7 => LockOp::List { prefix: get_str(b)? },
            _ => return Err(ProtoError::Invalid("lock op")),
        })
    }
}

/// One holder of a lock, as returned by [`LockOp::List`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockHolderInfo {
    pub token: u64,
    pub write: bool,
    pub owner: String,
    pub since: crate::Timestamp,
    pub lease_left_ms: u64,
    /// 0 for standalone locks; non-zero when held under a lock session.
    pub session: u64,
}

/// A held or waited lock, as returned by [`LockOp::List`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockInfo {
    pub name: String,
    pub holders: Vec<LockHolderInfo>,
    pub waiting: u32,
    /// How many writers the lock allows at once; 0 while only readers hold/wait.
    pub max_writers: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockReply {
    Error {
        code: u8,
        message: String,
    },
    /// `token` is the fencing token: every grant of a name gets a higher one.
    Granted {
        token: u64,
        lease_ms: u32,
    },
    /// Not granted within the wait.
    Busy,
    Ok,
    /// A newly opened lock session.
    Session {
        id: u64,
        lease_ms: u32,
    },
    /// Locks matching a [`LockOp::List`] request.
    List(Vec<LockInfo>),
}

impl LockReply {
    pub fn error(code: u8, message: impl Into<String>) -> LockReply {
        LockReply::Error { code, message: message.into() }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            LockReply::Error { code, message } => {
                out.put_u8(0);
                out.put_u8(*code);
                put_str(out, message);
            }
            LockReply::Granted { token, lease_ms } => {
                out.put_u8(1);
                out.put_u64(*token);
                out.put_u32(*lease_ms);
            }
            LockReply::Busy => out.put_u8(2),
            LockReply::Ok => out.put_u8(3),
            LockReply::Session { id, lease_ms } => {
                out.put_u8(4);
                out.put_u64(*id);
                out.put_u32(*lease_ms);
            }
            LockReply::List(locks) => {
                out.put_u8(5);
                out.put_u32(locks.len() as u32);
                for lock in locks {
                    put_str(out, &lock.name);
                    out.put_u32(lock.waiting);
                    out.put_u32(lock.max_writers);
                    out.put_u16(lock.holders.len().min(u16::MAX as usize) as u16);
                    for h in lock.holders.iter().take(u16::MAX as usize) {
                        out.put_u64(h.token);
                        out.put_u8(u8::from(h.write));
                        put_str(out, &h.owner);
                        put_ts_secs(out, h.since, proto_version);
                        out.put_u64(h.lease_left_ms);
                        out.put_u64(h.session);
                    }
                }
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<LockReply, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(b: &mut Bytes, proto_version: u16) -> Result<LockReply, ProtoError> {
        Ok(match get_u8(b)? {
            0 => LockReply::Error { code: get_u8(b)?, message: get_str(b)? },
            1 => LockReply::Granted { token: get_u64(b)?, lease_ms: get_u32(b)? },
            2 => LockReply::Busy,
            3 => LockReply::Ok,
            4 => LockReply::Session { id: get_u64(b)?, lease_ms: get_u32(b)? },
            5 => {
                let count = get_u32(b)? as usize;
                if count > b.len() / 12 {
                    return Err(ProtoError::Invalid("truncated lock list"));
                }
                let mut locks = Vec::with_capacity(count);
                for _ in 0..count {
                    let name = get_str(b)?;
                    let waiting = get_u32(b)?;
                    let max_writers = get_u32(b)?;
                    let hcount = get_u16(b)? as usize;
                    if hcount > b.len() / 35 {
                        return Err(ProtoError::Invalid("truncated lock holders"));
                    }
                    let mut holders = Vec::with_capacity(hcount);
                    for _ in 0..hcount {
                        let token = get_u64(b)?;
                        let write = get_u8(b)? != 0;
                        let owner = get_str(b)?;
                        let since = get_ts_secs(b, proto_version)?;
                        let lease_left_ms = get_u64(b)?;
                        let session = get_u64(b)?;
                        holders.push(LockHolderInfo { token, write, owner, since, lease_left_ms, session });
                    }
                    locks.push(LockInfo { name, holders, waiting, max_writers });
                }
                LockReply::List(locks)
            }
            _ => return Err(ProtoError::Invalid("lock reply")),
        })
    }
}

/// The longest a message may be delayed: 30 days.
pub const MAX_DELAY_MS: u64 = 30 * 24 * 3600 * 1000;
/// The header a delayed message or a schedule's tick carries: when it was
/// due (UTC RFC 3339 on format 68+), however late it went out.
pub const TICK_HEADER: &str = "ldp-tick";
/// The header a schedule's tick carries: the schedule's name.
pub const SCHEDULE_HEADER: &str = "ldp-schedule";
/// Headers carried by messages published from a key-value (`publish_to`).
pub const KV_HEADER: &str = "ldp-kv";
pub const KEY_HEADER: &str = "ldp-key";
pub const KEY_BASE64_HEADER: &str = "ldp-key-base64";
pub const OP_HEADER: &str = "ldp-op";
pub const VERSION_HEADER: &str = "ldp-version";
pub const TIME_HEADER: &str = "ldp-time";

/// Headers carried by messages dead-lettered into another subject or queue.
pub const DLQ_QUEUE_HEADER: &str = "ldp-dlq-queue";
pub const DLQ_CONSUMER_HEADER: &str = "ldp-dlq-consumer";
pub const DLQ_SUBJECT_HEADER: &str = "ldp-dlq-subject";
pub const DLQ_SEQ_HEADER: &str = "ldp-dlq-seq";
pub const DLQ_DELIVERIES_HEADER: &str = "ldp-dlq-deliveries";
pub const DLQ_MSG_ID_HEADER: &str = "ldp-dlq-msg-id";

/// A request to a namespace's timers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimerOp {
    /// Publish later: `delay_ms` from when the cluster has it, or at
    /// `at` if set. It goes out like a stored publish (subscribers and queues).
    /// A non-empty `msg_id` replaces a delayed message waiting with that id
    /// (and is the id it is published with). `sync`: wait for durable
    /// `fdatasync` before answering.
    Delay {
        subject: String,
        reply: Option<String>,
        msg_id: String,
        headers: Headers,
        payload: Bytes,
        delay_ms: u64,
        at: Option<crate::Timestamp>,
        sync: bool,
    },
    /// Take back the delayed message waiting with this id.
    Cancel { msg_id: String },
}

impl TimerOp {
    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            TimerOp::Delay { subject, reply, msg_id, headers, payload, delay_ms, at, sync } => {
                out.put_u8(if *sync { 1 | OP_SYNC } else { 1 });
                put_str(out, subject);
                put_reply(out, reply.as_deref());
                put_str(out, msg_id);
                put_headers(out, headers);
                put_blob(out, payload);
                out.put_u64(*delay_ms);
                let raw_at = match at {
                    None => 0u64,
                    Some(ts) => {
                        if proto_version >= VERSION_TIMESTAMPS_US {
                            let u = ts.as_micros();
                            if u == 0 { 1 } else { u as u64 }
                        } else {
                            ts.as_millis().max(1) as u64
                        }
                    }
                };
                out.put_u64(raw_at);
            }
            TimerOp::Cancel { msg_id } => {
                out.put_u8(2);
                put_str(out, msg_id);
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<TimerOp, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(b: &mut Bytes, proto_version: u16) -> Result<TimerOp, ProtoError> {
        let tag = get_u8(b)?;
        let sync = tag & OP_SYNC != 0;
        Ok(match tag & !OP_SYNC {
            1 => {
                let subject = get_str(b)?;
                let reply = get_reply(b)?;
                let msg_id = get_str(b)?;
                let headers = get_headers(b)?;
                let payload = get_blob(b)?;
                let delay_ms = get_u64(b)?;
                let raw_at = get_u64(b)?;
                let at = if raw_at == 0 {
                    None
                } else if proto_version >= VERSION_TIMESTAMPS_US {
                    Some(crate::Timestamp::from_micros(raw_at as i64))
                } else {
                    Some(crate::Timestamp::from_millis(raw_at as i64))
                };
                TimerOp::Delay { subject, reply, msg_id, headers, payload, delay_ms, at, sync }
            }
            2 if !sync => TimerOp::Cancel { msg_id: get_str(b)? },
            _ => return Err(ProtoError::Invalid("timer op")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimerReply {
    Error {
        code: u8,
        message: String,
    },
    /// Kept: it goes out at `at`.
    /// `replaced`: a message waiting with its id was taken back for it.
    Delayed {
        at: crate::Timestamp,
        replaced: bool,
    },
    /// `found`: a message was waiting with the id, and is taken back.
    Cancelled {
        found: bool,
    },
}

impl TimerReply {
    pub fn error(code: u8, message: impl Into<String>) -> TimerReply {
        TimerReply::Error { code, message: message.into() }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            TimerReply::Error { code, message } => {
                out.put_u8(0);
                out.put_u8(*code);
                put_str(out, message);
            }
            TimerReply::Delayed { at, replaced } => {
                out.put_u8(1);
                put_ts_ms(out, *at, proto_version);
                out.put_u8(u8::from(*replaced));
            }
            TimerReply::Cancelled { found } => {
                out.put_u8(2);
                out.put_u8(u8::from(*found));
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<TimerReply, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(b: &mut Bytes, proto_version: u16) -> Result<TimerReply, ProtoError> {
        Ok(match get_u8(b)? {
            0 => TimerReply::Error { code: get_u8(b)?, message: get_str(b)? },
            1 => TimerReply::Delayed { at: get_ts_ms(b, proto_version)?, replaced: get_u8(b)? != 0 },
            2 => TimerReply::Cancelled { found: get_u8(b)? != 0 },
            _ => return Err(ProtoError::Invalid("timer reply")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KvReply {
    Error { code: u8, message: String },
    Value(Option<Entry>),
    Version(u64),
    Versions(Vec<u64>),
    Entries { items: Vec<(Bytes, Entry)>, more: bool },
    /// Result of [`KvOp::Incr`]: the new counter value and write version.
    Incr { value: i64, version: u64 },
}

impl KvReply {
    pub fn error(code: u8, message: impl Into<String>) -> KvReply {
        KvReply::Error { code, message: message.into() }
    }
}

fn put_bytes(out: &mut BytesMut, b: &[u8]) {
    debug_assert!(b.len() <= u16::MAX as usize);
    out.put_u16(b.len() as u16);
    out.put_slice(b);
}
fn put_blob(out: &mut BytesMut, b: &[u8]) {
    out.put_u32(b.len() as u32);
    out.put_slice(b);
}
fn put_expect(out: &mut BytesMut, expect: Option<u64>) {
    out.put_u8(expect.is_some() as u8);
    out.put_u64(expect.unwrap_or(0));
}
fn get_u64(b: &mut Bytes) -> Result<u64, ProtoError> {
    if b.remaining() < 8 { Err(ProtoError::Truncated) } else { Ok(b.get_u64()) }
}
fn get_bytes(b: &mut Bytes) -> Result<Bytes, ProtoError> {
    let n = get_u16(b)? as usize;
    if b.remaining() < n { Err(ProtoError::Truncated) } else { Ok(b.split_to(n)) }
}
fn get_blob(b: &mut Bytes) -> Result<Bytes, ProtoError> {
    let n = get_u32(b)? as usize;
    if b.remaining() < n { Err(ProtoError::Truncated) } else { Ok(b.split_to(n)) }
}
fn get_expect(b: &mut Bytes) -> Result<Option<u64>, ProtoError> {
    let present = get_u8(b)? != 0;
    let version = get_u64(b)?;
    Ok(present.then_some(version))
}
fn put_ttl(out: &mut BytesMut, ttl: Option<u32>) {
    out.put_u8(ttl.is_some() as u8);
    out.put_u32(ttl.unwrap_or(0));
}
fn get_ttl(b: &mut Bytes) -> Result<Option<u32>, ProtoError> {
    let present = get_u8(b)? != 0;
    let seconds = get_u32(b)?;
    Ok(present.then_some(seconds))
}

/// A reply subject (empty: none).
pub fn put_reply(out: &mut BytesMut, reply: Option<&str>) {
    put_str(out, reply.unwrap_or_default());
}

pub fn get_reply(b: &mut Bytes) -> Result<Option<String>, ProtoError> {
    let reply = get_str(b)?;
    Ok((!reply.is_empty()).then_some(reply))
}

pub fn put_headers(out: &mut BytesMut, headers: &Headers) {
    out.put_u16(headers.0.len() as u16);
    for (name, value) in &headers.0 {
        put_str(out, name);
        put_str(out, value);
    }
}

pub fn get_headers(b: &mut Bytes) -> Result<Headers, ProtoError> {
    let count = get_u16(b)? as usize;
    if count > MAX_HEADERS {
        return Err(ProtoError::Invalid("too many headers"));
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        headers.push((get_str(b)?, get_str(b)?));
    }
    Ok(Headers(headers))
}

impl KvOp {
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            KvOp::Get { key, stale } => {
                out.put_u8(if *stale { 7 } else { 1 });
                put_bytes(out, key);
            }
            KvOp::Put { key, headers, value, expect, ttl, sync } => {
                out.put_u8(if *sync { 2 | OP_SYNC } else { 2 });
                put_bytes(out, key);
                put_expect(out, *expect);
                put_ttl(out, *ttl);
                put_headers(out, headers);
                put_blob(out, value);
            }
            KvOp::Delete { key, expect, sync } => {
                out.put_u8(if *sync { 3 | OP_SYNC } else { 3 });
                put_bytes(out, key);
                put_expect(out, *expect);
            }
            KvOp::Scan { start, end, limit, stale } => {
                out.put_u8(if *stale { 8 } else { 5 });
                put_bytes(out, start);
                put_bytes(out, end);
                out.put_u32(*limit);
            }
            KvOp::Batch { items, sync } => {
                out.put_u8(if *sync { 6 | OP_SYNC } else { 6 });
                out.put_u16(items.len() as u16);
                for item in items {
                    put_str(out, &item.kv);
                    put_bytes(out, &item.key);
                    out.put_u8(item.value.is_none() as u8);
                    put_expect(out, item.expect);
                    put_ttl(out, item.ttl.map(|d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX)));
                    put_headers(out, &item.headers);
                    put_blob(out, item.value.as_deref().unwrap_or_default());
                }
            }
            KvOp::Incr { key, delta, ttl, sync } => {
                out.put_u8(if *sync { 9 | OP_SYNC } else { 9 });
                put_bytes(out, key);
                out.put_i64(*delta);
                put_ttl(out, *ttl);
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<KvOp, ProtoError> {
        let raw_op = get_u8(b)?;
        let sync = (raw_op & OP_SYNC) != 0;
        Ok(match raw_op & !OP_SYNC {
            1 if !sync => KvOp::Get { key: get_bytes(b)?, stale: false },
            7 if !sync => KvOp::Get { key: get_bytes(b)?, stale: true },
            2 => KvOp::Put {
                key: get_bytes(b)?,
                expect: get_expect(b)?,
                ttl: get_ttl(b)?,
                headers: get_headers(b)?,
                value: get_blob(b)?,
                sync,
            },
            3 => KvOp::Delete { key: get_bytes(b)?, expect: get_expect(b)?, sync },
            5 if !sync => KvOp::Scan { start: get_bytes(b)?, end: get_bytes(b)?, limit: get_u32(b)?, stale: false },
            8 if !sync => KvOp::Scan { start: get_bytes(b)?, end: get_bytes(b)?, limit: get_u32(b)?, stale: true },
            6 => {
                let count = get_u16(b)? as usize;
                let mut items = Vec::with_capacity(count.min(b.remaining() / 25));
                for _ in 0..count {
                    let (kv, key) = (get_str(b)?, get_bytes(b)?);
                    let delete = get_u8(b)? != 0;
                    let expect = get_expect(b)?;
                    let ttl = get_ttl(b)?.map(|s| std::time::Duration::from_secs(s.into()));
                    let (headers, value) = (get_headers(b)?, get_blob(b)?);
                    items.push(BatchItem { kv, key, headers, value: (!delete).then_some(value), expect, ttl });
                }
                KvOp::Batch { items, sync }
            }
            9 => KvOp::Incr { key: get_bytes(b)?, delta: get_u64(b)? as i64, ttl: get_ttl(b)?, sync },
            _ => return Err(ProtoError::Invalid("unknown key-value operation")),
        })
    }
}

impl KvReply {
    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            KvReply::Error { code, message } => {
                out.put_u8(0);
                out.put_u8(*code);
                put_str(out, message);
            }
            KvReply::Value(entry) => {
                out.put_u8(1);
                out.put_u8(entry.is_some() as u8);
                if let Some(e) = entry {
                    out.put_u64(e.version);
                    put_ts_secs(out, e.time, proto_version);
                    put_headers(out, &e.headers);
                    put_blob(out, &e.value);
                }
            }
            KvReply::Version(v) => {
                out.put_u8(2);
                out.put_u64(*v);
            }
            KvReply::Versions(versions) => {
                out.put_u8(3);
                out.put_u16(versions.len() as u16);
                versions.iter().for_each(|v| out.put_u64(*v));
            }
            KvReply::Entries { items, more } => {
                out.put_u8(5);
                out.put_u8(*more as u8);
                out.put_u32(items.len() as u32);
                for (key, e) in items {
                    put_bytes(out, key);
                    out.put_u64(e.version);
                    put_ts_secs(out, e.time, proto_version);
                    put_headers(out, &e.headers);
                    put_blob(out, &e.value);
                }
            }
            KvReply::Incr { value, version } => {
                out.put_u8(6);
                out.put_i64(*value);
                out.put_u64(*version);
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<KvReply, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(b: &mut Bytes, proto_version: u16) -> Result<KvReply, ProtoError> {
        let entry = |b: &mut Bytes| -> Result<Entry, ProtoError> {
            Ok(Entry {
                version: get_u64(b)?,
                time: get_ts_secs(b, proto_version)?,
                headers: get_headers(b)?,
                value: get_blob(b)?,
            })
        };
        Ok(match get_u8(b)? {
            0 => KvReply::Error { code: get_u8(b)?, message: get_str(b)? },
            1 => KvReply::Value(if get_u8(b)? != 0 { Some(entry(b)?) } else { None }),
            2 => KvReply::Version(get_u64(b)?),
            3 => {
                let count = get_u16(b)? as usize;
                let mut versions = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    versions.push(get_u64(b)?);
                }
                KvReply::Versions(versions)
            }
            5 => {
                let more = get_u8(b)? != 0;
                let count = get_u32(b)? as usize;
                let mut items = Vec::with_capacity(count.min(b.remaining() / 24).min(1024));
                for _ in 0..count {
                    items.push((get_bytes(b)?, entry(b)?));
                }
                KvReply::Entries { items, more }
            }
            6 => KvReply::Incr { value: get_u64(b)? as i64, version: get_u64(b)? },
            _ => return Err(ProtoError::Invalid("unknown key-value reply")),
        })
    }
}

/// A message delivered from a queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// Its place in the queue's log.
    pub seq: u64,
    /// UTC timestamp when the message was stored.
    pub time: crate::Timestamp,
    /// How often it has been handed out, this time included.
    pub deliveries: u32,
    pub subject: String,
    /// The subject to answer the message on, if its publisher gave one.
    pub reply: Option<String>,
    pub headers: Headers,
    pub payload: Bytes,
}

impl Delivered {
    /// Decode the payload as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.payload)
    }

    /// Deserialize the payload as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::Error> {
        serde_json::from_slice(&self.payload).map_err(|e| crate::Error::Invalid(e.to_string()))
    }

    /// Parse `ldp-dlq-*` dead-letter provenance headers if present.
    pub fn dead_letter(&self) -> Option<DeadLetterMeta> {
        DeadLetterMeta::from_headers(&self.headers)
    }
}

/// A kept message inspected read-only from a queue via `peek` or `get`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeekedMessage {
    pub seq: u64,
    /// UTC timestamp when the message was stored.
    pub time: crate::Timestamp,
    pub subject: String,
    pub reply: Option<String>,
    pub msg_id: String,
    pub headers: Headers,
    pub payload: Bytes,
}

impl PeekedMessage {
    /// Decode the payload as UTF-8 text.
    pub fn text(&self) -> Result<&str, std::str::Utf8Error> {
        std::str::from_utf8(&self.payload)
    }

    /// Deserialize the payload as JSON.
    #[cfg(feature = "json")]
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, crate::Error> {
        serde_json::from_slice(&self.payload).map_err(|e| crate::Error::Invalid(e.to_string()))
    }

    /// Parse `ldp-dlq-*` dead-letter provenance headers if present.
    pub fn dead_letter(&self) -> Option<DeadLetterMeta> {
        DeadLetterMeta::from_headers(&self.headers)
    }
}

/// Provenance attached by the server when a queue dead-letters a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeadLetterMeta {
    pub origin_queue: String,
    pub consumer: String,
    pub subject: String,
    pub seq: Option<u64>,
    pub deliveries: Option<u32>,
    pub msg_id: Option<String>,
}

impl DeadLetterMeta {
    /// Parse `ldp-dlq-*` provenance headers from a message's headers.
    pub fn from_headers(headers: &Headers) -> Option<Self> {
        let mut origin_queue: Option<String> = None;
        let mut consumer: Option<String> = None;
        let mut subject: Option<String> = None;
        let mut seq: Option<u64> = None;
        let mut deliveries: Option<u32> = None;
        let mut msg_id: Option<String> = None;
        for (k, v) in headers.as_slice() {
            if k.eq_ignore_ascii_case(DLQ_QUEUE_HEADER) {
                origin_queue = Some(v.clone());
            } else if k.eq_ignore_ascii_case(DLQ_CONSUMER_HEADER) {
                consumer = Some(v.clone());
            } else if k.eq_ignore_ascii_case(DLQ_SUBJECT_HEADER) {
                subject = Some(v.clone());
            } else if k.eq_ignore_ascii_case(DLQ_SEQ_HEADER) {
                seq = v.parse().ok();
            } else if k.eq_ignore_ascii_case(DLQ_DELIVERIES_HEADER) {
                deliveries = v.parse().ok();
            } else if k.eq_ignore_ascii_case(DLQ_MSG_ID_HEADER) && !v.is_empty() {
                msg_id = Some(v.clone());
            }
        }
        if origin_queue.is_none() && subject.is_none() && consumer.is_none() {
            return None;
        }
        Some(DeadLetterMeta {
            origin_queue: origin_queue.unwrap_or_default(),
            consumer: consumer.unwrap_or_default(),
            subject: subject.unwrap_or_default(),
            seq,
            deliveries,
            msg_id,
        })
    }
}

/// Metadata of a key-value mutation carried on a subject or queue message
/// published by a key-value with `publish_to` configured.
///
/// The message's payload is the raw value bytes on [`KvEventOp::Put`] and empty
/// on [`KvEventOp::Delete`], [`KvEventOp::Expire`], and [`KvEventOp::Evict`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvEvent {
    pub kv: String,
    pub key: Bytes,
    pub op: KvEventOp,
    pub version: u64,
    /// UTC timestamp when the mutation occurred.
    pub time: crate::Timestamp,
}

/// What happened to a key-value entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvEventOp {
    Put,
    Delete,
    Expire,
    Evict,
}

impl KvEventOp {
    pub const PUT: &'static str = "put";
    pub const DELETE: &'static str = "delete";
    pub const EXPIRE: &'static str = "expire";
    pub const EVICT: &'static str = "evict";

    pub fn as_str(self) -> &'static str {
        match self {
            KvEventOp::Put => Self::PUT,
            KvEventOp::Delete => Self::DELETE,
            KvEventOp::Expire => Self::EXPIRE,
            KvEventOp::Evict => Self::EVICT,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            Self::PUT => Some(KvEventOp::Put),
            Self::DELETE => Some(KvEventOp::Delete),
            Self::EXPIRE => Some(KvEventOp::Expire),
            Self::EVICT => Some(KvEventOp::Evict),
            _ => None,
        }
    }
}

impl std::fmt::Display for KvEventOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

fn is_header_safe_utf8(bytes: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(bytes).ok()?;
    if s.chars().any(|c| c.is_control() && c != '\t') {
        return None;
    }
    Some(s)
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.len() % 4 != 0 {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        if chunk[2] == b'=' {
            if chunk[3] != b'=' {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        } else if chunk[3] == b'=' {
            let c = val(chunk[2])?;
            let n = (a << 18) | (b << 12) | (c << 6);
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
        } else {
            let c = val(chunk[2])?;
            let d = val(chunk[3])?;
            let n = (a << 18) | (b << 12) | (c << 6) | d;
            out.push(((n >> 16) & 0xff) as u8);
            out.push(((n >> 8) & 0xff) as u8);
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

/// Insert `ldp-kv`, `ldp-key` (or `ldp-key-base64`), `ldp-op`, `ldp-version`,
/// and `ldp-time` onto `headers`, replacing any pre-existing values for those
/// header names while keeping all other entry headers intact.
pub fn insert_kv_event_headers(headers: &mut Headers, kv: &str, key: &[u8], op: KvEventOp, version: u64, time: u64) {
    headers.insert(KV_HEADER, kv);
    headers.remove(KEY_HEADER);
    headers.remove(KEY_BASE64_HEADER);
    if let Some(s) = is_header_safe_utf8(key) {
        headers.insert(KEY_HEADER, s);
    } else {
        headers.insert(KEY_BASE64_HEADER, b64_encode(key));
    }
    headers.insert(OP_HEADER, op.as_str());
    headers.insert(VERSION_HEADER, version.to_string());
    if time >= 100_000_000_000 {
        headers.insert(TIME_HEADER, crate::sqlwire::format_timestamp(time as i64, true));
    } else {
        headers.insert(TIME_HEADER, time.to_string());
    }
}

impl KvEvent {
    /// Parse KV mutation metadata from the headers of a pub/sub [`crate::Message`]
    /// or queue [`Delivered`] message. Returns `None` if the headers do not
    /// represent a KV event.
    pub fn from_headers(headers: &Headers) -> Option<KvEvent> {
        let kv = headers.get(KV_HEADER)?.to_string();
        let key = if let Some(k) = headers.get(KEY_HEADER) {
            Bytes::copy_from_slice(k.as_bytes())
        } else if let Some(b64) = headers.get(KEY_BASE64_HEADER) {
            Bytes::from(b64_decode(b64)?)
        } else {
            return None;
        };
        let op = KvEventOp::parse(headers.get(OP_HEADER)?)?;
        let version = headers.get(VERSION_HEADER)?.parse::<u64>().ok()?;
        let time = headers
            .get(TIME_HEADER)
            .and_then(|t| {
                t.parse::<u64>()
                    .ok()
                    .map(timestamp_from_secs_or_us)
                    .or_else(|| t.parse::<crate::Timestamp>().ok())
            })
            .unwrap_or(crate::Timestamp::UNIX_EPOCH);
        Some(KvEvent { kv, key, op, version, time })
    }

    /// Key as UTF-8, if valid.
    pub fn key_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.key).ok()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueOp {
    /// Publish to a subject and wait until every queue that collects it has
    /// stored the message. A non-empty `msg_id` replaces a kept message with that id.
    /// `reply` is stored with the message, for its consumer to answer on.
    /// `sync`: wait for durable `fdatasync` before acking.
    Publish {
        subject: String,
        reply: Option<String>,
        msg_id: String,
        headers: Headers,
        payload: Bytes,
        sync: bool,
    },
    /// Lease up to `max` messages to a consumer, waiting up to `wait_ms` for
    /// the first. `from_new` only matters the first time a consumer name is
    /// used: start after the messages already there, not at the oldest.
    /// `filter` is an optional subject pattern (empty: match all messages);
    /// fixed when the consumer is first created.
    Fetch {
        consumer: String,
        max: u16,
        wait_ms: u32,
        from_new: bool,
        filter: String,
    },
    /// Acknowledge messages. When `sync` is true, persist the consumer's
    /// acknowledged floor across in-sync replicas (and `fdatasync` on durable
    /// queues) before answering.
    Ack {
        consumer: String,
        seqs: Vec<u64>,
        sync: bool,
    },
    /// Negatively acknowledge leased messages so they become eligible for
    /// redelivery after `delay_ms` (0: immediately).
    Nack {
        consumer: String,
        seqs: Vec<u64>,
        delay_ms: u32,
    },
    /// Extend the ack lease on in-progress messages by `extend_ms` from now
    /// (0: reset to the queue's default `ack_wait`).
    Extend {
        consumer: String,
        seqs: Vec<u64>,
        extend_ms: u32,
    },
    /// Read-only peek of kept messages in a queue (`0` leaves `after`/`before` unset).
    Peek {
        after: u64,
        before: u64,
        limit: u32,
        subject_filter: String,
        newest_first: bool,
        include_payload: bool,
    },
    /// Read a single message by exact sequence number (`None` if absent).
    Get { seq: u64 },
    /// Permanently delete kept messages by sequence number.
    Delete { seqs: Vec<u64> },
    /// Delete a bounded batch of messages older than `before_seq` (`0` = no sequence bound).
    Purge {
        before_seq: u64,
        subject_filter: String,
        limit: u32,
    },
    /// Requeue messages back to their original destination or an override target.
    Requeue {
        seqs: Vec<u64>,
        all: bool,
        limit: u32,
        subject_filter: String,
        target_queue: String,
        target_subject: String,
        keep: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueueReply {
    Error {
        code: u8,
        message: String,
    },
    Stored {
        queues: u16,
        reached: u32,
    },
    /// `missed`: sequences that were removed from the queue before this
    /// consumer got to them; it continues after them.
    Messages {
        missed: Option<(u64, u64)>,
        messages: Vec<Delivered>,
    },
    Ok,
    Peeked {
        first: u64,
        last: u64,
        total: u64,
        bytes: u64,
        more: bool,
        messages: Vec<PeekedMessage>,
    },
    Message {
        message: Option<PeekedMessage>,
    },
    Deleted {
        deleted: u64,
        freed_bytes: u64,
    },
    Purged {
        deleted: u64,
        freed_bytes: u64,
        more: bool,
    },
    Requeued {
        requeued: u64,
        deleted: u64,
        skipped: u64,
        more: bool,
        errors: Vec<(u64, String)>,
    },
}

impl QueueReply {
    pub fn error(code: u8, message: impl Into<String>) -> QueueReply {
        QueueReply::Error { code, message: message.into() }
    }
}

fn put_peeked_version(out: &mut BytesMut, m: &PeekedMessage, proto_version: u16) {
    out.put_u64(m.seq);
    put_ts_secs(out, m.time, proto_version);
    put_str(out, &m.subject);
    put_reply(out, m.reply.as_deref());
    put_str(out, &m.msg_id);
    put_headers(out, &m.headers);
    put_blob(out, &m.payload);
}

fn get_peeked_version(b: &mut Bytes, proto_version: u16) -> Result<PeekedMessage, ProtoError> {
    Ok(PeekedMessage {
        seq: get_u64(b)?,
        time: get_ts_secs(b, proto_version)?,
        subject: get_str(b)?,
        reply: get_reply(b)?,
        msg_id: get_str(b)?,
        headers: get_headers(b)?,
        payload: get_blob(b)?,
    })
}

impl QueueOp {
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            QueueOp::Publish { subject, reply, msg_id, headers, payload, sync } => {
                out.put_u8(if *sync { 1 | OP_SYNC } else { 1 });
                put_str(out, subject);
                put_reply(out, reply.as_deref());
                put_str(out, msg_id);
                put_headers(out, headers);
                put_blob(out, payload);
            }
            QueueOp::Fetch { consumer, max, wait_ms, from_new, filter } => {
                out.put_u8(2);
                put_str(out, consumer);
                out.put_u16(*max);
                out.put_u32(*wait_ms);
                out.put_u8(*from_new as u8);
                put_str(out, filter);
            }
            QueueOp::Ack { consumer, seqs, sync } => {
                out.put_u8(if *sync { 3 | OP_SYNC } else { 3 });
                put_str(out, consumer);
                out.put_u16(seqs.len() as u16);
                seqs.iter().for_each(|s| out.put_u64(*s));
            }
            QueueOp::Nack { consumer, seqs, delay_ms } => {
                out.put_u8(4);
                put_str(out, consumer);
                out.put_u32(*delay_ms);
                out.put_u16(seqs.len() as u16);
                seqs.iter().for_each(|s| out.put_u64(*s));
            }
            QueueOp::Extend { consumer, seqs, extend_ms } => {
                out.put_u8(5);
                put_str(out, consumer);
                out.put_u32(*extend_ms);
                out.put_u16(seqs.len() as u16);
                seqs.iter().for_each(|s| out.put_u64(*s));
            }
            QueueOp::Peek { after, before, limit, subject_filter, newest_first, include_payload } => {
                out.put_u8(6);
                out.put_u64(*after);
                out.put_u64(*before);
                out.put_u32(*limit);
                put_str(out, subject_filter);
                out.put_u8(*newest_first as u8);
                out.put_u8(*include_payload as u8);
            }
            QueueOp::Get { seq } => {
                out.put_u8(7);
                out.put_u64(*seq);
            }
            QueueOp::Delete { seqs } => {
                out.put_u8(8);
                out.put_u16(seqs.len() as u16);
                seqs.iter().for_each(|s| out.put_u64(*s));
            }
            QueueOp::Purge { before_seq, subject_filter, limit } => {
                out.put_u8(9);
                out.put_u64(*before_seq);
                put_str(out, subject_filter);
                out.put_u32(*limit);
            }
            QueueOp::Requeue { seqs, all, limit, subject_filter, target_queue, target_subject, keep } => {
                out.put_u8(10);
                out.put_u16(seqs.len() as u16);
                seqs.iter().for_each(|s| out.put_u64(*s));
                out.put_u8(*all as u8);
                out.put_u32(*limit);
                put_str(out, subject_filter);
                put_str(out, target_queue);
                put_str(out, target_subject);
                out.put_u8(*keep as u8);
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<QueueOp, ProtoError> {
        let raw_op = get_u8(b)?;
        let sync = (raw_op & OP_SYNC) != 0;
        Ok(match raw_op & !OP_SYNC {
            1 => QueueOp::Publish {
                subject: get_str(b)?,
                reply: get_reply(b)?,
                msg_id: get_str(b)?,
                headers: get_headers(b)?,
                payload: get_blob(b)?,
                sync,
            },
            2 if !sync => QueueOp::Fetch {
                consumer: get_str(b)?,
                max: get_u16(b)?,
                wait_ms: get_u32(b)?,
                from_new: get_u8(b)? != 0,
                filter: get_str(b)?,
            },
            3 => {
                let consumer = get_str(b)?;
                let count = get_u16(b)? as usize;
                let mut seqs = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    seqs.push(get_u64(b)?);
                }
                QueueOp::Ack { consumer, seqs, sync }
            }
            4 if !sync => {
                let consumer = get_str(b)?;
                let delay_ms = get_u32(b)?;
                let count = get_u16(b)? as usize;
                let mut seqs = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    seqs.push(get_u64(b)?);
                }
                QueueOp::Nack { consumer, seqs, delay_ms }
            }
            5 if !sync => {
                let consumer = get_str(b)?;
                let extend_ms = get_u32(b)?;
                let count = get_u16(b)? as usize;
                let mut seqs = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    seqs.push(get_u64(b)?);
                }
                QueueOp::Extend { consumer, seqs, extend_ms }
            }
            6 if !sync => QueueOp::Peek {
                after: get_u64(b)?,
                before: get_u64(b)?,
                limit: get_u32(b)?,
                subject_filter: get_str(b)?,
                newest_first: get_u8(b)? != 0,
                include_payload: get_u8(b)? != 0,
            },
            7 if !sync => QueueOp::Get { seq: get_u64(b)? },
            8 if !sync => {
                let count = get_u16(b)? as usize;
                let mut seqs = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    seqs.push(get_u64(b)?);
                }
                QueueOp::Delete { seqs }
            }
            9 if !sync => QueueOp::Purge {
                before_seq: get_u64(b)?,
                subject_filter: get_str(b)?,
                limit: get_u32(b)?,
            },
            10 if !sync => {
                let count = get_u16(b)? as usize;
                let mut seqs = Vec::with_capacity(count.min(b.remaining() / 8));
                for _ in 0..count {
                    seqs.push(get_u64(b)?);
                }
                QueueOp::Requeue {
                    seqs,
                    all: get_u8(b)? != 0,
                    limit: get_u32(b)?,
                    subject_filter: get_str(b)?,
                    target_queue: get_str(b)?,
                    target_subject: get_str(b)?,
                    keep: get_u8(b)? != 0,
                }
            }
            _ => return Err(ProtoError::Invalid("unknown queue operation")),
        })
    }
}

impl QueueReply {
    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            QueueReply::Error { code, message } => {
                out.put_u8(0);
                out.put_u8(*code);
                put_str(out, message);
            }
            QueueReply::Stored { queues, reached } => {
                out.put_u8(1);
                out.put_u16(*queues);
                out.put_u32(*reached);
            }
            QueueReply::Messages { missed, messages } => {
                out.put_u8(2);
                out.put_u8(missed.is_some() as u8);
                let (from, to) = missed.unwrap_or_default();
                out.put_u64(from);
                out.put_u64(to);
                out.put_u16(messages.len() as u16);
                for m in messages {
                    out.put_u64(m.seq);
                    put_ts_secs(out, m.time, proto_version);
                    out.put_u32(m.deliveries);
                    put_str(out, &m.subject);
                    put_reply(out, m.reply.as_deref());
                    put_headers(out, &m.headers);
                    put_blob(out, &m.payload);
                }
            }
            QueueReply::Ok => out.put_u8(3),
            QueueReply::Peeked { first, last, total, bytes, more, messages } => {
                out.put_u8(4);
                out.put_u64(*first);
                out.put_u64(*last);
                out.put_u64(*total);
                out.put_u64(*bytes);
                out.put_u8(*more as u8);
                out.put_u16(messages.len() as u16);
                for m in messages {
                    put_peeked_version(out, m, proto_version);
                }
            }
            QueueReply::Message { message } => {
                out.put_u8(5);
                out.put_u8(message.is_some() as u8);
                if let Some(m) = message {
                    put_peeked_version(out, m, proto_version);
                }
            }
            QueueReply::Deleted { deleted, freed_bytes } => {
                out.put_u8(6);
                out.put_u64(*deleted);
                out.put_u64(*freed_bytes);
            }
            QueueReply::Purged { deleted, freed_bytes, more } => {
                out.put_u8(7);
                out.put_u64(*deleted);
                out.put_u64(*freed_bytes);
                out.put_u8(*more as u8);
            }
            QueueReply::Requeued { requeued, deleted, skipped, more, errors } => {
                out.put_u8(8);
                out.put_u64(*requeued);
                out.put_u64(*deleted);
                out.put_u64(*skipped);
                out.put_u8(*more as u8);
                out.put_u16(errors.len() as u16);
                for (seq, err) in errors {
                    out.put_u64(*seq);
                    put_str(out, err);
                }
            }
        }
    }

    pub fn decode(b: &mut Bytes) -> Result<QueueReply, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(b: &mut Bytes, proto_version: u16) -> Result<QueueReply, ProtoError> {
        Ok(match get_u8(b)? {
            0 => QueueReply::Error { code: get_u8(b)?, message: get_str(b)? },
            1 => QueueReply::Stored { queues: get_u16(b)?, reached: get_u32(b)? },
            2 => {
                let has_missed = get_u8(b)? != 0;
                let range = (get_u64(b)?, get_u64(b)?);
                let count = get_u16(b)? as usize;
                let mut messages = Vec::with_capacity(count.min(b.remaining() / 28));
                for _ in 0..count {
                    messages.push(Delivered {
                        seq: get_u64(b)?,
                        time: get_ts_secs(b, proto_version)?,
                        deliveries: get_u32(b)?,
                        subject: get_str(b)?,
                        reply: get_reply(b)?,
                        headers: get_headers(b)?,
                        payload: get_blob(b)?,
                    });
                }
                QueueReply::Messages { missed: has_missed.then_some(range), messages }
            }
            3 => QueueReply::Ok,
            4 => {
                let first = get_u64(b)?;
                let last = get_u64(b)?;
                let total = get_u64(b)?;
                let bytes = get_u64(b)?;
                let more = get_u8(b)? != 0;
                let count = get_u16(b)? as usize;
                let mut messages = Vec::with_capacity(count.min(b.remaining() / 24));
                for _ in 0..count {
                    messages.push(get_peeked_version(b, proto_version)?);
                }
                QueueReply::Peeked { first, last, total, bytes, more, messages }
            }
            5 => {
                let present = get_u8(b)? != 0;
                QueueReply::Message { message: if present { Some(get_peeked_version(b, proto_version)?) } else { None } }
            }
            6 => QueueReply::Deleted { deleted: get_u64(b)?, freed_bytes: get_u64(b)? },
            7 => QueueReply::Purged { deleted: get_u64(b)?, freed_bytes: get_u64(b)?, more: get_u8(b)? != 0 },
            8 => {
                let requeued = get_u64(b)?;
                let deleted = get_u64(b)?;
                let skipped = get_u64(b)?;
                let more = get_u8(b)? != 0;
                let count = get_u16(b)? as usize;
                let mut errors = Vec::with_capacity(count.min(b.remaining() / 10));
                for _ in 0..count {
                    errors.push((get_u64(b)?, get_str(b)?));
                }
                QueueReply::Requeued { requeued, deleted, skipped, more, errors }
            }
            _ => return Err(ProtoError::Invalid("unknown queue reply")),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Connect(Connect),
    Connected(Connected),
    Pub { subject: String, reply: Option<String>, headers: Headers, payload: Bytes },
    Sub { sid: u32, pattern: String },
    Unsub { sid: u32 },
    Msg { sid: u32, subject: String, reply: Option<String>, headers: Headers, payload: Bytes },
    Nodes(Vec<NodeAddr>),
    Routes(Routes),
    Err { code: u16, message: String },
    Ping,
    Pong,
    /// W3C trace context (`traceparent`, optional `tracestate`) applying to the
    /// immediately following request frame on the same connection (`FEAT_TRACE`).
    Trace { traceparent: String, tracestate: String },
    KvReq { id: u32, kv: String, op: KvOp },
    KvResp { id: u32, reply: KvReply },
    QReq { id: u32, queue: String, op: QueueOp },
    QResp { id: u32, reply: QueueReply },
    SearchReq { id: u32, body: Bytes },
    SearchResp { id: u32, body: Bytes },
    SearchChunk { id: u32, flags: u8, body: Bytes },
    SqlReq { id: u32, database: String, body: Bytes },
    SqlResp { id: u32, status: u16, body: Bytes },
    SqlChunk { id: u32, kind: u8, body: Bytes },
    SqlCancel { id: u32 },
    LockReq { id: u32, op: LockOp },
    LockResp { id: u32, reply: LockReply },
    TimerReq { id: u32, op: TimerOp },
    TimerResp { id: u32, reply: TimerReply },
    AdminReq { id: u32, method: String, path: String, body: Bytes },
    AdminResp { id: u32, status: u16, body: Bytes },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("truncated frame")]
    Truncated,
    #[error("unknown frame type {0:#04x}")]
    UnknownType(u8),
    #[error("invalid frame: {0}")]
    Invalid(&'static str),
}

fn put_str(out: &mut BytesMut, s: &str) {
    debug_assert!(s.len() <= u16::MAX as usize);
    out.put_u16(s.len() as u16);
    out.put_slice(s.as_bytes());
}

fn get_u8(b: &mut Bytes) -> Result<u8, ProtoError> {
    if b.remaining() < 1 { Err(ProtoError::Truncated) } else { Ok(b.get_u8()) }
}
fn get_u16(b: &mut Bytes) -> Result<u16, ProtoError> {
    if b.remaining() < 2 { Err(ProtoError::Truncated) } else { Ok(b.get_u16()) }
}
fn get_u32(b: &mut Bytes) -> Result<u32, ProtoError> {
    if b.remaining() < 4 { Err(ProtoError::Truncated) } else { Ok(b.get_u32()) }
}
fn get_str(b: &mut Bytes) -> Result<String, ProtoError> {
    let n = get_u16(b)? as usize;
    if b.remaining() < n {
        return Err(ProtoError::Truncated);
    }
    let s = std::str::from_utf8(&b[..n]).map_err(|_| ProtoError::Invalid("string is not UTF-8"))?.to_owned();
    b.advance(n);
    Ok(s)
}

fn put_nodes(out: &mut BytesMut, nodes: &[NodeAddr]) {
    out.put_u16(nodes.len() as u16);
    for n in nodes {
        put_str(out, &n.name);
        let addrs = &n.addrs[..n.addrs.len().min(u8::MAX as usize)];
        out.put_u8(addrs.len() as u8);
        for a in addrs {
            put_str(out, a);
        }
        out.put_u8(n.roles);
    }
}

fn get_nodes(b: &mut Bytes) -> Result<Vec<NodeAddr>, ProtoError> {
    let count = get_u16(b)? as usize;
    let mut nodes = Vec::with_capacity(count.min(b.remaining() / 7));
    for _ in 0..count {
        let name = get_str(b)?;
        let n = get_u8(b)? as usize;
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            addrs.push(get_str(b)?);
        }
        nodes.push(NodeAddr { name, addrs, roles: get_u8(b)? });
    }
    Ok(nodes)
}

/// Start a frame of type `t`; returns where its length goes.
fn begin(out: &mut BytesMut, t: u8) -> usize {
    let at = out.len();
    out.put_u32(0);
    out.put_u8(t);
    at
}

fn end(out: &mut BytesMut, at: usize) {
    let len = (out.len() - at - 4) as u32;
    out[at..at + 4].copy_from_slice(&len.to_be_bytes());
}

/// Encode the body shared by `PUB` (after its type byte) and `MSG` (after `sid`).
pub fn encode_msg_body(
    out: &mut BytesMut,
    subject: &str,
    reply: Option<&str>,
    headers: &Headers,
    payload: &[u8],
) {
    put_str(out, subject);
    put_reply(out, reply);
    put_headers(out, headers);
    out.put_slice(payload);
}

/// Decode a message body (`str subject | reply | headers | payload`) without the frame header or `sid`.
pub fn decode_msg_body(mut b: Bytes) -> Result<(String, Option<String>, Headers, Bytes), ProtoError> {
    let subject = get_str(&mut b)?;
    let reply = get_reply(&mut b)?;
    let headers = get_headers(&mut b)?;
    Ok((subject, reply, headers, b))
}

/// Borrow the leading subject string from a message body (`u16 len | utf8...`).
pub fn pub_subject(body: &[u8]) -> Option<&str> {
    let len = u16::from_be_bytes([*body.first()?, *body.get(1)?]) as usize;
    let slice = body.get(2..2 + len)?;
    std::str::from_utf8(slice).ok()
}

/// Zero-copy view over a `PUB` frame body (everything after `T_PUB`), or a `MSG` body (after `sid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PubRef<'a> {
    pub subject: &'a str,
    pub reply: Option<&'a str>,
    /// Encoded headers slice starting at the `u16` header count.
    pub raw_headers: &'a [u8],
    pub header_count: u16,
    pub payload: &'a [u8],
}

fn take_u8_slice(cur: &mut &[u8]) -> Result<u8, ProtoError> {
    if cur.is_empty() {
        return Err(ProtoError::Truncated);
    }
    let v = cur[0];
    *cur = &cur[1..];
    Ok(v)
}

fn take_u16_slice(cur: &mut &[u8]) -> Result<usize, ProtoError> {
    if cur.len() < 2 {
        return Err(ProtoError::Truncated);
    }
    let n = u16::from_be_bytes([cur[0], cur[1]]) as usize;
    *cur = &cur[2..];
    Ok(n)
}

fn take_u32_slice(cur: &mut &[u8]) -> Result<u32, ProtoError> {
    if cur.len() < 4 {
        return Err(ProtoError::Truncated);
    }
    let v = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(v)
}

fn take_u64_slice(cur: &mut &[u8]) -> Result<u64, ProtoError> {
    if cur.len() < 8 {
        return Err(ProtoError::Truncated);
    }
    let v = u64::from_be_bytes(cur[..8].try_into().expect("8 bytes"));
    *cur = &cur[8..];
    Ok(v)
}

fn take_str_slice<'a>(cur: &mut &'a [u8]) -> Result<&'a str, ProtoError> {
    let n = take_u16_slice(cur)?;
    if cur.len() < n {
        return Err(ProtoError::Truncated);
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    std::str::from_utf8(head).map_err(|_| ProtoError::Invalid("string is not UTF-8"))
}

fn take_bytes_slice<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let n = take_u16_slice(cur)?;
    if cur.len() < n {
        return Err(ProtoError::Truncated);
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_blob_slice<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let n = take_u32_slice(cur)? as usize;
    if cur.len() < n {
        return Err(ProtoError::Truncated);
    }
    let (head, tail) = cur.split_at(n);
    *cur = tail;
    Ok(head)
}

fn take_expect_slice(cur: &mut &[u8]) -> Result<Option<u64>, ProtoError> {
    let present = take_u8_slice(cur)? != 0;
    let version = take_u64_slice(cur)?;
    Ok(present.then_some(version))
}

fn take_ttl_slice(cur: &mut &[u8]) -> Result<Option<u32>, ProtoError> {
    let present = take_u8_slice(cur)? != 0;
    let seconds = take_u32_slice(cur)?;
    Ok(present.then_some(seconds))
}

fn take_headers_slice<'a>(cur: &mut &'a [u8]) -> Result<(&'a [u8], u16), ProtoError> {
    let start = *cur;
    let count = take_u16_slice(cur)? as u16;
    if count as usize > MAX_HEADERS {
        return Err(ProtoError::Invalid("too many headers"));
    }
    for _ in 0..count {
        let _ = take_str_slice(cur)?;
        let _ = take_str_slice(cur)?;
    }
    let len = start.len() - cur.len();
    Ok((&start[..len], count))
}

/// Split a leading `[u16 BE count | (str, str)*]` headers block from the remaining bytes.
pub fn split_raw_headers(mut raw: &[u8]) -> Result<(&[u8], &[u8]), ProtoError> {
    let (hdrs, _) = take_headers_slice(&mut raw)?;
    Ok((hdrs, raw))
}

/// Validate an already-framed headers slice (`[u16 BE count | (str, str)*]`) without allocating.
pub fn validate_headers_slice(raw_headers: &[u8], count: u16) -> Result<(), &'static str> {
    if count == 0 {
        return Ok(());
    }
    if raw_headers.len() > MAX_HEADERS_SIZE {
        return Err("the headers are too large");
    }
    let mut cur = &raw_headers[2..];
    for _ in 0..count {
        let name = take_str_slice(&mut cur).map_err(|_| "invalid headers")?;
        let value = take_str_slice(&mut cur).map_err(|_| "invalid headers")?;
        if name.is_empty() || name.len() > 255 || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err("a header name has 1 to 255 visible ASCII characters, and no ':'");
        }
        if value.chars().any(|c| c.is_control() && c != '\t') {
            return Err("a header value has no control characters");
        }
    }
    Ok(())
}

/// Parse and UTF-8-validate a `PUB` body without heap allocations.
pub fn parse_pub_ref(mut raw: &[u8]) -> Result<PubRef<'_>, ProtoError> {
    let subject = take_str_slice(&mut raw)?;
    let reply_raw = take_str_slice(&mut raw)?;
    let reply = (!reply_raw.is_empty()).then_some(reply_raw);
    let (raw_headers, header_count) = take_headers_slice(&mut raw)?;
    Ok(PubRef { subject, reply, raw_headers, header_count, payload: raw })
}

impl PubRef<'_> {
    /// Validate header size, name characters, and value characters without allocating [`Headers`].
    pub fn validate_headers(&self) -> Result<(), &'static str> {
        validate_headers_slice(self.raw_headers, self.header_count)
    }
}

/// Zero-copy view over a `KV_REQ` body (after the leading `T_KV_REQ` type byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvReqRef<'a> {
    pub id: u32,
    pub kv: &'a str,
    pub op: KvOpRef<'a>,
}

/// Borrowed operation inside a `KV_REQ`. `Batch` signals op 6 without eagerly
/// allocating items so callers can decode the batch via `Frame::decode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvOpRef<'a> {
    Get {
        key: &'a [u8],
        stale: bool,
    },
    Put {
        key: &'a [u8],
        expect: Option<u64>,
        ttl: Option<u32>,
        raw_headers: &'a [u8],
        header_count: u16,
        value: &'a [u8],
        sync: bool,
    },
    Delete {
        key: &'a [u8],
        expect: Option<u64>,
        sync: bool,
    },
    Scan {
        start: &'a [u8],
        end: &'a [u8],
        limit: u32,
        stale: bool,
    },
    Batch,
    Incr,
}

/// Borrow a `KV_REQ` body (after the leading `T_KV_REQ` type byte) without allocating.
pub fn parse_kv_req_ref(mut raw: &[u8]) -> Result<KvReqRef<'_>, ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let kv = take_str_slice(&mut raw)?;
    let raw_op = take_u8_slice(&mut raw)?;
    let sync = (raw_op & OP_SYNC) != 0;
    let op = match raw_op & !OP_SYNC {
        1 if !sync => KvOpRef::Get { key: take_bytes_slice(&mut raw)?, stale: false },
        7 if !sync => KvOpRef::Get { key: take_bytes_slice(&mut raw)?, stale: true },
        2 => {
            let key = take_bytes_slice(&mut raw)?;
            let expect = take_expect_slice(&mut raw)?;
            let ttl = take_ttl_slice(&mut raw)?;
            let (raw_headers, header_count) = take_headers_slice(&mut raw)?;
            let value = take_blob_slice(&mut raw)?;
            KvOpRef::Put { key, expect, ttl, raw_headers, header_count, value, sync }
        }
        3 => KvOpRef::Delete { key: take_bytes_slice(&mut raw)?, expect: take_expect_slice(&mut raw)?, sync },
        5 if !sync => KvOpRef::Scan {
            start: take_bytes_slice(&mut raw)?,
            end: take_bytes_slice(&mut raw)?,
            limit: take_u32_slice(&mut raw)?,
            stale: false,
        },
        8 if !sync => KvOpRef::Scan {
            start: take_bytes_slice(&mut raw)?,
            end: take_bytes_slice(&mut raw)?,
            limit: take_u32_slice(&mut raw)?,
            stale: true,
        },
        6 => KvOpRef::Batch,
        9 => KvOpRef::Incr,
        _ => return Err(ProtoError::Invalid("unknown key-value operation")),
    };
    Ok(KvReqRef { id, kv, op })
}

/// Write a complete `KV_RESP` `VERSION` frame straight into `out`.
#[inline]
pub fn encode_kv_resp_version(out: &mut BytesMut, req_id: u32, version: u64) {
    out.reserve(18);
    out.put_u32(14);
    out.put_u8(T_KV_RESP);
    out.put_u32(req_id);
    out.put_u8(2);
    out.put_u64(version);
}

/// Write a complete `KV_RESP` not-found (`VALUE`, `found = 0`) frame straight into `out`.
#[inline]
pub fn encode_kv_resp_not_found(out: &mut BytesMut, req_id: u32) {
    out.reserve(11);
    out.put_u32(7);
    out.put_u8(T_KV_RESP);
    out.put_u32(req_id);
    out.put_u8(1);
    out.put_u8(0);
}

/// Write a complete `KV_RESP` `VALUE` (`found = 1`) frame directly from raw stored
/// headers (`&[]` or `[u16 BE count | ...]`) and value bytes.
#[inline]
pub fn encode_kv_resp_raw_value(
    out: &mut BytesMut,
    req_id: u32,
    version: u64,
    time: crate::Timestamp,
    raw_headers: &[u8],
    raw_value: &[u8],
) {
    encode_kv_resp_raw_value_version(out, req_id, version, time, raw_headers, raw_value, VERSION);
}

#[inline]
pub fn encode_kv_resp_raw_value_version(
    out: &mut BytesMut,
    req_id: u32,
    version: u64,
    time: crate::Timestamp,
    raw_headers: &[u8],
    raw_value: &[u8],
    proto_version: u16,
) {
    let hdr_len = if raw_headers.is_empty() { 2 } else { raw_headers.len() };
    let frame_len = 27 + hdr_len + raw_value.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_KV_RESP);
    out.put_u32(req_id);
    out.put_u8(1);
    out.put_u8(1);
    out.put_u64(version);
    if proto_version >= VERSION_TIMESTAMPS_US {
        out.put_i64(time.as_micros());
    } else {
        out.put_u64(time.as_secs().max(0) as u64);
    }
    if raw_headers.is_empty() {
        out.put_u16(0);
    } else {
        out.put_slice(raw_headers);
    }
    put_blob(out, raw_value);
}

/// Write a complete `KV_RESP` frame for `reply` directly into `out`.
#[inline]
pub fn encode_kv_resp_into(out: &mut BytesMut, req_id: u32, reply: &KvReply) {
    encode_kv_resp_into_version(out, req_id, reply, VERSION);
}

/// Write a complete `KV_RESP` frame for `reply` encoded for `proto_version`.
#[inline]
pub fn encode_kv_resp_into_version(out: &mut BytesMut, req_id: u32, reply: &KvReply, proto_version: u16) {
    let at = begin(out, T_KV_RESP);
    out.put_u32(req_id);
    reply.encode_version(out, proto_version);
    end(out, at);
}

/// Write a complete `KV_REQ` `GET` frame directly into `out`.
#[inline]
pub fn encode_kv_get(out: &mut BytesMut, req_id: u32, kv: &str, key: &[u8]) {
    encode_kv_get_with(out, req_id, kv, key, false);
}

/// Write a complete `KV_REQ` `GET` (strong or stale) frame directly into `out`.
#[inline]
pub fn encode_kv_get_with(out: &mut BytesMut, req_id: u32, kv: &str, key: &[u8], stale: bool) {
    let frame_len = 10 + kv.len() + key.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_KV_REQ);
    out.put_u32(req_id);
    put_str(out, kv);
    out.put_u8(if stale { 7 } else { 1 });
    put_bytes(out, key);
}

/// Write a complete `KV_REQ` `PUT` frame directly into `out`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_kv_put(
    out: &mut BytesMut,
    req_id: u32,
    kv: &str,
    key: &[u8],
    expect: Option<u64>,
    ttl: Option<u32>,
    headers: &Headers,
    value: &[u8],
) {
    encode_kv_put_with(out, req_id, kv, key, expect, ttl, headers, value, false);
}

/// Write a complete `KV_REQ` `PUT` (default or `sync`) frame directly into `out`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_kv_put_with(
    out: &mut BytesMut,
    req_id: u32,
    kv: &str,
    key: &[u8],
    expect: Option<u64>,
    ttl: Option<u32>,
    headers: &Headers,
    value: &[u8],
    sync: bool,
) {
    let frame_len = 28 + kv.len() + key.len() + headers.encoded_len() + value.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_KV_REQ);
    out.put_u32(req_id);
    put_str(out, kv);
    out.put_u8(if sync { 2 | OP_SYNC } else { 2 });
    put_bytes(out, key);
    put_expect(out, expect);
    put_ttl(out, ttl);
    put_headers(out, headers);
    put_blob(out, value);
}

/// Write a complete `KV_REQ` `DELETE` frame directly into `out`.
#[inline]
pub fn encode_kv_delete(out: &mut BytesMut, req_id: u32, kv: &str, key: &[u8], expect: Option<u64>) {
    encode_kv_delete_with(out, req_id, kv, key, expect, false);
}

/// Write a complete `KV_REQ` `DELETE` (default or `sync`) frame directly into `out`.
#[inline]
pub fn encode_kv_delete_with(
    out: &mut BytesMut,
    req_id: u32,
    kv: &str,
    key: &[u8],
    expect: Option<u64>,
    sync: bool,
) {
    let frame_len = 19 + kv.len() + key.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_KV_REQ);
    out.put_u32(req_id);
    put_str(out, kv);
    out.put_u8(if sync { 3 | OP_SYNC } else { 3 });
    put_bytes(out, key);
    put_expect(out, expect);
}

/// Write a complete `KV_REQ` `SCAN` frame directly into `out`.
#[inline]
pub fn encode_kv_scan(out: &mut BytesMut, req_id: u32, kv: &str, start: &[u8], end: &[u8], limit: u32) {
    encode_kv_scan_with(out, req_id, kv, start, end, limit, false);
}

/// Write a complete `KV_REQ` `SCAN` (strong or stale) frame directly into `out`.
#[inline]
pub fn encode_kv_scan_with(
    out: &mut BytesMut,
    req_id: u32,
    kv: &str,
    start: &[u8],
    end: &[u8],
    limit: u32,
    stale: bool,
) {
    let frame_len = 16 + kv.len() + start.len() + end.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_KV_REQ);
    out.put_u32(req_id);
    put_str(out, kv);
    out.put_u8(if stale { 8 } else { 5 });
    put_bytes(out, start);
    put_bytes(out, end);
    out.put_u32(limit);
}

/// Decode a `KV_RESP` body (everything after the leading `T_KV_RESP` type byte),
/// copying bytes out so `body` (e.g. a borrowed socket read buffer) is never retained.
pub fn decode_kv_resp(body: &[u8]) -> Result<(u32, KvReply), ProtoError> {
    decode_kv_resp_version(body, VERSION)
}

/// Decode a `KV_RESP` body encoded for `proto_version`, copying bytes out so
/// `body` is never retained.
pub fn decode_kv_resp_version(mut body: &[u8], proto_version: u16) -> Result<(u32, KvReply), ProtoError> {
    let entry = |b: &mut &[u8]| -> Result<Entry, ProtoError> {
        let version = take_u64_slice(b)?;
        let time = take_ts_secs_slice(b, proto_version)?;
        let (raw_hdrs, _) = take_headers_slice(b)?;
        let headers = Headers::from_validated_slice(raw_hdrs);
        let value = Bytes::copy_from_slice(take_blob_slice(b)?);
        Ok(Entry { version, time, headers, value })
    };
    let id = take_u32_slice(&mut body)?;
    let reply = match take_u8_slice(&mut body)? {
        0 => KvReply::Error { code: take_u8_slice(&mut body)?, message: take_str_slice(&mut body)?.to_owned() },
        1 => KvReply::Value(if take_u8_slice(&mut body)? != 0 { Some(entry(&mut body)?) } else { None }),
        2 => KvReply::Version(take_u64_slice(&mut body)?),
        3 => {
            let count = take_u16_slice(&mut body)?;
            let mut versions = Vec::with_capacity(count.min(body.len() / 8));
            for _ in 0..count {
                versions.push(take_u64_slice(&mut body)?);
            }
            KvReply::Versions(versions)
        }
        5 => {
            let more = take_u8_slice(&mut body)? != 0;
            let count = take_u32_slice(&mut body)? as usize;
            let mut items = Vec::with_capacity(count.min(body.len() / 24).min(1024));
            for _ in 0..count {
                let key = Bytes::copy_from_slice(take_bytes_slice(&mut body)?);
                items.push((key, entry(&mut body)?));
            }
            KvReply::Entries { items, more }
        }
        6 => KvReply::Incr { value: take_u64_slice(&mut body)? as i64, version: take_u64_slice(&mut body)? },
        _ => return Err(ProtoError::Invalid("unknown key-value reply")),
    };
    Ok((id, reply))
}

/// Iterate `(name, value)` pairs from an already-validated raw wire headers
/// slice (`[u16 BE count | (str name | str value)*]`) without allocating.
pub struct RawHeadersIter<'a> {
    cur: &'a [u8],
    rem: u16,
}

impl<'a> RawHeadersIter<'a> {
    #[inline]
    pub fn new(raw: &'a [u8], count: u16) -> Self {
        let cur = if count == 0 || raw.len() < 2 { &[] } else { &raw[2..] };
        Self { cur, rem: count }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rem as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rem == 0
    }
}

impl<'a> Iterator for RawHeadersIter<'a> {
    type Item = (&'a str, &'a str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        if self.rem == 0 {
            return None;
        }
        self.rem -= 1;
        let name = take_str_slice(&mut self.cur).ok()?;
        let value = take_str_slice(&mut self.cur).ok()?;
        Some((name, value))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = self.rem as usize;
        (n, Some(n))
    }
}

impl ExactSizeIterator for RawHeadersIter<'_> {}

/// Zero-copy view over a `Q_REQ` body (after the leading `T_Q_REQ` type byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueReqRef<'a> {
    pub id: u32,
    pub queue: &'a str,
    pub op: QueueOpRef<'a>,
}

/// Borrowed operation inside a `Q_REQ`. `Other` signals `Fetch` or `Ack`
/// without eagerly allocating so callers can decode via `Frame::decode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueOpRef<'a> {
    Publish {
        subject: &'a str,
        reply: Option<&'a str>,
        msg_id: &'a str,
        raw_headers: &'a [u8],
        header_count: u16,
        payload: &'a [u8],
        sync: bool,
    },
    Other,
}

/// Borrow a `Q_REQ` body (after the leading `T_Q_REQ` type byte) without allocating.
pub fn parse_queue_req_ref(mut raw: &[u8]) -> Result<QueueReqRef<'_>, ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let queue = take_str_slice(&mut raw)?;
    let raw_op = take_u8_slice(&mut raw)?;
    let sync = (raw_op & OP_SYNC) != 0;
    let op = match raw_op & !OP_SYNC {
        1 => {
            let subject = take_str_slice(&mut raw)?;
            let reply_raw = take_str_slice(&mut raw)?;
            let reply = (!reply_raw.is_empty()).then_some(reply_raw);
            let msg_id = take_str_slice(&mut raw)?;
            let (raw_headers, header_count) = take_headers_slice(&mut raw)?;
            let payload = take_blob_slice(&mut raw)?;
            QueueOpRef::Publish { subject, reply, msg_id, raw_headers, header_count, payload, sync }
        }
        2 if !sync => QueueOpRef::Other,
        3 => QueueOpRef::Other,
        4 | 5 | 6 | 7 | 8 | 9 | 10 if !sync => QueueOpRef::Other,
        _ => return Err(ProtoError::Invalid("unknown queue operation")),
    };
    Ok(QueueReqRef { id, queue, op })
}

/// Write a complete `Q_REQ` `PUBLISH` frame directly into `out`.
#[inline]
pub fn encode_queue_publish(
    out: &mut BytesMut,
    req_id: u32,
    subject: &str,
    reply: Option<&str>,
    msg_id: &str,
    headers: &Headers,
    payload: &[u8],
) {
    encode_queue_publish_with(out, req_id, subject, reply, msg_id, headers, payload, false);
}

/// Write a complete `Q_REQ` `PUBLISH` (default or `sync`) frame directly into `out`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_queue_publish_with(
    out: &mut BytesMut,
    req_id: u32,
    subject: &str,
    reply: Option<&str>,
    msg_id: &str,
    headers: &Headers,
    payload: &[u8],
    sync: bool,
) {
    let reply_len = reply.map_or(0, str::len);
    let frame_len = 18 + subject.len() + reply_len + msg_id.len() + headers.encoded_len() + payload.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_Q_REQ);
    out.put_u32(req_id);
    out.put_u16(0); // queue name unused for publish
    out.put_u8(if sync { 1 | OP_SYNC } else { 1 });
    put_str(out, subject);
    put_reply(out, reply);
    put_str(out, msg_id);
    put_headers(out, headers);
    put_blob(out, payload);
}

/// Write a complete `Q_REQ` `FETCH` frame directly into `out`.
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn encode_queue_fetch(
    out: &mut BytesMut,
    req_id: u32,
    queue: &str,
    consumer: &str,
    max: u16,
    wait_ms: u32,
    from_new: bool,
    filter: &str,
) {
    let frame_len = 19 + queue.len() + consumer.len() + filter.len();
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_Q_REQ);
    out.put_u32(req_id);
    put_str(out, queue);
    out.put_u8(2);
    put_str(out, consumer);
    out.put_u16(max);
    out.put_u32(wait_ms);
    out.put_u8(from_new as u8);
    put_str(out, filter);
}

/// Write a complete `Q_REQ` `ACK` (default or `sync`) frame directly into `out`.
#[inline]
pub fn encode_queue_ack(
    out: &mut BytesMut,
    req_id: u32,
    queue: &str,
    consumer: &str,
    seqs: &[u64],
    sync: bool,
) {
    debug_assert!(seqs.len() <= u16::MAX as usize);
    let frame_len = 12 + queue.len() + consumer.len() + seqs.len() * 8;
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_Q_REQ);
    out.put_u32(req_id);
    put_str(out, queue);
    out.put_u8(if sync { 3 | OP_SYNC } else { 3 });
    put_str(out, consumer);
    out.put_u16(seqs.len() as u16);
    for &s in seqs {
        out.put_u64(s);
    }
}

/// Write a complete `Q_REQ` `NACK` frame directly into `out`.
#[inline]
pub fn encode_queue_nack(
    out: &mut BytesMut,
    req_id: u32,
    queue: &str,
    consumer: &str,
    seqs: &[u64],
    delay_ms: u32,
) {
    debug_assert!(seqs.len() <= u16::MAX as usize);
    let frame_len = 16 + queue.len() + consumer.len() + seqs.len() * 8;
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_Q_REQ);
    out.put_u32(req_id);
    put_str(out, queue);
    out.put_u8(4);
    put_str(out, consumer);
    out.put_u32(delay_ms);
    out.put_u16(seqs.len() as u16);
    for &s in seqs {
        out.put_u64(s);
    }
}

/// Write a complete `Q_REQ` `EXTEND` frame directly into `out`.
#[inline]
pub fn encode_queue_extend(
    out: &mut BytesMut,
    req_id: u32,
    queue: &str,
    consumer: &str,
    seqs: &[u64],
    extend_ms: u32,
) {
    debug_assert!(seqs.len() <= u16::MAX as usize);
    let frame_len = 16 + queue.len() + consumer.len() + seqs.len() * 8;
    out.reserve(4 + frame_len);
    out.put_u32(frame_len as u32);
    out.put_u8(T_Q_REQ);
    out.put_u32(req_id);
    put_str(out, queue);
    out.put_u8(5);
    put_str(out, consumer);
    out.put_u32(extend_ms);
    out.put_u16(seqs.len() as u16);
    for &s in seqs {
        out.put_u64(s);
    }
}

/// Write a complete `Q_RESP` `STORED` frame straight into `out`.
#[inline]
pub fn encode_queue_resp_stored(out: &mut BytesMut, req_id: u32, queues: u16, reached: u32) {
    out.reserve(16);
    out.put_u32(12);
    out.put_u8(T_Q_RESP);
    out.put_u32(req_id);
    out.put_u8(1);
    out.put_u16(queues);
    out.put_u32(reached);
}

/// Write a complete `Q_RESP` frame for `reply` directly into `out`.
#[inline]
pub fn encode_queue_resp_into(out: &mut BytesMut, req_id: u32, reply: &QueueReply) {
    encode_queue_resp_into_version(out, req_id, reply, VERSION);
}

/// Write a complete `Q_RESP` frame for `reply` encoded for `proto_version`.
#[inline]
pub fn encode_queue_resp_into_version(out: &mut BytesMut, req_id: u32, reply: &QueueReply, proto_version: u16) {
    let at = begin(out, T_Q_RESP);
    out.put_u32(req_id);
    reply.encode_version(out, proto_version);
    end(out, at);
}

/// Decode a `Q_RESP` body (everything after the leading `T_Q_RESP` type byte),
/// copying bytes out so `body` (e.g. a borrowed socket read buffer) is never retained.
pub fn decode_queue_resp(body: &[u8]) -> Result<(u32, QueueReply), ProtoError> {
    decode_queue_resp_version(body, VERSION)
}

/// Decode a `Q_RESP` body encoded for `proto_version`, copying bytes out so
/// `body` is never retained.
pub fn decode_queue_resp_version(mut body: &[u8], proto_version: u16) -> Result<(u32, QueueReply), ProtoError> {
    let id = take_u32_slice(&mut body)?;
    let reply = match take_u8_slice(&mut body)? {
        0 => QueueReply::Error { code: take_u8_slice(&mut body)?, message: take_str_slice(&mut body)?.to_owned() },
        1 => QueueReply::Stored { queues: take_u16_slice(&mut body)? as u16, reached: take_u32_slice(&mut body)? },
        2 => {
            let has_missed = take_u8_slice(&mut body)? != 0;
            let range = (take_u64_slice(&mut body)?, take_u64_slice(&mut body)?);
            let count = take_u16_slice(&mut body)?;
            let mut messages = Vec::with_capacity(count.min(body.len() / 28));
            for _ in 0..count {
                let seq = take_u64_slice(&mut body)?;
                let time = take_ts_secs_slice(&mut body, proto_version)?;
                let deliveries = take_u32_slice(&mut body)?;
                let subject = take_str_slice(&mut body)?.to_owned();
                let reply_raw = take_str_slice(&mut body)?;
                let reply = (!reply_raw.is_empty()).then(|| reply_raw.to_owned());
                let (raw_hdrs, _) = take_headers_slice(&mut body)?;
                let headers = Headers::from_validated_slice(raw_hdrs);
                let payload = Bytes::copy_from_slice(take_blob_slice(&mut body)?);
                messages.push(Delivered { seq, time, deliveries, subject, reply, headers, payload });
            }
            QueueReply::Messages { missed: has_missed.then_some(range), messages }
        }
        3 => QueueReply::Ok,
        4 => {
            let first = take_u64_slice(&mut body)?;
            let last = take_u64_slice(&mut body)?;
            let total = take_u64_slice(&mut body)?;
            let bytes = take_u64_slice(&mut body)?;
            let more = take_u8_slice(&mut body)? != 0;
            let count = take_u16_slice(&mut body)?;
            let mut messages = Vec::with_capacity(count.min(body.len() / 24));
            for _ in 0..count {
                messages.push(take_peeked_slice_version(&mut body, proto_version)?);
            }
            QueueReply::Peeked { first, last, total, bytes, more, messages }
        }
        5 => {
            let present = take_u8_slice(&mut body)? != 0;
            QueueReply::Message {
                message: if present { Some(take_peeked_slice_version(&mut body, proto_version)?) } else { None },
            }
        }
        6 => QueueReply::Deleted { deleted: take_u64_slice(&mut body)?, freed_bytes: take_u64_slice(&mut body)? },
        7 => QueueReply::Purged {
            deleted: take_u64_slice(&mut body)?,
            freed_bytes: take_u64_slice(&mut body)?,
            more: take_u8_slice(&mut body)? != 0,
        },
        8 => {
            let requeued = take_u64_slice(&mut body)?;
            let deleted = take_u64_slice(&mut body)?;
            let skipped = take_u64_slice(&mut body)?;
            let more = take_u8_slice(&mut body)? != 0;
            let count = take_u16_slice(&mut body)?;
            let mut errors = Vec::with_capacity(count.min(body.len() / 10));
            for _ in 0..count {
                errors.push((take_u64_slice(&mut body)?, take_str_slice(&mut body)?.to_owned()));
            }
            QueueReply::Requeued { requeued, deleted, skipped, more, errors }
        }
        _ => return Err(ProtoError::Invalid("unknown queue reply")),
    };
    Ok((id, reply))
}

fn take_peeked_slice_version(body: &mut &[u8], proto_version: u16) -> Result<PeekedMessage, ProtoError> {
    let seq = take_u64_slice(body)?;
    let time = take_ts_secs_slice(body, proto_version)?;
    let subject = take_str_slice(body)?.to_owned();
    let reply_raw = take_str_slice(body)?;
    let reply = (!reply_raw.is_empty()).then(|| reply_raw.to_owned());
    let msg_id = take_str_slice(body)?.to_owned();
    let (raw_hdrs, _) = take_headers_slice(body)?;
    let headers = Headers::from_validated_slice(raw_hdrs);
    let payload = Bytes::copy_from_slice(take_blob_slice(body)?);
    Ok(PeekedMessage { seq, time, subject, reply, msg_id, headers, payload })
}

/// Owned [`Headers`] decoded from a [`PubRef::raw_headers`] slice.
pub fn parse_headers(mut raw: &[u8]) -> Result<Headers, ProtoError> {
    let count = take_u16_slice(&mut raw)?;
    if count > MAX_HEADERS {
        return Err(ProtoError::Invalid("too many headers"));
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        headers.push((take_str_slice(&mut raw)?.to_owned(), take_str_slice(&mut raw)?.to_owned()));
    }
    Ok(Headers(headers))
}

/// A PUB frame, without building a [`Frame`].
pub fn encode_pub(out: &mut BytesMut, subject: &str, reply: Option<&str>, headers: &Headers, payload: &[u8]) {
    let at = begin(out, T_PUB);
    encode_msg_body(out, subject, reply, headers, payload);
    end(out, at);
}

/// A MSG frame, without building a [`Frame`].
pub fn encode_msg(out: &mut BytesMut, sid: u32, subject: &str, reply: Option<&str>, headers: &Headers, payload: &[u8]) {
    let at = begin(out, T_MSG);
    out.put_u32(sid);
    encode_msg_body(out, subject, reply, headers, payload);
    end(out, at);
}

/// Write a complete `SQL_REQ` frame straight into `out` without allocating an
/// intermediate request body buffer (with explicit `stale` flag and optional `min_lsn`).
#[allow(clippy::too_many_arguments)]
pub fn encode_sql_req_with_flags(
    out: &mut BytesMut,
    id: u32,
    database: &str,
    session: Option<&str>,
    sql: &str,
    params: &[crate::sqlwire::SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
    begin_tx: bool,
) {
    let at = begin(out, T_SQL_REQ);
    out.put_u32(id);
    put_str(out, database);
    let body_len_at = out.len();
    out.put_u32(0);
    let body_start = out.len();
    crate::sqlwire::encode_request_into_with_flags(out, session, sql, params, stale, min_lsn, begin_tx);
    let body_len = (out.len() - body_start) as u32;
    out[body_len_at..body_len_at + 4].copy_from_slice(&body_len.to_be_bytes());
    end(out, at);
}

#[allow(clippy::too_many_arguments)]
pub fn encode_sql_req_with_lsn(
    out: &mut BytesMut,
    id: u32,
    database: &str,
    session: Option<&str>,
    sql: &str,
    params: &[crate::sqlwire::SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
) {
    encode_sql_req_with_flags(out, id, database, session, sql, params, stale, min_lsn, false);
}

/// Write a complete `SQL_REQ` frame straight into `out` without allocating an
/// intermediate request body buffer (with explicit `stale` flag).
pub fn encode_sql_req_with(
    out: &mut BytesMut,
    id: u32,
    database: &str,
    session: Option<&str>,
    sql: &str,
    params: &[crate::sqlwire::SqlValue],
    stale: bool,
) {
    encode_sql_req_with_lsn(out, id, database, session, sql, params, stale, None);
}

/// Write a complete `SQL_REQ` frame straight into `out` (`stale = false`).
pub fn encode_sql_req(
    out: &mut BytesMut,
    id: u32,
    database: &str,
    session: Option<&str>,
    sql: &str,
    params: &[crate::sqlwire::SqlValue],
) {
    encode_sql_req_with_lsn(out, id, database, session, sql, params, false, None);
}

/// Borrowed view over a `SQL_REQ` body (after the leading `T_SQL_REQ` type byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlReqRef<'a> {
    pub id: u32,
    pub database: &'a str,
    pub session: Option<&'a str>,
    pub stale: bool,
    pub min_lsn: Option<u64>,
    pub begin: bool,
    pub sql: &'a str,
    pub param_count: usize,
    pub raw_params: &'a [u8],
}

/// Parse a `SQL_REQ` frame body without allocating strings or copying parameter bytes.
pub fn parse_sql_req_ref(mut raw: &[u8]) -> Result<SqlReqRef<'_>, ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let database = take_str_slice(&mut raw)?;
    let body = take_blob_slice(&mut raw)?;
    let head = crate::sqlwire::parse_request_head(body)?;
    Ok(SqlReqRef {
        id,
        database,
        session: head.session,
        stale: head.stale,
        min_lsn: head.min_lsn,
        begin: head.begin,
        sql: head.sql,
        param_count: head.param_count,
        raw_params: head.raw_params,
    })
}

/// Borrow the `(id, status, body)` fields of a `SQL_RESP` body (after `T_SQL_RESP`).
pub fn decode_sql_resp_ref(mut raw: &[u8]) -> Result<(u32, u16, &[u8]), ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let status = take_u16_slice(&mut raw)? as u16;
    let body = take_blob_slice(&mut raw)?;
    Ok((id, status, body))
}

/// Borrow the `(id, kind, body)` fields of a `SQL_CHUNK` frame (after `T_SQL_CHUNK`).
pub fn decode_sql_chunk_ref(mut raw: &[u8]) -> Result<(u32, u8, &[u8]), ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let kind = take_u8_slice(&mut raw)?;
    Ok((id, kind, raw))
}

/// Borrow the `id` field of a `SQL_CANCEL` frame (after `T_SQL_CANCEL`).
pub fn decode_sql_cancel_ref(mut raw: &[u8]) -> Result<u32, ProtoError> {
    take_u32_slice(&mut raw)
}

/// Write a `SQL_RESP` frame straight into `out` in a single pass, falling back
/// to `write_too_large` if the encoded body exceeds `max_payload`.
pub fn write_sql_resp_frame(
    out: &mut BytesMut,
    id: u32,
    status: u16,
    max_payload: usize,
    write_body: impl FnOnce(&mut BytesMut),
    write_too_large: impl FnOnce(&mut BytesMut) -> u16,
) {
    let frame_start = out.len();
    let at = begin(out, T_SQL_RESP);
    out.put_u32(id);
    out.put_u16(status);
    let body_len_at = out.len();
    out.put_u32(0);
    let body_start = out.len();
    write_body(out);
    let body_len = out.len() - body_start;
    if body_len > max_payload {
        out.truncate(frame_start);
        let at2 = begin(out, T_SQL_RESP);
        out.put_u32(id);
        let st_at = out.len();
        out.put_u16(status);
        let bl_at2 = out.len();
        out.put_u32(0);
        let bs2 = out.len();
        let st2 = write_too_large(out);
        let bl2 = (out.len() - bs2) as u32;
        out[st_at..st_at + 2].copy_from_slice(&st2.to_be_bytes());
        out[bl_at2..bl_at2 + 4].copy_from_slice(&bl2.to_be_bytes());
        end(out, at2);
    } else {
        let bl = body_len as u32;
        out[body_len_at..body_len_at + 4].copy_from_slice(&bl.to_be_bytes());
        end(out, at);
    }
}

/// Try to write a `SQL_RESP` frame straight into `out` up to `max_body` bytes.
/// `write_body` returns `true` if the whole body fit or `false` if it aborted
/// early past `max_body`. When it overflows, `out` is truncated back to its
/// starting length and `false` is returned so the caller can switch to chunked
/// streaming (`T_SQL_CHUNK`).
pub fn try_write_sql_resp_frame(
    out: &mut BytesMut,
    id: u32,
    status: u16,
    max_body: usize,
    write_body: impl FnOnce(&mut BytesMut, usize) -> bool,
) -> bool {
    let frame_start = out.len();
    let at = begin(out, T_SQL_RESP);
    out.put_u32(id);
    out.put_u16(status);
    let body_len_at = out.len();
    out.put_u32(0);
    let body_start = out.len();
    let ok = write_body(out, body_start.saturating_add(max_body));
    let body_len = out.len() - body_start;
    if !ok || body_len > max_body {
        out.truncate(frame_start);
        false
    } else {
        let bl = body_len as u32;
        out[body_len_at..body_len_at + 4].copy_from_slice(&bl.to_be_bytes());
        end(out, at);
        true
    }
}

/// Write a complete `SQL_RESP` frame from an existing status and body slice.
pub fn encode_sql_resp(out: &mut BytesMut, id: u32, status: u16, body: &[u8]) {
    let at = begin(out, T_SQL_RESP);
    out.put_u32(id);
    out.put_u16(status);
    put_blob(out, body);
    end(out, at);
}

/// Write a `SQL_CHUNK` frame (`id | kind | payload`).
pub fn encode_sql_chunk(out: &mut BytesMut, id: u32, kind: u8, payload: &[u8]) {
    let at = begin(out, T_SQL_CHUNK);
    out.put_u32(id);
    out.put_u8(kind);
    out.put_slice(payload);
    end(out, at);
}

/// Write a `SQL_CANCEL` frame (`id`).
pub fn encode_sql_cancel(out: &mut BytesMut, id: u32) {
    let at = begin(out, T_SQL_CANCEL);
    out.put_u32(id);
    end(out, at);
}

/// Write a `TRACE` prefix frame (`traceparent | tracestate`) directly into `out`.
pub fn encode_trace_into(out: &mut BytesMut, traceparent: &str, tracestate: &str) {
    let at = begin(out, T_TRACE);
    put_str(out, traceparent);
    put_str(out, tracestate);
    end(out, at);
}

/// Zero-copy parse of a `TRACE` frame body (after `T_TRACE`): returns `(traceparent, tracestate)`.
pub fn parse_trace_ref(mut raw: &[u8]) -> Result<(&str, &str), ProtoError> {
    let traceparent = take_str_slice(&mut raw)?;
    let tracestate = take_str_slice(&mut raw)?;
    Ok((traceparent, tracestate))
}

/// Write a `SEARCH_REQ` frame (`id | op_bytes`).
pub fn encode_search_req(out: &mut BytesMut, id: u32, body: &[u8]) {
    let at = begin(out, T_SEARCH_REQ);
    out.put_u32(id);
    out.put_slice(body);
    end(out, at);
}

/// Write a `SEARCH_RESP` frame (`id | reply_bytes`).
pub fn encode_search_resp(out: &mut BytesMut, id: u32, body: &[u8]) {
    let at = begin(out, T_SEARCH_RESP);
    out.put_u32(id);
    out.put_slice(body);
    end(out, at);
}

/// Write a `SEARCH_CHUNK` frame (`id | flags | payload`).
pub fn encode_search_chunk(out: &mut BytesMut, id: u32, flags: u8, payload: &[u8]) {
    let at = begin(out, T_SEARCH_CHUNK);
    out.put_u32(id);
    out.put_u8(flags);
    out.put_slice(payload);
    end(out, at);
}

/// Borrow the `(id, body)` fields of a `SEARCH_RESP` frame (after `T_SEARCH_RESP`).
pub fn decode_search_resp_ref(mut raw: &[u8]) -> Result<(u32, &[u8]), ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    Ok((id, raw))
}

/// Borrow the `(id, flags, body)` fields of a `SEARCH_CHUNK` frame (after `T_SEARCH_CHUNK`).
pub fn decode_search_chunk_ref(mut raw: &[u8]) -> Result<(u32, u8, &[u8]), ProtoError> {
    let id = take_u32_slice(&mut raw)?;
    let flags = take_u8_slice(&mut raw)?;
    Ok((id, flags, raw))
}

impl Frame {
    pub fn encode(&self, out: &mut BytesMut) {
        self.encode_version(out, VERSION);
    }

    pub fn encode_version(&self, out: &mut BytesMut, proto_version: u16) {
        match self {
            Frame::Connect(c) => {
                let at = begin(out, T_CONNECT);
                out.put_u16(c.min_version);
                out.put_u16(c.max_version);
                out.put_u64(c.features);
                put_str(out, &c.namespace);
                match &c.auth {
                    Auth::Token(t) => {
                        out.put_u8(1);
                        put_str(out, t);
                    }
                    Auth::Password { user, password } => {
                        out.put_u8(2);
                        put_str(out, user);
                        put_str(out, password);
                    }
                }
                put_str(out, &c.client_name);
                end(out, at);
            }
            Frame::Connected(c) => {
                let at = begin(out, T_CONNECTED);
                out.put_u16(c.version);
                out.put_u64(c.features);
                put_str(out, &c.cluster);
                put_str(out, &c.node);
                out.put_u8(c.role as u8);
                out.put_u32(c.max_payload);
                put_nodes(out, &c.nodes);
                out.put_u32(c.active_format);
                end(out, at);
            }
            Frame::Pub { subject, reply, headers, payload } => {
                encode_pub(out, subject, reply.as_deref(), headers, payload)
            }
            Frame::Sub { sid, pattern } => {
                let at = begin(out, T_SUB);
                out.put_u32(*sid);
                put_str(out, pattern);
                end(out, at);
            }
            Frame::Unsub { sid } => {
                let at = begin(out, T_UNSUB);
                out.put_u32(*sid);
                end(out, at);
            }
            Frame::Msg { sid, subject, reply, headers, payload } => {
                encode_msg(out, *sid, subject, reply.as_deref(), headers, payload)
            }
            Frame::Nodes(nodes) => {
                let at = begin(out, T_NODES);
                put_nodes(out, nodes);
                end(out, at);
            }
            Frame::Routes(routes) => {
                let at = begin(out, T_ROUTES);
                out.put_u64(routes.epoch);
                out.put_u16(routes.routes.len() as u16);
                for r in &routes.routes {
                    out.put_u8(r.component);
                    put_str(out, &r.name);
                    put_str(out, &r.leader);
                    out.put_u16(r.readers.len() as u16);
                    for reader in &r.readers {
                        put_str(out, reader);
                    }
                }
                end(out, at);
            }
            Frame::Err { code, message } => {
                let at = begin(out, T_ERR);
                out.put_u16(*code);
                put_str(out, message);
                end(out, at);
            }
            Frame::Ping => {
                let at = begin(out, T_PING);
                end(out, at);
            }
            Frame::Pong => {
                let at = begin(out, T_PONG);
                end(out, at);
            }
            Frame::Trace { traceparent, tracestate } => encode_trace_into(out, traceparent, tracestate),
            Frame::KvReq { id, kv, op } => {
                let at = begin(out, T_KV_REQ);
                out.put_u32(*id);
                put_str(out, kv);
                op.encode(out);
                end(out, at);
            }
            Frame::KvResp { id, reply } => encode_kv_resp_into_version(out, *id, reply, proto_version),
            Frame::QReq { id, queue, op } => {
                let at = begin(out, T_Q_REQ);
                out.put_u32(*id);
                put_str(out, queue);
                op.encode(out);
                end(out, at);
            }
            Frame::QResp { id, reply } => encode_queue_resp_into_version(out, *id, reply, proto_version),
            Frame::SearchReq { id, body } => {
                let at = begin(out, T_SEARCH_REQ);
                out.put_u32(*id);
                out.put_slice(body);
                end(out, at);
            }
            Frame::SearchResp { id, body } => {
                let at = begin(out, T_SEARCH_RESP);
                out.put_u32(*id);
                out.put_slice(body);
                end(out, at);
            }
            Frame::SearchChunk { id, flags, body } => {
                let at = begin(out, T_SEARCH_CHUNK);
                out.put_u32(*id);
                out.put_u8(*flags);
                out.put_slice(body);
                end(out, at);
            }
            Frame::AdminReq { id, method, path, body } => {
                let at = begin(out, T_ADMIN_REQ);
                out.put_u32(*id);
                put_str(out, method);
                put_str(out, path);
                put_blob(out, body);
                end(out, at);
            }
            Frame::AdminResp { id, status, body } => {
                let at = begin(out, T_ADMIN_RESP);
                out.put_u32(*id);
                out.put_u16(*status);
                put_blob(out, body);
                end(out, at);
            }
            Frame::SqlReq { id, database, body } => {
                let at = begin(out, T_SQL_REQ);
                out.put_u32(*id);
                put_str(out, database);
                put_blob(out, body);
                end(out, at);
            }
            Frame::SqlResp { id, status, body } => {
                let at = begin(out, T_SQL_RESP);
                out.put_u32(*id);
                out.put_u16(*status);
                put_blob(out, body);
                end(out, at);
            }
            Frame::SqlChunk { id, kind, body } => {
                let at = begin(out, T_SQL_CHUNK);
                out.put_u32(*id);
                out.put_u8(*kind);
                out.put_slice(body);
                end(out, at);
            }
            Frame::SqlCancel { id } => {
                let at = begin(out, T_SQL_CANCEL);
                out.put_u32(*id);
                end(out, at);
            }
            Frame::LockReq { id, op } => {
                let at = begin(out, T_LOCK_REQ);
                out.put_u32(*id);
                op.encode(out);
                end(out, at);
            }
            Frame::LockResp { id, reply } => {
                let at = begin(out, T_LOCK_RESP);
                out.put_u32(*id);
                reply.encode_version(out, proto_version);
                end(out, at);
            }
            Frame::TimerReq { id, op } => {
                let at = begin(out, T_TIMER_REQ);
                out.put_u32(*id);
                op.encode_version(out, proto_version);
                end(out, at);
            }
            Frame::TimerResp { id, reply } => {
                let at = begin(out, T_TIMER_RESP);
                out.put_u32(*id);
                reply.encode_version(out, proto_version);
                end(out, at);
            }
        }
    }

    pub fn to_bytes(&self) -> Bytes {
        let mut out = BytesMut::with_capacity(64);
        self.encode(&mut out);
        out.freeze()
    }

    pub fn to_bytes_version(&self, proto_version: u16) -> Bytes {
        let mut out = BytesMut::with_capacity(64);
        self.encode_version(&mut out, proto_version);
        out.freeze()
    }

    /// Decode a frame from its type and body (everything after the length).
    /// Version compatibility for CONNECT is checked by the server handshake
    /// so it can reply with [`ERR_VERSION`] naming both supported ranges.
    pub fn decode(b: Bytes) -> Result<Frame, ProtoError> {
        Self::decode_version(b, VERSION)
    }

    pub fn decode_version(mut b: Bytes, proto_version: u16) -> Result<Frame, ProtoError> {
        let t = get_u8(&mut b)?;
        let frame = match t {
            T_CONNECT => {
                let min_version = get_u16(&mut b)?;
                let max_version = get_u16(&mut b)?;
                let features = get_u64(&mut b)?;
                let namespace = get_str(&mut b)?;
                let auth = match get_u8(&mut b)? {
                    1 => Auth::Token(get_str(&mut b)?),
                    2 => Auth::Password { user: get_str(&mut b)?, password: get_str(&mut b)? },
                    _ => return Err(ProtoError::Invalid("unknown auth kind")),
                };
                Frame::Connect(Connect {
                    min_version,
                    max_version,
                    features,
                    namespace,
                    auth,
                    client_name: get_str(&mut b)?,
                })
            }
            T_CONNECTED => Frame::Connected(Connected {
                version: get_u16(&mut b)?,
                features: get_u64(&mut b)?,
                cluster: get_str(&mut b)?,
                node: get_str(&mut b)?,
                role: Role::from_u8(get_u8(&mut b)?).ok_or(ProtoError::Invalid("unknown role"))?,
                max_payload: get_u32(&mut b)?,
                nodes: get_nodes(&mut b)?,
                active_format: if b.remaining() >= 4 { get_u32(&mut b)? } else { 0 },
            }),
            T_PUB => {
                let (subject, reply, headers, payload) = decode_msg_body(b)?;
                Frame::Pub { subject, reply, headers, payload }
            }
            T_SUB => Frame::Sub { sid: get_u32(&mut b)?, pattern: get_str(&mut b)? },
            T_UNSUB => Frame::Unsub { sid: get_u32(&mut b)? },
            T_MSG => {
                let sid = get_u32(&mut b)?;
                let (subject, reply, headers, payload) = decode_msg_body(b)?;
                Frame::Msg { sid, subject, reply, headers, payload }
            }
            T_NODES => Frame::Nodes(get_nodes(&mut b)?),
            T_ROUTES => {
                let epoch = get_u64(&mut b)?;
                let count = get_u16(&mut b)? as usize;
                let mut routes = Vec::with_capacity(count.min(b.remaining() / 7));
                for _ in 0..count {
                    let component = get_u8(&mut b)?;
                    let name = get_str(&mut b)?;
                    let leader = get_str(&mut b)?;
                    let n_readers = get_u16(&mut b)? as usize;
                    let mut readers = Vec::with_capacity(n_readers.min(b.remaining() / 2));
                    for _ in 0..n_readers {
                        readers.push(get_str(&mut b)?);
                    }
                    routes.push(Route { component, name, leader, readers });
                }
                Frame::Routes(Routes { epoch, routes })
            }
            T_ERR => Frame::Err { code: get_u16(&mut b)?, message: get_str(&mut b)? },
            T_PING => Frame::Ping,
            T_PONG => Frame::Pong,
            T_TRACE => Frame::Trace { traceparent: get_str(&mut b)?, tracestate: get_str(&mut b)? },
            T_KV_REQ => Frame::KvReq { id: get_u32(&mut b)?, kv: get_str(&mut b)?, op: KvOp::decode(&mut b)? },
            T_KV_RESP => Frame::KvResp { id: get_u32(&mut b)?, reply: KvReply::decode_version(&mut b, proto_version)? },
            T_Q_REQ => Frame::QReq { id: get_u32(&mut b)?, queue: get_str(&mut b)?, op: QueueOp::decode(&mut b)? },
            T_Q_RESP => Frame::QResp { id: get_u32(&mut b)?, reply: QueueReply::decode_version(&mut b, proto_version)? },
            T_SEARCH_REQ => Frame::SearchReq { id: get_u32(&mut b)?, body: b },
            T_LOCK_REQ => Frame::LockReq { id: get_u32(&mut b)?, op: LockOp::decode(&mut b)? },
            T_LOCK_RESP => Frame::LockResp { id: get_u32(&mut b)?, reply: LockReply::decode_version(&mut b, proto_version)? },
            T_TIMER_REQ => Frame::TimerReq { id: get_u32(&mut b)?, op: TimerOp::decode_version(&mut b, proto_version)? },
            T_TIMER_RESP => Frame::TimerResp { id: get_u32(&mut b)?, reply: TimerReply::decode_version(&mut b, proto_version)? },
            T_SEARCH_RESP => Frame::SearchResp { id: get_u32(&mut b)?, body: b },
            T_SEARCH_CHUNK => Frame::SearchChunk { id: get_u32(&mut b)?, flags: get_u8(&mut b)?, body: b },
            T_SQL_REQ => Frame::SqlReq { id: get_u32(&mut b)?, database: get_str(&mut b)?, body: get_blob(&mut b)? },
            T_SQL_RESP => Frame::SqlResp { id: get_u32(&mut b)?, status: get_u16(&mut b)?, body: get_blob(&mut b)? },
            T_SQL_CHUNK => Frame::SqlChunk { id: get_u32(&mut b)?, kind: get_u8(&mut b)?, body: b },
            T_SQL_CANCEL => Frame::SqlCancel { id: get_u32(&mut b)? },
            T_ADMIN_REQ => Frame::AdminReq {
                id: get_u32(&mut b)?,
                method: get_str(&mut b)?,
                path: get_str(&mut b)?,
                body: get_blob(&mut b)?,
            },
            T_ADMIN_RESP => {
                Frame::AdminResp { id: get_u32(&mut b)?, status: get_u16(&mut b)?, body: get_blob(&mut b)? }
            }
            other => return Err(ProtoError::UnknownType(other)),
        };
        Ok(frame)
    }
}

/// Return the payload length (after the 4-byte length prefix) if a full frame
/// is buffered in `buf`, without advancing or removing bytes.
#[inline]
pub fn peek_frame(buf: &[u8], max_frame: usize) -> std::io::Result<Option<usize>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > max_frame {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("frame of {len} bytes refused")));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some(len))
}

/// Take one whole frame's type and body out of `buf`, if it is all there.
pub fn split_frame(buf: &mut BytesMut, max_frame: usize) -> std::io::Result<Option<Bytes>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > max_frame {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("frame of {len} bytes refused")));
    }
    if buf.len() < 4 + len {
        buf.reserve(4 + len - buf.len());
        return Ok(None);
    }
    buf.advance(4);
    Ok(Some(buf.split_to(len).freeze()))
}

/// Read the next frame. `Ok(None)` when the peer closed the connection
/// between frames. Cancel safe: partial input stays in `buf`.
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    buf: &mut BytesMut,
    max_frame: usize,
) -> std::io::Result<Option<Frame>> {
    loop {
        if let Some(body) = split_frame(buf, max_frame)? {
            return Frame::decode(body).map(Some).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e));
        }
        if r.read_buf(buf).await? == 0 {
            return if buf.is_empty() { Ok(None) } else { Err(std::io::ErrorKind::UnexpectedEof.into()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(f: Frame) {
        let mut buf = BytesMut::from(&f.to_bytes()[..]);
        let body = split_frame(&mut buf, 1 << 20).unwrap().unwrap();
        assert!(buf.is_empty());
        assert_eq!(Frame::decode(body).unwrap(), f);
    }

    fn hdrs() -> Headers {
        Headers::new().with("content-type", "application/json").with("trace", "a").with("trace", "b")
    }

    #[test]
    fn frames_roundtrip() {
        let nodes =
            vec![NodeAddr {
            name: "n1".into(),
            addrs: vec!["10.0.0.1:7423".into(), "203.0.113.7:7423".into()],
            roles: ROLE_KV | ROLE_QUEUE,
        }];
        roundtrip(Frame::Connect(Connect {
            min_version: MIN_VERSION,
            max_version: VERSION,
            features: 0b1011,
            namespace: "orders".into(),
            auth: Auth::Token("ldp_abc_def".into()),
            client_name: "svc".into(),
        }));
        roundtrip(Frame::Connect(Connect {
            min_version: MIN_VERSION,
            max_version: VERSION,
            features: FEATURES,
            namespace: "orders".into(),
            auth: Auth::Password { user: "ada".into(), password: "pw".into() },
            client_name: String::new(),
        }));
        roundtrip(Frame::Connected(Connected {
            version: VERSION,
            features: 0b0011,
            cluster: "prod".into(),
            node: "n1".into(),
            role: Role::ReadWrite,
            max_payload: DEFAULT_MAX_PAYLOAD,
            nodes: nodes.clone(),
            active_format: 61,
        }));
        roundtrip(Frame::Pub {
            subject: "a.b".into(),
            reply: None,
            headers: Headers::new(),
            payload: Bytes::from_static(b"hello"),
        });
        roundtrip(Frame::Pub {
            subject: "a.b".into(),
            reply: Some("_INBOX.x.1".into()),
            headers: hdrs(),
            payload: Bytes::new(),
        });
        roundtrip(Frame::Sub { sid: 7, pattern: "a.>".into() });
        roundtrip(Frame::Unsub { sid: 7 });
        roundtrip(Frame::Msg {
            sid: 7,
            subject: "a.b".into(),
            reply: None,
            headers: hdrs(),
            payload: Bytes::from_static(b"\x00\x01"),
        });
        roundtrip(Frame::Msg {
            sid: 7,
            subject: "a.b".into(),
            reply: Some("r".into()),
            headers: Headers::new(),
            payload: Bytes::new(),
        });
        roundtrip(Frame::Nodes(nodes));
        roundtrip(Frame::Routes(Routes {
            epoch: 9,
            routes: vec![
                Route { component: ROUTE_KV, name: "cart".into(), leader: "n1".into(), readers: vec!["n1".into(), "n2".into()] },
                Route { component: ROUTE_QUEUE, name: "jobs".into(), leader: String::new(), readers: vec![] },
                Route {
                    component: ROUTE_DB,
                    name: "app".into(),
                    leader: "n1".into(),
                    readers: vec!["n1".into(), "n2".into(), "n3".into(), "n4".into()],
                },
                Route { component: ROUTE_SEARCH, name: String::new(), leader: String::new(), readers: vec!["n2".into()] },
            ],
        }));
        roundtrip(Frame::Err { code: ERR_AUTH, message: "no".into() });
        roundtrip(Frame::Ping);
        roundtrip(Frame::Pong);
    }

    #[test]
    fn key_value_frames_roundtrip() {
        let b = |s: &'static str| Bytes::from_static(s.as_bytes());
        let ops = [
            KvOp::Get { key: b("k"), stale: false },
            KvOp::Get { key: b("k"), stale: true },
            KvOp::Put { key: b("k"), headers: hdrs(), value: b("v"), expect: None, ttl: None, sync: false },
            KvOp::Put { key: b("k"), headers: Headers::new(), value: Bytes::new(), expect: Some(0), ttl: None, sync: true },
            KvOp::Put { key: b("k"), headers: hdrs(), value: b("v"), expect: Some(2), ttl: Some(60), sync: false },
            KvOp::Put { key: b("k"), headers: Headers::new(), value: b("v"), expect: None, ttl: Some(0), sync: true },
            KvOp::Delete { key: b("k"), expect: Some(7), sync: false },
            KvOp::Delete { key: b("k"), expect: None, sync: true },
            KvOp::Scan { start: b("a"), end: Bytes::new(), limit: 10, stale: false },
            KvOp::Scan { start: b("a"), end: b("z"), limit: 10, stale: true },
            KvOp::Batch {
                items: vec![
                    BatchItem {
                        kv: "users".into(),
                        key: b("u1"),
                        headers: hdrs(),
                        value: Some(b("x")),
                        expect: Some(3),
                        ttl: None,
                    },
                    BatchItem {
                        kv: "index".into(),
                        key: b("e1"),
                        headers: Headers::new(),
                        value: None,
                        expect: None,
                        ttl: None,
                    },
                ],
                sync: false,
            },
            KvOp::Batch {
                items: vec![
                    BatchItem {
                        kv: "users".into(),
                        key: b("u1"),
                        headers: hdrs(),
                        value: Some(b("x")),
                        expect: None,
                        ttl: Some(std::time::Duration::from_secs(30)),
                    },
                    BatchItem {
                        kv: "index".into(),
                        key: b("e1"),
                        headers: Headers::new(),
                        value: Some(b("y")),
                        expect: None,
                        ttl: None,
                    },
                ],
                sync: true,
            },
        ];
        for op in ops {
            roundtrip(Frame::KvReq { id: 9, kv: "users".into(), op });
        }
        let entry = Entry { version: 5, time: crate::Timestamp::from_secs(1700000000), headers: hdrs(), value: b("v") };
        let replies = [
            KvReply::error(KV_CONFLICT, "version 4 expected"),
            KvReply::Value(None),
            KvReply::Value(Some(entry.clone())),
            KvReply::Version(6),
            KvReply::Versions(vec![6, 7]),
            KvReply::Entries { items: vec![(b("k"), entry)], more: true },
        ];
        for reply in replies {
            roundtrip(Frame::KvResp { id: 9, reply });
        }
        // Invalid OP_SYNC bit on read ops is rejected.
        for bad_op in [1 | OP_SYNC, 7 | OP_SYNC, 5 | OP_SYNC, 8 | OP_SYNC] {
            let mut b = BytesMut::new();
            b.put_u8(bad_op);
            b.put_u16(1);
            b.put_u8(b'k');
            assert!(KvOp::decode(&mut b.freeze()).is_err());
        }
    }

    #[test]
    fn queue_frames_roundtrip() {
        let b = |s: &'static str| Bytes::from_static(s.as_bytes());
        let ops = [
            QueueOp::Publish {
                subject: "orders.new".into(),
                reply: Some("r.1".into()),
                msg_id: "id-1".into(),
                headers: hdrs(),
                payload: b("x"),
                sync: false,
            },
            QueueOp::Publish {
                subject: "orders.new".into(),
                reply: None,
                msg_id: String::new(),
                headers: Headers::new(),
                payload: Bytes::new(),
                sync: true,
            },
            QueueOp::Fetch { consumer: "workers".into(), max: 10, wait_ms: 5000, from_new: true, filter: String::new() },
            QueueOp::Fetch {
                consumer: "shard-0".into(),
                max: 64,
                wait_ms: 1000,
                from_new: false,
                filter: "actors.s.0.>".into(),
            },
            QueueOp::Ack { consumer: "workers".into(), seqs: vec![3, 4, 9], sync: false },
            QueueOp::Ack { consumer: "workers".into(), seqs: vec![10], sync: true },
            QueueOp::Nack { consumer: "workers".into(), seqs: vec![3, 4], delay_ms: 5000 },
            QueueOp::Extend { consumer: "workers".into(), seqs: vec![9], extend_ms: 30_000 },
            QueueOp::Peek {
                after: 10,
                before: 50,
                limit: 25,
                subject_filter: "orders.*".into(),
                newest_first: true,
                include_payload: false,
            },
            QueueOp::Get { seq: 42 },
            QueueOp::Delete { seqs: vec![1, 2, 3] },
            QueueOp::Purge { before_seq: 100, subject_filter: "dlq.>".into(), limit: 500 },
            QueueOp::Requeue {
                seqs: vec![7, 8],
                all: true,
                limit: 100,
                subject_filter: "dlq.*".into(),
                target_queue: "jobs".into(),
                target_subject: "jobs.retry".into(),
                keep: true,
            },
        ];
        for op in ops {
            let frame = Frame::QReq { id: 4, queue: "jobs".into(), op: op.clone() };
            if !matches!(op, QueueOp::Publish { .. }) {
                let raw = frame.to_bytes();
                assert_eq!(parse_queue_req_ref(&raw[5..]).unwrap().op, QueueOpRef::Other);
            }
            roundtrip(frame);
        }
        // Invalid OP_SYNC bit on Fetch/Nack/Extend is rejected.
        let mut bad = BytesMut::new();
        bad.put_u8(2 | OP_SYNC);
        put_str(&mut bad, "w");
        bad.put_u16(1);
        bad.put_u32(0);
        bad.put_u8(0);
        put_str(&mut bad, "");
        assert!(QueueOp::decode(&mut bad.freeze()).is_err());
        let message = Delivered {
            seq: 7,
            time: crate::Timestamp::from_secs(1700000000),
            deliveries: 2,
            subject: "orders.new".into(),
            reply: Some("r.1".into()),
            headers: hdrs(),
            payload: b("x"),
        };
        let peeked = PeekedMessage {
            seq: 7,
            time: crate::Timestamp::from_secs(1700000000),
            subject: "orders.new".into(),
            reply: Some("r.1".into()),
            msg_id: "msg-7".into(),
            headers: hdrs(),
            payload: b("x"),
        };
        let replies = [
            QueueReply::error(KV_UNAVAILABLE, "no leader"),
            QueueReply::Stored { queues: 2, reached: 5 },
            QueueReply::Messages { missed: None, messages: vec![message.clone()] },
            QueueReply::Messages { missed: Some((3, 6)), messages: vec![message] },
            QueueReply::Messages { missed: None, messages: vec![] },
            QueueReply::Ok,
            QueueReply::Peeked {
                first: 1,
                last: 10,
                total: 5,
                bytes: 512,
                more: true,
                messages: vec![peeked.clone()],
            },
            QueueReply::Message { message: Some(peeked) },
            QueueReply::Message { message: None },
            QueueReply::Deleted { deleted: 3, freed_bytes: 128 },
            QueueReply::Purged { deleted: 10, freed_bytes: 1024, more: true },
            QueueReply::Requeued {
                requeued: 4,
                deleted: 4,
                skipped: 1,
                more: false,
                errors: vec![(9, "no origin header".into())],
            },
        ];
        for reply in replies {
            roundtrip(Frame::QResp { id: 4, reply });
        }
        roundtrip(Frame::SearchReq { id: 5, body: Bytes::from_static(&[1, 2, 3]) });
        roundtrip(Frame::SearchResp { id: 5, body: Bytes::from_static(&[4, 5, 6]) });
        roundtrip(Frame::SearchChunk { id: 5, flags: 1, body: Bytes::from_static(&[7, 8]) });
        roundtrip(Frame::AdminReq {
            id: 7,
            method: "PUT".into(),
            path: "/kvs/users".into(),
            body: Bytes::from_static(br#"{"tier":"memory"}"#),
        });
        roundtrip(Frame::AdminResp { id: 7, status: 201, body: Bytes::from_static(b"{}") });
        roundtrip(Frame::SqlReq { id: 6, database: "shop".into(), body: Bytes::from_static(br#"{"sql":"select 1"}"#) });
        roundtrip(Frame::SqlResp { id: 6, status: 200, body: Bytes::from_static(b"{}") });
        for op in [
            LockOp::Acquire {
                name: "job".into(),
                mode: LockMode::write(),
                lease_ms: 15_000,
                wait_ms: 0,
                owner: "w1".into(),
                session: 0,
            },
            LockOp::Acquire {
                name: "job".into(),
                mode: LockMode::writers(3),
                lease_ms: 1,
                wait_ms: 9,
                owner: String::new(),
                session: 42,
            },
            LockOp::Acquire {
                name: "job".into(),
                mode: LockMode::Read,
                lease_ms: 1,
                wait_ms: 9,
                owner: String::new(),
                session: 0,
            },
            LockOp::Renew { name: "job".into(), token: 7 },
            LockOp::Release { name: "job".into(), token: u64::MAX },
            LockOp::OpenSession { lease_ms: 15_000, owner: "w1".into() },
            LockOp::RenewSession { id: 42 },
            LockOp::CloseSession { id: 42 },
        ] {
            roundtrip(Frame::LockReq { id: 6, op });
        }
        for reply in [
            LockReply::error(KV_MOVED, "n2"),
            LockReply::Granted { token: 42, lease_ms: 15_000 },
            LockReply::Busy,
            LockReply::Ok,
            LockReply::Session { id: 42, lease_ms: 15_000 },
        ] {
            roundtrip(Frame::LockResp { id: 6, reply });
        }
        // The layouts the TypeScript client's tests check too.
        let hex = |f: Frame| f.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let acquire = LockOp::Acquire {
            name: "a".into(),
            mode: LockMode::write(),
            lease_ms: 1000,
            wait_ms: 0,
            owner: String::new(),
            session: 0,
        };
        assert_eq!(
            hex(Frame::LockReq { id: 3, op: acquire }),
            "000000202600000003010001610200000001000003e80000000000000000000000000000"
        );
        let renew = LockOp::Renew { name: "a".into(), token: 7 };
        assert_eq!(hex(Frame::LockReq { id: 3, op: renew }), "000000112600000003020001610000000000000007");
        let granted = LockReply::Granted { token: 9, lease_ms: 15_000 };
        assert_eq!(hex(Frame::LockResp { id: 3, reply: granted }), "00000012270000000301000000000000000900003a98");
        for op in [
            TimerOp::Delay {
                subject: "jobs.mail".into(),
                reply: Some("r".into()),
                msg_id: "order-7".into(),
                headers: Headers::new().with("a", "b"),
                payload: Bytes::from_static(b"hi"),
                delay_ms: 60_000,
                at: None,
                sync: true,
            },
            TimerOp::Delay {
                subject: "a".into(),
                reply: None,
                msg_id: String::new(),
                headers: Headers::new(),
                payload: Bytes::new(),
                delay_ms: 0,
                at: Some(crate::Timestamp::from_millis(1_800_000_000_000)),
                sync: false,
            },
            TimerOp::Cancel { msg_id: "order-7".into() },
        ] {
            roundtrip(Frame::TimerReq { id: 8, op });
        }
        for reply in [
            TimerReply::error(KV_FULL, "full"),
            TimerReply::Delayed { at: crate::Timestamp::from_millis(1_800_000_000_000), replaced: true },
            TimerReply::Cancelled { found: false },
        ] {
            roundtrip(Frame::TimerResp { id: 8, reply });
        }
        let delay = TimerOp::Delay {
            subject: "a".into(),
            reply: None,
            msg_id: "i".into(),
            headers: Headers::new(),
            payload: Bytes::from_static(b"p"),
            delay_ms: 1000,
            at: None,
            sync: false,
        };
        assert_eq!(
            hex(Frame::TimerReq { id: 3, op: delay }),
            "000000252f000000030100016100000001690000000000017000000000000003e80000000000000000"
        );
        let cancel = TimerOp::Cancel { msg_id: "i".into() };
        assert_eq!(hex(Frame::TimerReq { id: 3, op: cancel }), "000000092f0000000302000169");
        let delayed = TimerReply::Delayed { at: crate::Timestamp::from_micros(5), replaced: true };
        assert_eq!(hex(Frame::TimerResp { id: 3, reply: delayed }), "0000000f300000000301000000000000000501");
    }

    #[test]
    fn version_and_feature_negotiation() {
        // Exact match, partial overlap (server newer, client newer), disjoint, inverted.
        assert_eq!(negotiate_version(11, 11, 11, 11), Some(11));
        assert_eq!(negotiate_version(11, 12, 11, 11), Some(11));
        assert_eq!(negotiate_version(11, 11, 11, 12), Some(11));
        assert_eq!(negotiate_version(11, 13, 12, 14), Some(13));
        assert_eq!(negotiate_version(10, 10, 11, 12), None);
        assert_eq!(negotiate_version(13, 14, 11, 12), None);
        assert_eq!(negotiate_version(12, 11, 11, 12), None);
        assert_eq!(negotiate_version(11, 12, 12, 11), None);

        assert_eq!(negotiate_features(0b1011, 0b0110), 0b0010);

        // Codec accepts any version range so the server can answer ERR_VERSION,
        // and ignores trailing bytes on CONNECT and CONNECTED for forward compatibility.
        let connect = Frame::Connect(Connect {
            min_version: VERSION + 1,
            max_version: VERSION + 2,
            features: 0x0102_0304_0506_0708,
            namespace: "n".into(),
            auth: Auth::Token("t".into()),
            client_name: "c".into(),
        });
        let mut raw = BytesMut::from(connect.to_bytes().slice(4..).as_ref());
        raw.extend_from_slice(b"future-ext");
        assert_eq!(Frame::decode(raw.freeze()).unwrap(), connect);

        let connected = Frame::Connected(Connected {
            version: VERSION,
            features: 0x00ff,
            cluster: "prod".into(),
            node: "n1".into(),
            role: Role::Admin,
            max_payload: DEFAULT_MAX_PAYLOAD,
            nodes: vec![],
            active_format: 61,
        });
        let mut raw = BytesMut::from(connected.to_bytes().slice(4..).as_ref());
        raw.extend_from_slice(b"future-ext");
        assert_eq!(Frame::decode(raw.freeze()).unwrap(), connected);
    }

    #[test]
    fn headers_lookup_and_limits() {
        let mut h = hdrs();
        assert_eq!(h.get("Content-Type"), Some("application/json"));
        assert_eq!(h.content_type(), Some("application/json"));
        assert_eq!(h.get_all("TRACE").collect::<Vec<_>>(), vec!["a", "b"]);
        h.insert("trace", "c");
        assert_eq!(h.get_all("trace").collect::<Vec<_>>(), vec!["c"]);
        assert!(h.validate().is_ok());
        assert!(Headers::new().with("", "x").validate().is_err());
        assert!(Headers::new().with("a b", "x").validate().is_err());
        assert!(Headers::new().with("a:b", "x").validate().is_err());
        assert!(Headers::new().with("a", "x\ny").validate().is_err());
        assert!(Headers::new().with("a", "tab\tok, ünïcode ok").validate().is_ok());
        assert!((0..=MAX_HEADERS).map(|i| (format!("h{i}"), "v")).collect::<Headers>().validate().is_err());
        assert!(Headers::new().with("big", "x".repeat(MAX_HEADERS_SIZE)).validate().is_err());
    }

    #[test]
    fn partial_and_oversized_frames() {
        let bytes = Frame::Sub { sid: 1, pattern: "x".into() }.to_bytes();
        let mut buf = BytesMut::from(&bytes[..bytes.len() - 1]);
        assert!(split_frame(&mut buf, 1 << 20).unwrap().is_none());
        buf.put_u8(bytes[bytes.len() - 1]);
        assert!(split_frame(&mut buf, 1 << 20).unwrap().is_some());

        let mut big = BytesMut::new();
        big.put_u32(1 << 30);
        assert!(split_frame(&mut big, 1 << 20).is_err());
        assert_eq!(Frame::decode(Bytes::from_static(&[T_SUB, 0])), Err(ProtoError::Truncated));
        assert_eq!(Frame::decode(Bytes::from_static(&[0x7f])), Err(ProtoError::UnknownType(0x7f)));
    }

    #[test]
    fn zero_copy_pub_ref_matches_frame_decode() {
        let headers = hdrs();
        let mut frame = BytesMut::new();
        encode_pub(&mut frame, "orders.eu.created", Some("_INBOX.1.2"), &headers, b"payload");
        let mut raw = frame.freeze();
        raw.advance(5); // length + T_PUB
        assert_eq!(pub_subject(&raw), Some("orders.eu.created"));
        let p = parse_pub_ref(&raw).unwrap();
        assert_eq!(p.subject, "orders.eu.created");
        assert_eq!(p.reply, Some("_INBOX.1.2"));
        assert_eq!(p.header_count, 3);
        assert_eq!(p.payload, b"payload");
        assert!(p.validate_headers().is_ok());
        assert_eq!(parse_headers(p.raw_headers).unwrap(), headers);

        let (sub, rep, hdr, pay) = decode_msg_body(raw).unwrap();
        assert_eq!((sub.as_str(), rep.as_deref(), &hdr, &pay[..]), ("orders.eu.created", Some("_INBOX.1.2"), &headers, b"payload".as_slice()));

        // Invalid header cases match Headers::validate().
        for bad in [
            Headers::new().with("", "v"),
            Headers::new().with("a:b", "v"),
            Headers::new().with("k", "x\ny"),
            Headers::new().with("big", "x".repeat(MAX_HEADERS_SIZE)),
        ] {
            let mut f = BytesMut::new();
            encode_pub(&mut f, "s", None, &bad, b"p");
            let p = parse_pub_ref(&f[5..]).unwrap();
            assert!(p.validate_headers().is_err());
        }
        let too_many: Headers = (0..=MAX_HEADERS).map(|i| (format!("h{i}"), "v")).collect();
        let mut f = BytesMut::new();
        encode_pub(&mut f, "s", None, &too_many, b"p");
        assert_eq!(parse_pub_ref(&f[5..]), Err(ProtoError::Invalid("too many headers")));
    }

    #[test]
    fn direct_kv_codecs_match_frame_roundtrip() {
        let headers = hdrs();
        // Direct KV_REQ slice encoders match Frame::KvReq.
        let mut reqs = BytesMut::new();
        encode_kv_get(&mut reqs, 11, "cache", b"k1");
        encode_kv_get_with(&mut reqs, 15, "cache", b"k1s", true);
        encode_kv_put(&mut reqs, 12, "cache", b"k2", Some(7), Some(30), &headers, b"val");
        encode_kv_put_with(&mut reqs, 17, "cache", b"k2s", None, None, &headers, b"val", true);
        encode_kv_delete(&mut reqs, 13, "cache", b"k3", None);
        encode_kv_delete_with(&mut reqs, 18, "cache", b"k3s", Some(4), true);
        encode_kv_scan(&mut reqs, 14, "cache", b"a", b"z", 50);
        encode_kv_scan_with(&mut reqs, 16, "cache", b"a", b"z", 25, true);

        let expected_reqs = [
            Frame::KvReq { id: 11, kv: "cache".into(), op: KvOp::Get { key: Bytes::from_static(b"k1"), stale: false } },
            Frame::KvReq { id: 15, kv: "cache".into(), op: KvOp::Get { key: Bytes::from_static(b"k1s"), stale: true } },
            Frame::KvReq {
                id: 12,
                kv: "cache".into(),
                op: KvOp::Put {
                    key: Bytes::from_static(b"k2"),
                    headers: headers.clone(),
                    value: Bytes::from_static(b"val"),
                    expect: Some(7),
                    ttl: Some(30),
                    sync: false,
                },
            },
            Frame::KvReq {
                id: 17,
                kv: "cache".into(),
                op: KvOp::Put {
                    key: Bytes::from_static(b"k2s"),
                    headers: headers.clone(),
                    value: Bytes::from_static(b"val"),
                    expect: None,
                    ttl: None,
                    sync: true,
                },
            },
            Frame::KvReq {
                id: 13,
                kv: "cache".into(),
                op: KvOp::Delete { key: Bytes::from_static(b"k3"), expect: None, sync: false },
            },
            Frame::KvReq {
                id: 18,
                kv: "cache".into(),
                op: KvOp::Delete { key: Bytes::from_static(b"k3s"), expect: Some(4), sync: true },
            },
            Frame::KvReq {
                id: 14,
                kv: "cache".into(),
                op: KvOp::Scan { start: Bytes::from_static(b"a"), end: Bytes::from_static(b"z"), limit: 50, stale: false },
            },
            Frame::KvReq {
                id: 16,
                kv: "cache".into(),
                op: KvOp::Scan { start: Bytes::from_static(b"a"), end: Bytes::from_static(b"z"), limit: 25, stale: true },
            },
        ];

        for expected in &expected_reqs {
            let len = peek_frame(&reqs, 1 << 20).unwrap().unwrap();
            let raw = reqs.split_to(4 + len);
            assert_eq!(raw[4], T_KV_REQ);
            let parsed = parse_kv_req_ref(&raw[5..]).unwrap();
            match (expected, parsed.op) {
                (Frame::KvReq { id, kv, op: KvOp::Get { key, stale } }, KvOpRef::Get { key: k2, stale: st2 }) => {
                    assert_eq!((parsed.id, parsed.kv, k2, st2), (*id, kv.as_str(), &key[..], *stale));
                }
                (
                    Frame::KvReq { id, kv, op: KvOp::Put { key, headers, value, expect, ttl, sync } },
                    KvOpRef::Put { key: k2, expect: e2, ttl: t2, raw_headers, header_count, value: v2, sync: s2 },
                ) => {
                    assert_eq!(
                        (parsed.id, parsed.kv, k2, e2, t2, v2, s2),
                        (*id, kv.as_str(), &key[..], *expect, *ttl, &value[..], *sync),
                    );
                    assert_eq!(validate_headers_slice(raw_headers, header_count), Ok(()));
                    assert_eq!(Headers::from_validated_slice(raw_headers), *headers);
                }
                (
                    Frame::KvReq { id, kv, op: KvOp::Delete { key, expect, sync } },
                    KvOpRef::Delete { key: k2, expect: e2, sync: s2 },
                ) => {
                    assert_eq!((parsed.id, parsed.kv, k2, e2, s2), (*id, kv.as_str(), &key[..], *expect, *sync));
                }
                (
                    Frame::KvReq { id, kv, op: KvOp::Scan { start, end, limit, stale } },
                    KvOpRef::Scan { start: s2, end: e2, limit: l2, stale: st2 },
                ) => {
                    assert_eq!((parsed.id, parsed.kv, s2, e2, l2, st2), (*id, kv.as_str(), &start[..], &end[..], *limit, *stale));
                }
                _ => unreachable!(),
            }
            let decoded = Frame::decode(raw.freeze().slice(4..)).unwrap();
            assert_eq!(decoded, *expected);
        }
        assert!(reqs.is_empty());

        // Batch returns KvOpRef::Batch without allocating (both default and sync).
        for sync in [false, true] {
            let batch_frame = Frame::KvReq {
                id: 15,
                kv: "cache".into(),
                op: KvOp::Batch {
                    items: vec![BatchItem {
                        kv: "cache".into(),
                        key: Bytes::from_static(b"bk"),
                        headers: Headers::new(),
                        value: None,
                        expect: None,
                        ttl: None,
                    }],
                    sync,
                },
            };
            let bbytes = batch_frame.to_bytes();
            assert_eq!(parse_kv_req_ref(&bbytes[5..]).unwrap().op, KvOpRef::Batch);
        }

        // Direct KV_RESP encoders match Frame::KvResp / decode_kv_resp.
        let mut raw_hdrs = BytesMut::new();
        put_headers(&mut raw_hdrs, &headers);
        let mut resps = BytesMut::new();
        encode_kv_resp_version(&mut resps, 1, 99);
        encode_kv_resp_not_found(&mut resps, 2);
        encode_kv_resp_raw_value(&mut resps, 3, 55, crate::Timestamp::from_secs(1234), &[], b"plain");
        encode_kv_resp_raw_value(&mut resps, 4, 56, crate::Timestamp::from_secs(1235), &raw_hdrs, b"wrapped");
        encode_kv_resp_into(&mut resps, 5, &KvReply::error(KV_MOVED, "n2"));
        encode_kv_resp_into(&mut resps, 6, &KvReply::Versions(vec![10, 11]));
        encode_kv_resp_into(
            &mut resps,
            7,
            &KvReply::Entries {
                items: vec![(
                    Bytes::from_static(b"ek"),
                    Entry {
                        version: 8,
                        time: crate::Timestamp::from_secs(9),
                        headers: headers.clone(),
                        value: Bytes::from_static(b"ev"),
                    },
                )],
                more: true,
            },
        );

        let expected_resps = [
            (1, KvReply::Version(99)),
            (2, KvReply::Value(None)),
            (
                3,
                KvReply::Value(Some(Entry {
                    version: 55,
                    time: crate::Timestamp::from_secs(1234),
                    headers: Headers::new(),
                    value: Bytes::from_static(b"plain"),
                })),
            ),
            (
                4,
                KvReply::Value(Some(Entry {
                    version: 56,
                    time: crate::Timestamp::from_secs(1235),
                    headers: headers.clone(),
                    value: Bytes::from_static(b"wrapped"),
                })),
            ),
            (5, KvReply::error(KV_MOVED, "n2")),
            (6, KvReply::Versions(vec![10, 11])),
            (
                7,
                KvReply::Entries {
                    items: vec![(
                        Bytes::from_static(b"ek"),
                        Entry {
                            version: 8,
                            time: crate::Timestamp::from_secs(9),
                            headers,
                            value: Bytes::from_static(b"ev"),
                        },
                    )],
                    more: true,
                },
            ),
        ];

        for (eid, ereply) in expected_resps {
            let len = peek_frame(&resps, 1 << 20).unwrap().unwrap();
            let raw = resps.split_to(4 + len);
            assert_eq!(raw[4], T_KV_RESP);
            assert_eq!(decode_kv_resp(&raw[5..]).unwrap(), (eid, ereply.clone()));
            assert_eq!(Frame::decode(raw.freeze().slice(4..)).unwrap(), Frame::KvResp { id: eid, reply: ereply });
        }
        assert!(resps.is_empty());
        assert_eq!(Headers::from_validated_slice(&[]), Headers::new());
        assert_eq!(Headers::from_validated_slice(&[0, 0]), Headers::new());
    }

    #[test]
    fn sql_fast_codecs_match_frame_roundtrip() {
        use crate::sqlwire::{self, SqlColumn, SqlResult, SqlValue};

        let params = vec![
            SqlValue::Null,
            SqlValue::Bool(false),
            SqlValue::Bool(true),
            SqlValue::Int(-42),
            SqlValue::Float(3.5),
            SqlValue::Text("hello".into()),
            SqlValue::Bytes(vec![1, 2, 3]),
            SqlValue::Json(r#"{"k":"v"}"#.into()),
        ];
        let sql = "select * from users where id = $1";
        let mut fast = BytesMut::new();
        encode_sql_req(&mut fast, 77, "app", Some("sess-1"), sql, &params);
        let framed = Frame::SqlReq {
            id: 77,
            database: "app".into(),
            body: sqlwire::encode_request(Some("sess-1"), sql, &params),
        }
        .to_bytes();
        assert_eq!(&fast[..], &framed[..]);

        let parsed = parse_sql_req_ref(&fast[5..]).unwrap();
        assert_eq!(parsed.id, 77);
        assert_eq!(parsed.database, "app");
        assert_eq!(parsed.session, Some("sess-1"));
        assert_eq!(parsed.sql, sql);
        assert_eq!(parsed.param_count, params.len());

        let expected_rows = vec![SqlResult {
            columns: vec![SqlColumn { name: "id".into(), ty: "bigint".into() }],
            rows: vec![vec![SqlValue::Int(42)]],
            tag: "select 1".into(),
            rows_affected: 1,
        }];
        let ans_body = sqlwire::encode_results(Some("sess-1"), &expected_rows);
        let mut resp_buf = BytesMut::new();
        write_sql_resp_frame(
            &mut resp_buf,
            77,
            200,
            1024,
            |b| b.extend_from_slice(&ans_body),
            |b| {
                sqlwire::put_error_body(b, "54000", "too large", None);
                400
            },
        );
        let framed_resp = Frame::SqlResp { id: 77, status: 200, body: ans_body.clone() }.to_bytes();
        assert_eq!(&resp_buf[..], &framed_resp[..]);

        let (rid, status, rbody) = decode_sql_resp_ref(&resp_buf[5..]).unwrap();
        assert_eq!((rid, status), (77, 200));
        let decoded = sqlwire::decode_answer_slice(status, rbody).unwrap();
        assert_eq!(decoded.session.as_deref(), Some("sess-1"));
        assert_eq!(decoded.results, expected_rows);

        // Overflowing max_payload falls back cleanly to a 400 error frame.
        let mut overflow = BytesMut::new();
        write_sql_resp_frame(
            &mut overflow,
            88,
            200,
            4,
            |b| b.extend_from_slice(&ans_body),
            |b| {
                sqlwire::put_error_body(b, "54000", "too large", None);
                400
            },
        );
        let (rid2, st2, body2) = decode_sql_resp_ref(&overflow[5..]).unwrap();
        assert_eq!((rid2, st2), (88, 400));
        let dec2 = sqlwire::decode_answer_slice(st2, body2).unwrap();
        assert_eq!(dec2.error, Some(("54000".into(), "too large".into())));

        // try_write_sql_resp_frame rolls back cleanly on overflow.
        let mut try_buf = BytesMut::from(&b"prefix"[..]);
        assert!(!try_write_sql_resp_frame(&mut try_buf, 99, 200, 4, |b, _| {
            b.extend_from_slice(&ans_body);
            true
        }));
        assert_eq!(&try_buf[..], b"prefix");
        assert!(try_write_sql_resp_frame(&mut try_buf, 99, 200, 1024, |b, _| {
            b.extend_from_slice(&ans_body);
            true
        }));
        let (rid3, st3, _) = decode_sql_resp_ref(&try_buf[6 + 5..]).unwrap();
        assert_eq!((rid3, st3), (99, 200));

        // T_SQL_CHUNK and T_SQL_CANCEL direct codecs match Frame roundtrip.
        let mut chunk_buf = BytesMut::new();
        encode_sql_chunk(&mut chunk_buf, 55, sqlwire::CHUNK_ROWS, b"\x00\x00\x00\x01\x00");
        let chunk_frame = Frame::SqlChunk {
            id: 55,
            kind: sqlwire::CHUNK_ROWS,
            body: Bytes::from_static(b"\x00\x00\x00\x01\x00"),
        };
        assert_eq!(&chunk_buf[..], &chunk_frame.to_bytes()[..]);
        assert_eq!(decode_sql_chunk_ref(&chunk_buf[5..]).unwrap(), (55, sqlwire::CHUNK_ROWS, &b"\x00\x00\x00\x01\x00"[..]));
        assert_eq!(Frame::decode(chunk_buf.freeze().slice(4..)).unwrap(), chunk_frame);

        let mut cancel_buf = BytesMut::new();
        encode_sql_cancel(&mut cancel_buf, 55);
        let cancel_frame = Frame::SqlCancel { id: 55 };
        assert_eq!(&cancel_buf[..], &cancel_frame.to_bytes()[..]);
        assert_eq!(decode_sql_cancel_ref(&cancel_buf[5..]).unwrap(), 55);
        assert_eq!(Frame::decode(cancel_buf.freeze().slice(4..)).unwrap(), cancel_frame);
    }

    #[test]
    fn direct_queue_codecs_match_frame_roundtrip() {
        let headers = hdrs();
        let mut reqs = BytesMut::new();
        encode_queue_publish(&mut reqs, 21, "orders.new", None, "", &Headers::new(), b"hello");
        encode_queue_publish_with(
            &mut reqs,
            22,
            "orders.paid",
            Some("_INBOX.1.2"),
            "msg-42",
            &headers,
            b"world",
            true,
        );

        let expected_reqs = [
            Frame::QReq {
                id: 21,
                queue: String::new(),
                op: QueueOp::Publish {
                    subject: "orders.new".into(),
                    reply: None,
                    msg_id: String::new(),
                    headers: Headers::new(),
                    payload: Bytes::from_static(b"hello"),
                    sync: false,
                },
            },
            Frame::QReq {
                id: 22,
                queue: String::new(),
                op: QueueOp::Publish {
                    subject: "orders.paid".into(),
                    reply: Some("_INBOX.1.2".into()),
                    msg_id: "msg-42".into(),
                    headers: headers.clone(),
                    payload: Bytes::from_static(b"world"),
                    sync: true,
                },
            },
        ];

        for expected in &expected_reqs {
            let len = peek_frame(&reqs, 1 << 20).unwrap().unwrap();
            let raw = reqs.split_to(4 + len);
            assert_eq!(&raw[..], &expected.to_bytes()[..]);
            assert_eq!(raw[4], T_Q_REQ);
            let parsed = parse_queue_req_ref(&raw[5..]).unwrap();
            match (expected, parsed.op) {
                (
                    Frame::QReq { id, queue, op: QueueOp::Publish { subject, reply, msg_id, headers, payload, sync } },
                    QueueOpRef::Publish {
                        subject: s2,
                        reply: r2,
                        msg_id: m2,
                        raw_headers,
                        header_count,
                        payload: p2,
                        sync: sy2,
                    },
                ) => {
                    assert_eq!(
                        (parsed.id, parsed.queue, s2, r2, m2, p2, sy2),
                        (*id, queue.as_str(), subject.as_str(), reply.as_deref(), msg_id.as_str(), &payload[..], *sync),
                    );
                    assert_eq!(validate_headers_slice(raw_headers, header_count), Ok(()));
                    let pairs: Vec<(String, String)> = RawHeadersIter::new(raw_headers, header_count)
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect();
                    assert_eq!(Headers::from(pairs), *headers);
                }
                _ => unreachable!(),
            }
            assert_eq!(Frame::decode(raw.freeze().slice(4..)).unwrap(), *expected);
        }
        assert!(reqs.is_empty());

        for other in [
            Frame::QReq {
                id: 23,
                queue: "jobs".into(),
                op: QueueOp::Fetch {
                    consumer: "w".into(),
                    max: 8,
                    wait_ms: 100,
                    from_new: false,
                    filter: "jobs.mail.>".into(),
                },
            },
            Frame::QReq {
                id: 24,
                queue: "jobs".into(),
                op: QueueOp::Ack { consumer: "w".into(), seqs: vec![1, 2], sync: false },
            },
            Frame::QReq {
                id: 25,
                queue: "jobs".into(),
                op: QueueOp::Ack { consumer: "w".into(), seqs: vec![3], sync: true },
            },
            Frame::QReq {
                id: 26,
                queue: "jobs".into(),
                op: QueueOp::Nack { consumer: "w".into(), seqs: vec![1, 2], delay_ms: 2500 },
            },
            Frame::QReq {
                id: 27,
                queue: "jobs".into(),
                op: QueueOp::Extend { consumer: "w".into(), seqs: vec![3], extend_ms: 10_000 },
            },
        ] {
            let bytes = other.to_bytes();
            let parsed = parse_queue_req_ref(&bytes[5..]).unwrap();
            assert_eq!(parsed.op, QueueOpRef::Other);
        }

        // Verify direct fast encoders match Frame::encode byte-for-byte.
        let mut fast = BytesMut::new();
        encode_queue_fetch(&mut fast, 30, "jobs", "w", 16, 250, true, "jobs.a.*");
        assert_eq!(
            Frame::decode(fast.freeze().slice(4..)).unwrap(),
            Frame::QReq {
                id: 30,
                queue: "jobs".into(),
                op: QueueOp::Fetch {
                    consumer: "w".into(),
                    max: 16,
                    wait_ms: 250,
                    from_new: true,
                    filter: "jobs.a.*".into(),
                },
            }
        );
        let mut fast = BytesMut::new();
        encode_queue_nack(&mut fast, 31, "jobs", "w", &[4, 5], 1500);
        assert_eq!(
            Frame::decode(fast.freeze().slice(4..)).unwrap(),
            Frame::QReq {
                id: 31,
                queue: "jobs".into(),
                op: QueueOp::Nack { consumer: "w".into(), seqs: vec![4, 5], delay_ms: 1500 },
            }
        );
        let mut fast = BytesMut::new();
        encode_queue_extend(&mut fast, 32, "jobs", "w", &[6], 45_000);
        assert_eq!(
            Frame::decode(fast.freeze().slice(4..)).unwrap(),
            Frame::QReq {
                id: 32,
                queue: "jobs".into(),
                op: QueueOp::Extend { consumer: "w".into(), seqs: vec![6], extend_ms: 45_000 },
            }
        );

        let delivered = Delivered {
            seq: 9,
            time: crate::Timestamp::from_secs(1700000000),
            deliveries: 2,
            subject: "orders.paid".into(),
            reply: Some("r.1".into()),
            headers: headers.clone(),
            payload: Bytes::from_static(b"body"),
        };
        let mut resps = BytesMut::new();
        encode_queue_resp_stored(&mut resps, 1, 2, 7);
        encode_queue_resp_into(&mut resps, 2, &QueueReply::error(KV_UNAVAILABLE, "no leader"));
        encode_queue_resp_into(&mut resps, 3, &QueueReply::Ok);
        encode_queue_resp_into(
            &mut resps,
            4,
            &QueueReply::Messages { missed: Some((1, 3)), messages: vec![delivered.clone()] },
        );
        encode_queue_resp_into(&mut resps, 5, &QueueReply::Messages { missed: None, messages: vec![] });

        let expected_resps = [
            (1, QueueReply::Stored { queues: 2, reached: 7 }),
            (2, QueueReply::error(KV_UNAVAILABLE, "no leader")),
            (3, QueueReply::Ok),
            (4, QueueReply::Messages { missed: Some((1, 3)), messages: vec![delivered] }),
            (5, QueueReply::Messages { missed: None, messages: vec![] }),
        ];

        for (eid, ereply) in expected_resps {
            let len = peek_frame(&resps, 1 << 20).unwrap().unwrap();
            let raw = resps.split_to(4 + len);
            assert_eq!(raw[4], T_Q_RESP);
            assert_eq!(&raw[..], &Frame::QResp { id: eid, reply: ereply.clone() }.to_bytes()[..]);
            assert_eq!(decode_queue_resp(&raw[5..]).unwrap(), (eid, ereply.clone()));
            assert_eq!(Frame::decode(raw.freeze().slice(4..)).unwrap(), Frame::QResp { id: eid, reply: ereply });
        }
        assert!(resps.is_empty());
    }

    #[test]
    fn kv_event_headers_roundtrip() {
        let mut h = Headers::new().with(CONTENT_TYPE, "application/json");
        insert_kv_event_headers(&mut h, "users", b"users/42", KvEventOp::Put, 7, 1700000001);
        assert_eq!(h.validate(), Ok(()));
        assert_eq!(h.get(CONTENT_TYPE), Some("application/json"));
        assert_eq!(h.get(KEY_HEADER), Some("users/42"));
        assert_eq!(h.get(KEY_BASE64_HEADER), None);
        let ev = KvEvent::from_headers(&h).unwrap();
        assert_eq!(ev.kv, "users");
        assert_eq!(ev.key_str(), Some("users/42"));
        assert_eq!(ev.op, KvEventOp::Put);
        assert_eq!(ev.version, 7);
        assert_eq!(ev.time, crate::Timestamp::from_secs(1700000001));

        // Non-UTF-8 / control-char binary key uses ldp-key-base64; microsecond integer emits RFC 3339.
        let bin = b"\x00\xff\nbin";
        let mut h2 = Headers::new();
        insert_kv_event_headers(&mut h2, "raw", bin, KvEventOp::Expire, 9, 1_700_000_005_123_456);
        assert_eq!(h2.validate(), Ok(()));
        assert_eq!(h2.get(KEY_HEADER), None);
        assert!(h2.get(KEY_BASE64_HEADER).is_some());
        assert_eq!(h2.get(TIME_HEADER), Some("2023-11-14T22:13:25.123456Z"));
        let ev2 = KvEvent::from_headers(&h2).unwrap();
        assert_eq!(ev2.kv, "raw");
        assert_eq!(ev2.key.as_ref(), bin);
        assert_eq!(ev2.op, KvEventOp::Expire);
        assert_eq!(ev2.version, 9);
        assert_eq!(ev2.time, crate::Timestamp::from_micros(1_700_000_005_123_456));
    }

    #[test]
    fn lock_list_roundtrip() {
        let req = Frame::LockReq { id: 77, op: LockOp::List { prefix: "actors/shard/".into() } };
        let raw = req.to_bytes();
        assert_eq!(Frame::decode(raw.slice(4..)).unwrap(), req);

        let reply = Frame::LockResp {
            id: 77,
            reply: LockReply::List(vec![LockInfo {
                name: "actors/shard/0".into(),
                waiting: 2,
                max_writers: 1,
                holders: vec![LockHolderInfo {
                    token: 12,
                    write: true,
                    owner: "worker-1".into(),
                    since: crate::Timestamp::from_secs(1_700_000_000),
                    lease_left_ms: 14_500,
                    session: 99,
                }],
            }]),
        };
        let raw_reply = reply.to_bytes();
        assert_eq!(Frame::decode(raw_reply.slice(4..)).unwrap(), reply);
    }

    #[test]
    fn kv_incr_roundtrip() {
        for op in [
            KvOp::Incr { key: Bytes::from_static(b"hits"), delta: 1, ttl: None, sync: false },
            KvOp::Incr { key: Bytes::from_static(b"hits"), delta: -5, ttl: Some(60), sync: true },
        ] {
            let frame = Frame::KvReq { id: 88, kv: "limits".into(), op };
            let raw = frame.to_bytes();
            assert_eq!(parse_kv_req_ref(&raw[5..]).unwrap().op, KvOpRef::Incr);
            assert_eq!(Frame::decode(raw.slice(4..)).unwrap(), frame);
        }
        let reply = Frame::KvResp { id: 88, reply: KvReply::Incr { value: -4, version: 19 } };
        let raw_reply = reply.to_bytes();
        assert_eq!(Frame::decode(raw_reply.slice(4..)).unwrap(), reply);
        assert_eq!(decode_kv_resp(&raw_reply[5..]).unwrap(), (88, KvReply::Incr { value: -4, version: 19 }));
    }

    #[test]
    fn trace_frame_roundtrip() {
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let ts = "congo=t61rcWkgMzE";
        let frame = Frame::Trace { traceparent: tp.into(), tracestate: ts.into() };
        let raw = frame.to_bytes();
        assert_eq!(raw[4], T_TRACE);
        assert_eq!(Frame::decode(raw.slice(4..)).unwrap(), frame);
        assert_eq!(parse_trace_ref(&raw[5..]).unwrap(), (tp, ts));

        let mut buf = BytesMut::new();
        encode_trace_into(&mut buf, tp, "");
        assert_eq!(buf[4], T_TRACE);
        assert_eq!(parse_trace_ref(&buf[5..]).unwrap(), (tp, ""));
        assert_eq!(
            Frame::decode(buf.freeze().slice(4..)).unwrap(),
            Frame::Trace { traceparent: tp.into(), tracestate: String::new() }
        );
    }

    #[test]
    fn timestamps_round_trip_across_v20_and_v21() {
        let ts_us = crate::Timestamp::from_micros(1_700_000_000_123_456);
        let ts_ms = crate::Timestamp::from_millis(1_700_000_000_123);
        let ts_s = crate::Timestamp::from_secs(1_700_000_000);

        // KV Entry: raw encoder and KvReply.
        let mut raw = BytesMut::new();
        encode_kv_resp_raw_value_version(&mut raw, 1, 9, ts_us, &[], b"v", 21);
        let (_, r21) = decode_kv_resp_version(&raw[5..], 21).unwrap();
        match r21 {
            KvReply::Value(Some(e)) => assert_eq!(e.time, ts_us),
            other => panic!("unexpected {other:?}"),
        }
        raw.clear();
        encode_kv_resp_raw_value_version(&mut raw, 1, 9, ts_us, &[], b"v", 20);
        let (_, r20) = decode_kv_resp_version(&raw[5..], 20).unwrap();
        match r20 {
            KvReply::Value(Some(e)) => assert_eq!(e.time, ts_s),
            other => panic!("unexpected {other:?}"),
        }

        // Delivered & PeekedMessage.
        let del = Delivered {
            seq: 1,
            time: ts_us,
            deliveries: 1,
            subject: "s".into(),
            reply: None,
            headers: Headers::new(),
            payload: Bytes::from_static(b"x"),
        };
        let mut qbuf = BytesMut::new();
        encode_queue_resp_into_version(&mut qbuf, 2, &QueueReply::Messages { missed: None, messages: vec![del.clone()] }, 21);
        match decode_queue_resp_version(&qbuf[5..], 21).unwrap().1 {
            QueueReply::Messages { messages, .. } => assert_eq!(messages[0].time, ts_us),
            other => panic!("unexpected {other:?}"),
        }
        qbuf.clear();
        encode_queue_resp_into_version(&mut qbuf, 2, &QueueReply::Messages { missed: None, messages: vec![del] }, 20);
        match decode_queue_resp_version(&qbuf[5..], 20).unwrap().1 {
            QueueReply::Messages { messages, .. } => assert_eq!(messages[0].time, ts_s),
            other => panic!("unexpected {other:?}"),
        }

        let peek = PeekedMessage {
            seq: 3,
            time: ts_us,
            subject: "s".into(),
            reply: None,
            msg_id: "m".into(),
            headers: Headers::new(),
            payload: Bytes::new(),
        };
        for ver in [21u16, 20u16] {
            let expected = if ver == 21 { ts_us } else { ts_s };
            let raw_f = Frame::QResp { id: 4, reply: QueueReply::Message { message: Some(peek.clone()) } }.to_bytes_version(ver);
            match Frame::decode_version(raw_f.slice(4..), ver).unwrap() {
                Frame::QResp { reply: QueueReply::Message { message: Some(m) }, .. } => assert_eq!(m.time, expected),
                other => panic!("unexpected {other:?}"),
            }
        }

        // LockHolderInfo.
        let lock_f = Frame::LockResp {
            id: 5,
            reply: LockReply::List(vec![LockInfo {
                name: "l".into(),
                holders: vec![LockHolderInfo {
                    token: 1,
                    write: true,
                    owner: "o".into(),
                    since: ts_us,
                    lease_left_ms: 5000,
                    session: 0,
                }],
                waiting: 0,
                max_writers: 1,
            }]),
        };
        for ver in [21u16, 20u16] {
            let expected = if ver == 21 { ts_us } else { ts_s };
            let raw_l = lock_f.to_bytes_version(ver);
            match Frame::decode_version(raw_l.slice(4..), ver).unwrap() {
                Frame::LockResp { reply: LockReply::List(l), .. } => assert_eq!(l[0].holders[0].since, expected),
                other => panic!("unexpected {other:?}"),
            }
        }

        // TimerOp::Delay & TimerReply::Delayed.
        let top = Frame::TimerReq {
            id: 6,
            op: TimerOp::Delay {
                subject: "s".into(),
                reply: None,
                msg_id: String::new(),
                headers: Headers::new(),
                payload: Bytes::new(),
                delay_ms: 0,
                at: Some(ts_us),
                sync: false,
            },
        };
        for ver in [21u16, 20u16] {
            let expected = if ver == 21 { ts_us } else { ts_ms };
            let raw_t = top.to_bytes_version(ver);
            match Frame::decode_version(raw_t.slice(4..), ver).unwrap() {
                Frame::TimerReq { op: TimerOp::Delay { at, .. }, .. } => assert_eq!(at, Some(expected)),
                other => panic!("unexpected {other:?}"),
            }
            let rtop = Frame::TimerResp { id: 6, reply: TimerReply::Delayed { at: ts_us, replaced: false } }.to_bytes_version(ver);
            match Frame::decode_version(rtop.slice(4..), ver).unwrap() {
                Frame::TimerResp { reply: TimerReply::Delayed { at, .. }, .. } => assert_eq!(at, expected),
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}
