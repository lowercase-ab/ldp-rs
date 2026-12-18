//! The bodies of `SQL_REQ` and `SQL_RESP` frames: SQL, typed parameters and
//! typed rows, in binary (the HTTP API carries the same in JSON).
//!
//! ```text
//! request   u8 flags (1: session, 2: stale, 4: min_lsn) | [lstr session]
//!           | [u64 min_lsn] | lstr sql | u32 count | value*
//! answer    status 2xx: u8 flags (1: session, 2: lsn) | [lstr session]
//!           | [u64 lsn] | u32 results | result*
//!           other:      lstr code (SQLSTATE) | lstr message
//!           | u8 flags (1: session) | [lstr session]
//! result    lstr tag | u64 rows affected | u32 columns | (lstr name | lstr type)*
//!           | u32 rows | value* (rows × columns, row by row)
//! chunk     u8 kind (carried inside T_SQL_CHUNK after u32 req_id):
//!           1 RESULT_HEAD: lstr tag | u64 rows affected | u32 columns | (lstr name | lstr type)*
//!           2 ROWS:        u32 row_count | value* (row_count × columns, row by row)
//!           3 ROW_PART:    u8 flags (1: final) | lbytes (slice of one oversized row's values)
//!           4 END:         u8 flags (1: session, 2: lsn) | [lstr session] | [u64 lsn]
//!           5 ERR:         u16 status | lstr code | lstr message | u8 flags (1: session) | [lstr session]
//! value     u8 kind: 0 null | 1 false | 2 true | 3 int: i64 | 4 float: f64
//!           | 5 text: vbytes | 6 bytes: vbytes | 7 json: vbytes (JSON text)
//!           | 8 date: i32 (days since 1970-01-01)
//!           | 9 timestamp: i64 (µs since 1970-01-01 00:00, naive)
//!           | 10 timestamptz: i64 (µs since Unix epoch, UTC)
//!           | 11 array: varuint count | value*
//! vbytes    varuint length (unsigned LEB128 u32) | bytes
//! lstr      u32 length | bytes
//! ```
//!
//! Fixed-width integers are big-endian, as in the rest of the protocol; `vbytes`
//! lengths and `V_ARRAY` element counts use unsigned LEB128 (`u32`, 1 byte for
//! `< 128`). Values the wire has no dedicated kind for (decimals, times, uuids,
//! intervals) come as `V_TEXT`, in the forms the JSON API gives them. A text
//! parameter is untyped: it takes the type its place needs (a date, a uuid, …),
//! as a JSON string does over HTTP.

use std::sync::Arc;

use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::proto::ProtoError;

/// A parameter or column value.
#[derive(Clone, Debug, PartialEq)]
pub enum SqlValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(Vec<u8>),
    /// json, as JSON text.
    Json(String),
    /// Days since 1970-01-01 (SQL `date`).
    Date(i32),
    /// Microseconds since 1970-01-01 00:00:00 without time zone (SQL `timestamp`).
    Timestamp(i64),
    /// Microseconds since 1970-01-01 00:00:00 UTC (SQL `timestamptz`).
    TimestampTz(i64),
    /// SQL array (`V_ARRAY`).
    Array(Vec<SqlValue>),
}

impl SqlValue {
    pub fn is_null(&self) -> bool {
        matches!(self, SqlValue::Null)
    }
    pub fn as_bool(&self) -> Option<bool> {
        if let SqlValue::Bool(b) = self { Some(*b) } else { None }
    }
    pub fn as_i64(&self) -> Option<i64> {
        if let SqlValue::Int(i) = self { Some(*i) } else { None }
    }
    pub fn as_f64(&self) -> Option<f64> {
        if let SqlValue::Float(f) = self { Some(*f) } else { None }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self {
            SqlValue::Text(s) | SqlValue::Json(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_date_days(&self) -> Option<i32> {
        if let SqlValue::Date(d) = self { Some(*d) } else { None }
    }
    pub fn as_timestamp_micros(&self) -> Option<i64> {
        match self {
            SqlValue::Timestamp(t) | SqlValue::TimestampTz(t) => Some(*t),
            _ => None,
        }
    }
    pub fn as_array(&self) -> Option<&[SqlValue]> {
        if let SqlValue::Array(items) = self { Some(items) } else { None }
    }
}

impl From<i32> for SqlValue {
    fn from(v: i32) -> Self {
        SqlValue::Int(i64::from(v))
    }
}
impl From<i64> for SqlValue {
    fn from(v: i64) -> Self {
        SqlValue::Int(v)
    }
}
impl From<f64> for SqlValue {
    fn from(v: f64) -> Self {
        SqlValue::Float(v)
    }
}
impl From<bool> for SqlValue {
    fn from(v: bool) -> Self {
        SqlValue::Bool(v)
    }
}
impl From<&str> for SqlValue {
    fn from(v: &str) -> Self {
        SqlValue::Text(v.to_string())
    }
}
impl From<String> for SqlValue {
    fn from(v: String) -> Self {
        SqlValue::Text(v)
    }
}
impl From<&String> for SqlValue {
    fn from(v: &String) -> Self {
        SqlValue::Text(v.clone())
    }
}
impl<T: Into<SqlValue>> From<Option<T>> for SqlValue {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(v) => v.into(),
            None => SqlValue::Null,
        }
    }
}
impl<T: Into<SqlValue>> From<Vec<T>> for SqlValue {
    fn from(v: Vec<T>) -> Self {
        SqlValue::Array(v.into_iter().map(Into::into).collect())
    }
}

/// Build a `Vec<SqlValue>` parameter list from heterogeneous Rust values.
#[macro_export]
macro_rules! sql_params {
    () => {
        ::std::vec::Vec::<$crate::sqlwire::SqlValue>::new()
    };
    ($($x:expr),+ $(,)?) => {
        ::std::vec![$($crate::sqlwire::SqlValue::from($x)),+]
    };
}

/// An output column: its name and type (`int`, `text`, …).
#[derive(Clone, Debug, PartialEq)]
pub struct SqlColumn {
    pub name: String,
    pub ty: String,
}

/// One statement's result.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct SqlResult {
    pub columns: Vec<SqlColumn>,
    pub rows: Vec<Vec<SqlValue>>,
    /// The command tag: `select 3`, `insert 1`, …
    pub tag: String,
    pub rows_affected: u64,
}

impl SqlResult {
    /// Returns the first row of this result set, if present.
    pub fn first_row(&self) -> Option<&[SqlValue]> {
        self.rows.first().map(Vec::as_slice)
    }

    /// Returns the first cell of the first row of this result set, if present.
    pub fn scalar(&self) -> Option<&SqlValue> {
        self.rows.first().and_then(|r| r.first())
    }
}

/// A request's answer.
#[derive(Clone, Debug, PartialEq)]
pub struct SqlAnswer {
    /// The HTTP status the same request would get (200, 400, 409 for a
    /// serialization failure, …).
    pub status: u16,
    /// The open transaction's session, to pass back with the next request.
    pub session: Option<String>,
    /// The database LSN visible to (or produced by) this request, when known.
    /// Clients can pass this back as `min_lsn` on subsequent stale reads for
    /// read-your-writes consistency.
    pub lsn: Option<u64>,
    pub results: Vec<SqlResult>,
    /// SQLSTATE and message, when `status` is not a success.
    pub error: Option<(String, String)>,
}

impl SqlAnswer {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// One batch of rows yielded from a streaming SQL query.
#[derive(Clone, Debug, PartialEq)]
pub struct SqlBatch {
    /// 0-based statement index within a multi-statement SQL request.
    pub result_index: usize,
    pub columns: Arc<[SqlColumn]>,
    pub rows: Vec<Vec<SqlValue>>,
    /// The statement's command tag: `select 3`, `insert 1`, …
    pub tag: String,
    pub rows_affected: u64,
}

pub const V_NULL: u8 = 0;
pub const V_FALSE: u8 = 1;
pub const V_TRUE: u8 = 2;
pub const V_INT: u8 = 3;
pub const V_FLOAT: u8 = 4;
pub const V_TEXT: u8 = 5;
pub const V_BYTES: u8 = 6;
pub const V_JSON: u8 = 7;
pub const V_DATE: u8 = 8;
pub const V_TIMESTAMP: u8 = 9;
pub const V_TIMESTAMPTZ: u8 = 10;
pub const V_ARRAY: u8 = 11;

/// `T_SQL_CHUNK` kind: starts a new statement result (`tag | rows_affected | ncols | cols*`).
pub const CHUNK_RESULT_HEAD: u8 = 1;
/// `T_SQL_CHUNK` kind: a batch of complete rows (`u32 row_count | value*`).
pub const CHUNK_ROWS: u8 = 2;
/// `T_SQL_CHUNK` kind: a byte slice of a single oversized row (`u8 flags | lbytes`).
pub const CHUNK_ROW_PART: u8 = 3;
/// `T_SQL_CHUNK` kind: clean end of the SQL response (`answer_head`).
pub const CHUNK_END: u8 = 4;
/// `T_SQL_CHUNK` kind: error terminating an in-progress stream (`u16 status | error_body`).
pub const CHUNK_ERR: u8 = 5;
/// `CHUNK_ROW_PART` flag bit 0: set on the final slice of an oversized row.
pub const ROW_PART_FINAL: u8 = 1;

/// Maximum nesting depth permitted when decoding `V_ARRAY` values.
pub const MAX_ARRAY_DEPTH: usize = 16;

pub const MICROS_PER_SEC: i64 = 1_000_000;
pub const MICROS_PER_DAY: i64 = 86_400 * MICROS_PER_SEC;

pub const FLAG_SESSION: u8 = 1;
pub const FLAG_STALE: u8 = 2;
/// Request flag: a big-endian `u64` minimum LSN follows `[lstr session]`.
pub const FLAG_MIN_LSN: u8 = 4;
/// Request flag: start a transaction (`BEGIN`) before executing `sql` and return its session.
pub const FLAG_BEGIN: u8 = 8;
/// Success answer flag: a big-endian `u64` copy LSN follows `[lstr session]`.
pub const FLAG_LSN: u8 = 2;

// --- Calendar / ISO-8601 helpers (exact mirror of `ldp-sql::value`) ----------

/// Days since 1970-01-01 from a proleptic Gregorian `(year, month, day)`.
#[inline]
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as i64;
    era * 146_097 + doe - 719_468
}

/// Proleptic Gregorian `(year, month, day)` from days since 1970-01-01.
#[inline]
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[inline]
fn push_2(buf: &mut [u8], pos: &mut usize, v: u32) {
    buf[*pos] = b'0' + (v / 10) as u8;
    buf[*pos + 1] = b'0' + (v % 10) as u8;
    *pos += 2;
}

/// Write `YYYY-MM-DD` into a stack buffer and return it as `&str`.
pub fn write_date(buf: &mut [u8; 40], d: i32) -> &str {
    let (y, m, d) = civil_from_days(d as i64);
    let mut pos = 0usize;
    if (0..=9999).contains(&y) {
        let y = y as u32;
        buf[pos] = b'0' + (y / 1000) as u8;
        buf[pos + 1] = b'0' + (y / 100 % 10) as u8;
        buf[pos + 2] = b'0' + (y / 10 % 10) as u8;
        buf[pos + 3] = b'0' + (y % 10) as u8;
        pos += 4;
    } else {
        let s = format!("{y:04}");
        buf[pos..pos + s.len()].copy_from_slice(s.as_bytes());
        pos += s.len();
    }
    buf[pos] = b'-';
    pos += 1;
    push_2(buf, &mut pos, m);
    buf[pos] = b'-';
    pos += 1;
    push_2(buf, &mut pos, d);
    // Safety: only ASCII bytes written above.
    unsafe { std::str::from_utf8_unchecked(&buf[..pos]) }
}

/// Write `YYYY-MM-DDTHH:MM:SS[.f][Z]` into a stack buffer and return it as `&str`.
pub fn write_timestamp(buf: &mut [u8; 40], t: i64, tz: bool) -> &str {
    let day = t.div_euclid(MICROS_PER_DAY);
    let tod = t.rem_euclid(MICROS_PER_DAY);
    let dlen = write_date(buf, day as i32).len();
    buf[dlen] = b'T';
    let mut pos = dlen + 1;
    let secs = tod / MICROS_PER_SEC;
    let us = tod % MICROS_PER_SEC;
    push_2(buf, &mut pos, (secs / 3600) as u32);
    buf[pos] = b':';
    pos += 1;
    push_2(buf, &mut pos, (secs / 60 % 60) as u32);
    buf[pos] = b':';
    pos += 1;
    push_2(buf, &mut pos, (secs % 60) as u32);
    if us != 0 {
        buf[pos] = b'.';
        pos += 1;
        let mut f = us as u32;
        let mut frac = [0u8; 6];
        for dst in frac.iter_mut().rev() {
            *dst = b'0' + (f % 10) as u8;
            f /= 10;
        }
        let mut n = 6;
        while n > 0 && frac[n - 1] == b'0' {
            n -= 1;
        }
        buf[pos..pos + n].copy_from_slice(&frac[..n]);
        pos += n;
    }
    if tz {
        buf[pos] = b'Z';
        pos += 1;
    }
    // Safety: only ASCII bytes written above.
    unsafe { std::str::from_utf8_unchecked(&buf[..pos]) }
}

/// Format days since 1970-01-01 as `YYYY-MM-DD`.
pub fn format_date(d: i32) -> String {
    let mut b = [0u8; 40];
    write_date(&mut b, d).to_owned()
}

/// Format microseconds since 1970-01-01 as `YYYY-MM-DDTHH:MM:SS[.f][Z]`.
pub fn format_timestamp(t: i64, tz: bool) -> String {
    let mut b = [0u8; 40];
    write_timestamp(&mut b, t, tz).to_owned()
}

// --- Varint & length-prefixed encoding helpers -------------------------------

/// Encode a `u32` as unsigned LEB128 (1 byte for `< 128`, at most 5 bytes).
#[inline]
pub fn put_varuint(out: &mut BytesMut, mut v: u32) {
    if v < 0x80 {
        out.put_u8(v as u8);
        return;
    }
    let mut buf = [0u8; 5];
    let mut i = 0;
    while v >= 0x80 {
        buf[i] = (v as u8) | 0x80;
        v >>= 7;
        i += 1;
    }
    buf[i] = v as u8;
    out.put_slice(&buf[..=i]);
}

/// Write a varint-length-prefixed byte slice (`varuint len | bytes`).
#[inline]
pub fn put_vbytes(out: &mut BytesMut, s: &[u8]) {
    put_varuint(out, s.len() as u32);
    out.put_slice(s);
}

pub fn put_lstr(out: &mut BytesMut, s: &[u8]) {
    out.put_u32(s.len() as u32);
    out.put_slice(s);
}

pub fn put_session(out: &mut BytesMut, session: Option<&str>) {
    put_request_head_with_lsn(out, session, false, None);
}

pub fn put_answer_head(out: &mut BytesMut, session: Option<&str>, lsn: Option<u64>) {
    let mut flags = 0u8;
    if session.is_some() {
        flags |= FLAG_SESSION;
    }
    if lsn.is_some() {
        flags |= FLAG_LSN;
    }
    out.put_u8(flags);
    if let Some(s) = session {
        put_lstr(out, s.as_bytes());
    }
    if let Some(lsn) = lsn {
        out.put_u64(lsn);
    }
}

pub fn put_request_head_flags(out: &mut BytesMut, session: Option<&str>, stale: bool) {
    put_request_head_with_lsn(out, session, stale, None);
}

pub fn put_request_head_with_lsn(out: &mut BytesMut, session: Option<&str>, stale: bool, min_lsn: Option<u64>) {
    put_request_head_with_flags(out, session, stale, min_lsn, false);
}

pub fn put_request_head_with_flags(
    out: &mut BytesMut,
    session: Option<&str>,
    stale: bool,
    min_lsn: Option<u64>,
    begin: bool,
) {
    let mut flags = 0u8;
    if session.is_some() {
        flags |= FLAG_SESSION;
    }
    if stale {
        flags |= FLAG_STALE;
    }
    if min_lsn.is_some() {
        flags |= FLAG_MIN_LSN;
    }
    if begin {
        flags |= FLAG_BEGIN;
    }
    out.put_u8(flags);
    if let Some(s) = session {
        put_lstr(out, s.as_bytes());
    }
    if let Some(min_lsn) = min_lsn {
        out.put_u64(min_lsn);
    }
}

pub fn put_value(out: &mut BytesMut, v: &SqlValue) {
    match v {
        SqlValue::Null => out.put_u8(V_NULL),
        SqlValue::Bool(false) => out.put_u8(V_FALSE),
        SqlValue::Bool(true) => out.put_u8(V_TRUE),
        SqlValue::Int(i) => {
            out.put_u8(V_INT);
            out.put_i64(*i);
        }
        SqlValue::Float(f) => {
            out.put_u8(V_FLOAT);
            out.put_f64(*f);
        }
        SqlValue::Text(s) => {
            out.put_u8(V_TEXT);
            put_vbytes(out, s.as_bytes());
        }
        SqlValue::Bytes(b) => {
            out.put_u8(V_BYTES);
            put_vbytes(out, b);
        }
        SqlValue::Json(s) => {
            out.put_u8(V_JSON);
            put_vbytes(out, s.as_bytes());
        }
        SqlValue::Date(d) => {
            out.put_u8(V_DATE);
            out.put_i32(*d);
        }
        SqlValue::Timestamp(t) => {
            out.put_u8(V_TIMESTAMP);
            out.put_i64(*t);
        }
        SqlValue::TimestampTz(t) => {
            out.put_u8(V_TIMESTAMPTZ);
            out.put_i64(*t);
        }
        SqlValue::Array(items) => {
            out.put_u8(V_ARRAY);
            put_varuint(out, items.len() as u32);
            for item in items {
                put_value(out, item);
            }
        }
    }
}

fn need(b: &Bytes, n: usize) -> Result<(), ProtoError> {
    if b.remaining() < n { Err(ProtoError::Truncated) } else { Ok(()) }
}

fn get_varuint(b: &mut Bytes) -> Result<u32, ProtoError> {
    need(b, 1)?;
    let first = b.get_u8();
    if first < 0x80 {
        return Ok(first as u32);
    }
    let mut val = (first & 0x7f) as u32;
    let mut shift = 7u32;
    loop {
        need(b, 1)?;
        let byte = b.get_u8();
        if shift == 28 && byte > 0x0f {
            return Err(ProtoError::Invalid("varint overflow"));
        }
        val |= ((byte & 0x7f) as u32) << shift;
        if byte < 0x80 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn get_vbytes(b: &mut Bytes) -> Result<Bytes, ProtoError> {
    let n = get_varuint(b)? as usize;
    need(b, n)?;
    Ok(b.split_to(n))
}

fn get_vstr(b: &mut Bytes) -> Result<String, ProtoError> {
    String::from_utf8(get_vbytes(b)?.to_vec()).map_err(|_| ProtoError::Invalid("string is not UTF-8"))
}

fn get_lbytes(b: &mut Bytes) -> Result<Bytes, ProtoError> {
    need(b, 4)?;
    let n = b.get_u32() as usize;
    need(b, n)?;
    Ok(b.split_to(n))
}

fn get_lstr(b: &mut Bytes) -> Result<String, ProtoError> {
    String::from_utf8(get_lbytes(b)?.to_vec()).map_err(|_| ProtoError::Invalid("string is not UTF-8"))
}

fn get_request_head(b: &mut Bytes) -> Result<(Option<String>, bool, Option<u64>, bool), ProtoError> {
    need(b, 1)?;
    let flags = b.get_u8();
    let session = if flags & FLAG_SESSION != 0 { Some(get_lstr(b)?) } else { None };
    let min_lsn = if flags & FLAG_MIN_LSN != 0 {
        need(b, 8)?;
        Some(b.get_u64())
    } else {
        None
    };
    Ok((session, flags & FLAG_STALE != 0, min_lsn, flags & FLAG_BEGIN != 0))
}

/// Maximum upfront heap bytes preallocated for a single wire container
/// before elements are incrementally decoded (`Vec` grows naturally past this).
const MAX_PREALLOC_BYTES: usize = 64 * 1024;

#[inline]
fn bounded_cap<T>(count: usize, remaining_bytes: usize, min_wire_bytes: usize) -> usize {
    let elem = std::mem::size_of::<T>();
    if elem == 0 || count == 0 || remaining_bytes == 0 {
        return 0;
    }
    let max_by_wire = remaining_bytes / min_wire_bytes.max(1);
    let byte_budget = remaining_bytes.saturating_mul(8).clamp(256, MAX_PREALLOC_BYTES);
    let max_by_budget = (byte_budget / elem).max(1);
    count.min(max_by_wire).min(max_by_budget)
}

/// A count of items each at least `min` bytes: refuse more than the rest
/// of the body could hold (no huge allocations from a bad count).
fn get_count(b: &mut Bytes, min: usize) -> Result<usize, ProtoError> {
    need(b, 4)?;
    let n = b.get_u32() as usize;
    if n.saturating_mul(min.max(1)) > b.remaining() {
        return Err(ProtoError::Invalid("count larger than the frame"));
    }
    Ok(n)
}

pub fn get_value_slice(b: &mut &[u8]) -> Result<SqlValue, ProtoError> {
    get_value_slice_depth(b, 0)
}

fn get_value_slice_depth(b: &mut &[u8], depth: usize) -> Result<SqlValue, ProtoError> {
    let tag = take_u8_slice(b)?;
    Ok(match tag {
        V_NULL => SqlValue::Null,
        V_FALSE => SqlValue::Bool(false),
        V_TRUE => SqlValue::Bool(true),
        V_INT => SqlValue::Int(take_i64_slice(b)?),
        V_FLOAT => SqlValue::Float(f64::from_bits(take_u64_slice(b)?)),
        V_TEXT => SqlValue::Text(take_vstr_slice(b)?.to_owned()),
        V_BYTES => SqlValue::Bytes(take_vbytes_slice(b)?.to_vec()),
        V_JSON => SqlValue::Json(take_vstr_slice(b)?.to_owned()),
        V_DATE => SqlValue::Date(take_i32_slice(b)?),
        V_TIMESTAMP => SqlValue::Timestamp(take_i64_slice(b)?),
        V_TIMESTAMPTZ => SqlValue::TimestampTz(take_i64_slice(b)?),
        V_ARRAY => {
            if depth >= MAX_ARRAY_DEPTH {
                return Err(ProtoError::Invalid("array nesting too deep"));
            }
            let n = take_varuint_slice(b)? as usize;
            if n > b.len() {
                return Err(ProtoError::Invalid("count larger than the frame"));
            }
            let mut items = Vec::with_capacity(bounded_cap::<SqlValue>(n, b.len(), 1));
            for _ in 0..n {
                items.push(get_value_slice_depth(b, depth + 1)?);
            }
            SqlValue::Array(items)
        }
        _ => return Err(ProtoError::Invalid("unknown SQL value kind")),
    })
}

fn get_value(b: &mut Bytes) -> Result<SqlValue, ProtoError> {
    get_value_depth(b, 0)
}

fn get_value_depth(b: &mut Bytes, depth: usize) -> Result<SqlValue, ProtoError> {
    need(b, 1)?;
    Ok(match b.get_u8() {
        V_NULL => SqlValue::Null,
        V_FALSE => SqlValue::Bool(false),
        V_TRUE => SqlValue::Bool(true),
        V_INT => {
            need(b, 8)?;
            SqlValue::Int(b.get_i64())
        }
        V_FLOAT => {
            need(b, 8)?;
            SqlValue::Float(b.get_f64())
        }
        V_TEXT => SqlValue::Text(get_vstr(b)?),
        V_BYTES => SqlValue::Bytes(get_vbytes(b)?.to_vec()),
        V_JSON => SqlValue::Json(get_vstr(b)?),
        V_DATE => {
            need(b, 4)?;
            SqlValue::Date(b.get_i32())
        }
        V_TIMESTAMP => {
            need(b, 8)?;
            SqlValue::Timestamp(b.get_i64())
        }
        V_TIMESTAMPTZ => {
            need(b, 8)?;
            SqlValue::TimestampTz(b.get_i64())
        }
        V_ARRAY => {
            if depth >= MAX_ARRAY_DEPTH {
                return Err(ProtoError::Invalid("array nesting too deep"));
            }
            let n = get_varuint(b)? as usize;
            if n > b.remaining() {
                return Err(ProtoError::Invalid("count larger than the frame"));
            }
            let mut items = Vec::with_capacity(bounded_cap::<SqlValue>(n, b.remaining(), 1));
            for _ in 0..n {
                items.push(get_value_depth(b, depth + 1)?);
            }
            SqlValue::Array(items)
        }
        _ => return Err(ProtoError::Invalid("unknown SQL value kind")),
    })
}

#[inline]
pub fn take_u8_slice(b: &mut &[u8]) -> Result<u8, ProtoError> {
    let Some((&first, rest)) = b.split_first() else {
        return Err(ProtoError::Truncated);
    };
    *b = rest;
    Ok(first)
}

#[inline]
pub fn take_varuint_slice(b: &mut &[u8]) -> Result<u32, ProtoError> {
    let first = take_u8_slice(b)?;
    if first < 0x80 {
        return Ok(first as u32);
    }
    let mut val = (first & 0x7f) as u32;
    let mut shift = 7u32;
    loop {
        let byte = take_u8_slice(b)?;
        if shift == 28 && byte > 0x0f {
            return Err(ProtoError::Invalid("varint overflow"));
        }
        val |= ((byte & 0x7f) as u32) << shift;
        if byte < 0x80 {
            return Ok(val);
        }
        shift += 7;
    }
}

#[inline]
pub fn take_u16_slice(b: &mut &[u8]) -> Result<u16, ProtoError> {
    if b.len() < 2 {
        return Err(ProtoError::Truncated);
    }
    let v = u16::from_be_bytes([b[0], b[1]]);
    *b = &b[2..];
    Ok(v)
}

#[inline]
pub fn take_u32_slice(b: &mut &[u8]) -> Result<u32, ProtoError> {
    if b.len() < 4 {
        return Err(ProtoError::Truncated);
    }
    let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
    *b = &b[4..];
    Ok(v)
}

#[inline]
pub fn take_i32_slice(b: &mut &[u8]) -> Result<i32, ProtoError> {
    Ok(take_u32_slice(b)? as i32)
}

#[inline]
pub fn take_u64_slice(b: &mut &[u8]) -> Result<u64, ProtoError> {
    if b.len() < 8 {
        return Err(ProtoError::Truncated);
    }
    let v = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
    *b = &b[8..];
    Ok(v)
}

#[inline]
pub fn take_i64_slice(b: &mut &[u8]) -> Result<i64, ProtoError> {
    Ok(take_u64_slice(b)? as i64)
}

#[inline]
pub fn take_vbytes_slice<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let n = take_varuint_slice(b)? as usize;
    if b.len() < n {
        return Err(ProtoError::Truncated);
    }
    let (head, tail) = b.split_at(n);
    *b = tail;
    Ok(head)
}

#[inline]
pub fn take_vstr_slice<'a>(b: &mut &'a [u8]) -> Result<&'a str, ProtoError> {
    std::str::from_utf8(take_vbytes_slice(b)?).map_err(|_| ProtoError::Invalid("string is not UTF-8"))
}

#[inline]
pub fn take_lbytes_slice<'a>(b: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let n = take_u32_slice(b)? as usize;
    if b.len() < n {
        return Err(ProtoError::Truncated);
    }
    let (head, tail) = b.split_at(n);
    *b = tail;
    Ok(head)
}

#[inline]
pub fn take_lstr_slice<'a>(b: &mut &'a [u8]) -> Result<&'a str, ProtoError> {
    std::str::from_utf8(take_lbytes_slice(b)?).map_err(|_| ProtoError::Invalid("string is not UTF-8"))
}

/// Advance `b` past one encoded SQL value without allocating.
#[inline]
pub fn skip_value_slice(b: &mut &[u8]) -> Result<(), ProtoError> {
    skip_value_slice_depth(b, 0)
}

fn skip_value_slice_depth(b: &mut &[u8], depth: usize) -> Result<(), ProtoError> {
    let tag = take_u8_slice(b)?;
    match tag {
        V_NULL | V_FALSE | V_TRUE => Ok(()),
        V_DATE => {
            if b.len() < 4 {
                return Err(ProtoError::Truncated);
            }
            *b = &b[4..];
            Ok(())
        }
        V_INT | V_FLOAT | V_TIMESTAMP | V_TIMESTAMPTZ => {
            if b.len() < 8 {
                return Err(ProtoError::Truncated);
            }
            *b = &b[8..];
            Ok(())
        }
        V_TEXT | V_BYTES | V_JSON => {
            let _ = take_vbytes_slice(b)?;
            Ok(())
        }
        V_ARRAY => {
            if depth >= MAX_ARRAY_DEPTH {
                return Err(ProtoError::Invalid("array nesting too deep"));
            }
            let n = take_varuint_slice(b)? as usize;
            if n > b.len() {
                return Err(ProtoError::Invalid("count larger than the frame"));
            }
            for _ in 0..n {
                skip_value_slice_depth(b, depth + 1)?;
            }
            Ok(())
        }
        _ => Err(ProtoError::Invalid("unknown SQL value kind")),
    }
}

#[inline]
pub fn get_session_slice<'a>(b: &mut &'a [u8]) -> Result<Option<&'a str>, ProtoError> {
    if take_u8_slice(b)? & FLAG_SESSION != 0 { Ok(Some(take_lstr_slice(b)?)) } else { Ok(None) }
}

#[inline]
pub fn get_answer_head_slice<'a>(b: &mut &'a [u8]) -> Result<(Option<&'a str>, Option<u64>), ProtoError> {
    let flags = take_u8_slice(b)?;
    let session = if flags & FLAG_SESSION != 0 { Some(take_lstr_slice(b)?) } else { None };
    let lsn = if flags & FLAG_LSN != 0 { Some(take_u64_slice(b)?) } else { None };
    Ok((session, lsn))
}

#[inline]
fn get_request_head_slice<'a>(b: &mut &'a [u8]) -> Result<(Option<&'a str>, bool, Option<u64>, bool), ProtoError> {
    let flags = take_u8_slice(b)?;
    let session = if flags & FLAG_SESSION != 0 { Some(take_lstr_slice(b)?) } else { None };
    let min_lsn = if flags & FLAG_MIN_LSN != 0 { Some(take_u64_slice(b)?) } else { None };
    Ok((session, flags & FLAG_STALE != 0, min_lsn, flags & FLAG_BEGIN != 0))
}

#[inline]
pub fn get_count_slice(b: &mut &[u8], min: usize) -> Result<usize, ProtoError> {
    let n = take_u32_slice(b)? as usize;
    if n.saturating_mul(min.max(1)) > b.len() {
        return Err(ProtoError::Invalid("count larger than the frame"));
    }
    Ok(n)
}

/// Borrowed header and parameter bytes of a `SQL_REQ` body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SqlReqBodyRef<'a> {
    pub session: Option<&'a str>,
    pub stale: bool,
    pub min_lsn: Option<u64>,
    pub begin: bool,
    pub sql: &'a str,
    pub param_count: usize,
    pub raw_params: &'a [u8],
}

/// Parse a `SQL_REQ` body without allocating strings or copying parameter bytes.
pub fn parse_request_head(mut b: &[u8]) -> Result<SqlReqBodyRef<'_>, ProtoError> {
    let (session, stale, min_lsn, begin) = get_request_head_slice(&mut b)?;
    let sql = take_lstr_slice(&mut b)?;
    let param_count = get_count_slice(&mut b, 1)?;
    Ok(SqlReqBodyRef { session, stale, min_lsn, begin, sql, param_count, raw_params: b })
}

/// Append a request body into `out` (with `stale`, optional `min_lsn`, and `begin` flags).
pub fn encode_request_into_with_flags(
    out: &mut BytesMut,
    session: Option<&str>,
    sql: &str,
    params: &[SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
    begin: bool,
) {
    put_request_head_with_flags(out, session, stale, min_lsn, begin);
    put_lstr(out, sql.as_bytes());
    out.put_u32(params.len() as u32);
    for p in params {
        put_value(out, p);
    }
}

/// Append a request body into `out` (with `stale` flag and optional `min_lsn`).
pub fn encode_request_into_with_lsn(
    out: &mut BytesMut,
    session: Option<&str>,
    sql: &str,
    params: &[SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
) {
    encode_request_into_with_flags(out, session, sql, params, stale, min_lsn, false);
}

/// Append a request body into `out` (with `stale` flag).
pub fn encode_request_into_with(out: &mut BytesMut, session: Option<&str>, sql: &str, params: &[SqlValue], stale: bool) {
    encode_request_into_with_flags(out, session, sql, params, stale, None, false);
}

/// Append a request body into `out` (`stale = false`).
pub fn encode_request_into(out: &mut BytesMut, session: Option<&str>, sql: &str, params: &[SqlValue]) {
    encode_request_into_with_flags(out, session, sql, params, false, None, false);
}

/// A request body with explicit `stale`, optional `min_lsn`, and `begin` flags.
pub fn encode_request_with_flags(
    session: Option<&str>,
    sql: &str,
    params: &[SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
    begin: bool,
) -> Bytes {
    let mut out = BytesMut::with_capacity(24 + sql.len() + params.len() * 9);
    encode_request_into_with_flags(&mut out, session, sql, params, stale, min_lsn, begin);
    out.freeze()
}

/// A request body with explicit `stale` flag and optional `min_lsn`.
pub fn encode_request_with_lsn(
    session: Option<&str>,
    sql: &str,
    params: &[SqlValue],
    stale: bool,
    min_lsn: Option<u64>,
) -> Bytes {
    encode_request_with_flags(session, sql, params, stale, min_lsn, false)
}

/// A request body with explicit `stale` flag.
pub fn encode_request_with(session: Option<&str>, sql: &str, params: &[SqlValue], stale: bool) -> Bytes {
    encode_request_with_flags(session, sql, params, stale, None, false)
}

/// A request body (`stale = false`).
pub fn encode_request(session: Option<&str>, sql: &str, params: &[SqlValue]) -> Bytes {
    encode_request_with_flags(session, sql, params, false, None, false)
}

/// A request body's session, SQL, parameters, stale flag, optional minimum LSN, and begin flag.
pub fn decode_request_with_flags(
    mut b: Bytes,
) -> Result<(Option<String>, String, Vec<SqlValue>, bool, Option<u64>, bool), ProtoError> {
    let (session, stale, min_lsn, begin) = get_request_head(&mut b)?;
    let sql = get_lstr(&mut b)?;
    let n = get_count(&mut b, 1)?;
    let mut params = Vec::with_capacity(bounded_cap::<SqlValue>(n, b.remaining(), 1));
    for _ in 0..n {
        params.push(get_value(&mut b)?);
    }
    Ok((session, sql, params, stale, min_lsn, begin))
}

/// A request body's session, SQL, parameters, stale flag and optional minimum LSN.
pub fn decode_request(b: Bytes) -> Result<(Option<String>, String, Vec<SqlValue>, bool, Option<u64>), ProtoError> {
    let (session, sql, params, stale, min_lsn, _begin) = decode_request_with_flags(b)?;
    Ok((session, sql, params, stale, min_lsn))
}

/// The start of a result: everything before its rows.
pub fn put_result_head(out: &mut BytesMut, tag: &str, rows_affected: u64, columns: &[(&str, &str)], rows: usize) {
    put_result_head_iter(out, tag, rows_affected, columns.len(), columns.iter().copied(), rows);
}

/// Write a result header using a borrowed `(name, type)` column iterator.
#[inline]
pub fn put_result_head_iter<'a>(
    out: &mut BytesMut,
    tag: &str,
    rows_affected: u64,
    ncols: usize,
    columns: impl IntoIterator<Item = (&'a str, &'a str)>,
    rows: usize,
) {
    put_lstr(out, tag.as_bytes());
    out.put_u64(rows_affected);
    out.put_u32(ncols as u32);
    for (name, ty) in columns {
        put_lstr(out, name.as_bytes());
        put_lstr(out, ty.as_bytes());
    }
    out.put_u32(rows as u32);
}

/// Write an error answer's body directly into `out`.
pub fn put_error_body(out: &mut BytesMut, code: &str, message: &str, session: Option<&str>) {
    put_lstr(out, code.as_bytes());
    put_lstr(out, message.as_bytes());
    put_session(out, session);
}

/// An error answer's body.
pub fn encode_error(code: &str, message: &str, session: Option<&str>) -> Bytes {
    let mut out = BytesMut::with_capacity(16 + message.len());
    put_error_body(&mut out, code, message, session);
    out.freeze()
}

/// A success answer's body from decoded results (the server writes its
/// own rows straight into the buffer instead).
pub fn encode_results_with_lsn(session: Option<&str>, lsn: Option<u64>, results: &[SqlResult]) -> Bytes {
    let mut out = BytesMut::new();
    put_answer_head(&mut out, session, lsn);
    out.put_u32(results.len() as u32);
    for r in results {
        put_result_head_iter(
            &mut out,
            &r.tag,
            r.rows_affected,
            r.columns.len(),
            r.columns.iter().map(|c| (c.name.as_str(), c.ty.as_str())),
            r.rows.len(),
        );
        for row in &r.rows {
            for v in row {
                put_value(&mut out, v);
            }
        }
    }
    out.freeze()
}

pub fn encode_results(session: Option<&str>, results: &[SqlResult]) -> Bytes {
    encode_results_with_lsn(session, None, results)
}

/// Decode an answer directly from a borrowed frame slice without intermediate
/// `Bytes` splits.
pub fn decode_answer_slice(status: u16, mut b: &[u8]) -> Result<SqlAnswer, ProtoError> {
    if !(200..300).contains(&status) {
        let code = take_lstr_slice(&mut b)?.to_owned();
        let message = take_lstr_slice(&mut b)?.to_owned();
        let session = get_session_slice(&mut b)?.map(str::to_owned);
        return Ok(SqlAnswer { status, session, lsn: None, results: Vec::new(), error: Some((code, message)) });
    }
    let (session, lsn) = get_answer_head_slice(&mut b)?;
    let session = session.map(str::to_owned);
    let n = get_count_slice(&mut b, 17)?;
    let mut results = Vec::with_capacity(bounded_cap::<SqlResult>(n, b.len(), 17));
    for _ in 0..n {
        let tag = take_lstr_slice(&mut b)?.to_owned();
        let rows_affected = take_u64_slice(&mut b)?;
        let ncols = get_count_slice(&mut b, 8)?;
        let mut columns = Vec::with_capacity(bounded_cap::<SqlColumn>(ncols, b.len(), 8));
        for _ in 0..ncols {
            columns.push(SqlColumn {
                name: take_lstr_slice(&mut b)?.to_owned(),
                ty: take_lstr_slice(&mut b)?.to_owned(),
            });
        }
        let nrows = get_count_slice(&mut b, ncols)?;
        let mut rows = Vec::with_capacity(bounded_cap::<Vec<SqlValue>>(nrows, b.len(), ncols));
        for _ in 0..nrows {
            if b.len() < ncols {
                return Err(ProtoError::Truncated);
            }
            let mut row = Vec::with_capacity(bounded_cap::<SqlValue>(ncols, b.len(), 1));
            for _ in 0..ncols {
                row.push(get_value_slice(&mut b)?);
            }
            rows.push(row);
        }
        results.push(SqlResult { columns, rows, tag, rows_affected });
    }
    Ok(SqlAnswer { status, session, lsn, results, error: None })
}

/// An answer from its status and body.
pub fn decode_answer(status: u16, b: Bytes) -> Result<SqlAnswer, ProtoError> {
    decode_answer_slice(status, &b)
}

/// Write a `CHUNK_RESULT_HEAD` body (`tag | rows_affected | ncols | cols*`).
#[inline]
pub fn put_chunk_result_head<'a>(
    out: &mut BytesMut,
    tag: &str,
    rows_affected: u64,
    ncols: usize,
    columns: impl IntoIterator<Item = (&'a str, &'a str)>,
) {
    put_lstr(out, tag.as_bytes());
    out.put_u64(rows_affected);
    out.put_u32(ncols as u32);
    for (name, ty) in columns {
        put_lstr(out, name.as_bytes());
        put_lstr(out, ty.as_bytes());
    }
}

/// Write a `CHUNK_ROW_PART` body (`flags | lbytes`).
#[inline]
pub fn put_chunk_row_part(out: &mut BytesMut, is_final: bool, slice: &[u8]) {
    out.put_u8(if is_final { ROW_PART_FINAL } else { 0 });
    put_lstr(out, slice);
}

/// Write a `CHUNK_ERR` body (`u16 status | error_body`).
#[inline]
pub fn put_chunk_err(out: &mut BytesMut, status: u16, code: &str, message: &str, session: Option<&str>) {
    out.put_u16(status);
    put_error_body(out, code, message, session);
}

/// Logical event produced by [`SqlChunkDecoder::decode`].
#[derive(Clone, Debug, PartialEq)]
pub enum SqlChunkEvent {
    ResultHead {
        result_index: usize,
        tag: String,
        rows_affected: u64,
        columns: Arc<[SqlColumn]>,
    },
    Rows {
        result_index: usize,
        rows: Vec<Vec<SqlValue>>,
    },
    Done {
        session: Option<String>,
        lsn: Option<u64>,
    },
    Error {
        status: u16,
        code: String,
        message: String,
        session: Option<String>,
    },
}

/// Incremental decoder for `T_SQL_CHUNK` frames sharing one `req_id`.
#[derive(Debug, Default)]
pub struct SqlChunkDecoder {
    result_index: Option<usize>,
    ncols: usize,
    row_part_buf: Vec<u8>,
}

impl SqlChunkDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one `T_SQL_CHUNK` payload (`kind` + body slice after `kind`).
    /// Returns `Ok(None)` for intermediate `CHUNK_ROW_PART` slices or empty `CHUNK_ROWS`.
    pub fn decode(&mut self, kind: u8, mut b: &[u8]) -> Result<Option<SqlChunkEvent>, ProtoError> {
        match kind {
            CHUNK_RESULT_HEAD => {
                if !self.row_part_buf.is_empty() {
                    return Err(ProtoError::Invalid("incomplete split SQL row before next result"));
                }
                let tag = take_lstr_slice(&mut b)?.to_owned();
                let rows_affected = take_u64_slice(&mut b)?;
                let ncols = get_count_slice(&mut b, 8)?;
                let mut columns = Vec::with_capacity(bounded_cap::<SqlColumn>(ncols, b.len(), 8));
                for _ in 0..ncols {
                    columns.push(SqlColumn {
                        name: take_lstr_slice(&mut b)?.to_owned(),
                        ty: take_lstr_slice(&mut b)?.to_owned(),
                    });
                }
                let idx = match self.result_index {
                    None => 0,
                    Some(prev) => prev + 1,
                };
                self.result_index = Some(idx);
                self.ncols = ncols;
                Ok(Some(SqlChunkEvent::ResultHead {
                    result_index: idx,
                    tag,
                    rows_affected,
                    columns: Arc::from(columns),
                }))
            }
            CHUNK_ROWS => {
                let Some(idx) = self.result_index else {
                    return Err(ProtoError::Invalid("SQL row chunk before result header"));
                };
                if !self.row_part_buf.is_empty() {
                    return Err(ProtoError::Invalid("incomplete split SQL row before row batch"));
                }
                let ncols = self.ncols;
                let nrows = if ncols == 0 {
                    let n = take_u32_slice(&mut b)? as usize;
                    if n > 0 {
                        return Err(ProtoError::Invalid("non-empty rows for 0-column result"));
                    }
                    0
                } else {
                    get_count_slice(&mut b, ncols)?
                };
                if nrows == 0 {
                    return Ok(None);
                }
                let mut rows = Vec::with_capacity(bounded_cap::<Vec<SqlValue>>(nrows, b.len(), ncols));
                for _ in 0..nrows {
                    if b.len() < ncols {
                        return Err(ProtoError::Truncated);
                    }
                    let mut row = Vec::with_capacity(bounded_cap::<SqlValue>(ncols, b.len(), 1));
                    for _ in 0..ncols {
                        row.push(get_value_slice(&mut b)?);
                    }
                    rows.push(row);
                }
                Ok(Some(SqlChunkEvent::Rows { result_index: idx, rows }))
            }
            CHUNK_ROW_PART => {
                let Some(idx) = self.result_index else {
                    return Err(ProtoError::Invalid("SQL split row before result header"));
                };
                if self.ncols == 0 {
                    return Err(ProtoError::Invalid("SQL split row for 0-column result"));
                }
                let flags = take_u8_slice(&mut b)?;
                let part = take_lbytes_slice(&mut b)?;
                self.row_part_buf.extend_from_slice(part);
                if flags & ROW_PART_FINAL == 0 {
                    return Ok(None);
                }
                let mut raw = self.row_part_buf.as_slice();
                if raw.len() < self.ncols {
                    self.row_part_buf.clear();
                    if self.row_part_buf.capacity() > 1024 * 1024 {
                        self.row_part_buf.shrink_to_fit();
                    }
                    return Err(ProtoError::Truncated);
                }
                let mut row = Vec::with_capacity(bounded_cap::<SqlValue>(self.ncols, raw.len(), 1));
                for _ in 0..self.ncols {
                    row.push(get_value_slice(&mut raw)?);
                }
                if !raw.is_empty() {
                    return Err(ProtoError::Invalid("trailing bytes in split SQL row"));
                }
                self.row_part_buf.clear();
                if self.row_part_buf.capacity() > 1024 * 1024 {
                    self.row_part_buf.shrink_to_fit();
                }
                Ok(Some(SqlChunkEvent::Rows { result_index: idx, rows: vec![row] }))
            }
            CHUNK_END => {
                if !self.row_part_buf.is_empty() {
                    return Err(ProtoError::Invalid("incomplete split SQL row at end of stream"));
                }
                let (session, lsn) = get_answer_head_slice(&mut b)?;
                Ok(Some(SqlChunkEvent::Done { session: session.map(str::to_owned), lsn }))
            }
            CHUNK_ERR => {
                let status = take_u16_slice(&mut b)?;
                let code = take_lstr_slice(&mut b)?.to_owned();
                let message = take_lstr_slice(&mut b)?.to_owned();
                let session = get_session_slice(&mut b)?.map(str::to_owned);
                Ok(Some(SqlChunkEvent::Error { status, code, message, session }))
            }
            _ => Err(ProtoError::Invalid("unknown SQL chunk kind")),
        }
    }
}

/// Reassembles a chunked SQL response into a single [`SqlAnswer`].
#[derive(Debug, Default)]
pub struct SqlAnswerBuilder {
    decoder: SqlChunkDecoder,
    results: Vec<SqlResult>,
}

impl SqlAnswerBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one `T_SQL_CHUNK`. Returns `Ok(Some(answer))` once `CHUNK_END` or
    /// `CHUNK_ERR` finishes the response.
    pub fn push(&mut self, kind: u8, body: &[u8]) -> Result<Option<SqlAnswer>, ProtoError> {
        let Some(ev) = self.decoder.decode(kind, body)? else {
            return Ok(None);
        };
        match ev {
            SqlChunkEvent::ResultHead { tag, rows_affected, columns, .. } => {
                self.results.push(SqlResult {
                    columns: columns.to_vec(),
                    rows: Vec::new(),
                    tag,
                    rows_affected,
                });
                Ok(None)
            }
            SqlChunkEvent::Rows { rows, .. } => {
                let cur = self.results.last_mut().ok_or(ProtoError::Invalid("SQL rows without result"))?;
                cur.rows.extend(rows);
                Ok(None)
            }
            SqlChunkEvent::Done { session, lsn } => Ok(Some(SqlAnswer {
                status: 200,
                session,
                lsn,
                results: std::mem::take(&mut self.results),
                error: None,
            })),
            SqlChunkEvent::Error { status, code, message, session } => Ok(Some(SqlAnswer {
                status,
                session,
                lsn: None,
                results: Vec::new(),
                error: Some((code, message)),
            })),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varuint_boundaries_and_overflow() {
        for (v, expected_len) in [
            (0u32, 1),
            (1, 1),
            (127, 1),
            (128, 2),
            (16_383, 2),
            (16_384, 3),
            (2_097_151, 3),
            (2_097_152, 4),
            (268_435_455, 4),
            (268_435_456, 5),
            (u32::MAX, 5),
        ] {
            let mut out = BytesMut::new();
            put_varuint(&mut out, v);
            assert_eq!(out.len(), expected_len, "varuint({v}) len");
            let mut sl = &out[..];
            assert_eq!(take_varuint_slice(&mut sl).unwrap(), v);
            assert!(sl.is_empty());
            let mut owned = out.freeze();
            assert_eq!(get_varuint(&mut owned).unwrap(), v);
            assert!(owned.is_empty());
        }
        // Overflow: 5th byte > 0x0f
        let bad = [0x80u8, 0x80, 0x80, 0x80, 0x10];
        let mut sl = &bad[..];
        assert!(take_varuint_slice(&mut sl).is_err());
        let mut owned = Bytes::copy_from_slice(&bad);
        assert!(get_varuint(&mut owned).is_err());
        // Truncated varint
        let trunc = [0x80u8];
        let mut sl = &trunc[..];
        assert!(take_varuint_slice(&mut sl).is_err());
    }

    #[test]
    fn date_and_timestamp_formatting() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(-1), "1969-12-31");
        assert_eq!(format_date(-719_162), "0001-01-01");
        assert_eq!(format_date(2_932_896), "9999-12-31");
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(format_date(19_782), "2024-02-29");

        assert_eq!(format_timestamp(0, false), "1970-01-01T00:00:00");
        assert_eq!(format_timestamp(0, true), "1970-01-01T00:00:00Z");
        assert_eq!(format_timestamp(123_400, true), "1970-01-01T00:00:00.1234Z");
        assert_eq!(format_timestamp(-1, true), "1969-12-31T23:59:59.999999Z");
        assert_eq!(format_timestamp(-500_000, false), "1969-12-31T23:59:59.5");
    }

    #[test]
    fn request_roundtrip() {
        let long_text = "x".repeat(300);
        let params = vec![
            SqlValue::Null,
            SqlValue::Bool(true),
            SqlValue::Bool(false),
            SqlValue::Int(-7),
            SqlValue::Float(1.5),
            SqlValue::Text("é".into()),
            SqlValue::Text(long_text),
            SqlValue::Bytes(vec![0, 255]),
            SqlValue::Json("{\"a\":1}".into()),
            SqlValue::Date(19_782),
            SqlValue::Timestamp(-500_000),
            SqlValue::TimestampTz(1_700_000_000_123_456),
            SqlValue::Array(vec![SqlValue::Int(1), SqlValue::Null, SqlValue::Text("ok".into())]),
            SqlValue::Array(vec![]),
        ];
        let b = encode_request(Some("s1"), "select $1", &params);
        assert_eq!(decode_request(b).unwrap(), (Some("s1".into()), "select $1".into(), params.clone(), false, None));
        let stale_b = encode_request_with_lsn(None, "select $1", &params, true, Some(42));
        assert_eq!(decode_request(stale_b.clone()).unwrap(), (None, "select $1".into(), params.clone(), true, Some(42)));
        let head = parse_request_head(&stale_b).unwrap();
        assert!(head.stale && head.min_lsn == Some(42) && head.session.is_none() && head.sql == "select $1");
        let mut raw = head.raw_params;
        let mut decoded = Vec::with_capacity(head.param_count);
        for _ in 0..head.param_count {
            decoded.push(get_value_slice(&mut raw).unwrap());
        }
        assert_eq!(decoded, params);
        assert!(raw.is_empty());
    }

    #[test]
    fn answer_roundtrip() {
        let results = vec![SqlResult {
            columns: vec![
                SqlColumn { name: "id".into(), ty: "int".into() },
                SqlColumn { name: "v".into(), ty: "text".into() },
                SqlColumn { name: "d".into(), ty: "date".into() },
                SqlColumn { name: "ts".into(), ty: "timestamptz".into() },
                SqlColumn { name: "tags".into(), ty: "text[]".into() },
            ],
            rows: vec![
                vec![
                    SqlValue::Int(1),
                    SqlValue::Text("a".into()),
                    SqlValue::Date(19_782),
                    SqlValue::TimestampTz(1_700_000_000_000_000),
                    SqlValue::Array(vec![SqlValue::Text("x".into()), SqlValue::Null]),
                ],
                vec![SqlValue::Int(2), SqlValue::Null, SqlValue::Null, SqlValue::Null, SqlValue::Array(vec![])],
            ],
            tag: "select 2".into(),
            rows_affected: 0,
        }];
        let a = decode_answer(200, encode_results_with_lsn(None, Some(99), &results)).unwrap();
        assert_eq!(a.results, results);
        assert_eq!(a.lsn, Some(99));
        let e = decode_answer(409, encode_error("40001", "retry", Some("s"))).unwrap();
        assert_eq!(e.error, Some(("40001".into(), "retry".into())));
        assert_eq!(e.session.as_deref(), Some("s"));
        assert_eq!(e.lsn, None);
    }

    #[test]
    fn bad_counts_and_array_depth_are_refused() {
        let mut out = BytesMut::new();
        put_session(&mut out, None);
        out.put_u32(u32::MAX);
        assert!(decode_answer(200, out.freeze()).is_err());

        // Huge V_ARRAY count is rejected without allocating.
        let mut big_arr = BytesMut::new();
        big_arr.put_u8(V_ARRAY);
        put_varuint(&mut big_arr, 10_000_000);
        let mut sl = &big_arr[..];
        assert!(get_value_slice(&mut sl).is_err());
        let mut owned = big_arr.freeze();
        assert!(get_value(&mut owned).is_err());

        // Deeply nested V_ARRAY beyond MAX_ARRAY_DEPTH is rejected.
        let mut deep = BytesMut::new();
        for _ in 0..=MAX_ARRAY_DEPTH {
            deep.put_u8(V_ARRAY);
            put_varuint(&mut deep, 1);
        }
        deep.put_u8(V_NULL);
        let mut sl = &deep[..];
        assert!(get_value_slice(&mut sl).is_err());
        let mut owned = deep.freeze();
        assert!(get_value(&mut owned).is_err());
    }

    #[test]
    fn chunk_builder_reassembles_multi_result_and_oversized_split_rows() {
        let mut builder = SqlAnswerBuilder::new();

        // Statement 0: 0 rows (e.g. DDL / empty select).
        let mut head0 = BytesMut::new();
        put_chunk_result_head(&mut head0, "create table", 0, 0, std::iter::empty());
        assert!(builder.push(CHUNK_RESULT_HEAD, &head0).unwrap().is_none());

        // Statement 1: 2 columns, normal batch + oversized split row + normal batch.
        let mut head1 = BytesMut::new();
        put_chunk_result_head(&mut head1, "select 3", 3, 2, [("id", "int"), ("body", "text")]);
        assert!(builder.push(CHUNK_RESULT_HEAD, &head1).unwrap().is_none());

        let mut batch1 = BytesMut::new();
        batch1.put_u32(1);
        put_value(&mut batch1, &SqlValue::Int(1));
        put_value(&mut batch1, &SqlValue::Text("small".into()));
        assert!(builder.push(CHUNK_ROWS, &batch1).unwrap().is_none());

        // Encode an oversized single row and split it into 3 CHUNK_ROW_PART slices.
        let big = "Z".repeat(5000);
        let mut big_row = BytesMut::new();
        put_value(&mut big_row, &SqlValue::Int(2));
        put_value(&mut big_row, &SqlValue::Text(big.clone()));
        let cut1 = big_row.len() / 3;
        let cut2 = (big_row.len() * 2) / 3;
        for (slice, is_final) in [
            (&big_row[..cut1], false),
            (&big_row[cut1..cut2], false),
            (&big_row[cut2..], true),
        ] {
            let mut part = BytesMut::new();
            put_chunk_row_part(&mut part, is_final, slice);
            assert!(builder.push(CHUNK_ROW_PART, &part).unwrap().is_none());
        }

        let mut batch2 = BytesMut::new();
        batch2.put_u32(1);
        put_value(&mut batch2, &SqlValue::Int(3));
        put_value(&mut batch2, &SqlValue::Null);
        assert!(builder.push(CHUNK_ROWS, &batch2).unwrap().is_none());

        let mut end = BytesMut::new();
        put_answer_head(&mut end, Some("sess-9"), Some(77));
        let ans = builder.push(CHUNK_END, &end).unwrap().expect("answer on CHUNK_END");
        assert_eq!(ans.status, 200);
        assert_eq!(ans.session.as_deref(), Some("sess-9"));
        assert_eq!(ans.lsn, Some(77));
        assert_eq!(ans.results.len(), 2);
        assert!(ans.results[0].rows.is_empty());
        assert_eq!(ans.results[0].tag, "create table");
        assert_eq!(ans.results[1].rows.len(), 3);
        assert_eq!(ans.results[1].rows[0], vec![SqlValue::Int(1), SqlValue::Text("small".into())]);
        assert_eq!(ans.results[1].rows[1], vec![SqlValue::Int(2), SqlValue::Text(big)]);
        assert_eq!(ans.results[1].rows[2], vec![SqlValue::Int(3), SqlValue::Null]);
    }

    #[test]
    fn chunk_err_and_malformed_chunks() {
        let mut builder = SqlAnswerBuilder::new();
        let mut head = BytesMut::new();
        put_chunk_result_head(&mut head, "select 1", 1, 1, [("x", "int")]);
        builder.push(CHUNK_RESULT_HEAD, &head).unwrap();

        let mut err_body = BytesMut::new();
        put_chunk_err(&mut err_body, 507, "53100", "disk full", Some("s1"));
        let ans = builder.push(CHUNK_ERR, &err_body).unwrap().expect("error answer");
        assert_eq!(ans.status, 507);
        assert_eq!(ans.session.as_deref(), Some("s1"));
        assert_eq!(ans.error, Some(("53100".into(), "disk full".into())));

        // CHUNK_ROWS before CHUNK_RESULT_HEAD is refused.
        let mut dec = SqlChunkDecoder::new();
        assert!(dec.decode(CHUNK_ROWS, &[0, 0, 0, 1, V_NULL]).is_err());

        // CHUNK_END while an oversized row is incomplete is refused.
        let mut dec = SqlChunkDecoder::new();
        dec.decode(CHUNK_RESULT_HEAD, &head).unwrap();
        let mut part = BytesMut::new();
        put_chunk_row_part(&mut part, false, &[V_INT, 0, 0]);
        assert!(dec.decode(CHUNK_ROW_PART, &part).unwrap().is_none());
        let mut end = BytesMut::new();
        put_answer_head(&mut end, None, None);
        assert!(dec.decode(CHUNK_END, &end).is_err());
    }

    #[test]
    fn skip_value_matches_decode_value() {
        let vals = vec![
            SqlValue::Null,
            SqlValue::Bool(false),
            SqlValue::Bool(true),
            SqlValue::Int(42),
            SqlValue::Float(3.5),
            SqlValue::Text("hello".into()),
            SqlValue::Bytes(vec![1, 2, 3]),
            SqlValue::Json(r#"{"a":[1,2]}"#.into()),
            SqlValue::Date(100),
            SqlValue::Timestamp(200),
            SqlValue::TimestampTz(300),
            SqlValue::Array(vec![SqlValue::Int(1), SqlValue::Array(vec![SqlValue::Text("nested".into())])]),
        ];
        let mut out = BytesMut::new();
        for v in &vals {
            put_value(&mut out, v);
        }
        let mut sl = &out[..];
        for _ in &vals {
            skip_value_slice(&mut sl).unwrap();
        }
        assert!(sl.is_empty());
    }

    #[test]
    fn preallocation_bounds_cap_untrusted_counts_while_decoding_large_valid_arrays() {
        // Small valid counts keep exact capacity (zero extra growth).
        assert_eq!(bounded_cap::<SqlValue>(0, 100, 1), 0);
        assert_eq!(bounded_cap::<SqlValue>(1, 9, 1), 1);
        assert_eq!(bounded_cap::<SqlValue>(8, 24, 1), 8);
        assert_eq!(bounded_cap::<SqlValue>(10, 0, 1), 0);
        // Remaining wire bytes and byte_budget strictly upper-bound item capacity.
        assert_eq!(bounded_cap::<SqlValue>(500, 12, 1), 256 / std::mem::size_of::<SqlValue>());
        assert_eq!(bounded_cap::<SqlValue>(500, 64, 4), 16);
        assert_eq!(bounded_cap::<SqlColumn>(500, 40, 8), 5);
        // Huge wire buffers never preallocate past MAX_PREALLOC_BYTES up front.
        let max_vals = MAX_PREALLOC_BYTES / std::mem::size_of::<SqlValue>();
        assert_eq!(bounded_cap::<SqlValue>(1_000_000, 16 * 1024 * 1024, 1), max_vals);

        // Large valid V_ARRAY larger than MAX_PREALLOC_BYTES still decodes in full.
        let count = max_vals * 2 + 17;
        let items: Vec<SqlValue> = (0..count).map(|i| SqlValue::Int(i as i64)).collect();
        let mut raw = BytesMut::new();
        put_value(&mut raw, &SqlValue::Array(items.clone()));
        let mut sl = &raw[..];
        assert_eq!(get_value_slice(&mut sl).unwrap(), SqlValue::Array(items.clone()));
        assert!(sl.is_empty());
        let mut owned = raw.freeze();
        assert_eq!(get_value(&mut owned).unwrap(), SqlValue::Array(items));
        assert!(owned.is_empty());

        // Nested malformed V_ARRAYs with large counts in a small buffer fail cleanly
        // without unbounded upfront allocation.
        let mut nested = BytesMut::new();
        for _ in 0..MAX_ARRAY_DEPTH {
            nested.put_u8(V_ARRAY);
            put_varuint(&mut nested, 4_000);
        }
        nested.extend_from_slice(&[0xff; 4_000]);
        let mut sl = &nested[..];
        assert!(get_value_slice(&mut sl).is_err());
        let mut owned = nested.freeze();
        assert!(get_value(&mut owned).is_err());

        // Truncated CHUNK_ROW_PART shorter than ncols fails before row preallocation
        // and resets row_part_buf cleanly.
        let mut dec = SqlChunkDecoder::new();
        let mut head = BytesMut::new();
        put_chunk_result_head(&mut head, "select 1", 1, 4, [("a", "int"), ("b", "int"), ("c", "int"), ("d", "int")]);
        dec.decode(CHUNK_RESULT_HEAD, &head).unwrap();
        let mut bad_part = BytesMut::new();
        put_chunk_row_part(&mut bad_part, true, &[V_NULL]);
        assert!(matches!(dec.decode(CHUNK_ROW_PART, &bad_part), Err(ProtoError::Truncated)));
    }

    #[test]
    fn sql_params_and_result_helpers() {
        let empty = sql_params![];
        assert!(empty.is_empty());

        let owned = String::from("ada");
        let opt_some: Option<i32> = Some(42);
        let opt_none: Option<&str> = None;
        let ids = vec![1i64, 2, 3];
        let params = sql_params![7i32, 9i64, 1.5f64, true, "hi", &owned, opt_some, opt_none, ids];
        assert_eq!(
            params,
            vec![
                SqlValue::Int(7),
                SqlValue::Int(9),
                SqlValue::Float(1.5),
                SqlValue::Bool(true),
                SqlValue::Text("hi".into()),
                SqlValue::Text("ada".into()),
                SqlValue::Int(42),
                SqlValue::Null,
                SqlValue::Array(vec![SqlValue::Int(1), SqlValue::Int(2), SqlValue::Int(3)]),
            ]
        );

        assert!(SqlValue::Null.is_null());
        assert!(!SqlValue::Int(1).is_null());
        assert_eq!(SqlValue::Bool(true).as_bool(), Some(true));
        assert_eq!(SqlValue::Int(1).as_bool(), None);
        assert_eq!(SqlValue::Float(2.25).as_f64(), Some(2.25));
        assert_eq!(SqlValue::Int(1).as_f64(), None);

        let empty_res = SqlResult::default();
        assert_eq!(empty_res.first_row(), None);
        assert_eq!(empty_res.scalar(), None);

        let res = SqlResult {
            columns: vec![SqlColumn { name: "id".into(), ty: "int".into() }],
            rows: vec![vec![SqlValue::Int(11), SqlValue::Text("ok".into())]],
            tag: "select 1".into(),
            rows_affected: 1,
        };
        assert_eq!(res.first_row().unwrap().len(), 2);
        assert_eq!(res.scalar(), Some(&SqlValue::Int(11)));
    }
}

