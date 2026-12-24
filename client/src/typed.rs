//! Typed SQL query runtime support for [`crate::query!`], [`crate::query_as!`],
//! [`crate::query_scalar!`], and their `*_file*` counterparts.
//!
//! By default `ldp-client` stays lightweight and maps SQL values to standard
//! Rust types (`bool`, `i64`, `f64`, `String`, `Vec<u8>`, `Option<T>`, `Vec<T>`).
//! Enable optional Cargo features (`uuid`, `decimal`, `jiff`, `json`) to map
//! `uuid`, `decimal`, temporal types, and `json` to rich domain types.

use std::borrow::Cow;
use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;

use crate::sqlwire::{SqlAnswer, SqlResult, SqlValue};
use crate::{Client, Error};

/// Re-exported rich types enabled by optional `ldp-client` features.
pub mod types {
    #[cfg(feature = "jiff")]
    pub use jiff::Timestamp;
    #[cfg(feature = "jiff")]
    pub use jiff::civil::{Date, DateTime, Time};
    #[cfg(feature = "decimal")]
    pub use rust_decimal::Decimal;
    #[cfg(feature = "json")]
    pub use serde_json::Value as JsonValue;
    #[cfg(feature = "uuid")]
    pub use uuid::Uuid;
}

/// Marker types used by compile-time query macros to check parameter types
/// against the SQL types inferred by `/describe`.
pub mod tags {
    use std::marker::PhantomData;

    pub struct BoolTag;
    pub struct IntTag;
    pub struct FloatTag;
    pub struct TextTag;
    pub struct BytesTag;
    pub struct UuidTag;
    pub struct DecimalTag;
    pub struct DateTag;
    pub struct TimeTag;
    pub struct TimestampTag;
    pub struct TimestampTzTag;
    pub struct IntervalTag;
    pub struct JsonTag;
    pub struct ArrayTag<E>(PhantomData<fn() -> E>);
}

/// Wrapper for serializing and deserializing `json` columns/parameters via
/// `serde` (requires the `json` feature on `ldp-client`).
///
/// Use `as :Json<MyType>` or `as "meta: Json<MyType>"` in SQL queries to decode
/// a `json` column directly into `MyType`.
#[cfg(feature = "json")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Json<T>(pub T);

#[cfg(feature = "json")]
impl<T> std::ops::Deref for Json<T> {
    type Target = T;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(feature = "json")]
impl<T> std::ops::DerefMut for Json<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

#[cfg(feature = "json")]
impl<T> From<T> for Json<T> {
    fn from(v: T) -> Self {
        Json(v)
    }
}

// --- Parameter encoding ------------------------------------------------------

/// Convert a Rust value into a wire [`SqlValue`] parameter.
pub trait ToSqlParam {
    fn to_sql_value(&self) -> Result<SqlValue, Error>;
}

/// Compile-time witness that `Self` is a valid parameter for SQL type `Tag`.
pub trait SqlParamFor<Tag>: ToSqlParam {}

/// Helper called by generated macro code to verify `T: SqlParamFor<Tag>` and
/// encode the argument to [`SqlValue`].
#[doc(hidden)]
pub fn encode_param<Tag, T: SqlParamFor<Tag> + ?Sized>(value: &T) -> Result<SqlValue, Error> {
    value.to_sql_value()
}

impl<T: ToSqlParam + ?Sized> ToSqlParam for &T {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        (**self).to_sql_value()
    }
}

impl<Tag, T: SqlParamFor<Tag> + ?Sized> SqlParamFor<Tag> for &T {}

impl<T: ToSqlParam> ToSqlParam for Option<T> {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        match self {
            Some(v) => v.to_sql_value(),
            None => Ok(SqlValue::Null),
        }
    }
}

impl<Tag, T: SqlParamFor<Tag>> SqlParamFor<Tag> for Option<T> {}

impl ToSqlParam for bool {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Bool(*self))
    }
}
impl SqlParamFor<tags::BoolTag> for bool {}

impl ToSqlParam for i64 {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Int(*self))
    }
}
impl SqlParamFor<tags::IntTag> for i64 {}

impl ToSqlParam for i32 {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Int(i64::from(*self)))
    }
}
impl SqlParamFor<tags::IntTag> for i32 {}

impl ToSqlParam for i16 {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Int(i64::from(*self)))
    }
}
impl SqlParamFor<tags::IntTag> for i16 {}

impl ToSqlParam for f64 {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Float(*self))
    }
}
impl SqlParamFor<tags::FloatTag> for f64 {}

impl ToSqlParam for f32 {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Float(f64::from(*self)))
    }
}
impl SqlParamFor<tags::FloatTag> for f32 {}

impl ToSqlParam for str {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.to_owned()))
    }
}
impl SqlParamFor<tags::TextTag> for str {}
impl SqlParamFor<tags::IntervalTag> for str {}

impl ToSqlParam for String {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.clone()))
    }
}
impl SqlParamFor<tags::TextTag> for String {}
impl SqlParamFor<tags::IntervalTag> for String {}

impl ToSqlParam for Cow<'_, str> {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.as_ref().to_owned()))
    }
}
impl SqlParamFor<tags::TextTag> for Cow<'_, str> {}
impl SqlParamFor<tags::IntervalTag> for Cow<'_, str> {}

impl ToSqlParam for [u8] {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Bytes(self.to_vec()))
    }
}
impl SqlParamFor<tags::BytesTag> for [u8] {}

impl ToSqlParam for Vec<u8> {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Bytes(self.clone()))
    }
}
impl SqlParamFor<tags::BytesTag> for Vec<u8> {}

impl ToSqlParam for Bytes {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Bytes(self.to_vec()))
    }
}
impl SqlParamFor<tags::BytesTag> for Bytes {}

impl ToSqlParam for SqlValue {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(self.clone())
    }
}

// Feature-disabled string fallbacks for uuid, decimal, jiff, and json.
#[cfg(not(feature = "uuid"))]
impl SqlParamFor<tags::UuidTag> for str {}
#[cfg(not(feature = "uuid"))]
impl SqlParamFor<tags::UuidTag> for String {}
#[cfg(not(feature = "uuid"))]
impl SqlParamFor<tags::UuidTag> for Cow<'_, str> {}

#[cfg(not(feature = "decimal"))]
impl SqlParamFor<tags::DecimalTag> for str {}
#[cfg(not(feature = "decimal"))]
impl SqlParamFor<tags::DecimalTag> for String {}
#[cfg(not(feature = "decimal"))]
impl SqlParamFor<tags::DecimalTag> for Cow<'_, str> {}

#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::DateTag> for str {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::DateTag> for String {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::DateTag> for Cow<'_, str> {}

#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimeTag> for str {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimeTag> for String {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimeTag> for Cow<'_, str> {}

#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTag> for str {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTag> for String {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTag> for Cow<'_, str> {}

#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTzTag> for str {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTzTag> for String {}
#[cfg(not(feature = "jiff"))]
impl SqlParamFor<tags::TimestampTzTag> for Cow<'_, str> {}

#[cfg(not(feature = "json"))]
impl SqlParamFor<tags::JsonTag> for str {}
#[cfg(not(feature = "json"))]
impl SqlParamFor<tags::JsonTag> for String {}
#[cfg(not(feature = "json"))]
impl SqlParamFor<tags::JsonTag> for Cow<'_, str> {}

// Feature-enabled rich types.
#[cfg(feature = "uuid")]
impl ToSqlParam for uuid::Uuid {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.hyphenated().to_string()))
    }
}
#[cfg(feature = "uuid")]
impl SqlParamFor<tags::UuidTag> for uuid::Uuid {}

#[cfg(feature = "decimal")]
impl ToSqlParam for rust_decimal::Decimal {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.to_string()))
    }
}
#[cfg(feature = "decimal")]
impl SqlParamFor<tags::DecimalTag> for rust_decimal::Decimal {}

#[cfg(feature = "jiff")]
impl ToSqlParam for jiff::civil::Date {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        let days = crate::sqlwire::days_from_civil(self.year() as i64, self.month() as u32, self.day() as u32);
        let days = i32::try_from(days).map_err(|_| Error::Invalid(format!("date out of range: {self}")))?;
        Ok(SqlValue::Date(days))
    }
}
#[cfg(feature = "jiff")]
impl SqlParamFor<tags::DateTag> for jiff::civil::Date {}

#[cfg(feature = "jiff")]
impl ToSqlParam for jiff::civil::Time {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Text(self.to_string()))
    }
}
#[cfg(feature = "jiff")]
impl SqlParamFor<tags::TimeTag> for jiff::civil::Time {}

#[cfg(feature = "jiff")]
impl ToSqlParam for jiff::civil::DateTime {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        let days = crate::sqlwire::days_from_civil(self.year() as i64, self.month() as u32, self.day() as u32);
        let tod_us = (self.hour() as i64 * 3600 + self.minute() as i64 * 60 + self.second() as i64)
            * crate::sqlwire::MICROS_PER_SEC
            + (self.subsec_nanosecond() as i64) / 1000;
        let us = days
            .checked_mul(crate::sqlwire::MICROS_PER_DAY)
            .and_then(|d| d.checked_add(tod_us))
            .ok_or_else(|| Error::Invalid(format!("timestamp out of range: {self}")))?;
        Ok(SqlValue::Timestamp(us))
    }
}
#[cfg(feature = "jiff")]
impl SqlParamFor<tags::TimestampTag> for jiff::civil::DateTime {}

#[cfg(feature = "jiff")]
impl ToSqlParam for jiff::Timestamp {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::TimestampTz(self.as_microsecond()))
    }
}
#[cfg(feature = "jiff")]
impl SqlParamFor<tags::TimestampTzTag> for jiff::Timestamp {}

impl ToSqlParam for crate::Timestamp {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::TimestampTz(self.as_micros()))
    }
}
impl SqlParamFor<tags::TimestampTzTag> for crate::Timestamp {}

#[cfg(feature = "json")]
impl ToSqlParam for serde_json::Value {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        Ok(SqlValue::Json(self.to_string()))
    }
}
#[cfg(feature = "json")]
impl SqlParamFor<tags::JsonTag> for serde_json::Value {}

#[cfg(feature = "json")]
impl<T: serde::Serialize> ToSqlParam for Json<T> {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        let s = serde_json::to_string(&self.0).map_err(|e| Error::Invalid(format!("json parameter: {e}")))?;
        Ok(SqlValue::Json(s))
    }
}
#[cfg(feature = "json")]
impl<T: serde::Serialize> SqlParamFor<tags::JsonTag> for Json<T> {}

// Arrays: encoded natively as binary `V_ARRAY` (`SqlValue::Array`).
impl<T: ToSqlParam> ToSqlParam for [T] {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        let mut items = Vec::with_capacity(self.len());
        for item in self {
            items.push(item.to_sql_value()?);
        }
        Ok(SqlValue::Array(items))
    }
}
impl<E, T: SqlParamFor<E>> SqlParamFor<tags::ArrayTag<E>> for [T] {}

impl<T: ToSqlParam> ToSqlParam for Vec<T> {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        self.as_slice().to_sql_value()
    }
}
impl<E, T: SqlParamFor<E>> SqlParamFor<tags::ArrayTag<E>> for Vec<T> {}

impl<T: ToSqlParam, const N: usize> ToSqlParam for [T; N] {
    fn to_sql_value(&self) -> Result<SqlValue, Error> {
        self.as_slice().to_sql_value()
    }
}
impl<E, T: SqlParamFor<E>, const N: usize> SqlParamFor<tags::ArrayTag<E>> for [T; N] {}

// --- Column decoding ---------------------------------------------------------

/// Decode a wire [`SqlValue`] into a Rust column type.
///
/// Implement this trait on custom domain types used with `as :MyType` or
/// `as "col: MyType"`.
pub trait FromSqlValue: Sized {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error>;
}

/// Helper called by generated macro decoders to attach column names to errors.
#[doc(hidden)]
pub fn decode_column<T: FromSqlValue>(column: &str, value: SqlValue) -> Result<T, Error> {
    T::from_sql_value(value).map_err(|e| Error::Invalid(format!("column '{column}': {e}")))
}

impl FromSqlValue for SqlValue {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        Ok(value)
    }
}

impl<T: FromSqlValue> FromSqlValue for Option<T> {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Null => Ok(None),
            other => T::from_sql_value(other).map(Some),
        }
    }
}

impl FromSqlValue for bool {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Bool(b) => Ok(b),
            other => Err(Error::Invalid(format!("expected bool, got {other:?}"))),
        }
    }
}

impl FromSqlValue for i64 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Int(i) => Ok(i),
            other => Err(Error::Invalid(format!("expected int, got {other:?}"))),
        }
    }
}

impl FromSqlValue for i32 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let i = i64::from_sql_value(value)?;
        i32::try_from(i).map_err(|_| Error::Invalid(format!("integer {i} out of range for i32")))
    }
}

impl FromSqlValue for i16 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let i = i64::from_sql_value(value)?;
        i16::try_from(i).map_err(|_| Error::Invalid(format!("integer {i} out of range for i16")))
    }
}

impl FromSqlValue for u64 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let i = i64::from_sql_value(value)?;
        u64::try_from(i).map_err(|_| Error::Invalid(format!("integer {i} out of range for u64")))
    }
}

impl FromSqlValue for u32 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let i = i64::from_sql_value(value)?;
        u32::try_from(i).map_err(|_| Error::Invalid(format!("integer {i} out of range for u32")))
    }
}

impl FromSqlValue for f64 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Float(f) => Ok(f),
            SqlValue::Int(i) => Ok(i as f64),
            SqlValue::Text(s) => s.parse::<f64>().map_err(|e| Error::Invalid(format!("expected float, got '{s}': {e}"))),
            other => Err(Error::Invalid(format!("expected float, got {other:?}"))),
        }
    }
}

impl FromSqlValue for f32 {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        Ok(f64::from_sql_value(value)? as f32)
    }
}

impl FromSqlValue for String {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Text(s) | SqlValue::Json(s) => Ok(s),
            SqlValue::Int(i) => Ok(i.to_string()),
            SqlValue::Float(f) => Ok(f.to_string()),
            SqlValue::Bool(b) => Ok(b.to_string()),
            SqlValue::Date(d) => Ok(crate::sqlwire::format_date(d)),
            SqlValue::Timestamp(t) => Ok(crate::sqlwire::format_timestamp(t, false)),
            SqlValue::TimestampTz(t) => Ok(crate::sqlwire::format_timestamp(t, true)),
            other => Err(Error::Invalid(format!("expected text, got {other:?}"))),
        }
    }
}

impl FromSqlValue for Vec<u8> {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Bytes(b) => Ok(b),
            SqlValue::Text(s) => decode_hex_bytes(&s),
            other => Err(Error::Invalid(format!("expected bytes, got {other:?}"))),
        }
    }
}

impl FromSqlValue for Bytes {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        Vec::<u8>::from_sql_value(value).map(Bytes::from)
    }
}

impl<T: FromSqlValue> FromSqlValue for Vec<T> {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Array(elems) => elems.into_iter().map(T::from_sql_value).collect(),
            SqlValue::Json(s) | SqlValue::Text(s) => {
                let elems = parse_json_array_to_sql_values(&s)?;
                elems.into_iter().map(T::from_sql_value).collect()
            }
            other => Err(Error::Invalid(format!("expected array, got {other:?}"))),
        }
    }
}

#[cfg(feature = "uuid")]
impl FromSqlValue for uuid::Uuid {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let s = match value {
            SqlValue::Text(s) => s,
            other => return Err(Error::Invalid(format!("expected uuid text, got {other:?}"))),
        };
        s.parse::<uuid::Uuid>().map_err(|e| Error::Invalid(format!("invalid uuid '{s}': {e}")))
    }
}

#[cfg(feature = "decimal")]
impl FromSqlValue for rust_decimal::Decimal {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Text(s) => s.parse().map_err(|e| Error::Invalid(format!("invalid decimal '{s}': {e}"))),
            SqlValue::Int(i) => Ok(rust_decimal::Decimal::from(i)),
            other => Err(Error::Invalid(format!("expected decimal, got {other:?}"))),
        }
    }
}

#[cfg(feature = "jiff")]
impl FromSqlValue for jiff::civil::Date {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Date(d) => {
                let (y, m, day) = crate::sqlwire::civil_from_days(d as i64);
                let y = i16::try_from(y).map_err(|_| Error::Invalid(format!("date year {y} out of range")))?;
                jiff::civil::Date::new(y, m as i8, day as i8).map_err(|e| Error::Invalid(format!("invalid date: {e}")))
            }
            SqlValue::Text(s) => s.parse().map_err(|e| Error::Invalid(format!("invalid date '{s}': {e}"))),
            other => Err(Error::Invalid(format!("expected date, got {other:?}"))),
        }
    }
}

#[cfg(feature = "jiff")]
impl FromSqlValue for jiff::civil::Time {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let s = match value {
            SqlValue::Text(s) => s,
            other => return Err(Error::Invalid(format!("expected time text, got {other:?}"))),
        };
        s.parse().map_err(|e| Error::Invalid(format!("invalid time '{s}': {e}")))
    }
}

#[cfg(feature = "jiff")]
impl FromSqlValue for jiff::civil::DateTime {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::Timestamp(us) | SqlValue::TimestampTz(us) => {
                let day = us.div_euclid(crate::sqlwire::MICROS_PER_DAY);
                let tod = us.rem_euclid(crate::sqlwire::MICROS_PER_DAY);
                let (y, m, d) = crate::sqlwire::civil_from_days(day);
                let y = i16::try_from(y).map_err(|_| Error::Invalid(format!("timestamp year {y} out of range")))?;
                let secs = tod / crate::sqlwire::MICROS_PER_SEC;
                let rem_us = (tod % crate::sqlwire::MICROS_PER_SEC) as i32;
                jiff::civil::DateTime::new(
                    y,
                    m as i8,
                    d as i8,
                    (secs / 3600) as i8,
                    (secs / 60 % 60) as i8,
                    (secs % 60) as i8,
                    rem_us * 1000,
                )
                .map_err(|e| Error::Invalid(format!("invalid timestamp: {e}")))
            }
            SqlValue::Text(s) => s.parse().map_err(|e| Error::Invalid(format!("invalid timestamp '{s}': {e}"))),
            other => Err(Error::Invalid(format!("expected timestamp, got {other:?}"))),
        }
    }
}

#[cfg(feature = "jiff")]
impl FromSqlValue for jiff::Timestamp {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::TimestampTz(us) | SqlValue::Timestamp(us) => {
                jiff::Timestamp::from_microsecond(us).map_err(|e| Error::Invalid(format!("invalid timestamptz: {e}")))
            }
            SqlValue::Text(s) => s.parse().map_err(|e| Error::Invalid(format!("invalid timestamptz '{s}': {e}"))),
            other => Err(Error::Invalid(format!("expected timestamptz, got {other:?}"))),
        }
    }
}

impl FromSqlValue for crate::Timestamp {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        match value {
            SqlValue::TimestampTz(us) | SqlValue::Timestamp(us) => Ok(Self::from_micros(us)),
            SqlValue::Text(s) => s.parse().map_err(|e| Error::Invalid(format!("invalid timestamptz '{s}': {e}"))),
            other => Err(Error::Invalid(format!("expected timestamptz, got {other:?}"))),
        }
    }
}

#[cfg(feature = "json")]
impl FromSqlValue for serde_json::Value {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let s = match value {
            SqlValue::Json(s) | SqlValue::Text(s) => s,
            other => return Err(Error::Invalid(format!("expected json, got {other:?}"))),
        };
        serde_json::from_str(&s).map_err(|e| Error::Invalid(format!("invalid json: {e}")))
    }
}

#[cfg(feature = "json")]
impl<T: serde::de::DeserializeOwned> FromSqlValue for Json<T> {
    fn from_sql_value(value: SqlValue) -> Result<Self, Error> {
        let s = match value {
            SqlValue::Json(s) | SqlValue::Text(s) => s,
            other => return Err(Error::Invalid(format!("expected json, got {other:?}"))),
        };
        serde_json::from_str(&s).map(Json).map_err(|e| Error::Invalid(format!("invalid json: {e}")))
    }
}

// --- Executors, DatabaseHandle, SqlTx, and TypedQuery ------------------------

/// A lightweight handle bound to one SQL database on a [`Client`].
///
/// Created via [`Client::db`]. Useful when an application works with multiple
/// databases in one namespace.
#[derive(Clone)]
pub struct DatabaseHandle {
    client: Client,
    database: String,
}

impl DatabaseHandle {
    pub(crate) fn new(client: Client, database: String) -> Self {
        Self { client, database }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    /// Run a SQL statement with positional `params` (`$1`, `$2`, …) on this
    /// database outside a transaction (several statements without params run
    /// as one, all or nothing). A failed statement is an `Err`
    /// ([`Error::Conflict`] on `40001`, retried by [`DatabaseHandle::transaction`]).
    pub async fn sql(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlResult>, Error> {
        let a = self.sql_query(sql, params).await?;
        if a.is_success() { Ok(a.results) } else { Err(crate::sql_error(&a)) }
    }

    /// [`DatabaseHandle::sql`] for a read-only statement, served by any
    /// caught-up copy (voter or read replica), so it may be slightly stale.
    pub async fn sql_stale(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlResult>, Error> {
        let a = self.sql_query_stale(sql, params).await?;
        if a.is_success() { Ok(a.results) } else { Err(crate::sql_error(&a)) }
    }

    /// [`DatabaseHandle::sql_stale`] served only by a copy that has applied
    /// at least `min_lsn` (read-your-writes: pass the `lsn` of your write).
    pub async fn sql_stale_min_lsn(
        &self,
        sql: &str,
        params: &[SqlValue],
        min_lsn: u64,
    ) -> Result<Vec<SqlResult>, Error> {
        let a = self.sql_query_stale_min_lsn(sql, params, min_lsn).await?;
        if a.is_success() { Ok(a.results) } else { Err(crate::sql_error(&a)) }
    }

    /// Run a SQL statement and return `rows_affected` from the first result.
    pub async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<u64, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().map_or(0, |r| r.rows_affected))
    }

    /// Run a SQL query and return the first cell of the first row, if any.
    pub async fn query_scalar(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlValue>, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().and_then(SqlResult::scalar).cloned())
    }

    /// Stream row batches from a SQL statement on this database.
    pub async fn sql_stream(&self, sql: &str, params: &[SqlValue]) -> Result<crate::SqlStream, Error> {
        self.client.sql_stream(&self.database, sql, params, None).await
    }

    /// [`DatabaseHandle::sql_stream`] for a read-only statement on any caught-up copy.
    pub async fn sql_stream_stale(&self, sql: &str, params: &[SqlValue]) -> Result<crate::SqlStream, Error> {
        self.client.sql_stream_with_lsn(&self.database, sql, params, None, true, None).await
    }

    /// [`DatabaseHandle::sql_stream_stale`] on a copy that has applied at least `min_lsn`.
    pub async fn sql_stream_stale_min_lsn(
        &self,
        sql: &str,
        params: &[SqlValue],
        min_lsn: u64,
    ) -> Result<crate::SqlStream, Error> {
        self.client.sql_stream_with_lsn(&self.database, sql, params, None, true, Some(min_lsn)).await
    }

    /// The raw answer of [`DatabaseHandle::sql`]: a failed statement is an
    /// `Ok` [`SqlAnswer`] whose `status` and `error` say why (see
    /// [`crate::sql_error`]). Use it to read `lsn` or per-statement results
    /// of a failed batch.
    pub async fn sql_query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlAnswer, Error> {
        self.client.sql_query(&self.database, sql, params, None).await
    }

    /// The raw answer of [`DatabaseHandle::sql_stale`].
    pub async fn sql_query_stale(&self, sql: &str, params: &[SqlValue]) -> Result<SqlAnswer, Error> {
        self.client.sql_query_with_lsn(&self.database, sql, params, None, true, None).await
    }

    /// The raw answer of [`DatabaseHandle::sql_stale_min_lsn`].
    pub async fn sql_query_stale_min_lsn(
        &self,
        sql: &str,
        params: &[SqlValue],
        min_lsn: u64,
    ) -> Result<SqlAnswer, Error> {
        self.client.sql_query_with_lsn(&self.database, sql, params, None, true, Some(min_lsn)).await
    }

    /// The raw answer with every option: continue `session`'s transaction,
    /// read `stale`ly, and require `min_lsn`.
    pub async fn sql_query_with_lsn(
        &self,
        sql: &str,
        params: &[SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
    ) -> Result<SqlAnswer, Error> {
        self.client.sql_query_with_lsn(&self.database, sql, params, session, stale, min_lsn).await
    }

    /// Stream row batches with every option (`session`, `stale`, `min_lsn`).
    pub async fn sql_stream_with_lsn(
        &self,
        sql: &str,
        params: &[SqlValue],
        session: Option<&str>,
        stale: bool,
        min_lsn: Option<u64>,
    ) -> Result<crate::SqlStream, Error> {
        self.client.sql_stream_with_lsn(&self.database, sql, params, session, stale, min_lsn).await
    }

    /// Open a SQL transaction on this database. When connected to a server
    /// advertising `FEAT_SQL_BEGIN`, `BEGIN` is deferred onto the first
    /// statement (0 RTTs until the first query).
    pub async fn begin(&self) -> Result<SqlTx, Error> {
        SqlTx::begin(self.client.clone(), self.database.clone()).await
    }

    /// Run `f` inside a serializable SQL transaction on this database,
    /// committing on `Ok`, rolling back on `Err`, and automatically retrying
    /// SQLSTATE `40001` serialization conflicts (default 3 retries).
    pub async fn transaction<T, F, Fut>(&self, f: F) -> Result<T, Error>
    where
        F: FnMut(TxHandle) -> Fut,
        Fut: Future<Output = Result<T, Error>>,
    {
        self.transaction_with(TransactionOptions::default(), f).await
    }

    /// Like [`DatabaseHandle::transaction`], with explicit retry and backoff settings.
    pub async fn transaction_with<T, F, Fut>(&self, opts: TransactionOptions, mut f: F) -> Result<T, Error>
    where
        F: FnMut(TxHandle) -> Fut,
        Fut: Future<Output = Result<T, Error>>,
    {
        fn is_occ_conflict(err: &Error) -> bool {
            matches!(err, Error::Conflict(msg) if msg.starts_with("40001:") || msg.contains("(40001)"))
        }

        for attempt in 0..=opts.retries {
            let tx = self.begin().await?;
            let handle = tx.handle();
            match f(handle).await {
                Ok(val) => match tx.commit().await {
                    Ok(()) => return Ok(val),
                    Err(err) if is_occ_conflict(&err) && attempt < opts.retries => {
                        let shift = (attempt as u32).min(6);
                        let base = opts.backoff.saturating_mul(1u32 << shift);
                        let jitter = std::time::Duration::from_millis(rand::random::<u8>() as u64 % 8);
                        tokio::time::sleep(base + jitter).await;
                    }
                    Err(err) => return Err(err),
                },
                Err(err) => {
                    let _ = tx.rollback().await;
                    if is_occ_conflict(&err) && attempt < opts.retries {
                        let shift = (attempt as u32).min(6);
                        let base = opts.backoff.saturating_mul(1u32 << shift);
                        let jitter = std::time::Duration::from_millis(rand::random::<u8>() as u64 % 8);
                        tokio::time::sleep(base + jitter).await;
                    } else {
                        return Err(err);
                    }
                }
            }
        }
        unreachable!("loop always returns on attempt == opts.retries")
    }

    /// Create an opt-in database migration runner using ldp's distributed locks
    /// (`migrations/<database>`) and `_migrations` table.
    pub fn migrator(&self, migrations: impl AsRef<[crate::migrate::Migration]>) -> crate::migrate::Migrator {
        crate::migrate::Migrator::new(&self.client, &self.database, migrations)
    }

    /// Inspect live outbox backlog, lane delivery metrics, and recent drops for this database.
    pub async fn outbox_status(&self) -> Result<crate::OutboxStatus, Error> {
        let db = crate::encode_path_segment(&self.database);
        let answer = self.client.admin_request("GET", &crate::bound::admin_path(&["databases", &db, "outbox"]), Bytes::new()).await?;
        if !answer.is_success() {
            return Err(crate::admin_error(answer));
        }
        crate::resources::parse_outbox_status(&answer.body).map_err(Error::Invalid)
    }

    /// Inspect live `CREATE SYNC` state, tracked counts, target collection health, and schema compatibility.
    pub async fn syncs_status(&self) -> Result<crate::SyncsStatus, Error> {
        let db = crate::encode_path_segment(&self.database);
        let answer = self.client.admin_request("GET", &crate::bound::admin_path(&["databases", &db, "syncs"]), Bytes::new()).await?;
        if !answer.is_success() {
            return Err(crate::admin_error(answer));
        }
        crate::resources::parse_syncs_status(&answer.body).map_err(Error::Invalid)
    }

    /// The older name of [`DatabaseHandle::syncs_status`].
    #[deprecated(note = "use `syncs_status`")]
    pub async fn sync_status(&self) -> Result<crate::SyncsStatus, Error> {
        self.syncs_status().await
    }

    /// Wait until this database's outbox has drained through `opts.lsn` (or current LSN), optionally following downstream sync targets.
    pub async fn wait_outbox(&self, opts: &crate::WaitOutboxOptions) -> Result<crate::WaitOutboxResult, Error> {
        let db = crate::encode_path_segment(&self.database);
        let retry_for = std::time::Duration::from_millis(opts.timeout_ms.unwrap_or(10_000).saturating_add(5_000))
            .max(std::time::Duration::from_secs(10));
        let answer = self
            .client
            .admin_request_with_timeout(
                "POST",
                &crate::bound::admin_path(&["databases", &db, "outbox", "wait"]),
                Bytes::from(opts.to_json()),
                retry_for,
            )
            .await?;
        if !answer.is_success() {
            return Err(crate::admin_error(answer));
        }
        crate::resources::parse_wait_outbox_result(&answer.body).map_err(Error::Invalid)
    }

    /// Wait until a named `CREATE SYNC` has caught up through `opts.lsn` (or current LSN).
    pub async fn wait_sync(
        &self,
        sync: &str,
        opts: &crate::WaitSyncOptions,
    ) -> Result<crate::WaitOutboxResult, Error> {
        let db = crate::encode_path_segment(&self.database);
        let sync = crate::encode_path_segment(sync);
        let retry_for = std::time::Duration::from_millis(opts.timeout_ms.unwrap_or(10_000).saturating_add(5_000))
            .max(std::time::Duration::from_secs(10));
        let answer = self
            .client
            .admin_request_with_timeout(
                "POST",
                &crate::bound::admin_path(&["databases", &db, "syncs", &sync, "wait"]),
                Bytes::from(opts.to_json()),
                retry_for,
            )
            .await?;
        if !answer.is_success() {
            return Err(crate::admin_error(answer));
        }
        crate::resources::parse_wait_outbox_result(&answer.body).map_err(Error::Invalid)
    }
}

/// Retry settings for [`DatabaseHandle::transaction_with`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransactionOptions {
    /// How many times to rerun the whole transaction on SQLSTATE `40001`
    /// serialization conflicts (default: 3).
    pub retries: usize,
    /// Initial delay before the first retry; doubles on each subsequent retry
    /// with a small jitter (default: 10 ms).
    pub backoff: std::time::Duration,
}

impl Default for TransactionOptions {
    fn default() -> Self {
        Self { retries: 3, backoff: std::time::Duration::from_millis(10) }
    }
}

/// Lifecycle state of a SQL transaction's server session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxSession {
    /// No statement has been sent yet (`BEGIN` will piggyback on the first statement).
    Idle,
    /// The first statement (carrying `SQL_FLAG_BEGIN`) is currently in flight.
    Starting,
    /// The transaction is open on the server under this session id.
    Open(String),
    /// The transaction has committed, rolled back, or failed before opening.
    Closed,
}

struct TxState {
    session: TxSession,
    in_flight: usize,
}

#[derive(Clone)]
struct TxInner {
    client: Client,
    database: String,
    state: std::sync::Arc<parking_lot::Mutex<TxState>>,
}

const ERR_TX_PARALLEL_INIT: &str = "cannot run parallel queries on a transaction before its first statement completes; \
     await the first statement before issuing concurrent calls";
const ERR_TX_CLOSED: &str = "transaction is already closed";
const ERR_TX_IN_FLIGHT_COMMIT: &str = "cannot commit transaction while queries are still in flight; \
     await all transaction queries before committing";

struct InFlightGuard {
    state: std::sync::Arc<parking_lot::Mutex<TxState>>,
    starting: bool,
    settled: bool,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if !self.settled {
            let mut st = self.state.lock();
            st.in_flight = st.in_flight.saturating_sub(1);
            if self.starting && matches!(st.session, TxSession::Starting) {
                st.session = TxSession::Closed;
            }
        }
    }
}

impl TxInner {
    fn session(&self) -> TxSession {
        self.state.lock().session.clone()
    }

    async fn sql_query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlAnswer, Error> {
        let (begin, existing_sid) = {
            let mut st = self.state.lock();
            match &st.session {
                TxSession::Idle => {
                    st.session = TxSession::Starting;
                    st.in_flight += 1;
                    (true, None)
                }
                TxSession::Starting => return Err(Error::Invalid(ERR_TX_PARALLEL_INIT.into())),
                TxSession::Open(sid) => {
                    let sid = sid.clone();
                    st.in_flight += 1;
                    (false, Some(sid))
                }
                TxSession::Closed => return Err(Error::Invalid(ERR_TX_CLOSED.into())),
            }
        };

        let mut guard = InFlightGuard { state: self.state.clone(), starting: begin, settled: false };
        let res = self
            .client
            .sql_query_with_flags(&self.database, sql, params, existing_sid.as_deref(), false, None, begin)
            .await;

        let late_rollback_sid = {
            let mut st = self.state.lock();
            st.in_flight = st.in_flight.saturating_sub(1);
            guard.settled = true;
            match &res {
                Ok(ans) => {
                    if begin {
                        if matches!(st.session, TxSession::Starting) {
                            if let Some(sid) = &ans.session {
                                st.session = TxSession::Open(sid.clone());
                            } else {
                                st.session = TxSession::Closed;
                            }
                            None
                        } else {
                            ans.session.clone()
                        }
                    } else {
                        if ans.session.is_none() {
                            st.session = TxSession::Closed;
                        }
                        None
                    }
                }
                Err(_) => {
                    if begin {
                        st.session = TxSession::Closed;
                    }
                    None
                }
            }
        };
        if let Some(sid) = late_rollback_sid {
            let _ = self.client.sql_query(&self.database, "rollback", &[], Some(&sid)).await;
        }
        res
    }

    async fn sql_stream(&self, sql: &str, params: &[SqlValue]) -> Result<crate::SqlStream, Error> {
        let (needs_begin, existing_sid) = {
            let mut st = self.state.lock();
            match &st.session {
                TxSession::Idle => {
                    st.session = TxSession::Starting;
                    st.in_flight += 1;
                    (true, None)
                }
                TxSession::Starting => return Err(Error::Invalid(ERR_TX_PARALLEL_INIT.into())),
                TxSession::Open(sid) => (false, Some(sid.clone())),
                TxSession::Closed => return Err(Error::Invalid(ERR_TX_CLOSED.into())),
            }
        };

        let sid = if needs_begin {
            let mut guard = InFlightGuard { state: self.state.clone(), starting: true, settled: false };
            let ans = self.client.sql_query(&self.database, "begin", &[], None).await;
            let mut st = self.state.lock();
            st.in_flight = st.in_flight.saturating_sub(1);
            guard.settled = true;
            match ans {
                Ok(a) if a.is_success() => match a.session {
                    Some(sid) => {
                        st.session = TxSession::Open(sid.clone());
                        sid
                    }
                    None => {
                        st.session = TxSession::Closed;
                        return Err(Error::Invalid("server did not return a session id for `begin`".into()));
                    }
                },
                Ok(a) => {
                    st.session = TxSession::Closed;
                    return Err(crate::sql_error(&a));
                }
                Err(e) => {
                    st.session = TxSession::Closed;
                    return Err(e);
                }
            }
        } else {
            existing_sid.unwrap()
        };

        self.client.sql_stream(&self.database, sql, params, Some(&sid)).await
    }
}

/// A lightweight, cloneable handle to the active transaction passed into
/// [`DatabaseHandle::transaction`].
///
/// Implements [`QueryExecutor`], so it works with both raw SQL
/// ([`TxHandle::sql`], [`TxHandle::sql_query`], [`TxHandle::sql_stream`]) and
/// compile-time checked `query!` / `query_as!` / `query_scalar!` macros.
/// Commit and rollback are managed automatically by the surrounding
/// `transaction` call.
#[derive(Clone)]
pub struct TxHandle {
    inner: TxInner,
}

impl std::fmt::Debug for TxHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxHandle")
            .field("database", &self.inner.database)
            .field("session", &self.inner.session())
            .finish()
    }
}

impl TxHandle {
    pub fn database(&self) -> &str {
        &self.inner.database
    }

    pub fn session(&self) -> TxSession {
        self.inner.session()
    }

    /// Run a parameterized SQL statement inside this transaction, returning an
    /// `Err` (including `Error::Conflict("… (40001)")` on OCC conflicts) when
    /// the statement fails.
    pub async fn sql(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlResult>, Error> {
        let ans = self.inner.sql_query(sql, params).await?;
        if ans.is_success() { Ok(ans.results) } else { Err(crate::sql_error(&ans)) }
    }

    /// Run a raw parameterized SQL statement inside this transaction and return
    /// the full [`SqlAnswer`].
    pub async fn sql_query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlAnswer, Error> {
        self.inner.sql_query(sql, params).await
    }

    /// Stream row batches from a parameterized SQL statement inside this transaction.
    pub async fn sql_stream(&self, sql: &str, params: &[SqlValue]) -> Result<crate::SqlStream, Error> {
        self.inner.sql_stream(sql, params).await
    }

    /// Execute a parameterized SQL statement inside this transaction and return `rows_affected`.
    pub async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<u64, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().map_or(0, |r| r.rows_affected))
    }

    /// Run a parameterized SQL query inside this transaction and return the first cell of the first row, if any.
    pub async fn query_scalar(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlValue>, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().and_then(SqlResult::scalar).cloned())
    }
}

/// An open SQL transaction session on one database.
///
/// Pass `&tx` to any [`TypedQuery::fetch_one`], [`TypedQuery::fetch_all`],
/// [`TypedQuery::fetch_optional`], [`TypedQuery::fetch_stream`], or
/// [`TypedQuery::execute`]. Call [`SqlTx::commit`] to commit or
/// [`SqlTx::rollback`] to roll back; dropping an unfinished transaction issues
/// a best-effort background `rollback` if a server session was opened.
pub struct SqlTx {
    inner: TxInner,
}

impl SqlTx {
    pub(crate) async fn begin(client: Client, database: String) -> Result<Self, Error> {
        let initial = if client.supports_sql_begin() {
            TxSession::Idle
        } else {
            let ans = client.sql_query(&database, "begin", &[], None).await?;
            if !ans.is_success() {
                return Err(crate::sql_error(&ans));
            }
            let sid = ans
                .session
                .ok_or_else(|| Error::Invalid("server did not return a session id for `begin`".into()))?;
            TxSession::Open(sid)
        };
        Ok(Self {
            inner: TxInner {
                client,
                database,
                state: std::sync::Arc::new(parking_lot::Mutex::new(TxState { session: initial, in_flight: 0 })),
            },
        })
    }

    pub fn database(&self) -> &str {
        &self.inner.database
    }

    pub fn session(&self) -> TxSession {
        self.inner.session()
    }

    pub(crate) fn handle(&self) -> TxHandle {
        TxHandle { inner: self.inner.clone() }
    }

    /// Run a parameterized SQL statement inside this transaction, returning an
    /// `Err` if the server reported a SQL error.
    pub async fn sql(&self, sql: &str, params: &[SqlValue]) -> Result<Vec<SqlResult>, Error> {
        let ans = self.inner.sql_query(sql, params).await?;
        if ans.is_success() { Ok(ans.results) } else { Err(crate::sql_error(&ans)) }
    }

    /// Run a raw parameterized SQL statement inside this transaction.
    pub async fn sql_query(&self, sql: &str, params: &[SqlValue]) -> Result<SqlAnswer, Error> {
        self.inner.sql_query(sql, params).await
    }

    /// Stream row batches from a parameterized SQL statement inside this transaction.
    pub async fn sql_stream(&self, sql: &str, params: &[SqlValue]) -> Result<crate::SqlStream, Error> {
        self.inner.sql_stream(sql, params).await
    }

    /// Execute a parameterized SQL statement inside this transaction and return `rows_affected`.
    pub async fn execute(&self, sql: &str, params: &[SqlValue]) -> Result<u64, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().map_or(0, |r| r.rows_affected))
    }

    /// Run a parameterized SQL query inside this transaction and return the first cell of the first row, if any.
    pub async fn query_scalar(&self, sql: &str, params: &[SqlValue]) -> Result<Option<SqlValue>, Error> {
        let results = self.sql(sql, params).await?;
        Ok(results.first().and_then(SqlResult::scalar).cloned())
    }

    /// Commit the transaction.
    pub async fn commit(self) -> Result<(), Error> {
        let (sid, in_flight_err) = {
            let mut st = self.inner.state.lock();
            let prev = std::mem::replace(&mut st.session, TxSession::Closed);
            if st.in_flight > 0 {
                let sid = match prev {
                    TxSession::Open(sid) => Some(sid),
                    _ => None,
                };
                (sid, true)
            } else {
                match prev {
                    TxSession::Idle | TxSession::Closed => (None, false),
                    TxSession::Starting => (None, true),
                    TxSession::Open(sid) => (Some(sid), false),
                }
            }
        };
        if in_flight_err {
            if let Some(sid) = sid {
                let _ = self.inner.client.sql_query(&self.inner.database, "rollback", &[], Some(&sid)).await;
            }
            return Err(Error::Invalid(ERR_TX_IN_FLIGHT_COMMIT.into()));
        }
        let Some(sid) = sid else { return Ok(()) };
        let ans = self.inner.client.sql_query(&self.inner.database, "commit", &[], Some(&sid)).await?;
        if ans.is_success() { Ok(()) } else { Err(crate::sql_error(&ans)) }
    }

    /// Roll back the transaction.
    pub async fn rollback(self) -> Result<(), Error> {
        let sid = {
            let mut st = self.inner.state.lock();
            match std::mem::replace(&mut st.session, TxSession::Closed) {
                TxSession::Open(sid) => Some(sid),
                TxSession::Idle | TxSession::Starting | TxSession::Closed => None,
            }
        };
        let Some(sid) = sid else { return Ok(()) };
        let ans = self.inner.client.sql_query(&self.inner.database, "rollback", &[], Some(&sid)).await?;
        if ans.is_success() { Ok(()) } else { Err(crate::sql_error(&ans)) }
    }
}

impl Drop for SqlTx {
    fn drop(&mut self) {
        let sid = {
            let mut st = self.inner.state.lock();
            match std::mem::replace(&mut st.session, TxSession::Closed) {
                TxSession::Open(sid) => Some(sid),
                TxSession::Idle | TxSession::Starting | TxSession::Closed => None,
            }
        };
        let Some(sid) = sid else { return };
        let client = self.inner.client.clone();
        let database = self.inner.database.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client.sql_query(&database, "rollback", &[], Some(&sid)).await;
            });
        }
    }
}

/// Target database for a [`TypedQuery`].
#[derive(Clone, Debug)]
enum DbTarget {
    /// Compiled against the project's default database; executor's bound DB
    /// takes precedence when present, falling back to this name.
    Default(&'static str),
    /// Explicitly pinned via `db = "..."`, `-- @db: ...`, or `.on(...)`.
    Explicit(Cow<'static, str>),
}

/// Trait implemented by handles that can execute a [`TypedQuery`]:
/// [`Client`], [`DatabaseHandle`], [`SqlTx`], and [`crate::migrate::Context`].
pub trait QueryExecutor {
    #[doc(hidden)]
    fn bound_database(&self) -> Option<&str>;

    #[doc(hidden)]
    fn default_database(&self) -> Option<&str> {
        None
    }

    #[doc(hidden)]
    fn exec_typed<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>>;

    #[doc(hidden)]
    fn exec_typed_stream<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>>;
}

/// Trait implemented by handles that allow stale read-replica execution
/// ([`Client`] and [`DatabaseHandle`], never inside transactions).
pub trait StaleQueryExecutor: QueryExecutor {
    #[doc(hidden)]
    fn exec_typed_stale<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
        min_lsn: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>>;

    #[doc(hidden)]
    fn exec_typed_stream_stale<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
        min_lsn: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>>;
}

impl QueryExecutor for DatabaseHandle {
    fn bound_database(&self) -> Option<&str> {
        Some(&self.database)
    }

    fn exec_typed<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>> {
        Box::pin(async move { self.client.sql_query(database, sql, params, None).await })
    }

    fn exec_typed_stream<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>> {
        Box::pin(async move { self.client.sql_stream(database, sql, params, None).await })
    }
}

impl StaleQueryExecutor for DatabaseHandle {
    fn exec_typed_stale<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
        min_lsn: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>> {
        Box::pin(async move { self.client.sql_query_with_lsn(database, sql, params, None, true, min_lsn).await })
    }

    fn exec_typed_stream_stale<'a>(
        &'a self,
        database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
        min_lsn: Option<u64>,
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>> {
        Box::pin(async move { self.client.sql_stream_with_lsn(database, sql, params, None, true, min_lsn).await })
    }
}

impl QueryExecutor for SqlTx {
    fn bound_database(&self) -> Option<&str> {
        Some(&self.inner.database)
    }

    fn exec_typed<'a>(
        &'a self,
        _database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>> {
        Box::pin(async move { self.inner.sql_query(sql, params).await })
    }

    fn exec_typed_stream<'a>(
        &'a self,
        _database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>> {
        Box::pin(async move { self.inner.sql_stream(sql, params).await })
    }
}

impl QueryExecutor for TxHandle {
    fn bound_database(&self) -> Option<&str> {
        Some(&self.inner.database)
    }

    fn exec_typed<'a>(
        &'a self,
        _database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<SqlAnswer, Error>> + Send + 'a>> {
        Box::pin(async move { self.inner.sql_query(sql, params).await })
    }

    fn exec_typed_stream<'a>(
        &'a self,
        _database: &'a str,
        sql: &'a str,
        params: &'a [SqlValue],
    ) -> Pin<Box<dyn Future<Output = Result<crate::SqlStream, Error>> + Send + 'a>> {
        Box::pin(async move { self.inner.sql_stream(sql, params).await })
    }
}

/// Typed row-batch stream produced by [`TypedQuery::fetch_stream`].
pub struct TypedSqlStream<Row> {
    inner: crate::SqlStream,
    decode: fn(Vec<SqlValue>) -> Result<Row, Error>,
}

impl<Row> TypedSqlStream<Row> {
    /// Receive and decode the next batch of typed rows, or `Ok(None)` at end of stream.
    pub async fn next_batch(&mut self) -> Result<Option<Vec<Row>>, Error> {
        let Some(batch) = self.inner.next_batch().await? else {
            return Ok(None);
        };
        let rows = batch.rows.into_iter().map(self.decode).collect::<Result<Vec<_>, _>>()?;
        Ok(Some(rows))
    }

    /// Serving copy LSN, populated once the stream finishes.
    pub fn lsn(&self) -> Option<u64> {
        self.inner.lsn()
    }

    /// Cancel the stream early and ask the server to stop sending remaining chunks.
    pub fn cancel(&mut self) {
        self.inner.cancel();
    }
}

/// A compile-time verified SQL query bound to its parameters and row decoder.
///
/// The const generic `READ_ONLY` is `true` for read-only queries (`SELECT` /
/// `VALUES`) and `false` for mutating statements (`INSERT` / `UPDATE` /
/// `DELETE`). Stale-read execution methods (`fetch_*_stale*`) are only
/// available when `READ_ONLY == true`.
pub struct TypedQuery<Row, const READ_ONLY: bool> {
    target: DbTarget,
    sql: &'static str,
    params: Result<Vec<SqlValue>, Error>,
    decode: fn(Vec<SqlValue>) -> Result<Row, Error>,
}

impl<Row, const READ_ONLY: bool> TypedQuery<Row, READ_ONLY> {
    #[doc(hidden)]
    pub fn __new(
        database: &'static str,
        explicit_db: bool,
        sql: &'static str,
        params: Result<Vec<SqlValue>, Error>,
        decode: fn(Vec<SqlValue>) -> Result<Row, Error>,
    ) -> Self {
        let target = if explicit_db {
            DbTarget::Explicit(Cow::Borrowed(database))
        } else {
            DbTarget::Default(database)
        };
        Self { target, sql, params, decode }
    }

    /// The annotation-stripped SQL string that will be sent to the server.
    pub fn sql(&self) -> &'static str {
        self.sql
    }

    /// Override the target database at runtime (for example, per-tenant
    /// databases sharing the same schema).
    pub fn on(mut self, database: impl Into<String>) -> Self {
        self.target = DbTarget::Explicit(Cow::Owned(database.into()));
        self
    }

    fn resolve_database<'a>(target: &'a DbTarget, exec: &'a (impl QueryExecutor + ?Sized)) -> Result<&'a str, Error> {
        match (target, exec.bound_database()) {
            (DbTarget::Explicit(explicit), Some(bound)) => {
                if explicit.as_ref() != bound {
                    return Err(Error::Invalid(format!(
                        "query targets database '{explicit}', but executor is bound to '{bound}'"
                    )));
                }
                Ok(bound)
            }
            (DbTarget::Explicit(explicit), None) => Ok(explicit.as_ref()),
            (DbTarget::Default(_), Some(bound)) => Ok(bound),
            (DbTarget::Default(compiled), None) => Ok(exec.default_database().unwrap_or(compiled)),
        }
    }

    async fn run_answer<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<(SqlResult, fn(Vec<SqlValue>) -> Result<Row, Error>), Error> {
        let Self { target, sql, params, decode } = self;
        let db = Self::resolve_database(&target, exec)?;
        let params = params?;
        let ans = exec.exec_typed(db, sql, &params).await?;
        let res = extract_single_result(ans)?;
        Ok((res, decode))
    }

    /// Execute the query and decode all returned rows.
    pub async fn fetch_all<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<Vec<Row>, Error> {
        let (res, decode) = self.run_answer(exec).await?;
        res.rows.into_iter().map(decode).collect()
    }

    /// Execute the query and stream decoded row batches (~512 KiB per wire chunk).
    pub async fn fetch_stream<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<TypedSqlStream<Row>, Error> {
        let Self { target, sql, params, decode } = self;
        let db = Self::resolve_database(&target, exec)?;
        let params = params?;
        let inner = exec.exec_typed_stream(db, sql, &params).await?;
        Ok(TypedSqlStream { inner, decode })
    }

    /// Execute the query and decode exactly one row (errors on 0 or >1 rows).
    pub async fn fetch_one<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<Row, Error> {
        let (mut res, decode) = self.run_answer(exec).await?;
        match res.rows.len() {
            0 => Err(Error::NotFound("query returned no rows".into())),
            1 => decode(res.rows.pop().unwrap()),
            n => Err(Error::Invalid(format!("expected 1 row, got {n}"))),
        }
    }

    /// Execute the query and decode 0 or 1 row (errors on >1 rows).
    pub async fn fetch_optional<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<Option<Row>, Error> {
        let (mut res, decode) = self.run_answer(exec).await?;
        match res.rows.len() {
            0 => Ok(None),
            1 => decode(res.rows.pop().unwrap()).map(Some),
            n => Err(Error::Invalid(format!("expected at most 1 row, got {n}"))),
        }
    }

    /// Execute the statement and return `rows_affected`.
    pub async fn execute<E: QueryExecutor + ?Sized>(self, exec: &E) -> Result<u64, Error> {
        let (res, _) = self.run_answer(exec).await?;
        Ok(res.rows_affected)
    }
}

impl<Row> TypedQuery<Row, true> {
    async fn run_stale<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
        min_lsn: Option<u64>,
    ) -> Result<(SqlResult, fn(Vec<SqlValue>) -> Result<Row, Error>), Error> {
        let Self { target, sql, params, decode } = self;
        let db = Self::resolve_database(&target, exec)?;
        let params = params?;
        let ans = exec.exec_typed_stale(db, sql, &params, min_lsn).await?;
        let res = extract_single_result(ans)?;
        Ok((res, decode))
    }

    /// Execute this read-only query against a caught-up reader / read replica
    /// (allowing slightly stale reads at 0 hops).
    pub async fn fetch_all_stale<E: StaleQueryExecutor + ?Sized>(self, exec: &E) -> Result<Vec<Row>, Error> {
        let (res, decode) = self.run_stale(exec, None).await?;
        res.rows.into_iter().map(decode).collect()
    }

    /// Stream decoded row batches from a read-only query against a caught-up reader.
    pub async fn fetch_stream_stale<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
    ) -> Result<TypedSqlStream<Row>, Error> {
        let Self { target, sql, params, decode } = self;
        let db = Self::resolve_database(&target, exec)?;
        let params = params?;
        let inner = exec.exec_typed_stream_stale(db, sql, &params, None).await?;
        Ok(TypedSqlStream { inner, decode })
    }

    /// Execute this read-only query as a stale read, returning exactly 1 row.
    pub async fn fetch_one_stale<E: StaleQueryExecutor + ?Sized>(self, exec: &E) -> Result<Row, Error> {
        let (mut res, decode) = self.run_stale(exec, None).await?;
        match res.rows.len() {
            0 => Err(Error::NotFound("query returned no rows".into())),
            1 => decode(res.rows.pop().unwrap()),
            n => Err(Error::Invalid(format!("expected 1 row, got {n}"))),
        }
    }

    /// Execute this read-only query as a stale read, returning 0 or 1 row.
    pub async fn fetch_optional_stale<E: StaleQueryExecutor + ?Sized>(self, exec: &E) -> Result<Option<Row>, Error> {
        let (mut res, decode) = self.run_stale(exec, None).await?;
        match res.rows.len() {
            0 => Ok(None),
            1 => decode(res.rows.pop().unwrap()).map(Some),
            n => Err(Error::Invalid(format!("expected at most 1 row, got {n}"))),
        }
    }

    /// Execute this read-only query as a stale read requiring at least `min_lsn`.
    pub async fn fetch_all_stale_min_lsn<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
        min_lsn: u64,
    ) -> Result<Vec<Row>, Error> {
        let (res, decode) = self.run_stale(exec, Some(min_lsn)).await?;
        res.rows.into_iter().map(decode).collect()
    }

    /// Stream decoded row batches from a stale read requiring at least `min_lsn`.
    pub async fn fetch_stream_stale_min_lsn<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
        min_lsn: u64,
    ) -> Result<TypedSqlStream<Row>, Error> {
        let Self { target, sql, params, decode } = self;
        let db = Self::resolve_database(&target, exec)?;
        let params = params?;
        let inner = exec.exec_typed_stream_stale(db, sql, &params, Some(min_lsn)).await?;
        Ok(TypedSqlStream { inner, decode })
    }

    /// Execute this read-only query as a stale read requiring at least `min_lsn`,
    /// returning exactly 1 row.
    pub async fn fetch_one_stale_min_lsn<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
        min_lsn: u64,
    ) -> Result<Row, Error> {
        let (mut res, decode) = self.run_stale(exec, Some(min_lsn)).await?;
        match res.rows.len() {
            0 => Err(Error::NotFound("query returned no rows".into())),
            1 => decode(res.rows.pop().unwrap()),
            n => Err(Error::Invalid(format!("expected 1 row, got {n}"))),
        }
    }

    /// Execute this read-only query as a stale read requiring at least `min_lsn`,
    /// returning 0 or 1 row.
    pub async fn fetch_optional_stale_min_lsn<E: StaleQueryExecutor + ?Sized>(
        self,
        exec: &E,
        min_lsn: u64,
    ) -> Result<Option<Row>, Error> {
        let (mut res, decode) = self.run_stale(exec, Some(min_lsn)).await?;
        match res.rows.len() {
            0 => Ok(None),
            1 => decode(res.rows.pop().unwrap()).map(Some),
            n => Err(Error::Invalid(format!("expected at most 1 row, got {n}"))),
        }
    }
}


fn extract_single_result(mut ans: SqlAnswer) -> Result<SqlResult, Error> {
    if !ans.is_success() {
        return Err(crate::sql_error(&ans));
    }
    Ok(ans.results.pop().unwrap_or_default())
}

// --- Fallback hex & JSON array decoders for Vec<u8> / Vec<T> -----------------

fn decode_hex_bytes(s: &str) -> Result<Vec<u8>, Error> {
    let hex = s
        .strip_prefix("\\x")
        .or_else(|| s.strip_prefix("0x"))
        .ok_or_else(|| Error::Invalid(format!("expected hex bytes string, got '{s}'")))?;
    if !hex.len().is_multiple_of(2) {
        return Err(Error::Invalid("odd-length hex bytes string".into()));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    for pair in b.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, Error> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::Invalid(format!("invalid hex byte 0x{b:02x}"))),
    }
}

fn parse_json_array_to_sql_values(input: &str) -> Result<Vec<SqlValue>, Error> {
    let mut p = JsonSliceParser { s: input, i: 0 };
    p.skip_ws();
    if p.peek() != Some(b'[') {
        return Err(Error::Invalid(format!("expected JSON array, got '{input}'")));
    }
    p.i += 1;
    p.skip_ws();
    let mut out = Vec::new();
    if p.peek() == Some(b']') {
        p.i += 1;
        p.skip_ws();
        if p.i != input.len() {
            return Err(Error::Invalid(format!("trailing characters after JSON array: '{input}'")));
        }
        return Ok(out);
    }
    loop {
        p.skip_ws();
        out.push(p.parse_value()?);
        p.skip_ws();
        match p.peek() {
            Some(b',') => p.i += 1,
            Some(b']') => {
                p.i += 1;
                break;
            }
            _ => return Err(Error::Invalid(format!("malformed JSON array: '{input}'"))),
        }
    }
    p.skip_ws();
    if p.i != input.len() {
        return Err(Error::Invalid(format!("trailing characters after JSON array: '{input}'")));
    }
    Ok(out)
}

struct JsonSliceParser<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> JsonSliceParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.s.as_bytes().get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        let b = self.s.as_bytes();
        while self.i < b.len() && matches!(b[self.i], b' ' | b'\t' | b'\r' | b'\n') {
            self.i += 1;
        }
    }

    fn parse_value(&mut self) -> Result<SqlValue, Error> {
        self.skip_ws();
        match self.peek() {
            Some(b'n') if self.s[self.i..].starts_with("null") => {
                self.i += 4;
                Ok(SqlValue::Null)
            }
            Some(b't') if self.s[self.i..].starts_with("true") => {
                self.i += 4;
                Ok(SqlValue::Bool(true))
            }
            Some(b'f') if self.s[self.i..].starts_with("false") => {
                self.i += 5;
                Ok(SqlValue::Bool(false))
            }
            Some(b'"') => self.parse_string().map(SqlValue::Text),
            Some(b'[') | Some(b'{') => self.parse_raw_compound().map(SqlValue::Json),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(Error::Invalid(format!("unexpected JSON token at offset {}", self.i))),
        }
    }

    fn parse_string(&mut self) -> Result<String, Error> {
        let b = self.s.as_bytes();
        self.i += 1; // opening `"`
        let mut out = String::new();
        while self.i < b.len() {
            match b[self.i] {
                b'"' => {
                    self.i += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.i += 1;
                    let esc = *b.get(self.i).ok_or_else(|| Error::Invalid("unterminated JSON escape".into()))?;
                    self.i += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_u16_hex()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.s[self.i..].starts_with("\\u") {
                                    self.i += 2;
                                    let low = self.parse_u16_hex()?;
                                    let combined = 0x10000 + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    let ch = char::from_u32(combined)
                                        .ok_or_else(|| Error::Invalid("invalid unicode surrogate".into()))?;
                                    out.push(ch);
                                } else {
                                    return Err(Error::Invalid("unpaired unicode high surrogate".into()));
                                }
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| Error::Invalid("invalid unicode escape".into()))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(Error::Invalid("invalid JSON escape".into())),
                    }
                }
                _ => {
                    let ch = self.s[self.i..].chars().next().unwrap();
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
        }
        Err(Error::Invalid("unterminated JSON string".into()))
    }

    fn parse_u16_hex(&mut self) -> Result<u16, Error> {
        if self.i + 4 > self.s.len() {
            return Err(Error::Invalid("truncated \\u escape".into()));
        }
        let slice = &self.s[self.i..self.i + 4];
        self.i += 4;
        u16::from_str_radix(slice, 16).map_err(|_| Error::Invalid("invalid \\u escape".into()))
    }

    fn parse_number(&mut self) -> Result<SqlValue, Error> {
        let start = self.i;
        let b = self.s.as_bytes();
        let mut is_float = false;
        if b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        while self.i < b.len() && b[self.i].is_ascii_digit() {
            self.i += 1;
        }
        if b.get(self.i) == Some(&b'.') {
            is_float = true;
            self.i += 1;
            while self.i < b.len() && b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if matches!(b.get(self.i), Some(b'e' | b'E')) {
            is_float = true;
            self.i += 1;
            if matches!(b.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            while self.i < b.len() && b[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        let slice = &self.s[start..self.i];
        if !is_float && let Ok(i) = slice.parse::<i64>() {
            return Ok(SqlValue::Int(i));
        }
        let f = slice.parse::<f64>().map_err(|e| Error::Invalid(format!("invalid JSON number '{slice}': {e}")))?;
        Ok(SqlValue::Float(f))
    }

    fn parse_raw_compound(&mut self) -> Result<String, Error> {
        let start = self.i;
        let b = self.s.as_bytes();
        let mut depth = 0usize;
        let mut in_str = false;
        while self.i < b.len() {
            let c = b[self.i];
            if in_str {
                if c == b'\\' {
                    self.i += 2;
                    continue;
                }
                if c == b'"' {
                    in_str = false;
                }
                self.i += 1;
                continue;
            }
            match c {
                b'"' => in_str = true,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    depth -= 1;
                    self.i += 1;
                    if depth == 0 {
                        return Ok(self.s[start..self.i].to_owned());
                    }
                    continue;
                }
                _ => {}
            }
            self.i += 1;
        }
        Err(Error::Invalid("unterminated JSON object/array".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_array_and_json_fallback_roundtrip() {
        let ints = vec![1i64, -42, 9_007_199_254_740_993];
        let enc = ints.to_sql_value().unwrap();
        assert!(matches!(enc, SqlValue::Array(_)));
        let dec = Vec::<i64>::from_sql_value(enc).unwrap();
        assert_eq!(dec, ints);

        let strs = vec!["hello \"world\"\nline2".to_string(), "café \u{1F600}".to_string()];
        let enc = strs.to_sql_value().unwrap();
        let dec = Vec::<String>::from_sql_value(enc).unwrap();
        assert_eq!(dec, strs);

        let opt_ints = vec![Some(1i64), None, Some(3)];
        let enc = opt_ints.to_sql_value().unwrap();
        let dec = Vec::<Option<i64>>::from_sql_value(enc).unwrap();
        assert_eq!(dec, opt_ints);

        let blobs = vec![vec![0xdeu8, 0xad, 0xbe, 0xef], vec![]];
        let enc = blobs.to_sql_value().unwrap();
        let dec = Vec::<Vec<u8>>::from_sql_value(enc).unwrap();
        assert_eq!(dec, blobs);

        // Fallback: decoding a JSON array string into Vec<T> still works.
        let dec_json = Vec::<Option<i64>>::from_sql_value(SqlValue::Json("[1,null,3]".into())).unwrap();
        assert_eq!(dec_json, vec![Some(1), None, Some(3)]);
    }

    #[test]
    fn temporal_binary_to_string() {
        assert_eq!(String::from_sql_value(SqlValue::Date(19_782)).unwrap(), "2024-02-29");
        assert_eq!(String::from_sql_value(SqlValue::Timestamp(-500_000)).unwrap(), "1969-12-31T23:59:59.5");
        assert_eq!(String::from_sql_value(SqlValue::TimestampTz(123_400)).unwrap(), "1970-01-01T00:00:00.1234Z");
    }

    #[test]
    fn timestamp_binary_roundtrip() {
        let ts: crate::Timestamp = "2026-12-18T15:00:00.123456Z".parse().unwrap();
        let v = ts.to_sql_value().unwrap();
        assert_eq!(v, SqlValue::TimestampTz(ts.as_micros()));
        assert_eq!(crate::Timestamp::from_sql_value(v).unwrap(), ts);
        assert_eq!(
            crate::Timestamp::from_sql_value(SqlValue::Text("2026-12-18T15:00:00.123456Z".into())).unwrap(),
            ts
        );
    }

    #[cfg(feature = "jiff")]
    #[test]
    fn jiff_binary_roundtrip() {
        let d: jiff::civil::Date = "2024-02-29".parse().unwrap();
        let v = d.to_sql_value().unwrap();
        assert_eq!(v, SqlValue::Date(19_782));
        assert_eq!(jiff::civil::Date::from_sql_value(v).unwrap(), d);

        let dt: jiff::civil::DateTime = "1969-12-31T23:59:59.123456".parse().unwrap();
        let v = dt.to_sql_value().unwrap();
        assert!(matches!(v, SqlValue::Timestamp(_)));
        assert_eq!(jiff::civil::DateTime::from_sql_value(v).unwrap(), dt);

        let ts: jiff::Timestamp = "2026-11-26T12:34:56.789012Z".parse().unwrap();
        let v = ts.to_sql_value().unwrap();
        assert!(matches!(v, SqlValue::TimestampTz(_)));
        assert_eq!(jiff::Timestamp::from_sql_value(v).unwrap(), ts);
    }
}

