//! Canonical UTC instant type shared across all `ldp-client` APIs.
//!
//! LDP stores and exchanges every point in time internally and over the binary
//! protocol as signed `i64` microseconds since `1970-01-01T00:00:00Z`, and
//! formats them externally as UTC RFC 3339 strings.

use std::fmt;
use std::str::FromStr;
use std::time::{Duration, SystemTime};

use crate::sqlwire::{MICROS_PER_DAY, MICROS_PER_SEC, days_from_civil, write_timestamp};

/// A UTC point in time, represented with microsecond precision since
/// `1970-01-01T00:00:00Z` (covering ±292,277 years around the Unix epoch).
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(i64);

/// Error returned when parsing a [`Timestamp`] from an RFC 3339 string.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid RFC 3339 timestamp '{input}': {reason}")]
pub struct ParseTimestampError {
    pub input: String,
    pub reason: &'static str,
}

impl Timestamp {
    /// `1970-01-01T00:00:00Z`.
    pub const UNIX_EPOCH: Timestamp = Timestamp(0);

    /// Current wall-clock UTC time (from [`SystemTime::now`]).
    pub fn now() -> Self {
        SystemTime::now().into()
    }

    /// Construct from signed microseconds since `1970-01-01T00:00:00Z`.
    #[inline]
    pub const fn from_micros(us: i64) -> Self {
        Self(us)
    }

    /// Construct from signed milliseconds since `1970-01-01T00:00:00Z` (saturating).
    #[inline]
    pub const fn from_millis(ms: i64) -> Self {
        Self(ms.saturating_mul(1_000))
    }

    /// Construct from signed seconds since `1970-01-01T00:00:00Z` (saturating).
    #[inline]
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs.saturating_mul(MICROS_PER_SEC))
    }

    /// Microseconds since `1970-01-01T00:00:00Z`.
    #[inline]
    pub const fn as_micros(self) -> i64 {
        self.0
    }

    /// Whole milliseconds since `1970-01-01T00:00:00Z` (floored toward `-inf`).
    #[inline]
    pub const fn as_millis(self) -> i64 {
        self.0.div_euclid(1_000)
    }

    /// Whole seconds since `1970-01-01T00:00:00Z` (floored toward `-inf`).
    #[inline]
    pub const fn as_secs(self) -> i64 {
        self.0.div_euclid(MICROS_PER_SEC)
    }

    /// Add `d` to this timestamp, returning `None` on `i64` overflow.
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        let us = i64::try_from(d.as_micros()).ok()?;
        self.0.checked_add(us).map(Self)
    }

    /// Subtract `d` from this timestamp, returning `None` on `i64` overflow.
    pub fn checked_sub(self, d: Duration) -> Option<Self> {
        let us = i64::try_from(d.as_micros()).ok()?;
        self.0.checked_sub(us).map(Self)
    }

    /// Elapsed duration from `earlier` to `self`, or `None` if `self < earlier`.
    pub fn duration_since(self, earlier: Timestamp) -> Option<Duration> {
        let diff = self.0.checked_sub(earlier.0)?;
        (diff >= 0).then(|| Duration::from_micros(diff as u64))
    }

    /// Duration elapsed since `self` relative to [`Timestamp::now`], or `None` if `self` is in the future.
    pub fn elapsed(self) -> Option<Duration> {
        Self::now().duration_since(self)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 40];
        f.write_str(write_timestamp(&mut buf, self.0, true))
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut buf = [0u8; 40];
        write!(f, "Timestamp({})", write_timestamp(&mut buf, self.0, true))
    }
}

impl FromStr for Timestamp {
    type Err = ParseTimestampError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_rfc3339(s).map(Self).map_err(|reason| ParseTimestampError { input: s.to_string(), reason })
    }
}

impl From<SystemTime> for Timestamp {
    fn from(st: SystemTime) -> Self {
        match st.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => Self(i64::try_from(d.as_micros()).unwrap_or(i64::MAX)),
            Err(e) => {
                let d = e.duration();
                let us = d.as_micros();
                Self(i64::try_from(us).map_or(i64::MIN, |v| -v))
            }
        }
    }
}

impl From<Timestamp> for SystemTime {
    fn from(ts: Timestamp) -> Self {
        if ts.0 >= 0 {
            SystemTime::UNIX_EPOCH + Duration::from_micros(ts.0 as u64)
        } else {
            SystemTime::UNIX_EPOCH - Duration::from_micros(ts.0.unsigned_abs())
        }
    }
}

#[cfg(feature = "jiff")]
impl From<jiff::Timestamp> for Timestamp {
    #[inline]
    fn from(ts: jiff::Timestamp) -> Self {
        Self(ts.as_microsecond())
    }
}

#[cfg(feature = "jiff")]
impl TryFrom<Timestamp> for jiff::Timestamp {
    type Error = jiff::Error;

    #[inline]
    fn try_from(ts: Timestamp) -> Result<Self, Self::Error> {
        jiff::Timestamp::from_microsecond(ts.0)
    }
}

#[cfg(feature = "json")]
impl serde::Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buf = [0u8; 40];
        serializer.serialize_str(write_timestamp(&mut buf, self.0, true))
    }
}

#[cfg(feature = "json")]
impl<'de> serde::Deserialize<'de> for Timestamp {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = Timestamp;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 UTC timestamp string")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse().map_err(serde::de::Error::custom)
            }
        }
        deserializer.deserialize_str(Visitor)
    }
}

fn digit2(b: &[u8], i: usize) -> Option<u32> {
    let d0 = b.get(i)?.checked_sub(b'0')?;
    let d1 = b.get(i + 1)?.checked_sub(b'0')?;
    (d0 <= 9 && d1 <= 9).then_some(u32::from(d0) * 10 + u32::from(d1))
}

fn digit4(b: &[u8], i: usize) -> Option<u32> {
    Some(digit2(b, i)? * 100 + digit2(b, i + 2)?)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn parse_rfc3339(s: &str) -> Result<i64, &'static str> {
    let b = s.as_bytes();
    if b.len() < 20 {
        return Err("too short for YYYY-MM-DDTHH:MM:SSZ");
    }
    let year = digit4(b, 0).ok_or("invalid year")? as i64;
    if b[4] != b'-' {
        return Err("expected '-' after year");
    }
    let month = digit2(b, 5).ok_or("invalid month")?;
    if !(1..=12).contains(&month) || b[7] != b'-' {
        return Err("invalid month");
    }
    let day = digit2(b, 8).ok_or("invalid day")?;
    if !(1..=days_in_month(year, month)).contains(&day) {
        return Err("invalid day for month");
    }
    if !matches!(b[10], b'T' | b't' | b' ') {
        return Err("expected 'T' separator");
    }
    let hour = digit2(b, 11).ok_or("invalid hour")?;
    if hour > 23 || b[13] != b':' {
        return Err("invalid hour");
    }
    let minute = digit2(b, 14).ok_or("invalid minute")?;
    if minute > 59 || b[16] != b':' {
        return Err("invalid minute");
    }
    let second = digit2(b, 17).ok_or("invalid second")?;
    if second > 59 {
        return Err("invalid second");
    }

    let mut pos = 19usize;
    let mut frac_us: i64 = 0;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        let mut scale = 100_000i64;
        while let Some(&ch) = b.get(pos) {
            if !ch.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                frac_us += i64::from(ch - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == start {
            return Err("expected fractional digits after '.'");
        }
    }

    let offset_secs: i64 = match b.get(pos).copied() {
        Some(b'Z' | b'z') => {
            pos += 1;
            0
        }
        Some(sign @ (b'+' | b'-')) => {
            pos += 1;
            let oh = digit2(b, pos).ok_or("invalid offset hour")?;
            if oh > 23 || b.get(pos + 2) != Some(&b':') {
                return Err("invalid offset hour");
            }
            let om = digit2(b, pos + 3).ok_or("invalid offset minute")?;
            if om > 59 {
                return Err("invalid offset minute");
            }
            pos += 5;
            let total = (i64::from(oh) * 3600) + (i64::from(om) * 60);
            if sign == b'-' { -total } else { total }
        }
        Some(_) => return Err("expected 'Z' or numeric UTC offset"),
        None => return Err("missing 'Z' or numeric UTC offset"),
    };

    if pos != b.len() {
        return Err("unexpected trailing characters");
    }

    let days = days_from_civil(year, month, day);
    let tod_us = ((i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)) * MICROS_PER_SEC) + frac_us;
    let local_us = days
        .checked_mul(MICROS_PER_DAY)
        .and_then(|d| d.checked_add(tod_us))
        .ok_or("timestamp out of range")?;
    let offset_us = offset_secs.checked_mul(MICROS_PER_SEC).ok_or("offset out of range")?;
    local_us.checked_sub(offset_us).ok_or("timestamp out of range")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_roundtrip_and_offsets() {
        assert_eq!(Timestamp::UNIX_EPOCH.to_string(), "1970-01-01T00:00:00Z");
        assert_eq!("1970-01-01T00:00:00Z".parse::<Timestamp>().unwrap(), Timestamp::UNIX_EPOCH);

        let ts = Timestamp::from_micros(1_766_070_000_123_456);
        let s = ts.to_string();
        assert_eq!(s.parse::<Timestamp>().unwrap(), ts);

        // Pre-1970 leap day + fractional truncation past microseconds.
        let pre: Timestamp = "1968-02-29T23:59:59.500000999Z".parse().unwrap();
        assert!(pre < Timestamp::UNIX_EPOCH);
        assert_eq!(pre.to_string(), "1968-02-29T23:59:59.5Z");

        // Numeric offset conversion: +02:00 is 2 hours ahead of UTC.
        let off: Timestamp = "2026-12-18T12:00:00.25+02:00".parse().unwrap();
        assert_eq!(off.to_string(), "2026-12-18T10:00:00.25Z");
        let neg: Timestamp = "2026-12-18T00:30:00-02:00".parse().unwrap();
        assert_eq!(neg.to_string(), "2026-12-18T02:30:00Z");
    }

    #[test]
    fn rejects_invalid_rfc3339() {
        for bad in [
            "",
            "2026-12-18T10:00:00",
            "2026-12-18T10:00:00.",
            "2026-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-18T24:00:00Z",
            "2026-12-18T10:00:00+25:00",
            "2026-12-18T10:00:00Zextra",
        ] {
            assert!(bad.parse::<Timestamp>().is_err(), "expected failure for '{bad}'");
        }
    }

    #[test]
    fn system_time_and_arithmetic() {
        let cases = [
            Timestamp::UNIX_EPOCH,
            Timestamp::from_micros(-1),
            Timestamp::from_micros(-500_001),
            Timestamp::from_micros(1_766_070_000_123_456),
        ];
        for t in cases {
            let st: SystemTime = t.into();
            assert_eq!(Timestamp::from(st), t);
        }

        let a = Timestamp::from_secs(100);
        let b = a.checked_add(Duration::from_millis(500)).unwrap();
        assert_eq!(b.as_micros(), 100_500_000);
        assert_eq!(b.as_millis(), 100_500);
        assert_eq!(b.as_secs(), 100);
        assert_eq!(b.duration_since(a), Some(Duration::from_millis(500)));
        assert_eq!(a.duration_since(b), None);
        assert_eq!(b.checked_sub(Duration::from_millis(500)), Some(a));
    }

    #[cfg(feature = "jiff")]
    #[test]
    fn jiff_conversion_roundtrip() {
        let jt: jiff::Timestamp = "2026-12-18T14:40:00.123456Z".parse().unwrap();
        let ts = Timestamp::from(jt);
        assert_eq!(ts.as_micros(), jt.as_microsecond());
        assert_eq!(jiff::Timestamp::try_from(ts).unwrap(), jt);
    }

    #[cfg(feature = "json")]
    #[test]
    fn json_serde_roundtrip() {
        let ts = Timestamp::from_micros(1_797_606_000_123_000);
        let raw = serde_json::to_string(&ts).unwrap();
        assert_eq!(raw, "\"2026-12-18T15:00:00.123Z\"");
        assert_eq!(serde_json::from_str::<Timestamp>(&raw).unwrap(), ts);
        assert!(serde_json::from_str::<Timestamp>("1766070000").is_err());
    }
}
