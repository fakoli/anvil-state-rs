//! Canonical RFC 3339 UTC (`Z`) timestamps.

use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Datelike, SecondsFormat, TimeDelta, Timelike, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;

/// Strictly formatted UTC timestamp serialized in canonical RFC 3339 `Z` form.
///
/// Guarantees a 4-digit year (`0000..=9999`) and non-leap-second precision
/// (`nanosecond < 1_000_000_000`), ensuring lossless RFC 3339 `Z` roundtrips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(DateTime<Utc>);

impl Timestamp {
    /// Capture current system UTC time.
    #[must_use]
    pub fn now() -> Self {
        Self(Utc::now())
    }

    /// Validate and wrap a `chrono::DateTime<Utc>`, enforcing 4-digit RFC 3339 year bounds
    /// (`0000..=9999`) and rejecting leap seconds (`nanosecond >= 1_000_000_000`).
    pub fn from_utc(dt: DateTime<Utc>) -> Result<Self, CoreError> {
        if !(0..=9999).contains(&dt.year()) {
            return Err(CoreError::InvalidTimestamp {
                value: dt.to_rfc3339(),
                reason: format!(
                    "year {} is outside canonical 4-digit RFC 3339 range 0000..=9999",
                    dt.year()
                ),
            });
        }
        if dt.nanosecond() >= 1_000_000_000 {
            return Err(CoreError::InvalidTimestamp {
                value: dt.to_rfc3339(),
                reason: "leap seconds (second 60) are forbidden in canonical timestamps".to_owned(),
            });
        }
        Ok(Self(dt))
    }

    /// Borrow the underlying `DateTime<Utc>`.
    #[must_use]
    pub const fn as_datetime(&self) -> DateTime<Utc> {
        self.0
    }

    /// Parse a strict RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.f{1,9})?Z`).
    pub fn parse_rfc3339_z(raw: &str) -> Result<Self, CoreError> {
        validate_rfc3339_z_shape(raw).map_err(|reason| CoreError::InvalidTimestamp {
            value: raw.to_owned(),
            reason: reason.to_owned(),
        })?;
        let parsed =
            DateTime::parse_from_rfc3339(raw).map_err(|e| CoreError::InvalidTimestamp {
                value: raw.to_owned(),
                reason: e.to_string(),
            })?;
        Self::from_utc(parsed.with_timezone(&Utc))
    }

    /// Format as canonical RFC 3339 UTC ending with `Z`.
    #[must_use]
    pub fn to_rfc3339_z(&self) -> String {
        self.0.to_rfc3339_opts(SecondsFormat::AutoSi, true)
    }

    /// Add signed seconds with checked overflow and 4-digit RFC 3339 year bounds (`0000..=9999`).
    #[must_use]
    pub fn checked_add_secs(&self, secs: i64) -> Option<Self> {
        let delta = TimeDelta::try_seconds(secs)?;
        let next = self.0.checked_add_signed(delta)?;
        Self::from_utc(next).ok()
    }
}

fn validate_rfc3339_z_shape(raw: &str) -> Result<(), &'static str> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return Err("timestamp too short for YYYY-MM-DDTHH:MM:SSZ");
    }
    if bytes[10] != b'T' {
        return Err("timestamp must use uppercase 'T' date/time separator");
    }
    if !raw.ends_with('Z') {
        return Err("timestamp must end with uppercase 'Z' (UTC)");
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[13] != b':' || bytes[16] != b':' {
        return Err("timestamp must match YYYY-MM-DDTHH:MM:SS(.f{1,9})?Z");
    }
    let digit_positions = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    if !digit_positions.iter().all(|&i| bytes[i].is_ascii_digit()) {
        return Err("date/time fields must be ASCII digits");
    }
    if bytes.len() == 20 {
        return Ok(());
    }
    if bytes[19] != b'.' {
        return Err("unexpected character after seconds (expected 'Z' or fractional '.')");
    }
    let frac = &bytes[20..bytes.len() - 1];
    if !(1..=9).contains(&frac.len()) || !frac.iter().all(u8::is_ascii_digit) {
        return Err("fractional seconds must contain 1..=9 ASCII digits");
    }
    Ok(())
}

impl TryFrom<DateTime<Utc>> for Timestamp {
    type Error = CoreError;

    fn try_from(value: DateTime<Utc>) -> Result<Self, Self::Error> {
        Self::from_utc(value)
    }
}

impl FromStr for Timestamp {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339_z(s)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339_z())
    }
}

impl Serialize for Timestamp {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_rfc3339_z())
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_rfc3339_z(&raw).map_err(serde::de::Error::custom)
    }
}
