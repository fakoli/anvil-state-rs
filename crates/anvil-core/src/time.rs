//! Canonical RFC 3339 UTC (`Z`) timestamps.

use std::fmt;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::CoreError;

/// Strictly formatted UTC timestamp serialized in canonical RFC 3339 `Z` form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(DateTime<Utc>);

impl Timestamp {
    /// Capture current system UTC time.
    #[must_use]
    pub fn now() -> Self {
        Self(Utc::now())
    }

    /// Wrap a `chrono::DateTime<Utc>`.
    #[must_use]
    pub const fn from_utc(dt: DateTime<Utc>) -> Self {
        Self(dt)
    }

    /// Borrow the underlying `DateTime<Utc>`.
    #[must_use]
    pub const fn as_datetime(&self) -> DateTime<Utc> {
        self.0
    }

    /// Parse a strict RFC 3339 UTC timestamp with uppercase `T` separator and trailing `Z`.
    pub fn parse_rfc3339_z(raw: &str) -> Result<Self, CoreError> {
        if raw.as_bytes().get(10) != Some(&b'T') {
            return Err(CoreError::InvalidTimestamp {
                value: raw.to_owned(),
                reason: "timestamp must use uppercase 'T' date/time separator".to_owned(),
            });
        }
        if !raw.ends_with('Z') {
            return Err(CoreError::InvalidTimestamp {
                value: raw.to_owned(),
                reason: "timestamp must end with uppercase 'Z' (UTC)".to_owned(),
            });
        }
        let parsed =
            DateTime::parse_from_rfc3339(raw).map_err(|e| CoreError::InvalidTimestamp {
                value: raw.to_owned(),
                reason: e.to_string(),
            })?;
        Ok(Self(parsed.with_timezone(&Utc)))
    }

    /// Format as canonical RFC 3339 UTC ending with `Z`.
    #[must_use]
    pub fn to_rfc3339_z(&self) -> String {
        self.0.to_rfc3339_opts(SecondsFormat::AutoSi, true)
    }

    /// Add signed seconds with checked overflow handling.
    #[must_use]
    pub fn checked_add_secs(&self, secs: i64) -> Option<Self> {
        let delta = TimeDelta::try_seconds(secs)?;
        self.0.checked_add_signed(delta).map(Self)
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
