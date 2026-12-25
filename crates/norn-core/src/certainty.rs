//! How certain a statement of the report is: what the time of an entry rests on.

use crate::model::{Event, TzBasis};
use serde::Serialize;

// ---- the time of an entry

/// What the time of an entry rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeBasis {
    /// The entry states UTC or its offset.
    Stated,
    /// The offset is the one of `--tz`.
    AssumedUser,
    /// The offset comes from other sources of the package.
    AssumedPackage,
    /// Nobody knows the zone: the time is the local one of the device.
    Unknown,
    /// The entry carries no time.
    NoTime,
}

impl TimeBasis {
    pub fn of(e: &Event) -> TimeBasis {
        match e.tz {
            _ if e.utc.is_none() => TimeBasis::NoTime,
            TzBasis::Explicit => TimeBasis::Stated,
            TzBasis::User => TimeBasis::AssumedUser,
            TzBasis::Inferred => TimeBasis::AssumedPackage,
            TzBasis::Unknown => TimeBasis::Unknown,
        }
    }
}

#[cfg(test)]
mod tests;
