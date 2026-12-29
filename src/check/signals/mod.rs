pub mod events;
pub mod hooks;
pub mod jobs;
pub mod lines;
pub mod template;

use chrono::{DateTime, TimeDelta, Utc};

pub const SETTLED: TimeDelta = TimeDelta::minutes(3);
pub const NOTE_LIMIT: usize = 160;

pub fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests;
