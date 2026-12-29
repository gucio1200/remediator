use chrono::{DateTime, Datelike, TimeDelta, Timelike, Utc};
use k8s_openapi::api::batch::v1::Job;

use super::NOTE_LIMIT;
use crate::tools::text::clean;

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobState {
    Succeeded,
    Failed(String),
    Running,
}

pub fn job_state(job: &Job) -> JobState {
    let status = job.status.clone().unwrap_or_default();
    let condition = |kind: &str| status.conditions.iter().flatten().find(|condition| condition.type_ == kind && condition.status == "True").cloned();
    if condition("Complete").is_some() || condition("SuccessCriteriaMet").is_some() {
        return JobState::Succeeded;
    }
    if let Some(failed) = condition("Failed").or_else(|| condition("FailureTarget")) {
        let reason = [failed.reason.unwrap_or_default(), failed.message.unwrap_or_default()].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(": ");
        return JobState::Failed(clean(&reason, NOTE_LIMIT));
    }
    JobState::Running
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    minutes: Vec<bool>,
    hours: Vec<bool>,
    days: Vec<bool>,
    months: Vec<bool>,
    weekdays: Vec<bool>,
    any_day: bool,
    any_weekday: bool,
}

impl Cron {
    pub fn parse(schedule: &str) -> Option<Cron> {
        let words: Vec<&str> = schedule.split_whitespace().filter(|word| !word.starts_with("CRON_TZ=") && !word.starts_with("TZ=")).collect();
        let expanded = match words.as_slice() {
            ["@yearly" | "@annually"] => "0 0 1 1 *".to_string(),
            ["@monthly"] => "0 0 1 * *".to_string(),
            ["@weekly"] => "0 0 * * 0".to_string(),
            ["@daily" | "@midnight"] => "0 0 * * *".to_string(),
            ["@hourly"] => "0 * * * *".to_string(),
            _ => words.join(" "),
        };
        let parts: Vec<&str> = expanded.split_whitespace().collect();
        let [minute, hour, day, month, weekday] = parts.as_slice() else {
            return None;
        };
        let (minutes, _) = field(minute, 0, 59, &[], 0)?;
        let (hours, _) = field(hour, 0, 23, &[], 0)?;
        let (days, any_day) = field(day, 1, 31, &[], 0)?;
        let (months, _) = field(month, 1, 12, &MONTHS, 1)?;
        let (mut weekdays, any_weekday) = field(weekday, 0, 7, &WEEKDAYS, 0)?;
        if weekdays[7] {
            weekdays[0] = true;
        }
        weekdays.truncate(7);
        Some(Cron { minutes, hours, days, months, weekdays, any_day, any_weekday })
    }

    fn matches(&self, at: DateTime<Utc>) -> bool {
        let day = self.days[at.day() as usize];
        let weekday = self.weekdays[at.weekday().num_days_from_sunday() as usize];
        let calendar = match (self.any_day, self.any_weekday) {
            (true, true) => true,
            (true, false) => weekday,
            (false, true) => day,
            (false, false) => day || weekday,
        };
        self.minutes[at.minute() as usize] && self.hours[at.hour() as usize] && self.months[at.month() as usize] && calendar
    }

    pub fn next(&self, after: DateTime<Utc>, until: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let start = after.with_second(0)?.with_nanosecond(0)? + TimeDelta::minutes(1);
        let mut at = start;
        while at <= until {
            if self.matches(at) {
                return Some(at);
            }
            at += TimeDelta::minutes(1);
        }
        None
    }
}

fn value(text: &str, names: &[&str], offset: u32) -> Option<u32> {
    let lower = text.to_ascii_lowercase();
    names.iter().position(|name| *name == lower).map(|index| index as u32 + offset).or_else(|| text.parse().ok())
}

fn field(text: &str, low: u32, high: u32, names: &[&str], offset: u32) -> Option<(Vec<bool>, bool)> {
    let mut allowed = vec![false; high as usize + 1];
    for part in text.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((range, step)) => (range, step.parse::<u32>().ok().filter(|step| *step > 0)?),
            None => (part, 1),
        };
        let (start, end) = match range {
            "*" | "?" => (low, high),
            _ => match range.split_once('-') {
                Some((start, end)) => (value(start, names, offset)?, value(end, names, offset)?),
                None => {
                    let start = value(range, names, offset)?;
                    (start, if part.contains('/') { high } else { start })
                }
            },
        };
        if start < low || end > high || start > end {
            return None;
        }
        for index in (start..=end).step_by(step as usize) {
            allowed[index as usize] = true;
        }
    }
    Some((allowed, text == "*" || text == "?"))
}
