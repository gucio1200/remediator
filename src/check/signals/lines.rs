use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};

use super::{SETTLED, parse_time};
use crate::tools::text::fingerprint;
use crate::tools::trial;

pub const READ_ONLY_CODE: &str = "erofs";

#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub source: usize,
    pub at: Option<DateTime<Utc>>,
    pub text: String,
}

fn dated(line: &str) -> (Option<DateTime<Utc>>, &str) {
    match line.split_once(' ').map(|(at, text)| (parse_time(at), text)) {
        Some((Some(at), text)) => (Some(at), text),
        _ => (None, line),
    }
}

pub fn phrases() -> Vec<String> {
    let known = trial::phrases();
    let added = Some(READ_ONLY_CODE.to_string()).filter(|code| !known.contains(code));
    known.into_iter().chain(added).collect()
}

pub fn permission_lines(log: &str, pod: &str, source: usize, phrases: &[String]) -> Vec<Line> {
    let codes = phrases.iter().any(|phrase| phrase == READ_ONLY_CODE);
    let coded = |line: &str| codes && line.split(|character: char| !character.is_ascii_alphanumeric()).any(|word| word == "EROFS");
    let wanted = |line: &&str| {
        let lower = line.to_ascii_lowercase();
        coded(line) || trial::denied(line) && (phrases.is_empty() || phrases.iter().any(|phrase| lower.contains(phrase)))
    };
    let line = |(at, text): (Option<DateTime<Utc>>, &str)| Line { source, at, text: trial::anonymous(text, pod) };
    log.lines().filter(wanted).map(dated).map(line).collect()
}

pub fn reaches_back(log: &str, started: Option<DateTime<Utc>>) -> bool {
    let Some(first) = log.lines().next() else {
        return true;
    };
    matches!((dated(first).0, started), (Some(at), Some(started)) if at - started <= SETTLED)
}

fn shape(line: &Line) -> String {
    fingerprint(&trial::signature(&line.text))
}

pub fn shapes(lines: &[Line]) -> BTreeSet<String> {
    lines.iter().map(shape).collect()
}

fn repeats(lines: &[&Line]) -> bool {
    let mut first = BTreeMap::new();
    lines.iter().filter_map(|line| Some((line.source, line.at?))).any(|(source, at)| at - *first.entry(source).or_insert(at) >= SETTLED)
}

pub fn fresh<'a>(known: &[String], lines: &'a [Line]) -> Vec<(&'a Line, bool)> {
    let mut found: Vec<(String, Vec<&Line>)> = Vec::new();
    for line in lines {
        let shape = shape(line);
        match found.iter_mut().find(|(seen, _)| *seen == shape) {
            Some((_, same)) => same.push(line),
            None if known.contains(&shape) => {}
            None => found.push((shape, vec![line])),
        }
    }
    found.into_iter().map(|(_, same)| (same[0], repeats(&same))).collect()
}
