use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::tools::process;
use crate::tools::text::clip;

const CAPABILITY: &str = "capabilit";
const PERMISSION_CODES: [&str; 2] = ["eacces", "eperm"];
const PERMISSION_MARKERS: [&str; 10] = [
    "permission denied",
    "operation not permitted",
    "read-only file system",
    "readonly database",
    "unable to open database file",
    "access to the path",
    "java.nio.file.accessdeniedexception",
    "no usable temporary directory",
    "could not find a temporary directory",
    "no such file or directory, mkdir",
];
const CAPABILITY_TROUBLE: [&str; 8] = ["fail", "unable", "cannot", "can't", "denied", "missing", "not permitted", "required"];
const LINE_LIMIT: usize = 400;
const EXCERPT_LIMIT: usize = 200;
const EXCERPTS: usize = 3;
const HOSTNAME_LIMIT: usize = 63;
pub const POD: &str = "<pod>";

static VOLATILE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [r"\b0x[0-9a-f]+\b", r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", r"\b[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]*\b"]
        .into_iter()
        .filter_map(|pattern| Regex::new(pattern).ok())
        .collect()
});

pub fn permission_lines(log: &str, pod: &str) -> Vec<String> {
    log.lines().filter(|line| denied(line)).map(|line| anonymous(line, pod)).collect()
}

pub fn denied(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let coded = lower.split(|character: char| !character.is_ascii_alphanumeric()).any(|word| PERMISSION_CODES.contains(&word));
    coded || PERMISSION_MARKERS.iter().any(|marker| lower.contains(marker)) || (lower.contains(CAPABILITY) && CAPABILITY_TROUBLE.iter().any(|word| lower.contains(word)))
}

pub fn phrases() -> Vec<String> {
    PERMISSION_MARKERS.into_iter().chain(PERMISSION_CODES).chain([CAPABILITY]).map(String::from).collect()
}

pub fn anonymous(line: &str, pod: &str) -> String {
    let hostname = pod.get(..HOSTNAME_LIMIT).unwrap_or(pod).trim_end_matches(['-', '.']);
    clip(&line.trim().replace(pod, POD).replace(hostname, POD), LINE_LIMIT)
}

pub fn new_lines<'a>(control: &[String], candidate: &'a [String]) -> Vec<&'a String> {
    let known: BTreeSet<String> = control.iter().map(|line| signature(line)).collect();
    let mut seen = BTreeSet::new();
    candidate.iter().filter(|line| !known.contains(&signature(line)) && seen.insert(signature(line))).collect()
}

pub fn signature(line: &str) -> String {
    let mut lower = line.to_ascii_lowercase();
    for pattern in VOLATILE.iter() {
        lower = pattern.replace_all(&lower, "#").into_owned();
    }
    let mut out = String::with_capacity(lower.len());
    let mut last = ' ';
    for character in lower.chars() {
        let mapped = if character.is_ascii_digit() {
            '#'
        } else if character.is_whitespace() {
            ' '
        } else {
            character
        };
        if (mapped == '#' && last == '#') || (mapped == ' ' && last == ' ') {
            continue;
        }
        out.push(mapped);
        last = mapped;
    }
    out.trim().to_string()
}

pub fn excerpts<'a>(lines: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    lines.into_iter().take(EXCERPTS).map(|line| clip(&process::redact(line), EXCERPT_LIMIT)).collect()
}
