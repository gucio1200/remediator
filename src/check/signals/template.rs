use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::api::ExpectedField;
use crate::r#try::proposal::trials::{ANNOTATIONS, LABELS};
use crate::tools::quantity;
use crate::tools::text::fingerprint;

pub const FIELD_LIMIT: usize = 40;
pub const PATH_LIMIT: usize = 400;
pub const LEAF_LIMIT: usize = 1_000;
pub const PRINT_LENGTH: usize = 8;
const UNTRACKED: [&str; 1] = ["kubectl.kubernetes.io/restartedAt"];
const OMITTED_AT_ZERO: [&str; 9] = ["hostIPC", "hostNetwork", "hostPID", "hostPort", "initialDelaySeconds", "readOnly", "stdin", "stdinOnce", "tty"];

pub fn changed_fields(workload: &str, control: &Value, candidate: &Value) -> Vec<ExpectedField> {
    let before = leaves(control);
    let after = leaves(candidate);
    let field = |path: &String, value: &Value| {
        let visible = !unset(path, Some(value)) || !unset(path, before.get(path));
        ExpectedField { workload: workload.to_string(), path: path.clone(), value: visible.then(|| value.to_string()) }
    };
    let mut fields: Vec<ExpectedField> = after.iter().filter(|(path, value)| before.get(*path) != Some(*value)).map(|(path, value)| field(path, value)).collect();
    fields.extend(before.keys().filter(|path| !after.contains_key(*path)).map(|path| field(path, &Value::Null)));
    fields
}

pub fn missing(spec: &Value, fields: &[&ExpectedField]) -> Vec<String> {
    let found = leaves(spec);
    fields
        .iter()
        .filter_map(|field| {
            let expected: Value = serde_json::from_str(field.value.as_deref()?).unwrap_or(Value::Null);
            let actual = found.get(&field.path);
            let cleared = unset(&field.path, Some(&expected));
            if same(&expected, actual) || cleared && unset(&field.path, actual) {
                return None;
            }
            Some(match (actual, expected.is_null()) {
                (Some(actual), true) => format!("{} is still {actual}", field.path),
                (Some(actual), false) => format!("{} is {actual}, expected {expected}", field.path),
                (None, _) => format!("{} is not set, expected {expected}", field.path),
            })
        })
        .collect()
}

pub fn unset(path: &str, value: Option<&Value>) -> bool {
    let omitted = || path.rsplit('/').next().is_some_and(|field| OMITTED_AT_ZERO.contains(&field));
    match value {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.is_empty(),
        Some(Value::Object(entries)) => entries.is_empty(),
        Some(Value::String(text)) => text.is_empty(),
        Some(Value::Bool(set)) => !set && omitted(),
        Some(Value::Number(number)) => number.as_f64() == Some(0.0) && omitted(),
    }
}

pub fn same(expected: &Value, actual: Option<&Value>) -> bool {
    let Some(actual) = actual else {
        return expected.is_null();
    };
    if expected == actual {
        return true;
    }
    match (expected, actual) {
        (Value::Array(wanted), Value::Array(found)) => wanted.len() == found.len() && wanted.iter().all(|item| found.iter().any(|other| same(item, Some(other)))),
        _ => matches!((quantity(expected), quantity(actual)), (Some(left), Some(right)) if (left - right).abs() <= left.abs().max(right.abs()) * 1e-9),
    }
}

fn quantity(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => quantity::parse(text),
        _ => None,
    }
}

pub fn prints(pod: &Value, labels: &BTreeMap<String, String>, annotations: &BTreeMap<String, String>) -> Vec<String> {
    let mut found = leaves(pod);
    for (field, entries) in [(LABELS, labels), (ANNOTATIONS, annotations)] {
        let tracked = entries.iter().filter(|(key, _)| !UNTRACKED.contains(&key.as_str()));
        found.extend(tracked.map(|(key, value)| (metadata_path(field, key), Value::String(value.clone()))));
    }
    if found.len() > LEAF_LIMIT {
        return Vec::new();
    }
    found.iter().map(|(path, value)| format!("{path}={}", fingerprint(&value.to_string()).chars().take(PRINT_LENGTH).collect::<String>())).collect()
}

pub fn others(before: &[String], now: &[String], own: &BTreeSet<&str>) -> Vec<String> {
    let (before, now) = (printed(before), printed(now));
    if before.is_empty() || now.is_empty() {
        return Vec::new();
    }
    let changed = before.iter().filter(|(path, print)| now.get(*path).is_some_and(|other| other != *print) && !own.contains(*path)).map(|(path, _)| *path);
    let moved = |from: &BTreeMap<&str, &str>, to: &BTreeMap<&str, &str>| -> Vec<String> {
        from.keys().filter(|path| !to.contains_key(*path) && !to.keys().any(|known| inside(path, known)) && !explained(path, to, own)).map(ToString::to_string).collect()
    };
    changed.map(String::from).chain(moved(&now, &before)).chain(moved(&before, &now)).collect()
}

fn printed(entries: &[String]) -> BTreeMap<&str, &str> {
    entries.iter().filter_map(|entry| entry.rsplit_once('=')).collect()
}

fn inside(parent: &str, path: &str) -> bool {
    path.strip_prefix(parent).is_some_and(|rest| rest.starts_with('/'))
}

fn explained(path: &str, other: &BTreeMap<&str, &str>, own: &BTreeSet<&str>) -> bool {
    let holds = |parent: &str, entry: &str| entry == parent || inside(parent, entry);
    let parents = path.match_indices('/').skip(1).map(|(at, _)| &path[..at]).chain([path]);
    let root = parents.into_iter().find(|parent| !other.keys().any(|known| holds(parent, known)));
    root.is_some_and(|root| own.iter().any(|entry| holds(root, entry)))
}

pub fn leaves(value: &Value) -> BTreeMap<String, Value> {
    let mut found = BTreeMap::new();
    walk(value, String::new(), &mut found);
    found
}

fn walk(value: &Value, path: String, found: &mut BTreeMap<String, Value>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, item) in map {
                walk(item, format!("{path}/{}", escape(key)), found);
            }
        }
        Value::Array(items) if !items.is_empty() && items.iter().all(|item| item.get("name").and_then(Value::as_str).is_some()) => {
            for item in items {
                let name = item.get("name").and_then(Value::as_str).unwrap_or_default();
                walk(item, format!("{path}/{}", escape(name)), found);
            }
        }
        _ => {
            found.insert(path, value.clone());
        }
    }
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

pub fn image_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["", "containers" | "initContainers", _, "image"])
}

pub fn metadata_path(field: &str, key: &str) -> String {
    format!("/metadata/{field}/{}", escape(key))
}
