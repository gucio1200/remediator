use std::collections::BTreeSet;

use serde_json::Value;

use crate::api::{FailedControl, FixPath};

const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];

pub fn names_containers(controls: &[FailedControl]) -> bool {
    controls.iter().flat_map(|control| &control.fixes).any(|fix| container_path(&fix.path).is_some())
}

pub fn with_container(control: FailedControl, live: Option<&Value>) -> FailedControl {
    let container = live.and_then(|live| container_of(&control.fixes, live));
    FailedControl { container, ..control }
}

pub fn container_of(fixes: &[FixPath], live: &Value) -> Option<String> {
    let names: BTreeSet<String> = fixes.iter().map(|fix| container_at(&fix.path, live)).collect::<Option<_>>()?;
    match names.len() {
        1 => names.into_iter().next(),
        _ => None,
    }
}

pub fn container_at(path: &str, live: &Value) -> Option<String> {
    walk(live, &container_path(path)?)?.get("name")?.as_str().map(str::to_string)
}

fn container_path(path: &str) -> Option<String> {
    let mut segments = Vec::new();
    for segment in path.split('.') {
        segments.push(segment);
        if segment.split_once('[').is_some_and(|(key, _)| CONTAINER_LISTS.contains(&key)) {
            return Some(segments.join("."));
        }
    }
    None
}

fn walk<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |node, segment| match segment.split_once('[') {
        Some((key, index)) => node.get(key)?.get(index.strip_suffix(']')?.parse::<usize>().ok()?),
        None => node.get(segment),
    })
}
