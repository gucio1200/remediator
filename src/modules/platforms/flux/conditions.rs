use serde_json::Value;

use crate::modules::platforms::release::{clip, text};
use crate::modules::platforms::shared::MESSAGE_LIMIT;

const WAITING_REASONS: [&str; 3] = ["Progressing", "ProgressingWithRetry", "DependencyNotReady"];

pub fn failure(object: &Value) -> Option<String> {
    if let Some(stalled) = condition(object, "Stalled")
        && text(stalled, "/status") == Some("True")
    {
        return Some(describe_condition(stalled));
    }
    let ready = condition(object, "Ready")?;
    let waiting = text(ready, "/reason").is_some_and(|reason| WAITING_REASONS.contains(&reason));
    (text(ready, "/status") == Some("False") && !waiting).then(|| describe_condition(ready))
}

fn describe_condition(condition: &Value) -> String {
    let reason = text(condition, "/reason").unwrap_or("Failed");
    let message = text(condition, "/message").unwrap_or_default();
    clip(&format!("{reason}: {message}"), MESSAGE_LIMIT)
}

pub fn condition_status<'a>(object: &'a Value, kind: &str) -> Option<&'a str> {
    condition(object, kind).and_then(|condition| text(condition, "/status"))
}

pub fn condition<'a>(object: &'a Value, kind: &str) -> Option<&'a Value> {
    object.pointer("/status/conditions")?.as_array()?.iter().find(|condition| text(condition, "/type") == Some(kind))
}

pub fn number(object: &Value, pointer: &str) -> Option<i64> {
    object.pointer(pointer).and_then(Value::as_i64)
}

pub fn label(kind: &str, object: &Value) -> String {
    format!("{kind} {}/{}", text(object, "/metadata/namespace").unwrap_or_default(), text(object, "/metadata/name").unwrap_or_default())
}
