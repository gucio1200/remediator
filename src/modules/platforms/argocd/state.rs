use serde_json::Value;

use super::api::APPLICATION;
use super::manifest::{Manifest, same_sources};
use super::sources::sources;
use crate::modules::platforms::Rollout;
use crate::modules::platforms::release::{clip, text};
use crate::modules::platforms::shared::{MESSAGE_LIMIT, Wanted, revision_sha};

const SYNCED: &str = "Synced";
const DEGRADED: &str = "Degraded";
const ENDED: [&str; 2] = ["Failed", "Error"];
const UNHEALTHY: &str = "the application is unhealthy";

fn named(application: &Value) -> String {
    format!("{APPLICATION} {}/{}", text(application, "/metadata/namespace").unwrap_or_default(), text(application, "/metadata/name").unwrap_or_default())
}

fn revisions<'a>(object: &'a Value, pointers: &[&str]) -> Vec<&'a str> {
    let mut found = Vec::new();
    for pointer in pointers {
        if let Some(base) = object.pointer(pointer) {
            found.extend(text(base, "/revision"));
            found.extend(base.get("revisions").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str));
        }
    }
    found
}

pub(super) fn revision_shas(application: &Value) -> Vec<String> {
    let operation = application.pointer("/status/operationState").map(|operation| revisions(operation, &["/operation/sync", "/syncResult"])).unwrap_or_default();
    operation.into_iter().chain(revisions(application, &["/status/sync"])).filter_map(revision_sha).collect()
}

pub(super) fn follows_git(application: &Value) -> bool {
    let filled = |source: &Value, field: &str| text(source, field).is_some_and(|value| !value.is_empty());
    sources(&application["spec"]).iter().any(|(_, source)| !filled(source, "/chart") && !text(source, "/repoURL").is_some_and(|url| url.starts_with("oci://")))
}

fn operation_error(application: &Value, concerns: impl Fn(&Value) -> bool) -> Option<String> {
    let operation = application.pointer("/status/operationState").filter(|operation| concerns(operation))?;
    let phase = text(operation, "/phase").filter(|phase| ENDED.contains(phase))?;
    Some(clip(text(operation, "/message").unwrap_or(phase), MESSAGE_LIMIT))
}

pub(super) fn state(application: &Value, wanted: &Wanted) -> Rollout {
    let name = named(application);
    let includes = |found: Vec<&str>| found.into_iter().filter_map(revision_sha).any(|sha| wanted.includes(&sha));
    if let Some(message) = operation_error(application, |operation| includes(revisions(operation, &["/operation/sync", "/syncResult"]))) {
        return Rollout::Failed(format!("{name} sync failed: {message}"));
    }
    if !includes(revisions(application, &["/status/sync"])) {
        return Rollout::Pending(format!("{name} has not picked up {} yet", wanted.merged()));
    }
    settled(application)
}

pub(super) fn packaged_state(application: &Value, manifest: &Manifest) -> Rollout {
    let name = named(application);
    let spec = &application["spec"];
    let carries = |found: Option<&Value>| found.is_some_and(|found| same_sources(found, spec));
    if manifest.declared().next().is_none() {
        let gap = manifest.gap.as_deref().unwrap_or("is declared by no manifest in this repository");
        return Rollout::Pending(format!("{name} {gap}, so whether it carries the merged change is not known"));
    }
    if !manifest.declared().any(|document| carries(document.get("spec"))) {
        return Rollout::Pending(format!("{name} does not have the sources of its manifest yet"));
    }
    let current = |operation: &Value| carries(operation.get("syncResult").filter(|result| !sources(result).is_empty()).or_else(|| operation.pointer("/operation/sync")));
    if let Some(message) = operation_error(application, current) {
        return Rollout::Failed(format!("{name} sync failed: {message}"));
    }
    if !carries(application.pointer("/status/sync/comparedTo")) {
        return Rollout::Pending(format!("{name} has not compared the cluster with its latest sources yet"));
    }
    settled(application)
}

fn settled(application: &Value) -> Rollout {
    let name = named(application);
    let sync = text(application, "/status/sync/status").unwrap_or("Unknown");
    let health = text(application, "/status/health/status").unwrap_or("Unknown");
    match (sync, health) {
        (SYNCED, "Healthy") => Rollout::Applied,
        (SYNCED, DEGRADED) => Rollout::Failed(format!("{name} is {DEGRADED}: {}", degraded(application))),
        _ => Rollout::Pending(format!("{name} is {sync} and {health}")),
    }
}

fn degraded(application: &Value) -> String {
    let resources = application.pointer("/status/resources").and_then(Value::as_array).into_iter().flatten();
    let failing = resources.filter(|resource| text(resource, "/health/status") == Some(DEGRADED)).map(|resource| {
        let place = [text(resource, "/namespace"), text(resource, "/name")].into_iter().flatten().collect::<Vec<_>>().join("/");
        let message = text(resource, "/health/message").map(|message| format!(" ({message})")).unwrap_or_default();
        format!("{} {place}{message}", text(resource, "/kind").unwrap_or_default())
    });
    let failing = failing.collect::<Vec<_>>().join(", ");
    let message = text(application, "/status/health/message").unwrap_or(if failing.is_empty() { UNHEALTHY } else { &failing });
    clip(message, MESSAGE_LIMIT)
}

pub(super) fn failure(application: &Value) -> Option<String> {
    let conditions = application.pointer("/status/conditions").and_then(Value::as_array).into_iter().flatten();
    let refused = conditions.filter_map(|condition| Some((text(condition, "/type").filter(|kind| kind.ends_with("Error"))?, text(condition, "/message").unwrap_or_default()))).next();
    let behind = text(application, "/status/sync/status") != Some(SYNCED);
    let retried = application.pointer("/status/operationState/retryCount").and_then(Value::as_i64).is_some_and(|count| count > 0);
    let reason = match refused {
        Some((kind, message)) => clip(&format!("{kind}: {message}"), MESSAGE_LIMIT),
        None if behind && operation_error(application, |_| true).is_some() => format!("sync failed: {}", operation_error(application, |_| true)?),
        None if behind && retried => format!("sync is retried: {}", clip(text(application, "/status/operationState/message").unwrap_or_default(), MESSAGE_LIMIT)),
        None if text(application, "/status/health/status") == Some(DEGRADED) => format!("{DEGRADED}: {}", degraded(application)),
        None => return None,
    };
    Some(format!("{}: {reason}", named(application)))
}
