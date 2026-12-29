use serde_json::Value;

use crate::modules::platforms::release::{names_branch, text};

pub(super) const HELM: &str = "Helm";
const HEAD: &str = "HEAD";
pub(super) const OCI: &str = "oci://";
pub(super) const VALUES: &str = ".helm.valuesObject";

pub(super) fn sources(spec: &Value) -> Vec<(String, &Value)> {
    match spec.get("sources").and_then(Value::as_array) {
        Some(sources) if !sources.is_empty() => sources.iter().enumerate().map(|(index, source)| (format!("spec.sources[{index}]"), source)).collect(),
        _ => spec.get("source").map(|source| ("spec.source".to_string(), source)).into_iter().collect(),
    }
}

pub(super) fn source_kinds(application: &Value) -> Vec<&str> {
    let several = application.pointer("/status/sourceTypes").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    several.chain(text(application, "/status/sourceType")).collect()
}

pub(super) fn renders_charts(application: &Value) -> bool {
    source_kinds(application).contains(&HELM) || sources(&application["spec"]).iter().any(|(_, source)| text(source, "/chart").is_some_and(|chart| !chart.is_empty()))
}

pub(super) fn chart_repository(url: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    if url.contains("://") { url.to_string() } else { format!("{OCI}{url}") }
}

pub(super) fn elsewhere(source: &Value, branch: &str) -> Option<String> {
    let wanted = text(source, "/targetRevision").unwrap_or_default().trim();
    let followed = branch.is_empty() || wanted.is_empty() || wanted == HEAD || names_branch(wanted, branch);
    (!followed).then(|| format!("follows {wanted} and not the branch {branch}"))
}
