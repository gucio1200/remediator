use std::collections::BTreeSet;

use serde_json::Value;

use crate::api::WorkloadRef;
use crate::modules::platforms::release::known_workload;

pub(super) fn inventory(application: &Value) -> Vec<WorkloadRef> {
    let found: BTreeSet<WorkloadRef> = kept(application).filter_map(workload_of).collect();
    found.into_iter().collect()
}

pub(super) fn kept(application: &Value) -> impl Iterator<Item = &Value> {
    let resources = application.pointer("/status/resources").and_then(Value::as_array).into_iter().flatten();
    resources.filter(|resource| !["hook", "requiresPruning"].iter().any(|field| resource.get(field).and_then(Value::as_bool) == Some(true)))
}

pub(super) fn workload_of(resource: &Value) -> Option<WorkloadRef> {
    let field = |name: &str| resource.get(name).and_then(Value::as_str).unwrap_or_default();
    known_workload(field("group"), field("version"), field("kind"), field("namespace"), field("name"))
}
