use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde_json::{Map, Value, json};

use super::changes::{Bundle, Context};
use super::difference::EMPTY_DIR;
use super::verdict::covers_tmp;
use super::{Fixed, TMP};
use crate::api::ValueChange;
use crate::modules::platforms::Patching;
use crate::tools::posture::{self, Check, RUNTIME_DEFAULT, Workload};
use crate::tools::workload::{self, Builtin};

pub const PATCH_LIMIT: usize = 500;
const TMP_VOLUME: &str = "tmp";

pub type Leftovers = BTreeMap<String, BTreeMap<Option<String>, BTreeSet<Check>>>;

impl Context<'_> {
    pub fn patches(&self, leftovers: Leftovers) -> (Bundle, Vec<String>) {
        let mut bundle = Bundle::default();
        let mut uncovered = Vec::new();
        for (key, containers) in leftovers {
            let describe = |container: &Option<String>, checks: &BTreeSet<Check>| -> String {
                let names: Vec<&str> = checks.iter().map(|check| check.field().unwrap_or_default()).collect();
                match container {
                    Some(name) => format!("no values key of the chart sets {} for {name} in {key}", names.join(", ")),
                    None => format!("no values key of the chart sets {} for {key}", names.join(", ")),
                }
            };
            let place = match &self.subject.deployed.patching {
                Patching::Allowed(place) => place,
                Patching::Refused(reason) => {
                    uncovered.extend(containers.iter().map(|(container, checks)| format!("{} and {reason}", describe(container, checks))));
                    continue;
                }
            };
            let Some(workload) = self.baseline.workload(&key) else {
                continue;
            };
            match self.workload_patches(workload, &containers) {
                Ok(values) => {
                    for value in values {
                        bundle.changes.push(ValueChange {
                            file: place.file.clone(),
                            document: place.selector(self.subject.files),
                            key: place.root.clone(),
                            value,
                            reason: format!("{key} has no values key for these settings"),
                        });
                    }
                    for (container, checks) in &containers {
                        bundle.fixed.extend(checks.iter().map(|check| Fixed { workload: key.clone(), container: container.clone(), check: *check }));
                    }
                }
                Err(reason) => uncovered.extend(containers.iter().map(|(container, checks)| format!("{} and {reason}", describe(container, checks)))),
            }
        }
        (bundle, uncovered)
    }

    fn workload_patches(&self, workload: &Workload, containers: &BTreeMap<Option<String>, BTreeSet<Check>>) -> Result<Vec<String>, String> {
        let key = workload.key();
        let mut pieces: Vec<Map<String, Value>> = Vec::new();
        for (container, checks) in containers {
            let mut pod = Map::new();
            match container {
                None => {
                    if checks.contains(&Check::ServiceAccountToken) {
                        pod.insert("automountServiceAccountToken".into(), Value::Bool(false));
                    }
                }
                Some(name) => {
                    if Builtin::of(&workload.api_version, &workload.kind).is_none() {
                        return Err(format!("a post-renderer patch would replace all containers of the custom resource {key}"));
                    }
                    let found = workload.containers().into_iter().find(|found| &found.name == name).ok_or_else(|| format!("{name} is not in the rendered {key}"))?;
                    let slot = (key.clone(), Some(name.clone()));
                    let posture = posture::posture(&workload.pod, found.spec);
                    let mut context = Map::new();
                    let mut entry = Map::new();
                    entry.insert("name".into(), Value::String(name.clone()));
                    for check in checks {
                        match check {
                            Check::Seccomp => {
                                context.insert("seccompProfile".into(), json!({"type": RUNTIME_DEFAULT}));
                            }
                            Check::RunAsNonRoot => {
                                context.insert("runAsNonRoot".into(), Value::Bool(true));
                            }
                            Check::PrivilegeEscalation => {
                                context.insert("allowPrivilegeEscalation".into(), Value::Bool(false));
                            }
                            Check::ReadOnlyRoot => {
                                context.insert("readOnlyRootFilesystem".into(), Value::Bool(true));
                                if self.plan.tmp.contains(&slot) && !covers_tmp(&posture) {
                                    let volumes = workload.pod.get("volumes").and_then(Value::as_array).cloned().unwrap_or_default();
                                    if volumes.iter().any(|volume| volume.get("name").and_then(Value::as_str) == Some(TMP_VOLUME)) {
                                        return Err(format!("{key} already has a volume named {TMP_VOLUME}"));
                                    }
                                    entry.insert("volumeMounts".into(), json!([{"name": TMP_VOLUME, "mountPath": TMP}]));
                                    pod.insert("volumes".into(), json!([{"name": TMP_VOLUME, EMPTY_DIR: {}}]));
                                }
                            }
                            Check::Capabilities => {
                                let mut capabilities = Map::new();
                                capabilities.insert("drop".into(), json!(["ALL"]));
                                let mut add = if checks.contains(&Check::AddedCapabilities) { Vec::new() } else { posture.added.clone() };
                                add.extend(self.plan.add_back.get(&slot).into_iter().flatten().filter(|capability| !posture.added.contains(capability)).cloned());
                                if !add.is_empty() {
                                    capabilities.insert("add".into(), json!(add));
                                }
                                context.insert("capabilities".into(), Value::Object(capabilities));
                            }
                            Check::AddedCapabilities => {
                                if let Some(capabilities) = context.entry("capabilities").or_insert_with(|| json!({})).as_object_mut() {
                                    capabilities.insert("add".into(), json!([]));
                                }
                            }
                            _ => {}
                        }
                    }
                    entry.insert("securityContext".into(), Value::Object(context));
                    pod.insert(found.list.into(), Value::Array(vec![Value::Object(entry)]));
                }
            }
            pieces.push(pod);
        }
        let mut combined = Map::new();
        for piece in &pieces {
            merge_pod(&mut combined, piece);
        }
        if let Some(value) = patch_value(workload, combined) {
            return Ok(vec![value]);
        }
        pieces.into_iter().map(|pod| patch_value(workload, pod).ok_or_else(|| format!("the post-renderer patch for {key} is longer than {PATCH_LIMIT} characters"))).collect()
    }
}

fn patch_value(workload: &Workload, pod: Map<String, Value>) -> Option<String> {
    let mut spec = Value::Object(pod);
    for step in workload.path.iter().rev() {
        let mut wrapper = Map::new();
        wrapper.insert((*step).to_string(), spec);
        spec = Value::Object(wrapper);
    }
    let mut patch = Map::new();
    patch.insert("apiVersion".into(), Value::String(workload.api_version.clone()));
    patch.insert("kind".into(), Value::String(workload.kind.clone()));
    patch.insert("metadata".into(), json!({"name": workload.name}));
    if let Value::Object(body) = spec {
        patch.extend(body);
    }
    let text = serde_json::to_string(&Value::Object(patch)).ok()?;
    let target = serde_json::to_string(&json!({"kind": workload.kind, "name": workload.name})).ok()?;
    let value = format!("{{kustomize: {{patches: [{{target: {target}, patch: '{text}'}}]}}}}");
    (value.chars().count() <= PATCH_LIMIT && !text.contains('\'')).then_some(value)
}

fn merge_pod(pod: &mut Map<String, Value>, piece: &Map<String, Value>) {
    for (key, value) in piece {
        match (pod.get_mut(key), value) {
            (Some(Value::Array(items)), Value::Array(more)) => {
                for item in more {
                    if !items.contains(item) {
                        items.push(item.clone());
                    }
                }
            }
            _ => {
                pod.insert(key.clone(), value.clone());
            }
        }
    }
}

pub fn rewrite_patch(value: &str, edit: impl FnOnce(&mut Map<String, Value>) -> bool) -> Option<String> {
    let renderer: Value = serde_saphyr::from_str(value).ok()?;
    let patch = renderer.pointer("/kustomize/patches/0")?;
    let target = patch.get("target")?;
    let mut body: Value = serde_json::from_str(patch.get("patch")?.as_str()?).ok()?;
    let pod = workload::pod_path(&body)?.iter().try_fold(&mut body, |node, step| node.get_mut(*step))?.as_object_mut()?;
    if !edit(pod) {
        return None;
    }
    let text = serde_json::to_string(&body).ok()?;
    let target = serde_json::to_string(target).ok()?;
    let value = format!("{{kustomize: {{patches: [{{target: {target}, patch: '{text}'}}]}}}}");
    (value.chars().count() <= PATCH_LIMIT && !text.contains('\'')).then_some(value)
}

pub fn is_patch(change: &ValueChange) -> bool {
    describe_patch(&change.value).is_some()
}

pub fn describe_patch(value: &str) -> Option<(String, String, Vec<String>)> {
    let renderer: Value = serde_saphyr::from_str(value).ok()?;
    let patch = renderer.pointer("/kustomize/patches/0")?;
    let kind = patch.pointer("/target/kind")?.as_str()?.to_string();
    let name = patch.pointer("/target/name")?.as_str()?.to_string();
    let body: Value = serde_json::from_str(patch.get("patch")?.as_str()?).ok()?;
    let pod = workload::pod_path(&body)?.iter().try_fold(&body, |node, step| node.get(step))?;
    let mut settings = Vec::new();
    if pod.get("automountServiceAccountToken").and_then(Value::as_bool) == Some(false) {
        settings.push("automountServiceAccountToken to false".to_string());
    }
    for list in ["initContainers", "containers"] {
        for entry in pod.get(list).and_then(Value::as_array).into_iter().flatten() {
            let container = entry.get("name").and_then(Value::as_str).unwrap_or_default();
            let mut leaves = BTreeMap::new();
            flatten_leaves("", entry.get("securityContext"), &mut leaves);
            for (leaf, setting) in leaves {
                settings.push(format!("{leaf} to {setting} for {container}"));
            }
            if entry.get("volumeMounts").is_some() {
                settings.push(format!("an emptyDir on {TMP} for {container}"));
            }
        }
    }
    Some((kind, name, settings))
}

fn flatten_leaves(prefix: &str, value: Option<&Value>, leaves: &mut BTreeMap<String, String>) {
    match value {
        Some(Value::Object(map)) => {
            for (key, child) in map {
                let path = if prefix.is_empty() { key.clone() } else { format!("{prefix}.{key}") };
                flatten_leaves(&path, Some(child), leaves);
            }
        }
        Some(Value::Array(items)) => {
            let names: Vec<String> = items.iter().map(|item| item.as_str().map_or_else(|| item.to_string(), str::to_string)).collect();
            leaves.insert(prefix.to_string(), format!("[{}]", names.join(", ")));
        }
        Some(Value::String(text)) => {
            leaves.insert(prefix.to_string(), text.clone());
        }
        Some(other) if !other.is_null() => {
            leaves.insert(prefix.to_string(), other.to_string());
        }
        _ => {}
    }
}
