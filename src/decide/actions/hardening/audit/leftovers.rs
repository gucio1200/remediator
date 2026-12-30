use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::changes::{Bundle, Context};
use super::difference::EMPTY_DIR;
use super::patch::{PATCH_LIMIT, merge_pod, patch_value};
use super::verdict::covers_tmp;
use super::{Fixed, Slot};
use crate::api::ValueChange;
use crate::modules::platforms::Patching;
use crate::tools::paths::TMP;
use crate::tools::posture::{self, Check, Posture, RUNTIME_DEFAULT, Workload};
use crate::tools::workload::Builtin;

const TMP_VOLUME: &str = "tmp";

pub type Leftovers = BTreeMap<String, BTreeMap<Option<String>, BTreeSet<Check>>>;

impl Context<'_> {
    pub fn patches(&self, leftovers: Leftovers) -> (Bundle, Vec<String>) {
        let mut bundle = Bundle::default();
        let mut uncovered = Vec::new();
        for (key, containers) in leftovers {
            let refused = |reason: &str| -> Vec<String> {
                containers.iter().map(|(container, checks)| format!("{} and {reason}", missing_key(&key, container.as_deref(), checks))).collect()
            };
            let place = match &self.subject.deployed.patching {
                Patching::Allowed(place) => place,
                Patching::Refused(reason) => {
                    uncovered.extend(refused(reason));
                    continue;
                }
            };
            let Some(workload) = self.baseline.workload(&key) else {
                continue;
            };
            match self.workload_patches(workload, &containers) {
                Ok(values) => {
                    bundle.changes.extend(values.into_iter().map(|value| ValueChange {
                        file: place.file.clone(),
                        document: place.selector(self.subject.files),
                        key: place.root.clone(),
                        value,
                        reason: format!("{key} has no values key for these settings"),
                    }));
                    for (container, checks) in &containers {
                        bundle.fixed.extend(checks.iter().map(|check| Fixed { workload: key.clone(), container: container.clone(), check: *check }));
                    }
                }
                Err(reason) => uncovered.extend(refused(&reason)),
            }
        }
        (bundle, uncovered)
    }

    fn workload_patches(&self, workload: &Workload, containers: &BTreeMap<Option<String>, BTreeSet<Check>>) -> Result<Vec<String>, String> {
        let mut pieces: Vec<Map<String, Value>> = Vec::new();
        for (container, checks) in containers {
            pieces.push(match container {
                None => token_piece(checks),
                Some(name) => self.container_piece(workload, name, checks)?,
            });
        }
        let mut combined = Map::new();
        for piece in &pieces {
            merge_pod(&mut combined, piece);
        }
        if let Some(value) = patch_value(workload, combined) {
            return Ok(vec![value]);
        }
        let too_long = || format!("the post-renderer patch for {} is longer than {PATCH_LIMIT} characters", workload.key());
        pieces.into_iter().map(|pod| patch_value(workload, pod).ok_or_else(too_long)).collect()
    }

    fn container_piece(&self, workload: &Workload, name: &str, checks: &BTreeSet<Check>) -> Result<Map<String, Value>, String> {
        let key = workload.key();
        if Builtin::of(&workload.api_version, &workload.kind).is_none() {
            return Err(format!("a post-renderer patch would replace all containers of the custom resource {key}"));
        }
        let found = workload.containers().into_iter().find(|found| found.name == name).ok_or_else(|| format!("{name} is not in the rendered {key}"))?;
        let posture = posture::posture(&workload.pod, found.spec);
        let slot = (key, Some(name.to_string()));
        let mut pod = Map::new();
        let mut entry = Map::new();
        entry.insert("name".into(), Value::String(name.to_string()));
        if checks.contains(&Check::ReadOnlyRoot) && self.plan.tmp.contains(&slot) && !covers_tmp(&posture) {
            check_volumes(workload)?;
            entry.insert("volumeMounts".into(), json!([{"name": TMP_VOLUME, "mountPath": TMP}]));
            pod.insert("volumes".into(), json!([{"name": TMP_VOLUME, EMPTY_DIR: {}}]));
        }
        entry.insert("securityContext".into(), Value::Object(self.security_context(&slot, &posture, checks)));
        pod.insert(found.list.into(), Value::Array(vec![Value::Object(entry)]));
        Ok(pod)
    }

    fn security_context(&self, slot: &Slot, posture: &Posture, checks: &BTreeSet<Check>) -> Map<String, Value> {
        let mut context = Map::new();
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
                }
                Check::Capabilities => {
                    let mut capabilities = Map::new();
                    capabilities.insert("drop".into(), json!(["ALL"]));
                    let mut add = if checks.contains(&Check::AddedCapabilities) { Vec::new() } else { posture.added.clone() };
                    add.extend(self.plan.add_back.get(slot).into_iter().flatten().filter(|capability| !posture.added.contains(capability)).cloned());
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
        context
    }
}

fn missing_key(workload: &str, container: Option<&str>, checks: &BTreeSet<Check>) -> String {
    let names: Vec<&str> = checks.iter().map(|check| check.field().unwrap_or_default()).collect();
    match container {
        Some(name) => format!("no values key of the chart sets {} for {name} in {workload}", names.join(", ")),
        None => format!("no values key of the chart sets {} for {workload}", names.join(", ")),
    }
}

fn token_piece(checks: &BTreeSet<Check>) -> Map<String, Value> {
    let mut pod = Map::new();
    if checks.contains(&Check::ServiceAccountToken) {
        pod.insert("automountServiceAccountToken".into(), Value::Bool(false));
    }
    pod
}

fn check_volumes(workload: &Workload) -> Result<(), String> {
    let volumes = workload.pod.get("volumes").and_then(Value::as_array).cloned().unwrap_or_default();
    if volumes.iter().any(|volume| volume.get("name").and_then(Value::as_str) == Some(TMP_VOLUME)) {
        return Err(format!("{} already has a volume named {TMP_VOLUME}", workload.key()));
    }
    Ok(())
}
