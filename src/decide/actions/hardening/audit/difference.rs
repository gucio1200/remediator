use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::tools::posture::{Check, Posture, Workload};

pub const EMPTY_DIR: &str = "emptyDir";
const SIGNED_FIELDS: [&str; 5] = ["securityContext", "automountServiceAccountToken", "hostNetwork", "hostPID", "hostIPC"];
const LISTS: [&str; 2] = ["initContainers", "containers"];
pub const PROBE_LEAVES: [&str; 5] = ["seccompProfile.type", "runAsNonRoot", "allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities.drop"];
const POD_LEAVES: [&str; 2] = ["seccompProfile.type", "runAsNonRoot"];
pub const ADD_LEAF: &str = "capabilities.add";

pub fn check_value(check: Check, posture: &Posture) -> String {
    match check {
        Check::Seccomp => format!("{:?}", posture.seccomp),
        Check::RunAsNonRoot => format!("{:?}", posture.run_as_non_root),
        Check::PrivilegeEscalation => format!("{:?}", posture.allow_privilege_escalation),
        Check::Capabilities => {
            let dropped: BTreeSet<&String> = posture.dropped.iter().collect();
            format!("{dropped:?}")
        }
        Check::AddedCapabilities => {
            let added: BTreeSet<&String> = posture.added.iter().collect();
            format!("{added:?}")
        }
        Check::ReadOnlyRoot => format!("{:?}", posture.read_only_root),
        _ => String::new(),
    }
}

pub fn benign(leaf: &str, old: Option<&String>, new: Option<&String>, after: &BTreeMap<String, String>) -> bool {
    let (None, Some(new)) = (old, new) else {
        return false;
    };
    if leaf.starts_with("pod.volumes.") {
        return new == EMPTY_DIR;
    }
    leaf.contains(".mounts.") && after.get(&format!("pod.volumes.{new}")).is_some_and(|source| source == EMPTY_DIR)
}

fn fingerprint(pod: &Value) -> BTreeMap<String, String> {
    let mut trimmed = pod.clone();
    if let Some(map) = trimmed.as_object_mut() {
        for field in SIGNED_FIELDS {
            map.remove(field);
        }
        for list in LISTS {
            for container in map.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
                if let Some(container) = container.as_object_mut() {
                    container.remove("securityContext");
                }
            }
        }
    }
    let mut leaves = BTreeMap::new();
    keyed("pod", &trimmed, &mut leaves);
    leaves
}

fn keyed(prefix: &str, value: &Value, leaves: &mut BTreeMap<String, String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                keyed(&format!("{prefix}.{key}"), child, leaves);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let id = item.get("mountPath").or_else(|| item.get("name")).and_then(Value::as_str).map_or_else(|| index.to_string(), str::to_string);
                keyed(&format!("{prefix}[{id}]"), item, leaves);
            }
        }
        Value::Null => {}
        other => {
            leaves.insert(prefix.to_string(), other.to_string());
        }
    }
}

fn addition(leaf: &str) -> Option<String> {
    if let Some(rest) = leaf.strip_prefix("pod.volumes[") {
        return Some(format!("pod.volumes.{}", &rest[..rest.find(']')?]));
    }
    LISTS.iter().find_map(|list| {
        let rest = leaf.strip_prefix(&format!("pod.{list}["))?;
        let close = rest.find(']')?;
        let mount = rest[close + 1..].strip_prefix(".volumeMounts[")?;
        Some(format!("container.{}.mounts.{}", &rest[..close], &mount[..mount.find(']')?]))
    })
}

pub fn stray(old: &Workload, new: &Workload, old_leaves: &BTreeMap<String, String>, new_leaves: &BTreeMap<String, String>) -> Vec<String> {
    let before = fingerprint(&old.pod);
    let after = fingerprint(&new.pod);
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    names
        .into_iter()
        .filter(|leaf| before.get(*leaf) != after.get(*leaf))
        .filter(|leaf| before.contains_key(*leaf) || !addition(leaf).is_some_and(|signed| benign(&signed, old_leaves.get(&signed), new_leaves.get(&signed), new_leaves)))
        .cloned()
        .collect()
}

pub fn expected(leaf: &str) -> bool {
    if let Some(field) = leaf.strip_prefix("pod.securityContext.") {
        return POD_LEAVES.contains(&field);
    }
    if let Some((_, field)) = leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")) {
        return PROBE_LEAVES.contains(&field) || field == ADD_LEAF;
    }
    leaf == "pod.automountServiceAccountToken"
}
