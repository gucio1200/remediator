use std::collections::{BTreeMap, BTreeSet};

use super::candidates::POD_FIELDS;
use super::difference::{ADD_LEAF, PROBE_LEAVES, benign, check_value, stray};
use super::render::Rendered;
use super::verdict::covers_tmp;
use super::{CONTAINER_CHECKS, Slot};
use crate::tools::posture::{self, Check, Workload};

pub const MARKER: (&str, &str) = ("seLinuxOptions.type", "remediator_probe_t");

#[derive(Clone, Debug, Default)]
pub struct Effect {
    pub pod: bool,
    pub container: bool,
    pub field: bool,
    pub extra: bool,
    pub workloads: BTreeSet<String>,
    pub contexts: BTreeSet<Slot>,
    pub changed: BTreeMap<Check, BTreeSet<Slot>>,
    pub tmp_mounts: BTreeSet<Slot>,
}

impl Effect {
    pub fn absorb(&mut self, other: Effect) {
        self.pod |= other.pod;
        self.container |= other.container;
        self.field |= other.field;
        self.extra |= other.extra;
        self.workloads.extend(other.workloads);
        self.contexts.extend(other.contexts);
        self.tmp_mounts.extend(other.tmp_mounts);
        for (check, slots) in other.changed {
            self.changed.entry(check).or_default().extend(slots);
        }
    }

    pub fn changed(&self, check: Check) -> BTreeSet<Slot> {
        self.changed.get(&check).cloned().unwrap_or_default()
    }
}

fn leaf_container(leaf: &str) -> Option<&str> {
    leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")).map(|(name, _)| name)
}

enum Leaf {
    Pod,
    Container,
    Field,
    Other,
}

fn leaf_kind(leaf: &str) -> Leaf {
    let probed = |field: &str| PROBE_LEAVES.contains(&field) || field == MARKER.0 || field == ADD_LEAF;
    if let Some(field) = leaf.strip_prefix("pod.securityContext.") {
        return if probed(field) { Leaf::Pod } else { Leaf::Other };
    }
    if let Some((_, field)) = leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".securityContext.")) {
        return if probed(field) { Leaf::Container } else { Leaf::Other };
    }
    if leaf.strip_prefix("pod.").is_some_and(|field| POD_FIELDS.contains(&field)) {
        return Leaf::Field;
    }
    Leaf::Other
}

pub fn effect(baseline: &Rendered, probed: &Rendered) -> Effect {
    let mut effect = Effect::default();
    let before: BTreeSet<String> = baseline.workloads.iter().map(Workload::key).collect();
    let after: BTreeSet<String> = probed.workloads.iter().map(Workload::key).collect();
    effect.extra = before != after;
    for old in &baseline.workloads {
        let key = old.key();
        let Some(new) = probed.workload(&key) else {
            continue;
        };
        let old_leaves = old.signature(&baseline.accounts);
        let new_leaves = new.signature(&probed.accounts);
        if !stray(old, new, &old_leaves, &new_leaves).is_empty() {
            effect.workloads.insert(key.clone());
            effect.extra = true;
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            effect.workloads.insert(key.clone());
            match leaf_kind(leaf) {
                Leaf::Pod => {
                    effect.pod = true;
                    effect.contexts.extend(old.containers().into_iter().map(|container| (key.clone(), Some(container.name))));
                }
                Leaf::Container => {
                    effect.container = true;
                    effect.contexts.extend(leaf_container(leaf).map(|name| (key.clone(), Some(name.to_string()))));
                }
                Leaf::Field => effect.field = true,
                Leaf::Other if benign(leaf, old_leaves.get(leaf), new_leaves.get(leaf), &new_leaves) => {}
                Leaf::Other => effect.extra = true,
            }
        }
        for container in old.containers() {
            let Some(after) = new.posture(&container.name) else {
                effect.extra = true;
                continue;
            };
            let before = posture::posture(&old.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            for check in CONTAINER_CHECKS {
                if check_value(check, &before) != check_value(check, &after) {
                    effect.changed.entry(check).or_default().insert(slot.clone());
                }
            }
            if !covers_tmp(&before) && covers_tmp(&after) {
                effect.tmp_mounts.insert(slot);
            }
        }
        if old.automount(&baseline.accounts) != new.automount(&probed.accounts) {
            effect.changed.entry(Check::ServiceAccountToken).or_default().insert((key.clone(), None));
        }
    }
    effect
}
