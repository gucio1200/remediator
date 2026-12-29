use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::changes::Bundle;
use super::difference::stray;
use super::ids::{Ids, common_id, derive_ids, numeric};
use super::place::Spot;
use super::render::{Rendered, Renderer};
use super::values::{merge, remove_at, set_at};
use super::{Audit, Correction, ERROR_LIMIT, Slot, Subject};
use crate::api::ValueChange;
use crate::decide::actions::hardening::provenance::Owned;
use crate::modules::platforms::release::{clip, dotted, pointer, read_by};
use crate::modules::platforms::{Place, Release};
use crate::tools::posture::{self, Posture, Workload};

const CORRECTION: &str = "correction of PR #";
const ID_FIELDS: [&str; 3] = ["runAsUser", "runAsGroup", "fsGroup"];
const FS_GROUP: &str = "fsGroup";

pub fn corrected_pull(change: &ValueChange) -> Option<u64> {
    change.reason.strip_prefix(CORRECTION)?.parse().ok()
}

#[derive(Default)]
pub struct Corrected {
    pub bundle: Bundle,
    pub leaves: BTreeMap<(String, String), String>,
    pub found: Vec<Correction>,
}

pub async fn corrections(renderer: &Renderer<'_>, subject: &Subject<'_>, audit: &mut Audit) -> Corrected {
    let mut corrected = Corrected::default();
    let release = &subject.deployed.release;
    let own: Vec<&Owned> = subject.owned.iter().filter(|owned| id_field(owned).is_some() && current(release, owned) == Some(&owned.value)).collect();
    if own.is_empty() {
        return corrected;
    }
    let bare = match renderer.rendered(&restored(release, &own, None), &[]).await {
        Ok(bare) => bare,
        Err(error) => {
            audit.notes.push(format!("No run-as id an earlier pull request set is corrected because the chart could not be rendered without them: {}", clip(&format!("{error:#}"), ERROR_LIMIT)));
            return corrected;
        }
    };
    let ids = derive_ids(&bare, subject.images).await;
    for (index, owned) in own.iter().enumerate() {
        let field = id_field(owned).unwrap_or_default();
        let written = source_place(release, &owned.file);
        let spot = Spot::at(written, subject.files, &owned.path);
        let from = scalar(&owned.value);
        let shown = dotted(&owned.path);
        let kept = |reason: String| format!("{shown} keeps {from}, which PR #{} set, because {reason}", owned.pull);
        let readers = subject.deployed.readers_of(written);
        if !readers.is_empty() {
            audit.notes.push(kept(format!("{} {}, too", read_by(&readers), written.file)));
            continue;
        }
        let alone = match renderer.rendered(&restored(release, &own, Some(index)), &[]).await {
            Ok(alone) => alone,
            Err(error) => {
                audit.notes.push(kept(format!("the chart could not be rendered with it alone: {}", clip(&format!("{error:#}"), ERROR_LIMIT))));
                continue;
            }
        };
        let Some(Reach { slots, leaves }) = id_slots(&bare, &alone, field) else {
            audit.notes.push(kept(format!("it changes more than {field}")));
            continue;
        };
        if slots.iter().any(|slot| subject.scope.is_some_and(|scope| scope != slot.0)) {
            continue;
        }
        if slots.is_empty() {
            audit.notes.push(kept("no container takes its value".into()));
            continue;
        }
        let Some(id) = common_id(&ids, &slots) else {
            audit.notes.push(kept(missing_id(&ids, &slots)));
            continue;
        };
        let value = id.to_string();
        if from == value {
            continue;
        }
        corrected.leaves.extend(leaves.into_iter().map(|leaf| (leaf, value.clone())));
        corrected.bundle.push(ValueChange { file: spot.file.clone(), document: spot.document.clone(), key: spot.key.clone(), value, reason: format!("{CORRECTION}{}", owned.pull) });
        corrected.found.push(Correction { pull: owned.pull, file: spot.file, key: spot.key, from, to: id });
    }
    corrected
}

fn id_field(owned: &Owned) -> Option<&'static str> {
    let field = ID_FIELDS.into_iter().find(|field| owned.path.last().is_some_and(|last| last == field))?;
    numeric(&scalar(&owned.value)).map(|_| field)
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

fn current<'r>(release: &'r Release, owned: &Owned) -> Option<&'r Value> {
    release.sources.iter().rev().find(|source| source.place.file == owned.file)?.values.pointer(&pointer(&owned.path))
}

fn restored(release: &Release, own: &[&Owned], keep: Option<usize>) -> Value {
    let mut merged = Value::Object(Map::new());
    for source in &release.sources {
        let mut values = source.values.clone();
        for (_, owned) in own.iter().enumerate().filter(|(index, owned)| keep != Some(*index) && owned.file == source.place.file) {
            match &owned.before {
                Some(before) => set_at(&mut values, &owned.path, before.clone()),
                None => remove_at(&mut values, &owned.path),
            }
        }
        merge(&mut merged, &values);
    }
    merged
}

fn source_place<'r>(release: &'r Release, file: &str) -> &'r Place {
    release.sources.iter().rev().map(|source| &source.place).find(|place| place.file == file).unwrap_or(&release.overrides)
}

fn id_value(field: &str, posture: &Posture) -> Option<i64> {
    if field == "runAsUser" { posture.run_as_user } else { posture.run_as_group }
}

struct Reach {
    slots: BTreeSet<Slot>,
    leaves: BTreeSet<(String, String)>,
}

fn id_slots(bare: &Rendered, alone: &Rendered, field: &str) -> Option<Reach> {
    let before: BTreeSet<String> = bare.workloads.iter().map(Workload::key).collect();
    let after: BTreeSet<String> = alone.workloads.iter().map(Workload::key).collect();
    if before != after {
        return None;
    }
    let pod_leaf = format!("pod.securityContext.{field}");
    let container_leaf = |leaf: &str| leaf.strip_prefix("container.").and_then(|rest| rest.strip_suffix(&format!(".securityContext.{field}"))).is_some_and(|name| !name.contains('.'));
    let mut slots = BTreeSet::new();
    let mut leaves = BTreeSet::new();
    for old in &bare.workloads {
        let key = old.key();
        let new = alone.workload(&key)?;
        let old_leaves = old.signature(&bare.accounts);
        let new_leaves = new.signature(&alone.accounts);
        if !stray(old, new, &old_leaves, &new_leaves).is_empty() {
            return None;
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            if *leaf != pod_leaf && !container_leaf(leaf) {
                return None;
            }
            leaves.insert((key.clone(), leaf.clone()));
        }
        for container in old.containers() {
            let reached = if field == FS_GROUP {
                old_leaves.get(&pod_leaf) != new_leaves.get(&pod_leaf)
            } else {
                id_value(field, &posture::posture(&old.pod, container.spec)) != id_value(field, &new.posture(&container.name)?)
            };
            if reached {
                slots.insert((key.clone(), Some(container.name.clone())));
            }
        }
    }
    Some(Reach { slots, leaves })
}

fn missing_id(ids: &BTreeMap<Slot, Ids>, slots: &BTreeSet<Slot>) -> String {
    for slot in slots {
        if let Some(Ids::Nothing(reason)) = ids.get(slot) {
            let who = slot.1.as_deref().map_or_else(|| slot.0.clone(), |name| format!("{name} in {}", slot.0));
            return format!("the evidence gives no id for {who}: {reason}");
        }
    }
    "the containers it reaches have different ids".into()
}
