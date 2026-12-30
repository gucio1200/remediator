use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::changes::Bundle;
use super::difference::stray;
use super::ids::{Ids, common_id, derive_ids, numeric};
use super::patch::PATCH_LIMIT;
use super::place::Spot;
use super::render::{Rendered, Renderer};
use super::values::{merge, remove_at, set_at};
use super::volumes::Volumes;
use super::{Audit, Correction, ERROR_LIMIT, Slot, Subject};
use crate::api::{ValueChange, WritableDirectory};
use crate::decide::actions::hardening::provenance::Owned;
use crate::modules::platforms::release::{clip, dotted, pointer, read_by};
use crate::modules::platforms::{Place, Release};
use crate::tools::paths::TMP;
use crate::tools::posture::{self, Check, Posture, Workload};

const CORRECTION: &str = "correction of PR #";
const FURNISHED: &str = "writable temporary directory after PR #";
const ID_FIELDS: [&str; 3] = ["runAsUser", "runAsGroup", "fsGroup"];
const FS_GROUP: &str = "fsGroup";

pub fn corrected_pull(change: &ValueChange) -> Option<u64> {
    change.reason.strip_prefix(CORRECTION)?.parse().ok()
}

pub fn furnished_pull(change: &ValueChange) -> Option<u64> {
    change.reason.strip_prefix(FURNISHED)?.parse().ok()
}

#[derive(Default)]
pub struct Corrected {
    pub bundle: Bundle,
    pub leaves: BTreeMap<(String, String), String>,
    pub found: Vec<Correction>,
}

impl Corrected {
    fn add(&mut self, owned: &Owned, spot: Spot, id: u32, leaves: BTreeSet<(String, String)>) {
        let value = id.to_string();
        self.leaves.extend(leaves.into_iter().map(|leaf| (leaf, value.clone())));
        self.bundle.push(ValueChange { file: spot.file.clone(), document: spot.document.clone(), key: spot.key.clone(), value, reason: format!("{CORRECTION}{}", owned.pull) });
        self.found.push(Correction::Id { pull: owned.pull, file: spot.file, key: spot.key, from: scalar(&owned.value), to: id });
    }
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
    let search = Search { renderer, subject, own: &own, bare: &bare, ids: &ids };
    for (index, owned) in own.iter().enumerate() {
        match search.right_id(index, owned).await {
            Ok(Some((id, leaves))) => corrected.add(owned, Spot::at(source_place(release, &owned.file), subject.files, &owned.path), id, leaves),
            Ok(None) => {}
            Err(reason) => audit.notes.push(format!("{} keeps {}, which PR #{} set, because {reason}", dotted(&owned.path), scalar(&owned.value), owned.pull)),
        }
    }
    corrected
}

pub async fn writable_tmp(renderer: &Renderer<'_>, subject: &Subject<'_>, baseline: &Rendered, audit: &mut Audit) -> Corrected {
    let mut corrected = Corrected::default();
    let release = &subject.deployed.release;
    let own: Vec<&Owned> = subject.owned.iter().filter(|owned| owned.path.last().map(String::as_str) == Check::ReadOnlyRoot.field() && owned.value == true && current(release, owned) == Some(&owned.value)).collect();
    let pulls: BTreeSet<u64> = own.iter().map(|owned| owned.pull).collect();
    let volumes = Volumes { renderer, files: subject.files, deployed: subject.deployed, before: baseline };
    let (mut furnished, mut reserved): (BTreeSet<Slot>, BTreeSet<String>) = Default::default();
    for pull in pulls {
        let set: Vec<&Owned> = own.iter().copied().filter(|owned| owned.pull == pull).collect();
        let bare = match renderer.rendered(&restored(release, &set, None), &[]).await {
            Ok(bare) => bare,
            Err(error) => {
                audit.notes.push(format!("The read-only root filesystem PR #{pull} set is not looked at because the chart could not be rendered without it: {}", clip(&format!("{error:#}"), ERROR_LIMIT)));
                continue;
            }
        };
        for workload in baseline.workloads.iter().filter(|workload| subject.covers(&workload.key())) {
            let key = workload.key();
            let writable = |name: &str| bare.workload(&key).and_then(|before| before.posture(name)).is_some_and(|posture| posture.read_only_root != Some(true));
            let lacking = |name: &str| workload.posture(name).is_some_and(|posture| posture.lacks_temporary());
            let open: Vec<String> = workload.containers().into_iter().map(|container| container.name).filter(|name| writable(name) && lacking(name) && furnished.insert((key.clone(), Some(name.clone())))).collect();
            if open.is_empty() {
                continue;
            }
            let directories = open.iter().map(|container| WritableDirectory { container: container.clone(), path: TMP.into() }).collect();
            let changes = volumes.changes(&key, &directories, &mut reserved, &format!("{FURNISHED}{pull}")).await;
            match changes.and_then(|changes| if changes.iter().all(|change| change.value.chars().count() <= PATCH_LIMIT) { Ok(changes) } else { Err("the patch for it is too long".into()) }) {
                Ok(changes) => {
                    changes.into_iter().for_each(|change| corrected.bundle.push(change));
                    corrected.found.push(Correction::Temporary { pull, workload: key, containers: open });
                }
                Err(reason) => audit.notes.push(format!("{key} keeps the read-only root filesystem without a writable {TMP}, which PR #{pull} set, because {reason}")),
            }
        }
    }
    corrected
}

struct Search<'a> {
    renderer: &'a Renderer<'a>,
    subject: &'a Subject<'a>,
    own: &'a [&'a Owned],
    bare: &'a Rendered,
    ids: &'a BTreeMap<Slot, Ids>,
}

impl Search<'_> {
    async fn right_id(&self, index: usize, owned: &Owned) -> Result<Option<(u32, BTreeSet<(String, String)>)>, String> {
        let deployed = self.subject.deployed;
        let field = id_field(owned).unwrap_or_default();
        let written = source_place(&deployed.release, &owned.file);
        let readers = deployed.readers_of(written);
        if !readers.is_empty() {
            return Err(format!("{} {}, too", read_by(&readers), written.file));
        }
        let alone = self.renderer.rendered(&restored(&deployed.release, self.own, Some(index)), &[]).await;
        let alone = alone.map_err(|error| format!("the chart could not be rendered with it alone: {}", clip(&format!("{error:#}"), ERROR_LIMIT)))?;
        let Reach { slots, leaves } = id_slots(self.bare, &alone, field).ok_or_else(|| format!("it changes more than {field}"))?;
        if slots.iter().any(|slot| !self.subject.covers(&slot.0)) {
            return Ok(None);
        }
        if slots.is_empty() {
            return Err("no container takes its value".into());
        }
        let id = common_id(self.ids, &slots).ok_or_else(|| missing_id(self.ids, &slots))?;
        Ok((scalar(&owned.value) != id.to_string()).then_some((id, leaves)))
    }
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
