use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::PodSpec;
use serde_json::{Map, Value, json};

use super::changes::Bundle;
use super::chart::Chart;
use super::difference::{benign, stray};
use super::patch::pod_patch;
use super::place::{Spot, place};
use super::render::{Rendered, Renderer};
use super::values::merge;
use super::verify::applied;
use crate::api::{ValueChange, WritableDirectory};
use crate::modules::platforms::{Deployed, Patching};
use crate::tools::posture::Workload;
use crate::tools::repo::Files;
use crate::tools::trial;
use crate::tools::workload::Builtin;
use crate::tools::yamledit;

const CONTAINERS: &str = "containers";
const INIT_CONTAINERS: &str = "initContainers";
const PERSISTENCE: &str = "persistence";
const CONTROLLERS: &str = "controllers";
const VOLUMES: &str = "volumes";
const VOLUME_MOUNTS: &str = "volumemounts";
const APPEND: &str = "[+]";
const NAME_LIMIT: usize = 50;
const MAX_RENDERS: usize = 12;
const MAX_DEPTH: usize = 8;

type Path = Vec<String>;
type Entry = (Path, &'static str, String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    pub list: &'static str,
    pub container: String,
    pub path: String,
    pub volume: String,
}

pub struct Volumes<'a> {
    pub renderer: &'a Renderer<'a>,
    pub files: &'a Files,
    pub deployed: &'a Deployed,
    pub before: &'a Rendered,
}

pub async fn empty_volumes(chart: &dyn Chart, files: &Files, deployed: &Deployed, workload: &str, directories: &BTreeSet<WritableDirectory>, reserved: &mut BTreeSet<String>, reason: &str) -> Result<Result<Vec<ValueChange>, String>> {
    let renderer = Renderer::new(chart, deployed);
    let before = renderer.rendered(&deployed.release.merged(), &[]).await.context("the chart could not be rendered with the release values")?;
    Ok(Volumes { renderer: &renderer, files, deployed, before: &before }.changes(workload, directories, reserved, reason).await)
}

pub fn mounts(spec: &PodSpec, directories: &BTreeSet<WritableDirectory>, reserved: &BTreeSet<String>) -> Result<Vec<Mount>, String> {
    let containers = || spec.init_containers.iter().flatten().chain(&spec.containers);
    let own = |directory: &WritableDirectory| {
        let mut mounts = containers().filter(|container| container.name == directory.container).flat_map(|container| container.volume_mounts.iter().flatten());
        mounts.find(|mount| mount.mount_path.trim_end_matches('/') == directory.path).map(|mount| format!("{} mounts {} on {} already", directory.container, mount.name, directory.path))
    };
    if let Some(used) = directories.iter().find_map(own) {
        return Err(used);
    }
    let mounted = containers().flat_map(|container| container.volume_mounts.iter().flatten()).map(|mount| mount.name.clone());
    let mut taken: BTreeSet<String> = spec.volumes.iter().flatten().map(|volume| volume.name.clone()).chain(mounted).chain(reserved.iter().cloned()).collect();
    let mut found = Vec::new();
    for WritableDirectory { container, path } in directories {
        let (short, long) = (slug(path), slug(&format!("{container}-{path}")));
        let numbered = (2..).map(|number| format!("{long}-{number}"));
        let volume = [short, long.clone()].into_iter().chain(numbered).find(|name| !name.is_empty() && !taken.contains(name)).unwrap_or_default();
        let starts = spec.init_containers.iter().flatten().any(|init| init.name == *container);
        taken.insert(volume.clone());
        found.push(Mount { list: if starts { INIT_CONTAINERS } else { CONTAINERS }, container: container.clone(), path: path.clone(), volume });
    }
    Ok(found)
}

impl Volumes<'_> {
    pub async fn changes(&self, workload: &str, directories: &BTreeSet<WritableDirectory>, reserved: &mut BTreeSet<String>, reason: &str) -> Result<Vec<ValueChange>, String> {
        let known = self.before.workload(workload).ok_or_else(|| format!("the chart renders no {workload}"))?;
        let spec = trial::pod_spec(&known.pod).map_err(|error| format!("the pod of {workload} cannot be read: {error:#}"))?;
        let mut values = self.renderer.chart.defaults().clone();
        merge(&mut values, &self.deployed.release.merged());
        reserved.extend(values.get(PERSISTENCE).and_then(Value::as_object).into_iter().flat_map(|entries| entries.keys().cloned()));
        let mounts = mounts(&spec, directories, reserved)?;
        reserved.extend(mounts.iter().map(|mount| mount.volume.clone()));
        match self.through_values(workload, &values, &mounts, reason).await {
            Some(changes) => Ok(changes),
            None => self.patch(known, &mounts, reason),
        }
    }

    async fn through_values(&self, workload: &str, values: &Value, mounts: &[Mount], reason: &str) -> Option<Vec<ValueChange>> {
        let mut bundle = Bundle::default();
        let mut renders = 0;
        for (index, mount) in mounts.iter().enumerate() {
            let mut fitting = None;
            for step in options(values, mount).iter().filter_map(|entries| self.step(entries, reason)) {
                renders += 1;
                if renders > MAX_RENDERS {
                    return None;
                }
                let tried = bundle.merged(&step);
                if let Ok(after) = applied(self.renderer, self.files, self.deployed, &tried).await
                    && exact(self.before, &after, workload, &mounts[..=index])
                {
                    fitting = Some(tried);
                    break;
                }
            }
            bundle = fitting?;
        }
        Some(bundle.changes)
    }

    fn step(&self, entries: &[Entry], reason: &str) -> Option<Bundle> {
        let mut step = Bundle::default();
        for (path, suffix, value) in entries {
            let Spot { file, document, key } = Spot::at(place(self.deployed, path).ok()?, self.files, path);
            step.push(ValueChange { file, document, key: format!("{key}{suffix}"), value: value.clone(), reason: reason.into() });
        }
        Some(step)
    }

    fn patch(&self, workload: &Workload, mounts: &[Mount], reason: &str) -> Result<Vec<ValueChange>, String> {
        let place = match &self.deployed.patching {
            Patching::Allowed(place) => place,
            Patching::Refused(reason) => return Err(reason.clone()),
        };
        if Builtin::of(&workload.api_version, &workload.kind).is_none() {
            return Err(format!("a patch would replace all containers of the custom resource {}", workload.key()));
        }
        let value = pod_patch(&workload.api_version, &workload.kind, &workload.name, workload.path, pod(mounts)).ok_or_else(|| format!("no patch of {} can name these directories", workload.key()))?;
        Ok(vec![ValueChange { file: place.file.clone(), document: place.selector(self.files), key: place.root.clone(), value, reason: reason.into() }])
    }
}

fn slug(text: &str) -> String {
    let flat: String = text.to_ascii_lowercase().chars().map(|letter| if letter.is_ascii_alphanumeric() { letter } else { '-' }).collect();
    let words: Vec<&str> = flat.split('-').filter(|word| !word.is_empty()).collect();
    words.join("-").chars().take(NAME_LIMIT).collect::<String>().trim_end_matches('-').to_string()
}

fn options(values: &Value, mount: &Mount) -> Vec<Vec<Entry>> {
    let path = yamledit::scalar(&mount.path);
    let volume = yamledit::scalar(&mount.volume);
    let entry = |mounts: String| vec![(vec![PERSISTENCE.to_string(), mount.volume.clone()], "", format!("{{type: emptyDir, {mounts}}}"))];
    let controllers = values.get(CONTROLLERS).and_then(Value::as_object);
    let mut options = Vec::new();
    if controllers.is_some() || values.get(PERSISTENCE).is_some_and(Value::is_object) {
        options.push(entry(format!("globalMounts: [{{path: {path}}}]")));
    }
    for (controller, body) in controllers.into_iter().flatten() {
        if body.get(mount.list).is_some_and(|containers| containers.get(&mount.container).is_some()) {
            options.push(entry(format!("advancedMounts: {{{}: {{{}: [{{path: {path}}}]}}}}", yamledit::scalar(controller), yamledit::scalar(&mount.container))));
        }
    }
    for (volumes, mounts) in lists(values) {
        options.push(vec![(volumes, APPEND, format!("{{name: {volume}, emptyDir: {{}}}}")), (mounts, APPEND, format!("{{name: {volume}, mountPath: {path}}}"))]);
    }
    options
}

fn lists(values: &Value) -> Vec<(Path, Path)> {
    let (mut volumes, mut mounts) = (Vec::new(), Vec::new());
    collect(values, &mut Vec::new(), &mut volumes, &mut mounts);
    let near = |mounts: Path| {
        let (own, parent) = mounts.split_last()?;
        let fit = |volumes: &&Path| (stem(volumes.last().unwrap_or(own), VOLUMES) != stem(own, VOLUME_MOUNTS), Reverse(volumes.len()));
        let nearest = volumes.iter().filter(|volumes| volumes.split_last().is_some_and(|(_, above)| parent.starts_with(above))).min_by_key(fit)?.clone();
        Some((nearest, mounts))
    };
    let mut pairs: Vec<(Path, Path)> = mounts.into_iter().filter_map(near).collect();
    pairs.sort_by_key(|(_, mounts)| mounts.len());
    pairs
}

fn stem(key: &str, suffix: &str) -> Option<String> {
    key.to_ascii_lowercase().strip_suffix(suffix).map(str::to_string)
}

fn collect(node: &Value, path: &mut Path, volumes: &mut Vec<Path>, mounts: &mut Vec<Path>) {
    for (key, child) in node.as_object().into_iter().flatten() {
        path.push(key.clone());
        if child.is_object() && path.len() < MAX_DEPTH {
            collect(child, path, volumes, mounts);
        } else if child.is_array() || child.is_null() {
            if stem(key, VOLUME_MOUNTS).is_some() {
                mounts.push(path.clone());
            } else if stem(key, VOLUMES).is_some() {
                volumes.push(path.clone());
            }
        }
        path.pop();
    }
}

fn exact(before: &Rendered, after: &Rendered, workload: &str, mounts: &[Mount]) -> bool {
    let wanted: BTreeSet<(String, String)> = mounts.iter().map(|mount| (mount.container.clone(), mount.path.clone())).collect();
    let same = before.objects == after.objects && after.invalid.iter().all(|problem| before.invalid.contains(problem));
    same && before.workloads.iter().all(|old| {
        let key = old.key();
        let added = after.workload(&key).and_then(|new| additions(before, after, old, new));
        added.is_some_and(|added| if key == workload { added == wanted } else { added.is_empty() })
    })
}

fn additions(before: &Rendered, after: &Rendered, old: &Workload, new: &Workload) -> Option<BTreeSet<(String, String)>> {
    let (previous, current) = (old.signature(&before.accounts), new.signature(&after.accounts));
    if !stray(old, new, &previous, &current).is_empty() {
        return None;
    }
    let leaves: BTreeSet<&String> = previous.keys().chain(current.keys()).collect();
    let mut found = BTreeSet::new();
    for leaf in leaves.into_iter().filter(|leaf| previous.get(*leaf) != current.get(*leaf)) {
        if !benign(leaf, previous.get(leaf), current.get(leaf), &current) {
            return None;
        }
        found.extend(leaf.strip_prefix("container.").and_then(|rest| rest.split_once(".mounts.")).map(|(container, path)| (container.to_string(), path.to_string())));
    }
    (mounted(new) == mounted(old) + found.len()).then_some(found)
}

fn mounted(workload: &Workload) -> usize {
    workload.containers().iter().filter_map(|container| container.spec.get("volumeMounts")?.as_array()).map(Vec::len).sum()
}

fn pod(mounts: &[Mount]) -> Map<String, Value> {
    let mut containers: BTreeMap<(&str, &str), Vec<Value>> = BTreeMap::new();
    for mount in mounts {
        containers.entry((mount.list, &mount.container)).or_default().push(json!({"name": mount.volume, "mountPath": mount.path}));
    }
    let mut lists: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for ((list, name), mounts) in containers {
        lists.entry(list).or_default().push(json!({"name": name, "volumeMounts": mounts}));
    }
    let volumes = mounts.iter().map(|mount| json!({"name": mount.volume, "emptyDir": {}})).collect();
    lists.into_iter().map(|(list, entries)| (list.to_string(), Value::Array(entries))).chain([(VOLUMES.to_string(), Value::Array(volumes))]).collect()
}
