mod exposure;
mod source;

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Container, PodSpec, Volume};
use serde_json::Value;

use super::pod::containers;
use crate::api::{TrialVolume, VolumeData, WorkloadRef};

pub use exposure::{Exposure, exposure, users};
pub use source::{DELETE, PROVISIONERS, Source, source};

const TRANSIENT: [&str; 7] = ["configMap", "secret", "projected", "downwardAPI", "emptyDir", "image", "ephemeral"];
const READ_ONLY: &str = "read-only file system";
pub const COPIES_OFF: &str = "trials may not copy volumes in this cluster";
const NFS_READ_ONLY: &str = "a trial mounts NFS read-only";

pub enum Plan {
    Mount(Box<Volume>),
    Copy(String),
    Skip(TrialVolume),
}

impl Plan {
    pub fn claim(&self) -> Option<&str> {
        match self {
            Plan::Copy(claim) => Some(claim),
            Plan::Mount(_) | Plan::Skip(_) => None,
        }
    }
}

pub fn plan(spec: &PodSpec, workload: &WorkloadRef, denied: Option<&str>) -> BTreeMap<String, Plan> {
    let persistent = persistent(spec, workload);
    let written: BTreeSet<String> = containers(spec).flat_map(|container| written(container, &persistent)).collect();
    let mut plans = BTreeMap::new();
    for (name, volume) in persistent {
        let skip = |claim: Option<String>, reason: &str| Plan::Skip(TrialVolume { name: name.clone(), claim, data: VolumeData::Empty, reason: Some(reason.to_string()) });
        let plan = match (volume.backing, denied) {
            (Backing::Nfs, None) => {
                let Some(mut mounted) = spec.volumes.iter().flatten().find(|declared| declared.name == name).cloned() else {
                    continue;
                };
                if let Some(nfs) = mounted.nfs.as_mut() {
                    nfs.read_only = Some(true);
                }
                Plan::Mount(Box::new(mounted))
            }
            _ if !written.contains(&name) => continue,
            (Backing::Claim(claim), None) => Plan::Copy(claim),
            (Backing::Claim(claim), Some(reason)) => skip(Some(claim), reason),
            (Backing::Nfs, Some(reason)) => skip(None, reason),
            (Backing::Other(kind), _) => skip(None, &format!("a trial cannot copy {kind} volumes")),
        };
        plans.insert(name, plan);
    }
    plans
}

pub fn mounts(plans: BTreeMap<String, Plan>, sources: &BTreeMap<String, Result<Source, String>>) -> (BTreeMap<String, Volume>, Vec<TrialVolume>) {
    let (mut real, mut recorded) = (BTreeMap::new(), Vec::new());
    for (name, plan) in plans {
        let volume = match plan {
            Plan::Skip(skipped) => skipped,
            Plan::Mount(volume) => {
                real.insert(name.clone(), *volume);
                TrialVolume { name, claim: None, data: VolumeData::ReadOnly, reason: Some(NFS_READ_ONLY.into()) }
            }
            Plan::Copy(claim) => match sources.get(&claim) {
                Some(Ok(source)) => {
                    real.insert(name.clone(), source.copy(&name));
                    TrialVolume { name, claim: Some(claim), data: VolumeData::Copy, reason: None }
                }
                refused => {
                    let reason = refused.and_then(|source| source.as_ref().err()).cloned();
                    TrialVolume { name, claim: Some(claim), data: VolumeData::Empty, reason }
                }
            },
        };
        recorded.push(volume);
    }
    (real, recorded)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Persistent {
    pub backing: Backing,
    pub read_only: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    Claim(String),
    Nfs,
    Other(String),
}

pub fn persistent(spec: &PodSpec, workload: &WorkloadRef) -> BTreeMap<String, Persistent> {
    let declared: BTreeSet<&str> = spec.volumes.iter().flatten().map(|volume| volume.name.as_str()).collect();
    let mut found: BTreeMap<String, Persistent> = spec.volumes.iter().flatten().filter_map(|volume| Some((volume.name.clone(), backing(volume)?))).collect();
    for mount in containers(spec).flat_map(|container| container.volume_mounts.iter().flatten()).filter(|mount| !declared.contains(mount.name.as_str())) {
        let claim = format!("{}-{}-0", mount.name, workload.name);
        found.insert(mount.name.clone(), Persistent { backing: Backing::Claim(claim), read_only: false });
    }
    found
}

fn backing(volume: &Volume) -> Option<Persistent> {
    let Value::Object(fields) = serde_json::to_value(volume).ok()? else {
        return None;
    };
    let (kind, source) = fields.into_iter().find(|(key, _)| key != "name")?;
    let backing = match kind.as_str() {
        transient if TRANSIENT.contains(&transient) => return None,
        "persistentVolumeClaim" => Backing::Claim(source.get("claimName").and_then(Value::as_str).unwrap_or_default().to_string()),
        "nfs" => Backing::Nfs,
        other => Backing::Other(other.to_string()),
    };
    Some(Persistent { backing, read_only: source.get("readOnly") == Some(&Value::Bool(true)) })
}

fn written(container: &Container, persistent: &BTreeMap<String, Persistent>) -> BTreeSet<String> {
    container
        .volume_mounts
        .iter()
        .flatten()
        .filter(|mount| mount.read_only != Some(true) && persistent.get(&mount.name).is_some_and(|volume| !volume.read_only))
        .map(|mount| mount.name.clone())
        .collect()
}

pub fn own_errors(pod: &PodSpec, container: &Container, lines: Vec<String>) -> Vec<String> {
    let nfs: BTreeSet<&str> = pod.volumes.iter().flatten().filter(|volume| volume.nfs.is_some()).map(|volume| volume.name.as_str()).collect();
    let paths: Vec<&str> =
        container.volume_mounts.iter().flatten().filter(|mount| nfs.contains(mount.name.as_str())).map(|mount| mount.mount_path.trim_end_matches('/')).filter(|path| !path.is_empty()).collect();
    lines
        .into_iter()
        .filter(|line| !line.to_ascii_lowercase().contains(READ_ONLY) || !paths.iter().any(|path| caused(line, path)))
        .collect()
}

fn caused(line: &str, path: &str) -> bool {
    let part_of_name = |character: char| character.is_alphanumeric() || matches!(character, '_' | '-' | '.');
    line.match_indices(path).any(|(at, found)| {
        let before = line[..at].chars().next_back();
        let after = line[at + found.len()..].chars().next();
        !before.is_some_and(|character| part_of_name(character) || character == '/') && !after.is_some_and(part_of_name)
    })
}

pub fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
pub mod tests;
