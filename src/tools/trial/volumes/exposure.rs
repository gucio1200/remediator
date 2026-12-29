use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec};

use super::super::pod::containers;
use super::{listed, persistent, written};
use crate::api::{TrialVolume, UntestedChange, VolumeData, WorkloadRef};
use crate::tools::posture::{DEFAULT_CAPABILITIES, normalize_capability};

const ALL: &str = "ALL";
const DATA_CAPABILITIES: [&str; 3] = ["CHOWN", "DAC_OVERRIDE", "FOWNER"];
const UNCOVERED: &str = "no trial copied it";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exposure {
    pub problem: Option<String>,
    pub untested: Vec<UntestedChange>,
}

pub fn exposure(control: &PodSpec, candidate: &PodSpec, workload: &WorkloadRef, covered: &[TrialVolume], users: &BTreeMap<String, i64>) -> Exposure {
    let persistent = persistent(candidate, workload);
    let record = |name: &String| covered.iter().find(|volume| volume.name == *name);
    let data = |name: &String| record(name).map_or(VolumeData::Empty, |volume| volume.data);
    let mut found = Exposure::default();
    for container in containers(candidate) {
        let Some(known) = containers(control).find(|known| known.name == container.name) else {
            continue;
        };
        let written = written(container, &persistent);
        let open: Vec<String> = written.iter().filter(|name| data(name) != VolumeData::Copy).cloned().collect();
        let (before, after) = (identity(control, known), identity(candidate, container));
        let settings = changed(&before, &after);
        if open.is_empty() || settings.is_empty() {
            continue;
        }
        let root = match users.get(&container.name).copied().or(after.user) {
            Some(user) => user == 0,
            None => !after.non_root,
        };
        let lost: Vec<String> = DATA_CAPABILITIES.iter().map(|name| name.to_string()).filter(|name| before.capabilities.contains(name) && !after.capabilities.contains(name)).collect();
        let proven = written.iter().any(|name| data(name) == VolumeData::Copy) && written.iter().all(|name| data(name) != VolumeData::Empty);
        if found.problem.is_none() && root && !lost.is_empty() && !proven {
            let reasons: BTreeSet<&str> = open.iter().map(|name| record(name).and_then(|volume| volume.reason.as_deref()).unwrap_or(UNCOVERED)).collect();
            let reasons = reasons.into_iter().collect::<Vec<_>>().join("; ");
            found.problem = Some(format!(
                "{} runs as root, writes to {} and would lose {}, which only a trial on a copy of that data proves safe ({reasons})",
                container.name,
                listed(&open),
                listed(&lost)
            ));
        }
        found.untested.push(UntestedChange { container: container.name.clone(), settings, volumes: open });
    }
    found
}

pub fn users(pod: Option<&Pod>) -> BTreeMap<String, i64> {
    let status = pod.and_then(|pod| pod.status.as_ref());
    status
        .into_iter()
        .flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
        .filter_map(|container| Some((container.name.clone(), container.user.as_ref()?.linux.as_ref()?.uid)))
        .collect()
}

struct Identity {
    user: Option<i64>,
    group: Option<i64>,
    fs_group: Option<i64>,
    non_root: bool,
    read_only_root: bool,
    capabilities: BTreeSet<String>,
}

fn identity(spec: &PodSpec, container: &Container) -> Identity {
    let pod = spec.security_context.clone().unwrap_or_default();
    let own = container.security_context.clone().unwrap_or_default();
    Identity {
        user: own.run_as_user.or(pod.run_as_user),
        group: own.run_as_group.or(pod.run_as_group),
        fs_group: pod.fs_group,
        non_root: own.run_as_non_root.or(pod.run_as_non_root) == Some(true),
        read_only_root: own.read_only_root_filesystem == Some(true),
        capabilities: capabilities(container),
    }
}

fn capabilities(container: &Container) -> BTreeSet<String> {
    let listed = container.security_context.as_ref().and_then(|context| context.capabilities.clone()).unwrap_or_default();
    let names = |list: Option<Vec<String>>| list.unwrap_or_default().iter().map(|name| normalize_capability(name)).collect::<BTreeSet<String>>();
    let (added, dropped) = (names(listed.add), names(listed.drop));
    let mut held: BTreeSet<String> = if dropped.contains(ALL) { BTreeSet::new() } else { DEFAULT_CAPABILITIES.iter().map(|name| name.to_string()).collect() };
    held.extend(added.into_iter().filter(|name| name != ALL || !dropped.contains(ALL)));
    held.retain(|name| !dropped.contains(name));
    held
}

fn changed(before: &Identity, after: &Identity) -> Vec<String> {
    let settings = [
        ("runAsUser", before.user != after.user),
        ("runAsGroup", before.group != after.group),
        ("fsGroup", before.fs_group != after.fs_group),
        ("capabilities", before.capabilities != after.capabilities),
        ("readOnlyRootFilesystem", before.read_only_root != after.read_only_root),
    ];
    settings.into_iter().filter(|(_, changed)| *changed).map(|(name, _)| name.to_string()).collect()
}
