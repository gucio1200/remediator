use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{Container, EmptyDirVolumeSource, Pod, PodSpec, ResourceRequirements, Volume};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use serde_json::Value;

use crate::api::{LABEL_TRIAL, LABEL_TRIAL_ROLE};
use crate::tools::quantity;

pub const HASH_LENGTH: usize = 10;

const GRACE_SECONDS: i64 = 5;
const SCRATCH_LIMIT: &str = "1Gi";
const CPU: &str = "cpu";
const CPU_REQUEST: &str = "100m";
const KEPT_VOLUMES: [&str; 6] = ["configMap", "secret", "projected", "downwardAPI", "emptyDir", "image"];
const CREDENTIAL_PROJECTIONS: [&str; 2] = ["serviceAccountToken", "podCertificate"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Control,
    Candidate,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Role::Control => "control",
            Role::Candidate => "candidate",
        }
    }
}

pub fn pod_spec(template: &Value) -> Result<PodSpec> {
    serde_json::from_value(template.clone()).context("the pod template is not a pod spec")
}

pub fn pod_name(trial: &str, role: Role) -> String {
    format!("{trial}-{}", role.label())
}

pub fn is_trial_pod(name: &str) -> bool {
    let trial = [Role::Control, Role::Candidate].iter().find_map(|role| name.strip_suffix(role.label())?.strip_suffix('-'));
    let hash = trial.and_then(|trial| trial.rsplit_once('-')).map(|(_, hash)| hash);
    hash.is_some_and(|hash| hash.len() == HASH_LENGTH && hash.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
}

pub fn labels(trial: &str, role: Role) -> BTreeMap<String, String> {
    BTreeMap::from([(LABEL_TRIAL.to_string(), trial.to_string()), (LABEL_TRIAL_ROLE.to_string(), role.label().to_string())])
}

pub fn trial_pod(mut spec: PodSpec, trial: &str, role: Role, namespace: &str, deadline_seconds: u32, real: &BTreeMap<String, Volume>) -> Pod {
    let labels = labels(trial, role);
    detach(&mut spec, deadline_seconds);
    let volumes = trial_volumes(&mut spec, &labels, real);
    restrict(&mut spec, &volumes);
    spec.volumes = (!volumes.is_empty()).then_some(volumes);
    Pod {
        metadata: ObjectMeta { name: Some(pod_name(trial, role)), namespace: Some(namespace.to_string()), labels: Some(labels), ..ObjectMeta::default() },
        spec: Some(spec),
        status: None,
    }
}

fn detach(spec: &mut PodSpec, deadline_seconds: u32) {
    spec.restart_policy = Some("Never".into());
    spec.active_deadline_seconds = Some(i64::from(deadline_seconds));
    spec.automount_service_account_token = Some(false);
    spec.enable_service_links = Some(false);
    spec.termination_grace_period_seconds = Some(GRACE_SECONDS);
    spec.node_name = None;
    spec.hostname = None;
    spec.hostname_override = None;
    spec.subdomain = None;
    spec.set_hostname_as_fqdn = None;
    spec.priority = None;
    spec.priority_class_name = None;
    spec.preemption_policy = None;
    spec.readiness_gates = None;
    spec.scheduling_gates = None;
    spec.topology_spread_constraints = None;
    spec.overhead = None;
    spec.ephemeral_containers = None;
    spec.scheduling_group = None;
    if let Some(affinity) = spec.affinity.as_mut() {
        affinity.pod_affinity = None;
        affinity.pod_anti_affinity = None;
    }
}

fn trial_volumes(spec: &mut PodSpec, labels: &BTreeMap<String, String>, real: &BTreeMap<String, Volume>) -> Vec<Volume> {
    let mut volumes: Vec<Volume> =
        spec.volumes.take().unwrap_or_default().into_iter().map(|volume| real.get(&volume.name).cloned().unwrap_or_else(|| sanitized_volume(volume))).collect();
    let mounted: BTreeSet<String> = containers(spec).flat_map(|container| container.volume_mounts.iter().flatten()).map(|mount| mount.name.clone()).collect();
    for name in mounted {
        if !volumes.iter().any(|volume| volume.name == name) {
            volumes.push(real.get(&name).cloned().unwrap_or_else(|| scratch(name)));
        }
    }
    for template in volumes.iter_mut().filter_map(|volume| volume.ephemeral.as_mut()?.volume_claim_template.as_mut()) {
        template.metadata = Some(ObjectMeta { labels: Some(labels.clone()), ..ObjectMeta::default() });
    }
    volumes
}

fn sanitized_volume(volume: Volume) -> Volume {
    let Ok(mut value) = serde_json::to_value(&volume) else {
        return scratch(volume.name);
    };
    let kinds: Vec<String> = value.as_object().map(|fields| fields.keys().filter(|key| key.as_str() != "name").cloned().collect()).unwrap_or_default();
    let [kind] = kinds.as_slice() else {
        return scratch(volume.name);
    };
    match kind.as_str() {
        "projected" => {
            let Some(sources) = value.pointer_mut("/projected/sources").and_then(Value::as_array_mut) else {
                return volume;
            };
            sources.retain(|source| !CREDENTIAL_PROJECTIONS.iter().any(|kind| source.get(kind).is_some()));
            if sources.is_empty() {
                return scratch(volume.name);
            }
            serde_json::from_value(value).unwrap_or_else(|_| scratch(volume.name))
        }
        "emptyDir" => {
            let mut volume = volume;
            if let Some(empty) = volume.empty_dir.as_mut().filter(|empty| empty.size_limit.is_none()) {
                empty.size_limit = Some(Quantity(SCRATCH_LIMIT.into()));
            }
            volume
        }
        kept if KEPT_VOLUMES.contains(&kept) => volume,
        _ => scratch(volume.name),
    }
}

fn scratch(name: String) -> Volume {
    Volume { name, empty_dir: Some(EmptyDirVolumeSource { size_limit: Some(Quantity(SCRATCH_LIMIT.into())), ..EmptyDirVolumeSource::default() }), ..Volume::default() }
}

fn restrict(spec: &mut PodSpec, volumes: &[Volume]) {
    let read_only: BTreeSet<String> = volumes.iter().filter(|volume| volume.nfs.as_ref().is_some_and(|nfs| nfs.read_only == Some(true))).map(|volume| volume.name.clone()).collect();
    for container in containers_mut(spec) {
        for mount in container.volume_mounts.iter_mut().flatten().filter(|mount| read_only.contains(&mount.name)) {
            mount.read_only = Some(true);
        }
        for port in container.ports.iter_mut().flatten() {
            port.host_port = None;
            port.host_ip = None;
        }
        if let Some(lifecycle) = container.lifecycle.as_mut() {
            lifecycle.pre_stop = None;
        }
        if let Some(resources) = container.resources.as_mut() {
            reserve_little_cpu(resources);
        }
    }
}

fn reserve_little_cpu(resources: &mut ResourceRequirements) {
    let reserved = [&resources.requests, &resources.limits].into_iter().flatten().find_map(|amounts| quantity::parse(&amounts.get(CPU)?.0));
    if reserved > quantity::parse(CPU_REQUEST) {
        resources.requests.get_or_insert_default().insert(CPU.into(), Quantity(CPU_REQUEST.into()));
    }
}

pub fn containers(spec: &PodSpec) -> impl Iterator<Item = &Container> {
    spec.init_containers.iter().flatten().chain(spec.containers.iter())
}

pub fn containers_mut(spec: &mut PodSpec) -> impl Iterator<Item = &mut Container> {
    spec.init_containers.iter_mut().flatten().chain(spec.containers.iter_mut())
}
