use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{Container, ContainerState, ContainerStatus, EmptyDirVolumeSource, Pod, PodSpec, Volume};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};
use regex::Regex;
use serde_json::Value;

use crate::api::{LABEL_TRIAL, LABEL_TRIAL_ROLE, PodOutcome, TrialPhase, TrialPod, TrialPort};
use crate::modules::analysts::prompt;
use crate::tools::posture::{DEFAULT_CAPABILITIES, normalize_capability};
use crate::tools::{process, schema};

pub mod copies;
pub mod network;
pub mod ports;
pub mod seal;
pub mod volumes;

pub const STARTUP_CAPABILITIES: [&str; 5] = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"];
const DEADLINE_MARGIN: u32 = 120;
const WAIT_SECONDS: u32 = 900;
const LIFETIME_LIMIT: u32 = 7_200;
const GRACE_SECONDS: i64 = 5;
const SCRATCH_LIMIT: &str = "1Gi";
const KEPT_VOLUMES: [&str; 6] = ["configMap", "secret", "projected", "downwardAPI", "emptyDir", "image"];
const CREDENTIAL_PROJECTIONS: [&str; 2] = ["serviceAccountToken", "podCertificate"];
const NATIVE_RESOURCES: [&str; 3] = ["cpu", "memory", "ephemeral-storage"];
const STUCK: [&str; 4] = ["InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "RunContainerError"];
pub const PULLING: [&str; 2] = ["ErrImagePull", "ImagePullBackOff"];
const CAPABILITY: &str = "capabilit";
const PERMISSION_CODES: [&str; 2] = ["eacces", "eperm"];
const PERMISSION_MARKERS: [&str; 7] = [
    "permission denied",
    "operation not permitted",
    "read-only file system",
    "readonly database",
    "unable to open database file",
    "access to the path",
    "java.nio.file.accessdeniedexception",
];
const CAPABILITY_TROUBLE: [&str; 8] = ["fail", "unable", "cannot", "can't", "denied", "missing", "not permitted", "required"];
const LINE_LIMIT: usize = 400;
const EXCERPT_LIMIT: usize = 200;
const EXCERPTS: usize = 3;
const SCHEDULING_LIMIT: usize = 120;
const POD: &str = "<pod>";

static VOLATILE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [r"\b0x[0-9a-f]+\b", r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", r"\b[0-9a-f]*[0-9][0-9a-f]*[a-f][0-9a-f]*\b"]
        .into_iter()
        .filter_map(|pattern| Regex::new(pattern).ok())
        .collect()
});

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

pub fn added_problems(control: &Value, candidate: &Value) -> Option<String> {
    let known = schema::strict::<PodSpec>(control).err().unwrap_or_default();
    let added: Vec<String> = schema::strict::<PodSpec>(candidate).err().unwrap_or_default().into_iter().filter(|problem| !known.contains(problem)).collect();
    (!added.is_empty()).then(|| format!("the pod template is not a valid pod spec: {}", added.join("; ")))
}

fn containers(spec: &PodSpec) -> impl Iterator<Item = &Container> {
    spec.init_containers.iter().flatten().chain(spec.containers.iter())
}

fn containers_mut(spec: &mut PodSpec) -> impl Iterator<Item = &mut Container> {
    spec.init_containers.iter_mut().flatten().chain(spec.containers.iter_mut())
}

fn extended(resource: &str) -> bool {
    !NATIVE_RESOURCES.contains(&resource) && !resource.starts_with("hugepages-")
}

pub fn untrialable(spec: &PodSpec) -> Option<String> {
    let namespaces = [(spec.host_network, "the host network"), (spec.host_pid, "the host process namespace"), (spec.host_ipc, "the host IPC namespace")];
    if let Some((_, namespace)) = namespaces.iter().find(|(flag, _)| *flag == Some(true)) {
        return Some(format!("the pod uses {namespace}"));
    }
    if let Some(volume) = spec.volumes.iter().flatten().find(|volume| volume.host_path.is_some()) {
        return Some(format!("the pod mounts the host path volume {}", volume.name));
    }
    if spec.resource_claims.as_ref().is_some_and(|claims| !claims.is_empty()) {
        return Some("the pod claims dynamic resources".into());
    }
    for container in containers(spec) {
        let context = container.security_context.as_ref();
        if context.and_then(|context| context.privileged) == Some(true) {
            return Some(format!("{} runs privileged", container.name));
        }
        let added = context.and_then(|context| context.capabilities.as_ref()).and_then(|capabilities| capabilities.add.as_ref());
        if let Some(extra) = added.into_iter().flatten().map(|capability| normalize_capability(capability)).find(|capability| !DEFAULT_CAPABILITIES.contains(&capability.as_str())) {
            return Some(format!("{} adds the capability {extra}", container.name));
        }
        let resources = container.resources.as_ref();
        let names = resources.into_iter().flat_map(|resources| resources.limits.iter().chain(resources.requests.iter()).flat_map(BTreeMap::keys));
        if let Some(name) = names.into_iter().find(|name| extended(name)) {
            return Some(format!("{} requests the extended resource {name}", container.name));
        }
        if container.volume_devices.as_ref().is_some_and(|devices| !devices.is_empty()) {
            return Some(format!("{} uses a raw block device", container.name));
        }
    }
    None
}

fn scratch(name: String) -> Volume {
    Volume { name, empty_dir: Some(EmptyDirVolumeSource { size_limit: Some(Quantity(SCRATCH_LIMIT.into())), ..EmptyDirVolumeSource::default() }), ..Volume::default() }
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

pub fn pod_name(trial: &str, role: Role) -> String {
    format!("{trial}-{}", role.label())
}

fn labels(trial: &str, role: Role) -> BTreeMap<String, String> {
    BTreeMap::from([(LABEL_TRIAL.to_string(), trial.to_string()), (LABEL_TRIAL_ROLE.to_string(), role.label().to_string())])
}

pub fn lifetime(timeout_seconds: u32, waits: bool) -> u32 {
    let plain = timeout_seconds.saturating_add(DEADLINE_MARGIN);
    let extra = if waits { WAIT_SECONDS.saturating_add(copies::LIMIT_SECONDS) } else { WAIT_SECONDS };
    plain.saturating_add(extra).min(LIFETIME_LIMIT).max(plain)
}

fn budget(pod: &Pod, timeout_seconds: u32) -> Option<i64> {
    let budget = pod.spec.as_ref()?.active_deadline_seconds? - i64::from(timeout_seconds) - i64::from(DEADLINE_MARGIN);
    (budget > 0).then_some(budget)
}

pub fn waited_out(pod: &Pod, timeout_seconds: u32, now: i64) -> Option<i64> {
    let started = pod.status.as_ref().and_then(|status| status.start_time.as_ref()).or(pod.metadata.creation_timestamp.as_ref()).map(seconds)?;
    let budget = budget(pod, timeout_seconds)?;
    (now - started >= budget).then_some(now - started)
}

pub fn changed_images(control: &PodSpec, candidate: &PodSpec) -> BTreeSet<String> {
    let before: BTreeMap<&str, Option<&String>> = containers(control).map(|container| (container.name.as_str(), container.image.as_ref())).collect();
    containers(candidate).filter(|container| before.get(container.name.as_str()) != Some(&container.image.as_ref())).map(|container| container.name.clone()).collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    Volumes,
    Image(String),
}

impl std::fmt::Display for Wait {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wait::Volumes => formatter.write_str("its volumes"),
            Wait::Image(container) if container == seal::NAME => formatter.write_str("the image of the check that it is cut off"),
            Wait::Image(container) => write!(formatter, "the image of {container}"),
        }
    }
}

fn statuses(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
}

pub fn waiting(pod: &Pod, changed: &BTreeSet<String>, timeout_seconds: u32) -> Option<Wait> {
    budget(pod, timeout_seconds)?;
    let (spec, status) = (pod.spec.as_ref()?, pod.status.as_ref()?);
    let condition = |kind: &str| status.conditions.iter().flatten().any(|condition| condition.type_ == kind && condition.status == "True");
    if matches!(status.phase.as_deref(), Some("Succeeded" | "Failed")) || !condition("PodScheduled") {
        return None;
    }
    let states: BTreeMap<&str, &ContainerState> = statuses(pod).filter_map(|status| Some((status.name.as_str(), status.state.as_ref()?))).collect();
    for (name, state) in &states {
        let reason = state.waiting.as_ref().and_then(|waiting| waiting.reason.as_deref()).unwrap_or_default();
        let own = *name == seal::NAME || changed.contains(*name);
        if state.terminated.as_ref().is_some_and(|ended| ended.exit_code != 0) || STUCK.contains(&reason) || (own && PULLING.contains(&reason)) {
            return None;
        }
    }
    let started = |name: &str| states.get(name).is_some_and(|state| state.running.is_some() || state.terminated.is_some());
    let wait = |name: &str| if condition("PodReadyToStartContainers") || states.keys().any(|other| started(other)) { Wait::Image(name.into()) } else { Wait::Volumes };
    for init in spec.init_containers.iter().flatten() {
        if !started(&init.name) {
            return Some(wait(&init.name));
        }
        if init.restart_policy.as_deref() != Some("Always") && states.get(init.name.as_str()).is_none_or(|state| state.terminated.is_none()) {
            return None;
        }
    }
    spec.containers.iter().find(|container| !started(&container.name)).map(|container| wait(&container.name))
}

pub fn launched(pod: &Pod) -> Option<i64> {
    let first = |container: &ContainerStatus| {
        let state = container.state.as_ref().filter(|_| container.restart_count == 0 && container.name != seal::NAME)?;
        state.running.as_ref().and_then(|running| running.started_at.as_ref()).or_else(|| state.terminated.as_ref()?.started_at.as_ref()).map(seconds)
    };
    statuses(pod).filter_map(first).max()
}

pub fn trial_pod(mut spec: PodSpec, trial: &str, role: Role, namespace: &str, deadline_seconds: u32, real: &BTreeMap<String, Volume>) -> Pod {
    let labels = labels(trial, role);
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
    let mut volumes: Vec<Volume> =
        spec.volumes.take().unwrap_or_default().into_iter().map(|volume| real.get(&volume.name).cloned().unwrap_or_else(|| sanitized_volume(volume))).collect();
    let mounted: BTreeSet<String> = containers(&spec).flat_map(|container| container.volume_mounts.iter().flatten()).map(|mount| mount.name.clone()).collect();
    for name in mounted {
        if !volumes.iter().any(|volume| volume.name == name) {
            volumes.push(real.get(&name).cloned().unwrap_or_else(|| scratch(name)));
        }
    }
    for template in volumes.iter_mut().filter_map(|volume| volume.ephemeral.as_mut()?.volume_claim_template.as_mut()) {
        template.metadata = Some(ObjectMeta { labels: Some(labels.clone()), ..ObjectMeta::default() });
    }
    let read_only: BTreeSet<String> = volumes.iter().filter(|volume| volume.nfs.as_ref().is_some_and(|nfs| nfs.read_only == Some(true))).map(|volume| volume.name.clone()).collect();
    spec.volumes = (!volumes.is_empty()).then_some(volumes);
    for container in containers_mut(&mut spec) {
        for mount in container.volume_mounts.iter_mut().flatten().filter(|mount| read_only.contains(&mount.name)) {
            mount.read_only = Some(true);
        }
        for port in container.ports.iter_mut().flatten() {
            port.host_port = None;
            port.host_ip = None;
        }
    }
    Pod {
        metadata: ObjectMeta { name: Some(pod_name(trial, role)), namespace: Some(namespace.to_string()), labels: Some(labels), ..ObjectMeta::default() },
        spec: Some(spec),
        status: None,
    }
}

pub struct Clock {
    pub now: i64,
    pub deadline: i64,
    pub ready_seconds: u32,
    pub copied: Option<i64>,
}

fn seconds(time: &Time) -> i64 {
    time.0.as_second()
}

pub fn observe(name: &str, pod: Option<&Pod>, clock: &Clock, checks: &[TrialPort]) -> (TrialPod, bool) {
    let mut seen = TrialPod { name: name.to_string(), ports: checks.to_vec(), ..TrialPod::default() };
    let Some(pod) = pod else {
        seen.outcome = PodOutcome::Missing;
        return (seen, true);
    };
    let status = pod.status.clone().unwrap_or_default();
    let condition = |kind: &str| status.conditions.iter().flatten().find(|condition| condition.type_ == kind && condition.status == "True");
    seen.scheduled = condition("PodScheduled").is_some();
    let ready = condition("Ready");
    seen.ready = ready.is_some();
    let created = pod.metadata.creation_timestamp.as_ref().or(status.start_time.as_ref()).map(seconds);
    let ready_since = ready.and_then(|condition| condition.last_transition_time.as_ref()).map(seconds);
    if let (Some(begun), Some(since)) = (created.max(clock.copied), ready_since) {
        seen.seconds_to_ready = u32::try_from(since - begun).ok();
    }
    let init = status.init_container_statuses.iter().flatten().filter(|container| container.name != seal::NAME);
    let main: Vec<_> = status.container_statuses.iter().flatten().collect();
    let started: Vec<_> = init.clone().chain(main.iter().copied()).collect();
    seen.ports = ports::opened(checks, &started);
    let restarts: i32 = init.clone().chain(main.iter().copied()).map(|container| container.restart_count).sum();
    seen.restarts = u32::try_from(restarts).unwrap_or(0);
    let terminated = init
        .clone()
        .chain(main.iter().copied())
        .filter_map(|container| container.state.as_ref().and_then(|state| state.terminated.as_ref()))
        .max_by_key(|state| state.exit_code != 0);
    if let Some(state) = terminated {
        seen.terminated = state.reason.clone();
        seen.exit_code = Some(state.exit_code);
    }
    let waiting: Vec<&str> = init
        .chain(main.iter().copied())
        .filter_map(|container| container.state.as_ref().and_then(|state| state.waiting.as_ref()).and_then(|waiting| waiting.reason.as_deref()))
        .collect();
    let crashed = main.iter().any(|container| container.state.as_ref().and_then(|state| state.terminated.as_ref()).is_some_and(|state| state.exit_code != 0));
    let (outcome, settled) = match status.phase.as_deref() {
        Some("Succeeded") => (PodOutcome::Completed, true),
        Some("Failed") => {
            if seen.terminated.is_none() {
                seen.terminated = status.reason.clone();
            }
            (PodOutcome::Crashed, true)
        }
        _ if crashed => (PodOutcome::Crashed, true),
        _ if waiting.iter().any(|reason| STUCK.contains(reason)) => {
            seen.terminated = waiting.iter().find(|reason| STUCK.contains(reason)).map(|reason| reason.to_string());
            (PodOutcome::Blocked, true)
        }
        _ if seen.ready && ready_since.is_some_and(|since| clock.now - since >= i64::from(clock.ready_seconds)) => (PodOutcome::Healthy, true),
        _ if clock.now < clock.deadline => (PodOutcome::Waiting, false),
        _ if !seen.scheduled => {
            let waiting = status.conditions.iter().flatten().find(|condition| condition.type_ == "PodScheduled").and_then(|condition| condition.message.as_deref());
            seen.terminated = waiting.map(|message| prompt::clip(message, SCHEDULING_LIMIT));
            (PodOutcome::Unscheduled, true)
        }
        _ if seen.ready => (PodOutcome::Healthy, true),
        _ if waiting.iter().any(|reason| PULLING.contains(reason)) => {
            seen.terminated = waiting.iter().find(|reason| PULLING.contains(reason)).map(|reason| reason.to_string());
            (PodOutcome::Blocked, true)
        }
        _ if ports::only_closed(&seen.ports, &started) => (PodOutcome::Running, true),
        _ => (PodOutcome::NotReady, true),
    };
    seen.outcome = outcome;
    (seen, settled)
}

pub fn permission_lines(log: &str, pod: &str) -> Vec<String> {
    log.lines().filter(|line| denied(line)).map(|line| anonymous(line, pod)).collect()
}

pub fn phrases() -> Vec<String> {
    PERMISSION_MARKERS.into_iter().chain(PERMISSION_CODES).chain([CAPABILITY]).map(String::from).collect()
}

pub fn denied(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    let coded = lower.split(|character: char| !character.is_ascii_alphanumeric()).any(|word| PERMISSION_CODES.contains(&word));
    coded || PERMISSION_MARKERS.iter().any(|marker| lower.contains(marker)) || (lower.contains(CAPABILITY) && CAPABILITY_TROUBLE.iter().any(|word| lower.contains(word)))
}

pub fn anonymous(line: &str, pod: &str) -> String {
    prompt::clip(&line.trim().replace(pod, POD), LINE_LIMIT)
}

pub fn signature(line: &str) -> String {
    let mut lower = line.to_ascii_lowercase();
    for pattern in VOLATILE.iter() {
        lower = pattern.replace_all(&lower, "#").into_owned();
    }
    let mut out = String::with_capacity(lower.len());
    let mut last = ' ';
    for character in lower.chars() {
        let mapped = if character.is_ascii_digit() {
            '#'
        } else if character.is_whitespace() {
            ' '
        } else {
            character
        };
        if (mapped == '#' && last == '#') || (mapped == ' ' && last == ' ') {
            continue;
        }
        out.push(mapped);
        last = mapped;
    }
    out.trim().to_string()
}

pub fn new_lines<'a>(control: &[String], candidate: &'a [String]) -> Vec<&'a String> {
    let known: BTreeSet<String> = control.iter().map(|line| signature(line)).collect();
    let mut seen = BTreeSet::new();
    candidate.iter().filter(|line| !known.contains(&signature(line)) && seen.insert(signature(line))).collect()
}

pub fn excerpts<'a>(lines: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    lines.into_iter().take(EXCERPTS).map(|line| prompt::clip(&process::redact(line), EXCERPT_LIMIT)).collect()
}

fn describe(pod: &TrialPod) -> String {
    match pod.outcome {
        PodOutcome::Healthy => match pod.seconds_to_ready {
            Some(seconds) => format!("became ready after {seconds} s"),
            None => "became ready".into(),
        },
        PodOutcome::Running => {
            let closed: Vec<String> = pod.ports.iter().filter(|port| !port.opened).map(|port| port.port.to_string()).collect();
            let ports = format!("{} {}", if closed.len() == 1 { "port" } else { "ports" }, volumes::listed(&closed));
            match pod.restarts {
                0 => format!("kept running without opening {ports}"),
                count => format!("restarted {count} times without opening {ports}"),
            }
        }
        PodOutcome::Completed => "completed".into(),
        PodOutcome::Crashed => match (pod.exit_code, pod.terminated.as_deref()) {
            (Some(code), Some(reason)) => format!("stopped with exit code {code} ({reason})"),
            (Some(code), None) => format!("stopped with exit code {code}"),
            (None, Some(reason)) => format!("stopped ({reason})"),
            (None, None) => "stopped".into(),
        },
        PodOutcome::NotReady => "never became ready".into(),
        PodOutcome::Unscheduled => match pod.terminated.as_deref() {
            Some(message) => format!("was not scheduled ({message})"),
            None => "was not scheduled".into(),
        },
        PodOutcome::Blocked => format!("could not start its containers ({})", pod.terminated.as_deref().unwrap_or("unknown reason")),
        PodOutcome::Missing => "disappeared".into(),
        PodOutcome::Waiting => "did not settle".into(),
    }
}

pub fn start_only(control: &TrialPod) -> Vec<String> {
    let closed = control.ports.iter().filter(|port| control.outcome == PodOutcome::Running && !port.opened);
    closed.map(|port| port.container.clone()).collect()
}

pub fn verdict(control: &TrialPod, candidate: &TrialPod, new_errors: usize) -> (TrialPhase, String) {
    let kept_running = control.outcome == PodOutcome::Running && control.restarts == 0;
    if !kept_running && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Completed) {
        return (TrialPhase::Inconclusive, format!("the current version {} in a trial pod, so the trial proves nothing", describe(control)));
    }
    if candidate.outcome == PodOutcome::Unscheduled {
        return (TrialPhase::Inconclusive, format!("the candidate {}", describe(candidate)));
    }
    let alike = candidate.outcome == control.outcome;
    let worse = if !alike && !(kept_running && candidate.outcome == PodOutcome::Healthy) {
        Some(format!("the candidate {} while the current version {}", describe(candidate), describe(control)))
    } else if candidate.restarts > control.restarts {
        Some(format!("the candidate restarted {} times, the current version {}", candidate.restarts, control.restarts))
    } else if new_errors > 0 {
        let lines = if new_errors == 1 { "1 new permission error line".to_string() } else { format!("{new_errors} new permission error lines") };
        Some(format!("the candidate logged {lines} that the current version did not"))
    } else {
        None
    };
    match worse {
        Some(_) if control.restarts > 0 => {
            let times = if control.restarts == 1 { "once".to_string() } else { format!("{} times", control.restarts) };
            (TrialPhase::Inconclusive, format!("the current version restarted {times} by itself, so the trial proves nothing"))
        }
        Some(problem) => (TrialPhase::Failed, problem),
        None => {
            let compared = if alike { "like the current version".into() } else { format!("while the current version {}", describe(control)) };
            (TrialPhase::Passed, format!("the candidate {} {compared}", describe(candidate)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(value: Value) -> PodSpec {
        pod_spec(&value).unwrap()
    }

    #[test]
    fn candidates_fail_only_on_fields_they_add() {
        let control = json!({"containers": [{"name": "app", "image": "example:1"}]});
        let mut candidate = control.clone();
        candidate["securityContext"] = json!({"runAsNonRoot": true, "privileged": false});
        assert!(pod_spec(&candidate).is_ok());
        let expected = "the pod template is not a valid pod spec: /securityContext has unknown fields privileged";
        assert_eq!(added_problems(&control, &candidate).as_deref(), Some(expected));
        assert_eq!(added_problems(&candidate, &candidate), None);
        assert_eq!(added_problems(&control, &control), None);
    }

    fn template() -> Value {
        json!({
            "serviceAccountName": "app",
            "priorityClassName": "high",
            "hostname": "fixed",
            "nodeName": "node-1",
            "nodeSelector": {"feature.node.kubernetes.io/cpu-cpuid.AVX2": "true"},
            "tolerations": [{"key": "dedicated", "operator": "Exists"}],
            "affinity": {
                "nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [{"matchExpressions": [{"key": "zone", "operator": "In", "values": ["a"]}]}]}},
                "podAntiAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": [{"labelSelector": {"matchLabels": {"app": "app"}}, "topologyKey": "kubernetes.io/hostname"}]}
            },
            "topologySpreadConstraints": [{"maxSkew": 1, "topologyKey": "zone", "whenUnsatisfiable": "DoNotSchedule", "labelSelector": {"matchLabels": {"app": "app"}}}],
            "readinessGates": [{"conditionType": "example.com/ready"}],
            "restartPolicy": "Always",
            "initContainers": [{"name": "init", "image": "busybox", "volumeMounts": [{"name": "data", "mountPath": "/data"}]}],
            "containers": [{
                "name": "app",
                "image": "ghcr.io/example/app:1.0.0",
                "ports": [{"containerPort": 8080, "hostPort": 8080, "hostIP": "0.0.0.0"}],
                "resources": {"requests": {"cpu": "100m", "memory": "128Mi"}, "limits": {"memory": "256Mi"}},
                "securityContext": {"allowPrivilegeEscalation": false},
                "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "config", "mountPath": "/config"}, {"name": "token", "mountPath": "/token"}, {"name": "cache", "mountPath": "/cache"}, {"name": "claimed", "mountPath": "/claimed"}, {"name": "nfs", "mountPath": "/media"}, {"name": "tmp", "mountPath": "/tmp"}]
            }],
            "volumes": [
                {"name": "data", "persistentVolumeClaim": {"claimName": "app-data"}},
                {"name": "config", "configMap": {"name": "app-config"}},
                {"name": "token", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}},
                {"name": "cache", "projected": {"sources": [{"secret": {"name": "app"}}, {"serviceAccountToken": {"path": "token"}}]}},
                {"name": "nfs", "nfs": {"server": "nas", "path": "/media"}},
                {"name": "tmp", "emptyDir": {"medium": "Memory"}}
            ]
        })
    }

    #[test]
    fn trial_pods_keep_the_workload_shape_but_nothing_that_reaches_outside() {
        let pod = trial_pod(spec(template()), "app-strict-0a1b2c3d4e", Role::Candidate, "media", 420, &BTreeMap::new());
        let value = serde_json::to_value(&pod).unwrap();
        assert_eq!(value.pointer("/metadata/name"), Some(&json!("app-strict-0a1b2c3d4e-candidate")));
        assert_eq!(value.pointer("/metadata/namespace"), Some(&json!("media")));
        assert_eq!(value.pointer("/metadata/labels"), Some(&json!({LABEL_TRIAL: "app-strict-0a1b2c3d4e", LABEL_TRIAL_ROLE: "candidate"})));
        assert!(value.pointer("/metadata/ownerReferences").is_none());
        let spec = &value["spec"];
        assert_eq!((spec["restartPolicy"].as_str(), spec["activeDeadlineSeconds"].as_i64()), (Some("Never"), Some(420)));
        assert_eq!((spec["automountServiceAccountToken"].as_bool(), spec["enableServiceLinks"].as_bool()), (Some(false), Some(false)));
        assert_eq!(spec["terminationGracePeriodSeconds"], 5);
        for dropped in ["priorityClassName", "hostname", "nodeName", "topologySpreadConstraints", "readinessGates"] {
            assert!(spec.get(dropped).is_none(), "{dropped} is still set");
        }
        assert_eq!(spec["serviceAccountName"], "app");
        assert_eq!(spec["nodeSelector"]["feature.node.kubernetes.io/cpu-cpuid.AVX2"], "true");
        assert!(spec["affinity"]["nodeAffinity"].is_object() && spec["affinity"].get("podAntiAffinity").is_none());
        assert_eq!(spec["tolerations"][0]["key"], "dedicated");
        let container = &spec["containers"][0];
        assert_eq!(container["ports"], json!([{"containerPort": 8080}]));
        assert_eq!(container["resources"]["requests"]["memory"], "128Mi");
        assert_eq!(container["securityContext"]["allowPrivilegeEscalation"], false);
        let volumes: BTreeMap<&str, &Value> = spec["volumes"].as_array().unwrap().iter().map(|volume| (volume["name"].as_str().unwrap(), volume)).collect();
        let scratch = json!({"sizeLimit": "1Gi"});
        assert_eq!(volumes["data"]["emptyDir"], scratch);
        assert_eq!(volumes["nfs"]["emptyDir"], scratch);
        assert_eq!(volumes["token"]["emptyDir"], scratch);
        assert_eq!(volumes["claimed"]["emptyDir"], scratch);
        assert_eq!(volumes["config"]["configMap"]["name"], "app-config");
        assert_eq!(volumes["cache"]["projected"]["sources"], json!([{"secret": {"name": "app"}}]));
        assert_eq!(volumes["tmp"]["emptyDir"], json!({"medium": "Memory", "sizeLimit": "1Gi"}));
        assert_eq!(volumes.len(), 7);
        assert_eq!(pod_name("t", Role::Control), "t-control");
    }

    #[test]
    fn pods_that_reach_the_host_are_not_tried() {
        assert_eq!(untrialable(&spec(template())), None);
        let cases = [
            (json!({"hostNetwork": true, "containers": [{"name": "app"}]}), "the pod uses the host network"),
            (json!({"hostPID": true, "containers": [{"name": "app"}]}), "the pod uses the host process namespace"),
            (json!({"containers": [{"name": "app"}], "volumes": [{"name": "dev", "hostPath": {"path": "/dev/dri"}}]}), "the pod mounts the host path volume dev"),
            (json!({"containers": [{"name": "app", "securityContext": {"privileged": true}}]}), "app runs privileged"),
            (json!({"initContainers": [{"name": "setup", "securityContext": {"capabilities": {"add": ["NET_ADMIN"]}}}], "containers": [{"name": "app"}]}), "setup adds the capability NET_ADMIN"),
            (json!({"containers": [{"name": "app", "resources": {"limits": {"gpu.intel.com/i915": "1"}}}]}), "app requests the extended resource gpu.intel.com/i915"),
            (json!({"containers": [{"name": "app", "volumeDevices": [{"name": "disk", "devicePath": "/dev/xvda"}]}]}), "app uses a raw block device"),
        ];
        for (value, reason) in cases {
            assert_eq!(untrialable(&spec(value)).as_deref(), Some(reason));
        }
        let allowed = json!({"containers": [{"name": "app", "securityContext": {"capabilities": {"drop": ["ALL"], "add": ["cap_chown", "SETUID", "NET_BIND_SERVICE", "NET_RAW"]}}, "resources": {"limits": {"hugepages-2Mi": "2Mi", "memory": "1Gi"}}}]});
        assert_eq!(untrialable(&spec(allowed)), None);
    }

    #[test]
    fn the_admission_policy_of_the_chart_allows_the_same_capabilities() {
        let policy = include_str!("../../chart/templates/trials.yaml");
        let line = policy.lines().find(|line| line.contains("'CHOWN'")).unwrap();
        let listed: Vec<&str> = line.split('\'').skip(1).step_by(2).collect();
        let expected = DEFAULT_CAPABILITIES.iter().map(|name| name.to_string()).chain(DEFAULT_CAPABILITIES.iter().map(|name| format!("CAP_{name}")));
        assert_eq!(listed, expected.collect::<Vec<_>>());
    }

    fn status(phase: &str, conditions: Value, containers: Value) -> Pod {
        serde_json::from_value(json!({
            "metadata": {"name": "p", "creationTimestamp": "2026-12-14T10:00:00Z"},
            "status": {"phase": phase, "conditions": conditions, "containerStatuses": containers}
        }))
        .unwrap()
    }

    fn at(offset: i64) -> i64 {
        1_797_242_400 + offset
    }

    fn clock(offset: i64) -> Clock {
        Clock { now: at(offset), deadline: at(300), ready_seconds: 30, copied: None }
    }

    fn scheduled() -> Value {
        json!({"type": "PodScheduled", "status": "True", "lastTransitionTime": "2026-12-14T10:00:01Z"})
    }

    fn running(ready: bool) -> Value {
        json!([{"name": "app", "image": "app", "imageID": "", "ready": ready, "restartCount": 0, "state": {"running": {"startedAt": "2026-12-14T10:00:05Z"}}}])
    }

    #[test]
    fn a_pod_settles_once_ready_long_enough_or_at_the_deadline() {
        assert_eq!(at(0), 1_797_242_400);
        let ready = json!([scheduled(), {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T10:00:12Z"}]);
        let pod = status("Running", ready.clone(), running(true));
        let (early, settled) = observe("p", Some(&pod), &clock(20), &[]);
        assert!(!settled && early.outcome == PodOutcome::Waiting && early.ready);
        let (healthy, settled) = observe("p", Some(&pod), &clock(42), &[]);
        assert!(settled);
        assert_eq!((healthy.outcome, healthy.seconds_to_ready, healthy.scheduled), (PodOutcome::Healthy, Some(12), true));
        let late = status("Running", json!([scheduled(), {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T10:04:59Z"}]), running(true));
        assert_eq!(observe("p", Some(&late), &clock(300), &[]).0.outcome, PodOutcome::Healthy);
        let never = status("Running", json!([scheduled()]), running(false));
        assert_eq!(observe("p", Some(&never), &clock(100), &[]), (TrialPod { name: "p".into(), scheduled: true, ..TrialPod::default() }, false));
        assert_eq!(observe("p", Some(&never), &clock(300), &[]).0.outcome, PodOutcome::NotReady);
        let pending = status("Pending", json!([]), json!([]));
        assert_eq!(observe("p", Some(&pending), &clock(300), &[]).0.outcome, PodOutcome::Unscheduled);
        assert_eq!(observe("p", None, &clock(1), &[]), (TrialPod { name: "p".into(), outcome: PodOutcome::Missing, ..TrialPod::default() }, true));
    }

    #[test]
    fn crashes_completions_and_stuck_containers_settle_at_once() {
        let crashed = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]);
        let (seen, settled) = observe("p", Some(&status("Running", json!([scheduled()]), crashed)), &clock(10), &[]);
        assert!(settled);
        assert_eq!((seen.outcome, seen.exit_code, seen.terminated.as_deref()), (PodOutcome::Crashed, Some(1), Some("Error")));
        let done = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}]);
        assert_eq!(observe("p", Some(&status("Succeeded", json!([scheduled()]), done)), &clock(10), &[]).0.outcome, PodOutcome::Completed);
        let failed: Pod = serde_json::from_value(json!({"metadata": {"name": "p"}, "status": {"phase": "Failed", "reason": "DeadlineExceeded"}})).unwrap();
        let (seen, _) = observe("p", Some(&failed), &clock(10), &[]);
        assert_eq!((seen.outcome, seen.terminated.as_deref()), (PodOutcome::Crashed, Some("DeadlineExceeded")));
        let config = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "CreateContainerConfigError"}}}]);
        let (seen, settled) = observe("p", Some(&status("Pending", json!([scheduled()]), config)), &clock(10), &[]);
        assert!(settled);
        assert_eq!((seen.outcome, seen.terminated.as_deref()), (PodOutcome::Blocked, Some("CreateContainerConfigError")));
        let pulling = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]);
        let pod = status("Pending", json!([scheduled()]), pulling);
        assert!(!observe("p", Some(&pod), &clock(10), &[]).1);
        assert_eq!(observe("p", Some(&pod), &clock(300), &[]).0.outcome, PodOutcome::Blocked);
        let restarted = json!([{"name": "app", "image": "app", "imageID": "", "ready": true, "restartCount": 2, "state": {"running": {}}}]);
        assert_eq!(observe("p", Some(&status("Running", json!([scheduled()]), restarted)), &clock(10), &[]).0.restarts, 2);
    }

    fn pending(sandbox: bool, states: [&Value; 5]) -> Pod {
        let mut conditions = vec![scheduled()];
        if sandbox {
            conditions.push(json!({"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": "2026-12-14T10:00:02Z"}));
        }
        let names = [seal::NAME, "setup", "proxy", "app", "worker"];
        let mut statuses: Vec<Value> = names.iter().zip(states).map(|(name, state)| json!({"name": name, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": state})).collect();
        let mains = statuses.split_off(3);
        serde_json::from_value(json!({
            "metadata": {"name": "p", "creationTimestamp": "2026-12-14T10:00:00Z"},
            "spec": {"activeDeadlineSeconds": lifetime(300, false), "initContainers": [{"name": seal::NAME}, {"name": "setup"}, {"name": "proxy", "restartPolicy": "Always"}], "containers": [{"name": "app"}, {"name": "worker"}]},
            "status": {"phase": "Pending", "conditions": conditions, "initContainerStatuses": statuses, "containerStatuses": mains}
        }))
        .unwrap()
    }

    #[test]
    fn a_pod_waits_for_volumes_and_images_only_while_nothing_failed() {
        let waits = json!({"waiting": {"reason": "PodInitializing"}});
        let creating = json!({"waiting": {"reason": "ContainerCreating"}});
        let reason = |reason: &str| json!({"waiting": {"reason": reason}});
        let done = |second: u32| json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": format!("2026-12-14T10:00:{second:02}Z"), "finishedAt": "2026-12-14T10:00:19Z"}});
        let up = |second: u32| json!({"running": {"startedAt": format!("2026-12-14T10:00:{second:02}Z")}});
        let (pull, backoff, config) = (reason("ErrImagePull"), reason("ImagePullBackOff"), reason("CreateContainerConfigError"));
        let failed = json!({"terminated": {"exitCode": 1, "reason": "Error"}});
        let image = |name: &str| Some(Wait::Image(name.into()));
        let none = BTreeSet::new();
        let app = BTreeSet::from(["app".to_string()]);
        let cases = [
            (false, [&waits, &waits, &waits, &waits, &waits], &none, Some(Wait::Volumes)),
            (true, [&waits, &waits, &waits, &waits, &waits], &none, image(seal::NAME)),
            (true, [&pull, &waits, &waits, &waits, &waits], &none, None),
            (false, [&done(10), &waits, &waits, &waits, &waits], &none, image("setup")),
            (true, [&done(10), &backoff, &waits, &waits, &waits], &none, image("setup")),
            (true, [&done(10), &up(16), &waits, &waits, &waits], &none, None),
            (true, [&done(10), &failed, &waits, &waits, &waits], &none, None),
            (true, [&done(10), &done(16), &up(20), &creating, &creating], &none, image("app")),
            (true, [&done(10), &done(16), &up(20), &pull, &creating], &none, image("app")),
            (true, [&done(10), &done(16), &up(20), &pull, &creating], &app, None),
            (true, [&done(10), &done(16), &up(20), &creating, &creating], &app, image("app")),
            (true, [&done(10), &done(16), &up(20), &up(30), &creating], &none, image("worker")),
            (true, [&done(10), &done(16), &up(20), &up(30), &config], &none, None),
            (true, [&done(10), &done(16), &up(20), &up(30), &up(25)], &none, None),
        ];
        for (sandbox, states, changed, expected) in cases {
            assert_eq!(waiting(&pending(sandbox, states), changed, 300), expected, "{sandbox} {states:?} {changed:?}");
        }
        let mut unscheduled = pending(false, [&waits, &waits, &waits, &waits, &waits]);
        unscheduled.status.as_mut().unwrap().conditions = None;
        let mut evicted = pending(true, [&waits, &waits, &waits, &waits, &waits]);
        evicted.status.as_mut().unwrap().phase = Some("Failed".into());
        let mut earlier = pending(true, [&waits, &waits, &waits, &waits, &waits]);
        earlier.spec.as_mut().unwrap().active_deadline_seconds = Some(420);
        assert_eq!([&unscheduled, &evicted, &earlier].map(|pod| waiting(pod, &none, 300)), [None, None, None]);
        assert_eq!(waiting(&earlier, &none, 299), Some(Wait::Image(seal::NAME.into())));
        assert_eq!(launched(&pending(true, [&up(9), &done(16), &up(20), &up(30), &creating])), Some(at(30)));
        assert_eq!(launched(&pending(true, [&up(9), &waits, &waits, &waits, &waits])), None);
        let mut restarted = pending(true, [&done(10), &done(16), &up(50), &up(30), &up(25)]);
        restarted.status.as_mut().unwrap().init_container_statuses.as_mut().unwrap()[2].restart_count = 1;
        assert_eq!(launched(&restarted), Some(at(30)));
        assert_eq!(Wait::Image(seal::NAME.into()).to_string(), "the image of the check that it is cut off");
        assert_eq!([Wait::Volumes, Wait::Image("app".into())].map(|wait| wait.to_string()), ["its volumes", "the image of app"]);
    }

    #[test]
    fn a_pod_may_wait_as_long_as_its_lifetime_leaves_beyond_the_trial() {
        assert_eq!([lifetime(300, false), lifetime(300, true), lifetime(6_000, true), lifetime(7_200, false)], [1_320, 4_920, 7_200, 7_320]);
        let pod = |deadline: u32, started: Option<&str>| -> Pod {
            serde_json::from_value(json!({
                "metadata": {"name": "p", "creationTimestamp": "2026-12-14T10:00:00Z"},
                "spec": {"activeDeadlineSeconds": deadline, "containers": []},
                "status": {"startTime": started}
            }))
            .unwrap()
        };
        let plain = pod(lifetime(300, false), Some("2026-12-14T10:01:00Z"));
        assert_eq!([at(959), at(960), at(1_020)].map(|now| waited_out(&plain, 300, now)), [None, Some(900), Some(960)]);
        let copies = pod(lifetime(300, true), Some("2026-12-14T10:01:00Z"));
        assert_eq!([at(4_559), at(4_560)].map(|now| waited_out(&copies, 300, now)), [None, Some(4_500)]);
        assert_eq!(waited_out(&pod(lifetime(300, false), None), 300, at(900)), Some(900));
        assert_eq!([at(65), at(10_000)].map(|now| waited_out(&pod(420, Some("2026-12-14T10:01:00Z")), 300, now)), [None, None]);
        assert_eq!(waited_out(&Pod::default(), 300, at(10_000)), None);
    }

    #[test]
    fn only_an_image_the_candidate_changes_is_its_own() {
        let control = spec(json!({"initContainers": [{"name": "setup", "image": "tool:1"}], "containers": [{"name": "app", "image": "app:1"}, {"name": "worker", "image": "worker:1"}]}));
        let candidate = spec(json!({"initContainers": [{"name": "setup", "image": "tool:1"}], "containers": [{"name": "app", "image": "app:2"}, {"name": "worker", "image": "worker:1"}, {"name": "extra", "image": "extra:1"}]}));
        assert_eq!(changed_images(&control, &candidate), BTreeSet::from(["app".to_string(), "extra".to_string()]));
        assert!(changed_images(&control, &control).is_empty());
    }

    fn check(opened: bool) -> TrialPort {
        TrialPort { container: "app".into(), service: "web".into(), port: 8443, opened }
    }

    fn with_sidecar(app: Value, sidecar_ready: bool) -> Value {
        let mut containers = app;
        let mut sidecar = running(sidecar_ready)[0].clone();
        sidecar["name"] = json!("sidecar");
        containers.as_array_mut().unwrap().push(sidecar);
        containers
    }

    #[test]
    fn only_a_port_the_trial_checks_may_stay_closed() {
        let checks = [check(false)];
        let seen = |containers: Value, offset: i64| observe("p", Some(&status("Running", json!([scheduled()]), containers)), &clock(offset), &checks);
        let (early, settled) = seen(running(false), 100);
        assert!(!settled && early.outcome == PodOutcome::Waiting);
        assert_eq!(early.ports, checks);
        let (closed, settled) = seen(running(false), 300);
        assert!(settled);
        assert_eq!((closed.outcome, closed.ports, closed.restarts), (PodOutcome::Running, checks.to_vec(), 0));
        assert_eq!(seen(with_sidecar(running(false), true), 300).0.outcome, PodOutcome::Running);
        assert_eq!(seen(with_sidecar(running(false), false), 300).0.outcome, PodOutcome::NotReady);
        let (own, _) = seen(with_sidecar(running(true), false), 300);
        assert_eq!((own.outcome, own.ports), (PodOutcome::NotReady, vec![check(true)]));
        let starting = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "PodInitializing"}}}]);
        assert_eq!(seen(starting, 300).0.outcome, PodOutcome::NotReady);
        let ready = json!([scheduled(), {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T10:01:01Z"}]);
        let (opened, settled) = observe("p", Some(&status("Running", ready, running(true))), &clock(100), &checks);
        assert!(settled);
        assert_eq!((opened.outcome, opened.ports, opened.seconds_to_ready), (PodOutcome::Healthy, vec![check(true)], Some(61)));
    }

    #[test]
    fn a_port_the_current_version_never_opens_leaves_the_verdict_to_the_start() {
        let opened = TrialPod { ports: vec![check(true)], ..pod(PodOutcome::Healthy) };
        let closed = TrialPod { ports: vec![check(false)], seconds_to_ready: None, ..pod(PodOutcome::Running) };
        assert_eq!(verdict(&opened, &opened, 0).0, TrialPhase::Passed);
        assert_eq!(verdict(&opened, &closed, 0), (TrialPhase::Failed, "the candidate kept running without opening port 8443 while the current version became ready after 12 s".into()));
        assert_eq!(verdict(&closed, &closed, 0), (TrialPhase::Passed, "the candidate kept running without opening port 8443 like the current version".into()));
        assert_eq!(verdict(&closed, &opened, 0), (TrialPhase::Passed, "the candidate became ready after 12 s while the current version kept running without opening port 8443".into()));
        for outcome in [PodOutcome::Crashed, PodOutcome::NotReady, PodOutcome::Completed, PodOutcome::Blocked, PodOutcome::Missing] {
            assert_eq!(verdict(&closed, &pod(outcome), 0).0, TrialPhase::Failed, "{outcome:?}");
        }
        assert_eq!(verdict(&closed, &pod(PodOutcome::Unscheduled), 0).0, TrialPhase::Inconclusive);
        assert_eq!(verdict(&closed, &closed, 1), (TrialPhase::Failed, "the candidate logged 1 new permission error line that the current version did not".into()));
        let restarted = TrialPod { restarts: 2, ..closed.clone() };
        assert_eq!(verdict(&closed, &restarted, 0), (TrialPhase::Failed, "the candidate restarted 2 times, the current version 0".into()));
        let unstable = "the current version restarted 2 times without opening port 8443 in a trial pod, so the trial proves nothing";
        assert_eq!(verdict(&restarted, &closed, 0), (TrialPhase::Inconclusive, unstable.into()));
        assert_eq!((start_only(&closed), start_only(&opened)), (vec!["app".to_string()], Vec::new()));
        assert!(start_only(&TrialPod { ports: vec![check(false)], ..pod(PodOutcome::Completed) }).is_empty());
    }

    fn pod(outcome: PodOutcome) -> TrialPod {
        TrialPod { name: "p".into(), outcome, scheduled: outcome != PodOutcome::Unscheduled, seconds_to_ready: Some(12), ..TrialPod::default() }
    }

    #[test]
    fn the_verdict_compares_the_candidate_with_the_current_version() {
        let healthy = pod(PodOutcome::Healthy);
        assert_eq!(verdict(&healthy, &healthy, 0), (TrialPhase::Passed, "the candidate became ready after 12 s like the current version".into()));
        let done = pod(PodOutcome::Completed);
        assert_eq!(verdict(&done, &done, 0).0, TrialPhase::Passed);
        let crashed = TrialPod { exit_code: Some(1), terminated: Some("Error".into()), ..pod(PodOutcome::Crashed) };
        assert_eq!(verdict(&healthy, &crashed, 0), (TrialPhase::Failed, "the candidate stopped with exit code 1 (Error) while the current version became ready after 12 s".into()));
        assert_eq!(verdict(&healthy, &pod(PodOutcome::NotReady), 0).0, TrialPhase::Failed);
        assert_eq!(verdict(&done, &healthy, 0).0, TrialPhase::Failed);
        assert_eq!(verdict(&healthy, &pod(PodOutcome::Blocked), 0).0, TrialPhase::Failed);
        let restarted = TrialPod { restarts: 1, ..healthy.clone() };
        assert_eq!(verdict(&healthy, &restarted, 0), (TrialPhase::Failed, "the candidate restarted 1 times, the current version 0".into()));
        assert_eq!(verdict(&healthy, &healthy, 2), (TrialPhase::Failed, "the candidate logged 2 new permission error lines that the current version did not".into()));
        for control in [PodOutcome::NotReady, PodOutcome::Crashed, PodOutcome::Unscheduled, PodOutcome::Blocked, PodOutcome::Missing] {
            let (phase, reason) = verdict(&pod(control), &healthy, 0);
            assert_eq!(phase, TrialPhase::Inconclusive, "{control:?}");
            assert!(reason.starts_with("the current version "), "{reason}");
        }
        assert_eq!(verdict(&healthy, &pod(PodOutcome::Unscheduled), 0), (TrialPhase::Inconclusive, "the candidate was not scheduled".into()));
    }

    #[test]
    fn a_current_version_that_restarts_by_itself_does_not_fail_the_candidate() {
        let restarted = |outcome, restarts| TrialPod { restarts, ..pod(outcome) };
        let unstable = restarted(PodOutcome::Healthy, 3);
        for (candidate, new_errors) in [(restarted(PodOutcome::NotReady, 2), 0), (pod(PodOutcome::Crashed), 0), (restarted(PodOutcome::Healthy, 4), 0), (pod(PodOutcome::Healthy), 1)] {
            assert_eq!(verdict(&unstable, &candidate, new_errors), (TrialPhase::Inconclusive, "the current version restarted 3 times by itself, so the trial proves nothing".into()));
            assert_eq!(verdict(&pod(PodOutcome::Healthy), &candidate, new_errors).0, TrialPhase::Failed);
        }
        for restarts in 0..=3 {
            assert_eq!(verdict(&unstable, &restarted(PodOutcome::Healthy, restarts), 0).0, TrialPhase::Passed);
        }
        let (_, reason) = verdict(&restarted(PodOutcome::Healthy, 1), &pod(PodOutcome::NotReady), 0);
        assert_eq!(reason, "the current version restarted once by itself, so the trial proves nothing");
    }

    #[test]
    fn permission_errors_are_counted_by_new_lines_and_redacted() {
        let control = permission_lines("starting\n2026-12-14 10:00:01 open /config/a.db: permission denied\nready\n", "web-1");
        assert_eq!(control, vec!["2026-12-14 10:00:01 open /config/a.db: permission denied"]);
        let log = [
            "2026-12-14 10:00:07 open /config/a.db: permission denied",
            "chown: changing ownership of '/config': Operation not permitted",
            "s6-applyuidgid: fatal: unable to set supplementary group list: Operation not permitted",
            "mkdir /usr/share/nginx: Read-only file system",
            "Failed to set capabilities on file `/usr/bin/app'",
            "the capability list is fine",
            "connect to https://admin:hunter2@db.example:5432 failed: EACCES",
        ]
        .join("\n");
        let candidate = permission_lines(&log, "web-1");
        assert_eq!(candidate.len(), 6);
        let new = new_lines(&control, &candidate);
        assert_eq!(new.len(), 5);
        assert!(new.iter().all(|line| !line.contains("a.db")));
        let shown = excerpts(new.iter().copied().rev());
        assert_eq!(shown.len(), 3);
        assert!(shown[0].contains("[redacted]") && !shown[0].contains("hunter2"), "{}", shown[0]);
        let repeated: Vec<String> = vec!["open /x/1: permission denied".into(), "open /x/22: permission denied".into()];
        assert_eq!(new_lines(&[], &repeated).len(), 1);
        assert!(permission_lines(&"y".repeat(10_000), "web-1").is_empty());
        assert_eq!(permission_lines(&format!("{} permission denied", "z".repeat(1_000)), "web-1")[0].chars().count(), 400);
    }

    #[test]
    fn a_log_line_with_the_name_of_its_trial_pod_is_not_new() {
        let lines = |role| {
            let pod = pod_name("sonarr-strict-0a1b2c3d4e", role);
            permission_lines(&format!(r#"{{"level":50,"pid":1,"hostname":"{pod}","msg":"EACCES: permission denied, mkdir '/app/.cache'"}}"#), &pod)
        };
        let (control, candidate) = (lines(Role::Control), lines(Role::Candidate));
        assert_eq!((control.len(), candidate.len()), (1, 1));
        assert!(new_lines(&control, &candidate).is_empty());
    }

    #[test]
    fn refused_requests_are_not_permission_errors() {
        assert!(!denied("searx.exceptions.SearxEngineAccessDeniedException: HTTP error 403 (suspended_time=180)"));
        assert!(!denied("software.amazon.awssdk.services.s3.model.S3Exception: AccessDeniedException: User is not authorized to perform: s3:GetObject"));
        assert!(!denied("createPermission: RolePermission 12 updated"));
        assert!(denied("java.nio.file.AccessDeniedException: /config/logs/app.log"));
        assert!(denied(r#"{"errno":-13,"code":"EACCES","syscall":"mkdir"}"#) && denied("os error: EPERM (1)"));
    }
}
