use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim, Pod, Volume};
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::ResourceExt;

use super::volumes::{DELETE, PROVISIONERS};
use crate::modules::analysts::prompt;
use crate::tools::process;

pub const LIMIT_SECONDS: u32 = 3_600;
const PATIENCE_SECONDS: i64 = 60;
const SILENCE_SECONDS: i64 = 600;
const MOUNT_RETRY_SECONDS: i64 = 150;
const NOTE_LIMIT: usize = 200;
const PROVISIONER_MARK: &str = "storage.kubernetes.io/csiProvisionerIdentity";
const CHOSEN_BY_CONTROLLER: &str = "pv.kubernetes.io/bound-by-controller";
const UNCLAIMED: &str = "FailedBinding";
const REQUESTED: &str = "ExternalProvisioning";
const ATTEMPTED: &str = "Provisioning";
const FAILED: &str = "ProvisioningFailed";
const NOT_MOUNTED: &str = "FailedMount";
const UNMOUNTED: [&str; 2] = ["FailedAttachVolume", NOT_MOUNTED];
const UNFINISHED: [&str; 4] = ["Aborted", "Canceled", "DeadlineExceeded", "Unavailable"];
const UNIMPLEMENTED: &str = "Unimplemented";
const UNSUPPORTED: &str = "does not support";
const STARTING: [&str; 2] = ["ContainerCreating", "PodInitializing"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copied {
    pub volume: String,
    pub claim: String,
    pub source: String,
    pub class: String,
}

pub fn of(pod: &Pod) -> Vec<Copied> {
    let copied = |volume: &Volume| {
        let spec = &volume.ephemeral.as_ref()?.volume_claim_template.as_ref()?.spec;
        let source = spec.data_source.as_ref()?.name.clone();
        Some(Copied { volume: volume.name.clone(), claim: format!("{}-{}", pod.name_any(), volume.name), source, class: spec.storage_class_name.clone()? })
    };
    pod.spec.iter().flat_map(|spec| spec.volumes.iter().flatten()).filter_map(copied).collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Trial,
    Claim,
    Class,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub scope: Scope,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Copying,
    Ready(i64),
    Refused(Refusal),
}

#[derive(Clone, Copy, Debug)]
pub struct Watch {
    pub since: i64,
    pub now: i64,
}

impl Watch {
    fn waited(self, begun: i64) -> i64 {
        self.now - begun.max(self.since)
    }
}

fn refused(scope: Scope, reason: String) -> State {
    State::Refused(Refusal { scope, reason })
}

fn created(metadata: &ObjectMeta) -> i64 {
    metadata.creation_timestamp.as_ref().map(|time| time.0.as_second()).unwrap_or_default()
}

fn times(event: &Event) -> impl Iterator<Item = i64> {
    let precise = [event.event_time.as_ref(), event.series.as_ref().map(|series| &series.last_observed_time)];
    let plain = [&event.deprecated_first_timestamp, &event.deprecated_last_timestamp, &event.metadata.creation_timestamp];
    precise.into_iter().flatten().map(|time| time.0.as_second()).chain(plain.into_iter().flatten().map(|time| time.0.as_second()))
}

fn last(event: &Event) -> i64 {
    times(event).max().unwrap_or_default()
}

fn reason(event: &Event) -> &str {
    event.reason.as_deref().unwrap_or_default()
}

fn note(event: &Event) -> &str {
    event.note.as_deref().unwrap_or_default()
}

fn newest(events: &[Event], wanted: impl Fn(&Event) -> bool) -> Option<&Event> {
    events.iter().filter(|event| wanted(event)).max_by_key(|event| (last(event), reason(event) == FAILED))
}

fn shown(text: &str) -> String {
    prompt::clip(&process::redact(&text.split_whitespace().collect::<Vec<_>>().join(" ")), NOTE_LIMIT)
}

fn code(note: &str) -> Option<&str> {
    note.split_once("code = ")?.1.split_whitespace().next()
}

fn unfinished(note: &str) -> bool {
    code(note).is_some_and(|code| UNFINISHED.contains(&code))
}

fn incapable(note: &str) -> bool {
    code(note).map_or_else(|| note.contains(UNSUPPORTED), |code| code == UNIMPLEMENTED)
}

pub fn owned(claim: &PersistentVolumeClaim, pod: &Pod) -> bool {
    pod.uid().is_some_and(|uid| claim.owner_references().iter().any(|owner| owner.uid == uid))
}

pub fn bound(claim: &PersistentVolumeClaim) -> Option<&str> {
    let phase = claim.status.as_ref()?.phase.as_deref()?;
    claim.spec.as_ref()?.volume_name.as_deref().filter(|name| phase == "Bound" && !name.is_empty())
}

pub fn missing(copied: &Copied, pod: &Pod, problem: &str, events: &[Event], watch: Watch) -> State {
    let told = newest(events, |event| reason(event) == UNCLAIMED && note(event).contains(&copied.volume));
    let patience = if told.is_some() { PATIENCE_SECONDS } else { SILENCE_SECONDS };
    if watch.waited(created(&pod.metadata)) < patience {
        return State::Copying;
    }
    refused(Scope::Trial, format!("the cluster made no copy of the claim {}: {}", copied.source, shown(told.map_or(problem, note))))
}

pub fn pending(copied: &Copied, claim: &PersistentVolumeClaim, events: &[Event], watch: Watch) -> State {
    let source = &copied.source;
    let attempt = newest(events, |event| [ATTEMPTED, FAILED].contains(&reason(event)));
    if attempt.is_none() && !PROVISIONERS.iter().any(|key| claim.annotations().contains_key(*key)) {
        return State::Idle;
    }
    let asked = created(&claim.metadata);
    let begun = events.iter().filter(|event| [REQUESTED, ATTEMPTED, FAILED].contains(&reason(event))).flat_map(times).min().unwrap_or(asked);
    if let Some(answer) = attempt.filter(|event| reason(event) == FAILED).map(note).filter(|answer| !unfinished(answer)) {
        let scope = if incapable(answer) { Scope::Class } else { Scope::Trial };
        if scope == Scope::Class || watch.waited(begun) >= PATIENCE_SECONDS {
            return refused(scope, format!("the claim {source} could not be copied: {}", shown(answer)));
        }
    }
    let told = newest(events, |event| reason(event) == FAILED).or_else(|| newest(events, |_| true));
    let told = told.map(|event| format!(": {}", shown(note(event)))).unwrap_or_default();
    if attempt.is_none() && watch.waited(begun) >= SILENCE_SECONDS {
        return refused(Scope::Trial, format!("nothing began to copy the claim {source} within {} minutes{told}", SILENCE_SECONDS / 60));
    }
    if watch.waited(asked) >= i64::from(LIMIT_SECONDS) {
        return refused(Scope::Claim, format!("copying the claim {source} took longer than {} minutes{told}", LIMIT_SECONDS / 60));
    }
    State::Copying
}

pub fn made(copied: &Copied, claim: &PersistentVolumeClaim, volume: &PersistentVolume) -> Result<i64, Refusal> {
    let Copied { source, class, .. } = copied;
    let name = volume.name_any();
    let spec = volume.spec.clone().unwrap_or_default();
    let asked = claim.spec.as_ref().and_then(|spec| spec.data_source.as_ref()).is_some_and(|data| data.name == *source);
    let marked = spec.csi.and_then(|csi| csi.volume_attributes).is_some_and(|attributes| attributes.contains_key(PROVISIONER_MARK));
    let (scope, reason) = if !asked {
        (Scope::Trial, format!("the cluster dropped the data source from the copy of the claim {source}"))
    } else if volume.annotations().contains_key(CHOSEN_BY_CONTROLLER) {
        (Scope::Trial, format!("the cluster gave the copy of the claim {source} the volume {name}, which existed before"))
    } else if !marked {
        (Scope::Class, format!("the CSI provisioner did not make the volume {name} for the claim {source}, so nothing says that it holds a copy"))
    } else if spec.persistent_volume_reclaim_policy.as_deref() != Some(DELETE) {
        (Scope::Class, format!("the cluster keeps the volume {name} of the storage class {class}, so a copy would outlive its trial"))
    } else {
        return Ok(created(&volume.metadata));
    };
    Err(Refusal { scope, reason })
}

pub fn mounted(pod: &Pod) -> Option<i64> {
    let status = pod.status.as_ref()?;
    let ready = status.conditions.iter().flatten().find(|condition| condition.type_ == "PodReadyToStartContainers" && condition.status == "True");
    let since = ready.map(|condition| condition.last_transition_time.as_ref().map(|time| time.0.as_second()).unwrap_or_default());
    let mut states = status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()).filter_map(|container| container.state.as_ref());
    let started = states.any(|state| state.waiting.as_ref().is_none_or(|waiting| !STARTING.contains(&waiting.reason.as_deref().unwrap_or(STARTING[0]))));
    since.or(started.then_some(0))
}

pub fn unmountable(events: &[Event], pod: &Pod) -> bool {
    let named: Vec<String> = pod.spec.iter().flat_map(|spec| spec.volumes.iter().flatten()).map(|volume| format!("volume \"{}\"", volume.name)).collect();
    events.iter().any(|event| reason(event) == NOT_MOUNTED && named.iter().any(|name| note(event).contains(name.as_str())))
}

pub fn mounting(copied: &Copied, claim: &PersistentVolumeClaim, made: i64, events: &[Event], watch: Watch) -> State {
    let volume = bound(claim).unwrap_or_default();
    let Some(failure) = newest(events, |event| UNMOUNTED.contains(&reason(event)) && note(event).contains(volume)) else {
        return State::Ready(made);
    };
    if watch.waited(last(failure)) >= MOUNT_RETRY_SECONDS {
        return State::Ready(made.max(last(failure)));
    }
    let filling = unfinished(note(failure));
    let (begun, patience) = if filling { (created(&claim.metadata), i64::from(LIMIT_SECONDS)) } else { (made, SILENCE_SECONDS) };
    if watch.waited(begun) >= patience {
        return refused(Scope::Trial, format!("the copy of the claim {} could not be mounted: {}", copied.source, shown(note(failure))));
    }
    State::Copying
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Network,
    Trial(String),
    Claim(String),
    Class(String),
}

#[derive(Default)]
pub struct Refusals(Mutex<BTreeMap<Subject, String>>);

impl Refusals {
    fn known(&self) -> MutexGuard<'_, BTreeMap<Subject, String>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn note(&self, subject: Subject, reason: String) {
        self.known().entry(subject).or_insert(reason);
    }

    pub fn noted(&self, subjects: &[Subject]) -> Option<String> {
        let known = self.known();
        subjects.iter().find_map(|subject| known.get(subject).cloned())
    }

    pub fn remember(&self, namespace: &str, copied: &Copied, refusal: &Refusal) {
        let Copied { source, class, .. } = copied;
        match refusal.scope {
            Scope::Trial => {}
            Scope::Claim => self.note(Subject::Claim(format!("{namespace}/{source}")), refusal.reason.clone()),
            Scope::Class => self.note(Subject::Class(class.clone()), format!("an earlier copy from the storage class {class} failed: {}", refusal.reason)),
        }
    }

    pub fn recall(&self, namespace: &str, claim: &str, class: &str) -> Option<String> {
        self.noted(&[Subject::Class(class.to_string()), Subject::Claim(format!("{namespace}/{claim}"))])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const NOW: i64 = 1_797_242_400;
    const VOLUME: &str = "pvc-1";
    const INCAPABLE: &str = "failed to provision volume with StorageClass \"block\": CSI driver does not support clone operations: controller CLONE_VOLUME capability is not reported";
    const PENDING: &str = "failed to provision volume with StorageClass \"files\": rpc error: code = Aborted desc = the copy is still in progress";

    fn at(now: i64) -> Watch {
        Watch { since: 0, now }
    }

    fn ago(seconds: i64) -> String {
        chrono::DateTime::from_timestamp(NOW - seconds, 0).unwrap().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }

    fn pod(status: Value) -> Pod {
        let volume = |name: &str, source: Value| json!({"name": name, "ephemeral": {"volumeClaimTemplate": {"spec": {"dataSource": source, "storageClassName": "block", "resources": {}}}}});
        let volumes = [volume("data", json!({"kind": "PersistentVolumeClaim", "name": "web-data"})), volume("own", Value::Null), json!({"name": "cache", "emptyDir": {}})];
        serde_json::from_value(json!({
            "metadata": {"name": "web-strict-control", "namespace": "shop", "uid": "pod-1", "creationTimestamp": ago(100)},
            "spec": {"containers": [], "volumes": volumes},
            "status": status
        }))
        .unwrap()
    }

    fn copied() -> Copied {
        Copied { volume: "data".into(), claim: "web-strict-control-data".into(), source: "web-data".into(), class: "block".into() }
    }

    fn claim(age: i64, annotations: Value) -> PersistentVolumeClaim {
        serde_json::from_value(json!({
            "metadata": {"name": "web-strict-control-data", "creationTimestamp": ago(age), "annotations": annotations, "ownerReferences": [{"apiVersion": "v1", "kind": "Pod", "name": "web-strict-control", "uid": "pod-1"}]},
            "spec": {"dataSource": {"kind": "PersistentVolumeClaim", "name": "web-data"}, "volumeName": VOLUME},
            "status": {"phase": "Bound"}
        }))
        .unwrap()
    }

    fn event(reason: &str, note: &str, first: i64, last: i64) -> Event {
        serde_json::from_value(json!({"metadata": {}, "reason": reason, "note": note, "deprecatedFirstTimestamp": ago(first), "deprecatedLastTimestamp": ago(last)})).unwrap()
    }

    fn told(state: State) -> (Scope, String) {
        match state {
            State::Refused(refusal) => (refusal.scope, refusal.reason),
            other => panic!("{other:?} is no refusal"),
        }
    }

    #[test]
    fn only_the_volumes_with_a_claim_as_source_are_copies() {
        let pod = pod(json!({}));
        assert_eq!(of(&pod), [copied()]);
        let mut claim = claim(10, json!({}));
        assert!(owned(&claim, &pod));
        claim.metadata.owner_references.as_mut().unwrap()[0].uid = "pod-0".into();
        assert!(!owned(&claim, &pod));
        assert_eq!(bound(&claim), Some(VOLUME));
        claim.status.as_mut().unwrap().phase = Some("Pending".into());
        assert_eq!(bound(&claim), None);
    }

    #[test]
    fn a_copy_in_progress_is_waited_for_and_a_refused_one_is_not() {
        let provisioner = json!({"volume.kubernetes.io/storage-provisioner": "block.csi.example.com"});
        let state = |age: i64, events: &[Event]| pending(&copied(), &claim(age, provisioner.clone()), events, at(NOW));
        let full = "rpc error: code = ResourceExhausted desc = the pool is full";
        let copying = [
            (5, vec![]),
            (599, vec![event("ExternalProvisioning", "waiting for the provisioner", 599, 10)]),
            (3_599, vec![event("Provisioning", "started", 3_590, 30), event("ProvisioningFailed", PENDING, 3_500, 20)]),
            (50, vec![event("Provisioning", "started", 50, 20), event("ProvisioningFailed", full, 50, 20)]),
            (500, vec![event("Provisioning", "started", 500, 10), event("ProvisioningFailed", full, 500, 20)]),
            (500, vec![event("ExternalProvisioning", "waiting for the provisioner", 50, 1), event("Provisioning", "started", 40, 20), event("ProvisioningFailed", full, 40, 20)]),
        ];
        for (age, events) in copying {
            assert_eq!(state(age, &events), State::Copying, "{age} {events:?}");
        }
        let refused = [
            (2, vec![event("Provisioning", "started", 2, 2), event("ProvisioningFailed", INCAPABLE, 2, 2)], Scope::Class, "the claim web-data could not be copied: failed to provision volume"),
            (2, vec![event("ProvisioningFailed", "rpc error: code = Unimplemented desc = no clones", 2, 2)], Scope::Class, "the claim web-data could not be copied: rpc error: code = Unimplemented"),
            (60, vec![event("Provisioning", "started", 60, 20), event("ProvisioningFailed", full, 60, 20)], Scope::Trial, "the claim web-data could not be copied: rpc error: code = ResourceExhausted desc = the pool is full"),
            (600, vec![event("ExternalProvisioning", "waiting for the provisioner", 600, 10)], Scope::Trial, "nothing began to copy the claim web-data within 10 minutes: waiting for the provisioner"),
            (600, vec![], Scope::Trial, "nothing began to copy the claim web-data within 10 minutes"),
            (3_600, vec![event("ProvisioningFailed", PENDING, 3_500, 20), event("ExternalProvisioning", "waiting", 3_600, 1)], Scope::Claim, "copying the claim web-data took longer than 60 minutes: failed to provision volume"),
        ];
        for (age, events, scope, reason) in refused {
            let (found, text) = told(state(age, &events));
            assert!(found == scope && text.starts_with(reason), "{age}: {found:?} {text}");
        }
    }

    #[test]
    fn time_without_the_operator_does_not_count_against_a_copy() {
        let claim = claim(9_000, json!({"volume.kubernetes.io/storage-provisioner": "block.csi.example.com"}));
        let failed = [event("ProvisioningFailed", "rpc error: code = Internal desc = no answer", 9_000, 8_000)];
        let state = |events: &[Event], awake: i64| pending(&copied(), &claim, events, Watch { since: NOW - awake, now: NOW });
        assert_eq!([state(&failed, 59), state(&[], 599), state(&[event("ProvisioningFailed", PENDING, 9_000, 8_000)], 3_599)], [State::Copying, State::Copying, State::Copying]);
        assert_eq!([state(&failed, 60), state(&[], 600), state(&[event("ProvisioningFailed", PENDING, 9_000, 8_000)], 3_600)].map(|state| told(state).0), [Scope::Trial, Scope::Trial, Scope::Claim]);
    }

    #[test]
    fn a_claim_that_waits_for_its_pod_leaves_the_clock_alone() {
        let state = |events: &[Event]| pending(&copied(), &claim(900, json!({})), events, at(NOW));
        assert_eq!(state(&[event("WaitForFirstConsumer", "waiting for the pod to be scheduled", 900, 5)]), State::Idle);
        assert_eq!(told(state(&[event("ProvisioningFailed", "storageclass \"block\" not found", 900, 5)])).0, Scope::Trial);
    }

    #[test]
    fn a_copy_the_cluster_never_asks_for_is_refused() {
        let quota = event("FailedBinding", "ephemeral volume data: exceeded quota", 90, 20);
        let state = |events: &[Event], now: i64| missing(&copied(), &pod(json!({})), "the claim web-strict-control-data does not exist", events, at(now));
        assert_eq!(state(&[], NOW), State::Copying);
        assert_eq!(state(std::slice::from_ref(&quota), NOW - 41), State::Copying);
        assert_eq!(told(state(&[quota, event("FailedBinding", "ephemeral volume own: denied", 90, 1)], NOW)), (Scope::Trial, "the cluster made no copy of the claim web-data: ephemeral volume data: exceeded quota".into()));
        assert_eq!(told(state(&[], NOW + 500)).1, "the cluster made no copy of the claim web-data: the claim web-strict-control-data does not exist");
    }

    #[test]
    fn only_a_volume_the_provisioner_made_from_the_claim_counts_as_a_copy() {
        let volume = |annotations: Value, attributes: Value, policy: &str| -> PersistentVolume {
            let spec = json!({"csi": {"driver": "block.csi.example.com", "volumeHandle": "1", "volumeAttributes": attributes}, "persistentVolumeReclaimPolicy": policy});
            serde_json::from_value(json!({"metadata": {"name": VOLUME, "creationTimestamp": ago(30), "annotations": annotations}, "spec": spec})).unwrap()
        };
        let mark = json!({"storage.kubernetes.io/csiProvisionerIdentity": "1-8081-block.csi.example.com"});
        let judged = |volume: PersistentVolume| made(&copied(), &claim(60, json!({})), &volume);
        assert_eq!(judged(volume(json!({}), mark.clone(), "Delete")), Ok(NOW - 30));
        let cases = [
            (volume(json!({"pv.kubernetes.io/bound-by-controller": "yes"}), mark.clone(), "Delete"), Scope::Trial, "the cluster gave the copy of the claim web-data the volume pvc-1, which existed before"),
            (volume(json!({}), json!({}), "Delete"), Scope::Class, "the CSI provisioner did not make the volume pvc-1 for the claim web-data, so nothing says that it holds a copy"),
            (volume(json!({}), mark.clone(), "Retain"), Scope::Class, "the cluster keeps the volume pvc-1 of the storage class block, so a copy would outlive its trial"),
        ];
        for (volume, scope, reason) in cases {
            assert_eq!(judged(volume), Err(Refusal { scope, reason: reason.into() }));
        }
        let mut emptied = claim(60, json!({}));
        emptied.spec.as_mut().unwrap().data_source = None;
        let dropped = "the cluster dropped the data source from the copy of the claim web-data";
        assert_eq!(made(&copied(), &emptied, &volume(json!({}), mark, "Delete")), Err(Refusal { scope: Scope::Trial, reason: dropped.into() }));
    }

    #[test]
    fn a_bound_volume_that_is_still_being_filled_keeps_the_clock_from_running() {
        let filling = format!("AttachVolume.Attach failed for volume \"{VOLUME}\" : rpc error: code = Aborted desc = the volume is not ready");
        let broken = format!("MountVolume.MountDevice failed for volume \"{VOLUME}\" : rpc error: code = Internal desc = the disk is gone");
        let state = |age: i64, made: i64, events: &[Event]| mounting(&copied(), &claim(age, json!({})), NOW - made, events, at(NOW));
        assert_eq!(state(60, 50, &[]), State::Ready(NOW - 50));
        assert_eq!(state(60, 50, &[event("FailedMount", "MountVolume.SetUp failed for volume \"settings\" : not found", 40, 5)]), State::Ready(NOW - 50));
        assert_eq!(state(3_000, 2_900, &[event("FailedAttachVolume", &filling, 2_800, 149)]), State::Copying);
        assert_eq!(state(3_000, 2_900, &[event("FailedAttachVolume", &filling, 2_800, 150)]), State::Ready(NOW - 150));
        assert_eq!(state(700, 599, &[event("FailedMount", &broken, 500, 5)]), State::Copying);
        let (scope, reason) = told(state(700, 600, &[event("FailedMount", &broken, 500, 5)]));
        assert!(scope == Scope::Trial && reason.starts_with("the copy of the claim web-data could not be mounted: MountVolume.MountDevice failed"), "{reason}");
        assert_eq!(told(state(3_600, 3_500, &[event("FailedAttachVolume", &filling, 3_400, 5)])).0, Scope::Trial);
    }

    #[test]
    fn only_a_mount_failure_that_names_a_volume_of_the_pod_is_one() {
        let pod = pod(json!({}));
        let failed = |reason: &str, note: &str| unmountable(&[event(reason, note, 100, 5)], &pod);
        assert!(!failed("FailedMount", "Unable to attach or mount volumes: unmounted volumes=[cache], unattached volumes=[], failed to process volumes=[]: timed out waiting for the condition"));
        assert!(!failed("FailedMount", &format!("MountVolume.MountDevice failed for volume \"{VOLUME}\" : rpc error: code = Internal")));
        assert!(!failed("FailedAttachVolume", "AttachVolume.Attach failed for volume \"cache\" : timed out"));
        assert!(failed("FailedMount", "MountVolume.SetUp failed for volume \"cache\" : mount failed: exit status 32"));
        assert!(!unmountable(&[], &pod));
    }

    #[test]
    fn a_pod_has_its_volumes_once_its_containers_may_start() {
        let waiting = |reason: &str| json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": reason}}}]);
        let condition = |status: &str| json!([{"type": "PodReadyToStartContainers", "status": status, "lastTransitionTime": ago(20)}]);
        assert_eq!(mounted(&pod(json!({"conditions": condition("False"), "containerStatuses": waiting("ContainerCreating")}))), None);
        assert_eq!(mounted(&pod(json!({"conditions": condition("True"), "containerStatuses": waiting("ContainerCreating")}))), Some(NOW - 20));
        assert_eq!(mounted(&pod(json!({"containerStatuses": waiting("PodInitializing")}))), None);
        assert_eq!(mounted(&pod(json!({"containerStatuses": waiting("ImagePullBackOff")}))), Some(0));
    }

    #[test]
    fn only_a_lasting_refusal_is_remembered() {
        let known = Refusals::default();
        let refusal = |scope: Scope, reason: &str| Refusal { scope, reason: reason.into() };
        known.remember("shop", &copied(), &refusal(Scope::Trial, "the pool is full"));
        assert_eq!(known.recall("shop", "web-data", "block"), None);
        known.remember("shop", &copied(), &refusal(Scope::Claim, "it took too long"));
        assert_eq!(known.recall("shop", "web-data", "block").as_deref(), Some("it took too long"));
        assert_eq!((known.recall("shop", "api-data", "block"), known.recall("media", "web-data", "block")), (None, None));
        known.remember("shop", &copied(), &refusal(Scope::Class, "the driver cannot clone"));
        known.remember("shop", &copied(), &refusal(Scope::Class, "something else"));
        let expected = "an earlier copy from the storage class block failed: the driver cannot clone";
        assert_eq!(known.recall("media", "api-data", "block").as_deref(), Some(expected));
        assert_eq!(known.recall("media", "api-data", "files"), None);
    }
}
