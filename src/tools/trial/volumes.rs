use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{
    Container, EphemeralVolumeSource, PersistentVolume, PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimTemplate, Pod, PodSpec, TypedLocalObjectReference,
    Volume, VolumeResourceRequirements,
};
use k8s_openapi::api::storage::v1::StorageClass;
use kube::ResourceExt;
use serde_json::Value;

use super::containers;
use crate::api::{TrialVolume, UntestedChange, VolumeData, WorkloadRef};
use crate::tools::posture::{DEFAULT_CAPABILITIES, normalize_capability};
use crate::tools::quantity;

pub const PROVISIONERS: [&str; 2] = ["volume.kubernetes.io/storage-provisioner", "volume.beta.kubernetes.io/storage-provisioner"];
const CLAIM: &str = "PersistentVolumeClaim";
const STORAGE: &str = "storage";
pub const DELETE: &str = "Delete";
const GIB: f64 = 1_073_741_824.0;
const TRANSIENT: [&str; 7] = ["configMap", "secret", "projected", "downwardAPI", "emptyDir", "image", "ephemeral"];
const READ_ONLY: &str = "read-only file system";
const ALL: &str = "ALL";
const DATA_CAPABILITIES: [&str; 3] = ["CHOWN", "DAC_OVERRIDE", "FOWNER"];
const UNCOVERED: &str = "no trial copied it";
pub const COPIES_OFF: &str = "trials may not copy volumes in this cluster";
const NFS_READ_ONLY: &str = "a trial mounts NFS read-only";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    Claim(String),
    Nfs,
    Other(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Persistent {
    pub backing: Backing,
    pub read_only: bool,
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

pub fn persistent(spec: &PodSpec, workload: &WorkloadRef) -> BTreeMap<String, Persistent> {
    let declared: BTreeSet<&str> = spec.volumes.iter().flatten().map(|volume| volume.name.as_str()).collect();
    let mut found: BTreeMap<String, Persistent> = spec.volumes.iter().flatten().filter_map(|volume| Some((volume.name.clone(), backing(volume)?))).collect();
    for mount in containers(spec).flat_map(|container| container.volume_mounts.iter().flatten()).filter(|mount| !declared.contains(mount.name.as_str())) {
        let claim = format!("{}-{}-0", mount.name, workload.name);
        found.insert(mount.name.clone(), Persistent { backing: Backing::Claim(claim), read_only: false });
    }
    found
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

fn too_large(claim: &str, class: &str, (bytes, size): (f64, &str), limit_gi: u32, exceptions: &BTreeMap<String, u32>) -> Option<String> {
    let own = exceptions.get(class);
    let limit = own.copied().unwrap_or(limit_gi);
    let claims = if own.is_some() { format!("claims of the storage class {class}") } else { "claims".to_string() };
    match limit {
        _ if bytes <= f64::from(limit) * GIB => None,
        0 => Some(format!("trials copy no {claims}")),
        _ => Some(format!("the claim {claim} has {size} and trials copy {claims} up to {limit}Gi")),
    }
}

pub struct Source {
    pub claim: String,
    pub class: String,
    pub driver: String,
    copy: PersistentVolumeClaimSpec,
}

pub fn source(claim: &PersistentVolumeClaim, limit_gi: u32, exceptions: &BTreeMap<String, u32>) -> Result<Source, String> {
    let name = claim.name_any();
    let status = claim.status.clone().unwrap_or_default();
    if status.phase.as_deref() != Some("Bound") || claim.metadata.deletion_timestamp.is_some() {
        return Err(format!("the claim {name} is not bound"));
    }
    let spec = claim.spec.clone().unwrap_or_default();
    let Some(class) = spec.storage_class_name.filter(|class| !class.is_empty()) else {
        return Err(format!("the claim {name} names no storage class"));
    };
    let requested = spec.resources.and_then(|resources| resources.requests);
    let sizes = [requested, status.capacity].into_iter().flatten().filter_map(|sizes| sizes.get(STORAGE).cloned());
    let Some((bytes, size)) = sizes.filter_map(|size| Some((quantity::parse(&size.0)?, size))).max_by(|one, other| one.0.total_cmp(&other.0)) else {
        return Err(format!("the size of the claim {name} is not known"));
    };
    if let Some(reason) = too_large(&name, &class, (bytes, &size.0), limit_gi, exceptions) {
        return Err(reason);
    }
    let Some(driver) = PROVISIONERS.iter().find_map(|key| claim.annotations().get(*key)).cloned() else {
        return Err(format!("the claim {name} names no storage driver"));
    };
    let copy = PersistentVolumeClaimSpec {
        access_modes: spec.access_modes,
        data_source: Some(TypedLocalObjectReference { api_group: None, kind: CLAIM.into(), name: name.clone() }),
        resources: Some(VolumeResourceRequirements { requests: Some(BTreeMap::from([(STORAGE.to_string(), size)])), limits: None }),
        storage_class_name: Some(class.clone()),
        volume_mode: spec.volume_mode,
        ..PersistentVolumeClaimSpec::default()
    };
    Ok(Source { claim: name, class, driver, copy })
}

impl Source {
    pub fn unfit(&self, class: &StorageClass) -> Option<String> {
        let Source { claim, class: name, driver, .. } = self;
        if class.provisioner != *driver {
            return Some(format!("the storage class {name} belongs to {}, but {driver} made the claim {claim}", class.provisioner));
        }
        let kept = class.reclaim_policy.as_deref().is_some_and(|policy| policy != DELETE);
        kept.then(|| format!("the storage class {name} keeps the volumes of deleted claims, so a copy would outlive its trial"))
    }

    pub fn diverted(&self, volumes: &[PersistentVolume]) -> Option<String> {
        let Source { claim, class, .. } = self;
        let unclaimed = |volume: &&PersistentVolume| volume.spec.as_ref().is_some_and(|spec| spec.claim_ref.is_none() && spec.storage_class_name.as_ref() == Some(class));
        let volume = volumes.iter().find(unclaimed)?.name_any();
        Some(format!("the cluster would give the unclaimed volume {volume} of the storage class {class} to a copy of the claim {claim}"))
    }

    pub fn copy(&self, name: &str) -> Volume {
        let template = PersistentVolumeClaimTemplate { metadata: None, spec: self.copy.clone() };
        Volume { name: name.to_string(), ephemeral: Some(EphemeralVolumeSource { volume_claim_template: Some(template) }), ..Volume::default() }
    }
}

pub fn users(pod: Option<&Pod>) -> BTreeMap<String, i64> {
    let status = pod.and_then(|pod| pod.status.as_ref());
    status
        .into_iter()
        .flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
        .filter_map(|container| Some((container.name.clone(), container.user.as_ref()?.linux.as_ref()?.uid)))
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

pub fn own_errors(pod: &PodSpec, container: &Container, lines: Vec<String>) -> Vec<String> {
    let nfs: BTreeSet<&str> = pod.volumes.iter().flatten().filter(|volume| volume.nfs.is_some()).map(|volume| volume.name.as_str()).collect();
    let paths: Vec<&str> =
        container.volume_mounts.iter().flatten().filter(|mount| nfs.contains(mount.name.as_str())).map(|mount| mount.mount_path.trim_end_matches('/')).filter(|path| !path.is_empty()).collect();
    lines
        .into_iter()
        .filter(|line| !line.to_ascii_lowercase().contains(READ_ONLY) || !paths.iter().any(|path| caused(line, path)))
        .collect()
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exposure {
    pub problem: Option<String>,
    pub untested: Vec<UntestedChange>,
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

pub fn listed(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [only] => only.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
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

#[cfg(test)]
pub mod tests {
    use super::super::{Role, pod_spec, trial_pod};
    use super::*;
    use crate::api::{LABEL_TRIAL, LABEL_TRIAL_ROLE};
    use serde_json::json;

    pub fn library_server() -> Value {
        json!({
            "securityContext": {"runAsUser": 0, "runAsGroup": 1000},
            "containers": [{
                "name": "app",
                "image": "ghcr.io/example/library:1.0.0",
                "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "store", "mountPath": "/store"}, {"name": "tmp", "mountPath": "/tmp"}]
            }],
            "volumes": [
                {"name": "data", "persistentVolumeClaim": {"claimName": "library-data"}},
                {"name": "store", "nfs": {"server": "nas", "path": "/library"}},
                {"name": "tmp", "emptyDir": {}}
            ]
        })
    }

    pub fn without_capabilities(mut pod: Value, kept: &[&str]) -> Value {
        pod["containers"][0]["securityContext"] = json!({"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"], "add": kept}});
        pod
    }

    pub fn claim(name: &str, driver: &str, size: &str) -> PersistentVolumeClaim {
        serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": "store", "annotations": {"volume.kubernetes.io/storage-provisioner": driver}},
            "spec": {
                "accessModes": ["ReadWriteOnce"],
                "dataSourceRef": {"apiGroup": "backup.example.io", "kind": "ReplicationDestination", "name": "library-bootstrap"},
                "resources": {"requests": {"storage": "1Gi"}},
                "storageClassName": "block",
                "volumeMode": "Filesystem",
                "volumeName": "pvc-1"
            },
            "status": {"phase": "Bound", "accessModes": ["ReadWriteOnce"], "capacity": {"storage": size}}
        }))
        .unwrap()
    }

    fn spec(value: &Value) -> PodSpec {
        pod_spec(value).unwrap()
    }

    fn workload(kind: &str) -> WorkloadRef {
        WorkloadRef { kind: kind.into(), namespace: "store".into(), name: "library".into(), ..WorkloadRef::default() }
    }

    fn shown(plans: &BTreeMap<String, Plan>) -> Vec<String> {
        let line = |(name, plan): (&String, &Plan)| match plan {
            Plan::Mount(volume) => format!("{name}: mount {}", serde_json::to_string(&volume.nfs).unwrap()),
            Plan::Copy(claim) => format!("{name}: copy {claim}"),
            Plan::Skip(volume) => format!("{name}: skip {}: {}", volume.claim.as_deref().unwrap_or("-"), volume.reason.as_deref().unwrap_or_default()),
        };
        plans.iter().map(line).collect()
    }

    #[test]
    fn written_claims_are_copied_and_nfs_is_mounted_read_only() {
        let pod = spec(&library_server());
        assert_eq!(shown(&plan(&pod, &workload("Deployment"), None)), ["data: copy library-data", r#"store: mount {"path":"/library","readOnly":true,"server":"nas"}"#]);
        let off = "trials may not copy volumes in this cluster";
        assert_eq!(shown(&plan(&pod, &workload("Deployment"), Some(off))), [format!("data: skip library-data: {off}"), format!("store: skip -: {off}")]);

        let mixed = spec(&json!({
            "initContainers": [{"name": "setup", "volumeMounts": [{"name": "shared", "mountPath": "/shared"}]}],
            "containers": [{"name": "app", "volumeMounts": [
                {"name": "shared", "mountPath": "/shared", "readOnly": true},
                {"name": "read", "mountPath": "/read", "readOnly": true},
                {"name": "locked", "mountPath": "/locked"},
                {"name": "disk", "mountPath": "/disk"},
                {"name": "state", "mountPath": "/state"},
                {"name": "work", "mountPath": "/work"}
            ]}],
            "volumes": [
                {"name": "shared", "persistentVolumeClaim": {"claimName": "shared"}},
                {"name": "read", "persistentVolumeClaim": {"claimName": "read"}},
                {"name": "locked", "persistentVolumeClaim": {"claimName": "locked", "readOnly": true}},
                {"name": "disk", "iscsi": {"targetPortal": "nas", "iqn": "iqn.example:disk", "lun": 0}},
                {"name": "work", "ephemeral": {"volumeClaimTemplate": {"spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}}}
            ]
        }));
        for kind in ["StatefulSet", "Database"] {
            assert_eq!(shown(&plan(&mixed, &workload(kind), None)), ["disk: skip -: a trial cannot copy iscsi volumes", "shared: copy shared", "state: copy state-library-0"]);
        }
    }

    const DRIVER: &str = "block.csi.example.com";

    fn found(claim: &PersistentVolumeClaim) -> Result<Source, String> {
        source(claim, 10, &BTreeMap::new())
    }

    #[test]
    fn claims_are_copied_up_to_the_limit_of_their_storage_class() {
        let cases = [
            ("10Gi", 10, None, None),
            ("11Gi", 10, None, Some("the claim web-data has 11Gi and trials copy claims up to 10Gi")),
            ("11Gi", 10, Some(("block", 20)), None),
            ("21Gi", 10, Some(("block", 20)), Some("the claim web-data has 21Gi and trials copy claims of the storage class block up to 20Gi")),
            ("11Gi", 10, Some(("files", 20)), Some("the claim web-data has 11Gi and trials copy claims up to 10Gi")),
            ("5Gi", 10, Some(("block", 0)), Some("trials copy no claims of the storage class block")),
            ("5Gi", 0, Some(("block", 10)), None),
            ("5Gi", 0, None, Some("trials copy no claims")),
        ];
        for (size, limit, exception, expected) in cases {
            let exceptions = exception.into_iter().map(|(class, limit)| (class.to_string(), limit)).collect();
            let found = source(&claim("web-data", DRIVER, size), limit, &exceptions);
            assert_eq!(found.err().as_deref(), expected, "{size} with {limit} and {exception:?}");
        }
    }

    #[test]
    fn a_copy_asks_for_the_storage_of_its_claim() {
        let copy = found(&claim("web-data", DRIVER, "10Gi")).unwrap().copy("data");
        let expected = json!({"name": "data", "ephemeral": {"volumeClaimTemplate": {"spec": {
            "accessModes": ["ReadWriteOnce"],
            "dataSource": {"kind": "PersistentVolumeClaim", "name": "web-data"},
            "resources": {"requests": {"storage": "10Gi"}},
            "storageClassName": "block",
            "volumeMode": "Filesystem"
        }}}});
        assert_eq!(serde_json::to_value(&copy).unwrap(), expected);
        let size = |claim: &PersistentVolumeClaim| serde_json::to_value(found(claim).unwrap().copy("data")).unwrap()["ephemeral"]["volumeClaimTemplate"]["spec"]["resources"]["requests"]["storage"].clone();
        let mut growing = claim("web-data", DRIVER, "512Mi");
        assert_eq!(size(&growing), "1Gi");
        growing.status.as_mut().unwrap().capacity = None;
        assert_eq!(size(&growing), "1Gi");
    }

    #[test]
    fn a_claim_that_does_not_say_how_to_copy_it_is_not_copied() {
        let refused = |change: fn(&mut PersistentVolumeClaim)| {
            let mut claim = claim("web-data", DRIVER, "10Gi");
            change(&mut claim);
            found(&claim).err().unwrap()
        };
        assert_eq!(refused(|claim| claim.status.as_mut().unwrap().phase = Some("Pending".into())), "the claim web-data is not bound");
        assert_eq!(refused(|claim| claim.status = None), "the claim web-data is not bound");
        assert_eq!(refused(|claim| claim.metadata.deletion_timestamp = serde_json::from_value(json!("2030-01-01T00:00:00Z")).unwrap()), "the claim web-data is not bound");
        assert_eq!(refused(|claim| claim.spec.as_mut().unwrap().storage_class_name = Some(String::new())), "the claim web-data names no storage class");
        assert_eq!(refused(|claim| claim.spec = None), "the claim web-data names no storage class");
        assert_eq!(
            refused(|claim| {
                claim.spec.as_mut().unwrap().resources = None;
                claim.status.as_mut().unwrap().capacity = None;
            }),
            "the size of the claim web-data is not known"
        );
        assert_eq!(refused(|claim| claim.metadata.annotations = None), "the claim web-data names no storage driver");
    }

    #[test]
    fn a_storage_class_must_belong_to_the_driver_of_the_claim_and_make_and_delete_every_volume() {
        let source = found(&claim("web-data", DRIVER, "10Gi")).unwrap();
        let unfit = |provisioner: &str, policy: Option<&str>| source.unfit(&serde_json::from_value(json!({"metadata": {"name": "block"}, "provisioner": provisioner, "reclaimPolicy": policy})).unwrap());
        assert_eq!((unfit(DRIVER, None), unfit(DRIVER, Some("Delete"))), (None, None));
        assert_eq!(unfit(DRIVER, Some("Retain")).unwrap(), "the storage class block keeps the volumes of deleted claims, so a copy would outlive its trial");
        assert_eq!(unfit("example.com/files", None).unwrap(), "the storage class block belongs to example.com/files, but block.csi.example.com made the claim web-data");
        let volume = |name: &str, class: &str, claim: Value| serde_json::from_value(json!({"metadata": {"name": name}, "spec": {"storageClassName": class, "claimRef": claim}})).unwrap();
        let others = [volume("pvc-1", "block", json!({"namespace": "shop", "name": "web-data"})), volume("pvc-2", "files", Value::Null)];
        assert_eq!(source.diverted(&others), None);
        let [claimed, other] = others;
        let expected = "the cluster would give the unclaimed volume spare of the storage class block to a copy of the claim web-data";
        assert_eq!(source.diverted(&[claimed, other, volume("spare", "block", Value::Null)]).unwrap(), expected);
    }

    #[test]
    fn copies_carry_the_trial_labels_and_read_only_volumes_lose_their_writes() {
        let pod = spec(&library_server());
        let real = BTreeMap::from([
            ("data".to_string(), found(&claim("library-data", DRIVER, "10Gi")).unwrap().copy("data")),
            ("store".to_string(), match plan(&pod, &workload("Deployment"), None).remove("store") {
                Some(Plan::Mount(volume)) => *volume,
                _ => panic!("store is not mounted"),
            }),
        ]);
        for role in [Role::Control, Role::Candidate] {
            let tried = serde_json::to_value(trial_pod(pod.clone(), "library-0a1b2c3d4e", role, "store", 420, &real)).unwrap();
            let volumes = &tried["spec"]["volumes"];
            let template = &volumes[0]["ephemeral"]["volumeClaimTemplate"];
            assert_eq!(template["metadata"]["labels"], json!({LABEL_TRIAL: "library-0a1b2c3d4e", LABEL_TRIAL_ROLE: role.label()}));
            assert_eq!(template["spec"]["dataSource"]["name"], "library-data");
            assert_eq!(volumes[1], json!({"name": "store", "nfs": {"server": "nas", "path": "/library", "readOnly": true}}));
            assert_eq!(volumes[2]["emptyDir"], json!({"sizeLimit": "1Gi"}));
            let mounts = &tried["spec"]["containers"][0]["volumeMounts"];
            assert_eq!(*mounts, json!([{"name": "data", "mountPath": "/data"}, {"name": "store", "mountPath": "/store", "readOnly": true}, {"name": "tmp", "mountPath": "/tmp"}]));
        }
        let templated = spec(&json!({"containers": [{"name": "app", "volumeMounts": [{"name": "state", "mountPath": "/state"}]}]}));
        let state = BTreeMap::from([("state".to_string(), found(&claim("state-library-0", DRIVER, "10Gi")).unwrap().copy("state"))]);
        let tried = trial_pod(templated, "library-0a1b2c3d4e", Role::Control, "store", 420, &state).spec.unwrap();
        assert!(tried.volumes.unwrap()[0].ephemeral.is_some());
    }

    fn covered(entries: &[(&str, VolumeData, &str)]) -> Vec<TrialVolume> {
        let reason = |text: &str| (!text.is_empty()).then(|| text.to_string());
        entries.iter().map(|(name, data, why)| TrialVolume { name: name.to_string(), claim: None, data: *data, reason: reason(why) }).collect()
    }

    fn judged(control: &Value, candidate: &Value, covered: &[TrialVolume], users: &[(&str, i64)]) -> Exposure {
        let users = users.iter().map(|(name, uid)| (name.to_string(), *uid)).collect();
        exposure(&spec(control), &spec(candidate), &workload("Deployment"), covered, &users)
    }

    fn untested(settings: &[&str], volumes: &[&str]) -> Vec<UntestedChange> {
        let owned = |names: &[&str]| names.iter().map(|name| name.to_string()).collect();
        vec![UntestedChange { container: "app".into(), settings: owned(settings), volumes: owned(volumes) }]
    }

    #[test]
    fn a_root_container_keeps_its_data_capabilities_unless_a_copy_of_its_data_was_tried() {
        let control = library_server();
        let strict = without_capabilities(library_server(), &["NET_BIND_SERVICE"]);
        let lost = "would lose CHOWN, DAC_OVERRIDE and FOWNER, which only a trial on a copy of that data proves safe";
        let disabled = judged(&control, &strict, &[], &[]);
        assert_eq!(disabled.problem.unwrap(), format!("app runs as root, writes to data and store and {lost} (no trial copied it)"));
        assert_eq!(disabled.untested, untested(&["capabilities"], &["data", "store"]));

        let refused = covered(&[("data", VolumeData::Empty, "the claim library-data is not bound"), ("store", VolumeData::ReadOnly, "a trial mounts NFS read-only")]);
        let reasons = "a trial mounts NFS read-only; the claim library-data is not bound";
        assert_eq!(judged(&control, &strict, &refused, &[]).problem.unwrap(), format!("app runs as root, writes to data and store and {lost} ({reasons})"));

        let copied = covered(&[("data", VolumeData::Copy, ""), ("store", VolumeData::ReadOnly, "a trial mounts NFS read-only")]);
        let proven = judged(&control, &strict, &copied, &[]);
        assert_eq!((proven.problem, proven.untested), (None, untested(&["capabilities"], &["store"])));

        let startup = without_capabilities(library_server(), &["CHOWN", "CAP_DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"]);
        let kept = judged(&control, &startup, &refused, &[]);
        assert_eq!((kept.problem, kept.untested), (None, untested(&["capabilities"], &["data", "store"])));
        assert_eq!(judged(&strict, &strict, &[], &[]), Exposure::default());
        assert_eq!(judged(&control, &strict, &covered(&[("data", VolumeData::Copy, ""), ("store", VolumeData::Copy, "")]), &[]), Exposure::default());
    }

    #[test]
    fn containers_that_do_not_run_as_root_are_noted_and_not_held() {
        let control = library_server();
        let strict = without_capabilities(library_server(), &[]);
        assert_eq!(judged(&control, &strict, &[], &[("app", 1000)]).problem, None);
        assert!(judged(&control, &strict, &[], &[("app", 0)]).problem.is_some());
        let mut user = strict.clone();
        user["containers"][0]["securityContext"]["runAsUser"] = json!(1000);
        let noted = judged(&control, &user, &[], &[]);
        assert_eq!((noted.problem, noted.untested), (None, untested(&["runAsUser", "capabilities"], &["data", "store"])));
        let (mut unknown, mut checked) = (control.clone(), strict.clone());
        unknown["securityContext"] = json!({});
        checked["securityContext"] = json!({});
        assert!(judged(&unknown, &checked, &[], &[]).problem.is_some());
        checked["securityContext"] = json!({"runAsNonRoot": true});
        assert_eq!(judged(&unknown, &checked, &[], &[]).problem, None);

        let mut ids = control.clone();
        ids["securityContext"] = json!({"runAsUser": 0, "runAsGroup": 0, "fsGroup": 1000});
        ids["containers"][0]["securityContext"] = json!({"readOnlyRootFilesystem": true, "seccompProfile": {"type": "RuntimeDefault"}});
        assert_eq!(judged(&control, &ids, &[], &[]).untested, untested(&["runAsGroup", "fsGroup", "readOnlyRootFilesystem"], &["data", "store"]));
        let mut image = control.clone();
        image["containers"][0]["image"] = json!("ghcr.io/example/library:2.0.0");
        assert_eq!(judged(&control, &image, &[], &[]), Exposure::default());
        let mut plain = strict;
        plain["containers"][0]["volumeMounts"] = json!([{"name": "data", "mountPath": "/data", "readOnly": true}, {"name": "tmp", "mountPath": "/tmp"}]);
        assert_eq!(judged(&control, &plain, &[], &[]), Exposure::default());
    }

    #[test]
    fn the_user_of_each_container_comes_from_the_pod_status() {
        let pod: Pod = serde_json::from_value(json!({
            "metadata": {"name": "p"},
            "status": {
                "initContainerStatuses": [{"name": "setup", "image": "", "imageID": "", "ready": true, "restartCount": 0, "user": {"linux": {"uid": 0, "gid": 0}}}],
                "containerStatuses": [
                    {"name": "app", "image": "", "imageID": "", "ready": true, "restartCount": 0, "user": {"linux": {"uid": 1000, "gid": 1000}}},
                    {"name": "old", "image": "", "imageID": "", "ready": true, "restartCount": 0}
                ]
            }
        }))
        .unwrap();
        assert_eq!(users(Some(&pod)), BTreeMap::from([("app".to_string(), 1000), ("setup".to_string(), 0)]));
        assert!(users(None).is_empty());
    }

    #[test]
    fn read_only_errors_on_a_trial_mount_do_not_count() {
        let pod = spec(&library_server());
        let lines: Vec<String> = [
            "open '/store/a/cover.jpg': Read-only file system",
            "EROFS: read-only file system, mkdir /store",
            "open /mediaserver/a: Read-only file system",
            "open /opt/store/a: Read-only file system",
            "open /store/a: Permission denied",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(own_errors(&pod, &pod.containers[0], lines.clone()), lines[2..]);
    }
}
