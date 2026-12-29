use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use serde_json::json;

use super::*;
use super::super::{Role, pod_spec, trial_pod};
use crate::api::{LABEL_TRIAL, LABEL_TRIAL_ROLE, UntestedChange};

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
