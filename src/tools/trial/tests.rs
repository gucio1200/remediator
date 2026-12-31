use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{Pod, PodSpec};
use serde_json::{Value, json};

use super::*;
use crate::api::{LABEL_TRIAL, LABEL_TRIAL_ROLE, PodOutcome, ProbeKind, TrialPhase, TrialPod, TrialPort, TrialProbe};
use crate::tools::posture::DEFAULT_CAPABILITIES;
use crate::tools::probes::FailedProbe;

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
            "lifecycle": {"postStart": {"exec": {"command": ["warm-up"]}}, "preStop": {"sleep": {"seconds": 10}}},
            "volumeMounts": [{"name": "data", "mountPath": "/data"}, {"name": "config", "mountPath": "/config"}, {"name": "token", "mountPath": "/token"}, {"name": "cache", "mountPath": "/cache"}, {"name": "claimed", "mountPath": "/claimed"}, {"name": "nfs", "mountPath": "/store"}, {"name": "tmp", "mountPath": "/tmp"}]
        }],
        "volumes": [
            {"name": "data", "persistentVolumeClaim": {"claimName": "app-data"}},
            {"name": "config", "configMap": {"name": "app-config"}},
            {"name": "token", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}},
            {"name": "cache", "projected": {"sources": [{"secret": {"name": "app"}}, {"serviceAccountToken": {"path": "token"}}]}},
            {"name": "nfs", "nfs": {"server": "nas", "path": "/store"}},
            {"name": "tmp", "emptyDir": {"medium": "Memory"}}
        ]
    })
}

#[test]
fn trial_pods_keep_the_workload_shape_but_nothing_that_reaches_outside() {
    let pod = trial_pod(spec(template()), "app-strict-0a1b2c3d4e", Role::Candidate, "store", 420, &BTreeMap::new());
    let value = serde_json::to_value(&pod).unwrap();
    assert_eq!(value.pointer("/metadata/name"), Some(&json!("app-strict-0a1b2c3d4e-candidate")));
    assert_eq!(value.pointer("/metadata/namespace"), Some(&json!("store")));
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
    assert_eq!(container["lifecycle"], json!({"postStart": {"exec": {"command": ["warm-up"]}}}));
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
fn trial_pods_reserve_little_cpu_and_all_their_memory() {
    let cases = [
        (json!({"requests": {"cpu": "1", "memory": "2Gi"}}), json!({"requests": {"cpu": "100m", "memory": "2Gi"}})),
        (json!({"requests": {"cpu": "1500m"}, "limits": {"cpu": "2"}}), json!({"requests": {"cpu": "100m"}, "limits": {"cpu": "2"}})),
        (json!({"limits": {"cpu": "0.5", "memory": "1Gi"}}), json!({"requests": {"cpu": "100m"}, "limits": {"cpu": "0.5", "memory": "1Gi"}})),
        (json!({"requests": {"cpu": "5m"}, "limits": {"cpu": "2"}}), json!({"requests": {"cpu": "5m"}, "limits": {"cpu": "2"}})),
        (json!({"limits": {"cpu": "50m"}}), json!({"limits": {"cpu": "50m"}})),
        (json!({"requests": {"memory": "64Mi"}}), json!({"requests": {"memory": "64Mi"}})),
    ];
    for (resources, expected) in cases {
        let template = json!({"initContainers": [{"name": "init", "resources": resources}], "containers": [{"name": "app", "resources": resources}]});
        let pod = serde_json::to_value(trial_pod(spec(template), "app-strict-0a1b2c3d4e", Role::Control, "store", 420, &BTreeMap::new())).unwrap();
        for container in ["/spec/initContainers/0/resources", "/spec/containers/0/resources"] {
            assert_eq!(pod.pointer(container), Some(&expected), "{container}");
        }
    }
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
        (json!({"containers": [{"name": "app", "resources": {"limits": {"example.com/gpu": "1"}}}]}), "app requests the extended resource example.com/gpu"),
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
    let policy = include_str!("../../../chart/templates/trials.yaml");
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
    let (early, settled) = observe("p", Some(&pod), &clock(20), &Known::default());
    assert!(!settled && early.outcome == PodOutcome::Waiting && early.ready);
    let (healthy, settled) = observe("p", Some(&pod), &clock(42), &Known::default());
    assert!(settled);
    assert_eq!((healthy.outcome, healthy.seconds_to_ready, healthy.scheduled), (PodOutcome::Healthy, Some(12), true));
    let late = status("Running", json!([scheduled(), {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T10:04:59Z"}]), running(true));
    assert_eq!(observe("p", Some(&late), &clock(300), &Known::default()).0.outcome, PodOutcome::Healthy);
    let never = status("Running", json!([scheduled()]), running(false));
    assert_eq!(observe("p", Some(&never), &clock(100), &Known::default()), (TrialPod { name: "p".into(), scheduled: true, ..TrialPod::default() }, false));
    assert_eq!(observe("p", Some(&never), &clock(300), &Known::default()).0.outcome, PodOutcome::NotReady);
    let pending = status("Pending", json!([]), json!([]));
    assert_eq!(observe("p", Some(&pending), &clock(300), &Known::default()).0.outcome, PodOutcome::Unscheduled);
    assert_eq!(observe("p", None, &clock(1), &Known::default()), (TrialPod { name: "p".into(), outcome: PodOutcome::Missing, ..TrialPod::default() }, true));
}

#[test]
fn a_pod_is_healthy_only_once_its_liveness_probe_could_have_stopped_it() {
    let ready = json!([scheduled(), {"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-14T10:00:12Z"}]);
    let seen = |liveness: Value, offset: i64| {
        let mut pod = status("Running", ready.clone(), running(true));
        pod.spec = Some(spec(json!({"containers": [{"name": "app", "livenessProbe": liveness, "readinessProbe": {}}]})));
        let (seen, settled) = observe("p", Some(&pod), &clock(offset), &Known::default());
        (seen.outcome, settled, seen.probes.iter().map(|check| check.probe).collect::<Vec<_>>())
    };
    assert_eq!(seen(json!({"periodSeconds": 20}), 100), (PodOutcome::Waiting, false, Vec::new()));
    assert_eq!(seen(json!({"periodSeconds": 20}), 101), (PodOutcome::Healthy, true, vec![ProbeKind::Readiness, ProbeKind::Liveness]));
    assert_eq!(seen(json!({"initialDelaySeconds": 600}), 300), (PodOutcome::Healthy, true, vec![ProbeKind::Readiness]));
}

#[test]
fn crashes_completions_and_stuck_containers_settle_at_once() {
    let crashed = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 1, "reason": "Error"}}}]);
    let (seen, settled) = observe("p", Some(&status("Running", json!([scheduled()]), crashed)), &clock(10), &Known::default());
    assert!(settled);
    assert_eq!((seen.outcome, seen.exit_code, seen.terminated.as_deref()), (PodOutcome::Crashed, Some(1), Some("Error")));
    let done = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}]);
    let done = status("Succeeded", json!([scheduled()]), done);
    let seen = |ends: bool| observe("p", Some(&done), &clock(10), &Known { ends, ..Known::default() }).0;
    assert_eq!(seen(true).outcome, PodOutcome::Completed);
    assert_eq!((seen(false).outcome, seen(false).exit_code), (PodOutcome::Crashed, Some(0)));
    let mut job = done.clone();
    job.spec = Some(spec(json!({"initContainers": [{"name": "proxy", "livenessProbe": {}}], "containers": [{"name": "app", "livenessProbe": {}}]})));
    let ended = |name: &str| json!({"name": name, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 0, "finishedAt": "2026-12-14T10:01:00Z"}}});
    job.status.as_mut().unwrap().init_container_statuses = Some(serde_json::from_value(json!([ended("proxy")])).unwrap());
    job.status.as_mut().unwrap().container_statuses = Some(serde_json::from_value(json!([ended("app")])).unwrap());
    for (container, outcome) in [("proxy", PodOutcome::Completed), ("app", PodOutcome::Crashed)] {
        let failed = [FailedProbe { pod: "uid".into(), container: container.into(), probe: ProbeKind::Liveness, count: 3, message: "EOF".into(), last: "2026-12-14T10:00:58Z".parse().ok() }];
        let (seen, _) = observe("p", Some(&job), &clock(70), &Known { ends: true, failed: &failed, ..Known::default() });
        assert_eq!((seen.outcome, seen.probes.iter().map(|check| check.container.as_str()).collect::<Vec<_>>()), (outcome, vec![container]));
    }
    let failed: Pod = serde_json::from_value(json!({"metadata": {"name": "p"}, "status": {"phase": "Failed", "reason": "DeadlineExceeded"}})).unwrap();
    let (seen, _) = observe("p", Some(&failed), &clock(10), &Known::default());
    assert_eq!((seen.outcome, seen.terminated.as_deref()), (PodOutcome::Crashed, Some("DeadlineExceeded")));
    let config = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "CreateContainerConfigError"}}}]);
    let (seen, settled) = observe("p", Some(&status("Pending", json!([scheduled()]), config)), &clock(10), &Known::default());
    assert!(settled);
    assert_eq!((seen.outcome, seen.terminated.as_deref()), (PodOutcome::Blocked, Some("CreateContainerConfigError")));
    let pulling = json!([{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"waiting": {"reason": "ImagePullBackOff"}}}]);
    let pod = status("Pending", json!([scheduled()]), pulling);
    assert!(!observe("p", Some(&pod), &clock(10), &Known::default()).1);
    assert_eq!(observe("p", Some(&pod), &clock(300), &Known::default()).0.outcome, PodOutcome::Blocked);
    let restarted = json!([{"name": "app", "image": "app", "imageID": "", "ready": true, "restartCount": 2, "state": {"running": {}}}]);
    assert_eq!(observe("p", Some(&status("Running", json!([scheduled()]), restarted)), &clock(10), &Known::default()).0.restarts, 2);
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
    earlier.spec.as_mut().unwrap().active_deadline_seconds = Some(720);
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
    assert_eq!([lifetime(300, false), lifetime(300, true), lifetime(6_000, true), lifetime(7_200, false)], [1_620, 5_220, 7_200, 7_620]);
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
    let seen = |containers: Value, offset: i64| observe("p", Some(&status("Running", json!([scheduled()]), containers)), &clock(offset), &Known { ports: &checks, ..Known::default() });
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
    let (opened, settled) = observe("p", Some(&status("Running", ready, running(true))), &clock(100), &Known { ports: &checks, ..Known::default() });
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
fn a_verdict_names_the_probe_that_failed() {
    let probe = |probe: ProbeKind, problem: Option<&str>, stopped: bool| TrialProbe { container: "app".into(), probe, problem: problem.map(Into::into), stopped };
    let crashed = |probes: Vec<TrialProbe>| TrialPod { exit_code: Some(137), terminated: Some("Error".into()), probes, ..pod(PodOutcome::Crashed) };
    let healthy = TrialPod { seconds_to_ready: Some(9), probes: vec![probe(ProbeKind::Liveness, None, false)], ..pod(PodOutcome::Healthy) };
    let (refused, late) = ("connection refused", "context deadline exceeded");
    let fine = "while the current version became ready after 9 s and passed its health checks";
    let cases = [
        (crashed(vec![probe(ProbeKind::Startup, Some("not yet"), false), probe(ProbeKind::Liveness, Some(refused), true)]), TrialPhase::Failed, format!("the candidate stopped with exit code 137 (Error) {fine}; the liveness probe of app failed: {refused}")),
        (TrialPod { probes: vec![probe(ProbeKind::Readiness, Some(late), false)], ..pod(PodOutcome::NotReady) }, TrialPhase::Failed, format!("the candidate never became ready {fine}; the readiness probe of app failed: {late}")),
        (crashed(Vec::new()), TrialPhase::Failed, format!("the candidate stopped with exit code 137 (Error) {fine}")),
        (healthy.clone(), TrialPhase::Passed, "the candidate became ready after 9 s and passed its health checks like the current version".into()),
    ];
    for (candidate, phase, reason) in cases {
        assert_eq!(verdict(&healthy, &candidate, 0), (phase, reason));
    }
    let unready = TrialPod { probes: vec![probe(ProbeKind::Readiness, Some(refused), false)], ..pod(PodOutcome::NotReady) };
    assert_eq!(verdict(&unready, &healthy, 0), (TrialPhase::Inconclusive, format!("the current version never became ready in a trial pod, so the trial proves nothing; the readiness probe of app failed: {refused}")));
    let restarted = |problem: &str| TrialPod { restarts: 2, probes: vec![probe(ProbeKind::Liveness, Some(problem), true)], ..healthy.clone() };
    let again = "the candidate restarted 2 times, the current version 0; the liveness probe of app failed";
    assert_eq!(verdict(&healthy, &restarted(refused), 0), (TrialPhase::Failed, format!("{again}: {refused}")));
    assert_eq!(verdict(&healthy, &healthy, 1), (TrialPhase::Failed, "the candidate logged 1 new permission error line that the current version did not".into()));
    let unstable = "the current version restarted 2 times by itself, so the trial proves nothing; the liveness probe of app failed";
    assert_eq!(verdict(&restarted(refused), &unready, 0), (TrialPhase::Inconclusive, format!("{unstable}: {refused}")));
    assert_eq!(verdict(&restarted(refused), &restarted(refused), 0), (TrialPhase::Passed, "the candidate became ready after 9 s like the current version".into()));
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
    let long = format!("{}-0a1b2c3d4e", "s".repeat(46));
    for trial in ["shop-strict-0a1b2c3d4e", long.as_str()] {
        let lines = |role| {
            let pod = pod_name(trial, role);
            let hostname: String = pod.chars().take(63).collect();
            permission_lines(&format!(r#"{{"level":50,"pod":"{pod}","hostname":"{hostname}","msg":"EACCES: permission denied, mkdir '/app/.cache'"}}"#), &pod)
        };
        let (control, candidate) = (lines(Role::Control), lines(Role::Candidate));
        assert_eq!((control.len(), candidate.len()), (1, 1));
        assert!(new_lines(&control, &candidate).is_empty(), "{control:?} {candidate:?}");
    }
}

#[test]
fn refused_requests_are_not_permission_errors() {
    assert!(!denied("searx.exceptions.SearxEngineAccessDeniedException: HTTP error 403 (suspended_time=180)"));
    assert!(!denied("software.amazon.awssdk.services.s3.model.S3Exception: AccessDeniedException: User is not authorized to perform: s3:GetObject"));
    assert!(!denied("createPermission: RolePermission 12 updated"));
    assert!(denied("java.nio.file.AccessDeniedException: /config/logs/app.log"));
    assert!(denied(r#"{"errno":-13,"code":"EACCES","syscall":"mkdir"}"#) && denied("os error: EPERM (1)"));
}
