use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::events::v1::Event;
use serde_json::{Value, json};

use super::events::{FailedCalls, failures, replica_set, webhook_failures};
use super::hooks::{Hook, hooks, ready_endpoints, selects};
use super::jobs::{Cron, JobState, job_state};
use super::lines::{Line, fresh, permission_lines, reaches_back, shapes};
use super::template::{LEAF_LIMIT, PRINT_LENGTH, changed_fields, image_path, missing, others, prints, same, unset};
use crate::api::ExpectedField;
use crate::tools::events::{Seen, seen};

fn at(text: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(text).unwrap().with_timezone(&Utc)
}

fn event(value: Value) -> Seen {
    seen(&serde_json::from_value(value).unwrap()).unwrap()
}

fn kubelet(pod: &str, reason: &str, note: &str, count: i32, last: &str) -> Value {
    json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": format!("{pod}.1"), "namespace": "depot", "creationTimestamp": "2026-12-13T23:56:28Z"},
        "regarding": {"kind": "Pod", "name": pod, "namespace": "depot", "fieldPath": "spec.containers{app}"},
        "reason": reason,
        "note": note,
        "type": "Warning",
        "deprecatedCount": count,
        "deprecatedFirstTimestamp": "2026-12-13T23:56:28Z",
        "deprecatedLastTimestamp": last,
        "reportingController": "kubelet"
    })
}

fn scheduler(pod: &str, note: &str) -> Value {
    json!({
        "apiVersion": "events.k8s.io/v1",
        "kind": "Event",
        "metadata": {"name": format!("{pod}.2"), "namespace": "depot"},
        "regarding": {"kind": "Pod", "name": pod, "namespace": "depot"},
        "eventTime": "2026-12-13T23:56:20.123456Z",
        "reason": "FailedScheduling",
        "note": note,
        "type": "Warning",
        "action": "Scheduling",
        "reportingController": "default-scheduler"
    })
}

#[test]
fn warnings_are_named_once_and_transient_ones_are_ignored() {
    let pod = "loader-5d7bbdc85-zcsz2";
    let refused = "Readiness probe failed: Get \"http://pod:8080/api?mode=version\": dial tcp pod:8080: connect: connection refused";
    let normal: Event = serde_json::from_value(json!({"metadata": {"name": "normal"}, "type": "Normal", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})).unwrap();
    assert!(seen(&normal).is_none());
    let objects = |pod: &str| BTreeSet::from([("Pod".to_string(), pod.to_string())]);
    let since = at("2026-12-13T23:56:00Z");
    let events = [
        event(scheduler(pod, "0/8 nodes are available: waiting for ephemeral volume controller to create the persistentvolumeclaim \"loader-5d7bbdc85-zcsz2-ephemeral\". not found")),
        event(scheduler(pod, "0/8 nodes are available: pod has unbound immediate PersistentVolumeClaims. not found")),
        event(json!({"metadata": {"name": "n"}, "type": "Warning", "reason": "Pulled", "regarding": {"kind": "Pod", "name": pod}})),
    ];
    assert!(failures(&events, &objects(pod), since).is_empty());
    let unhealthy = event(kubelet(pod, "Unhealthy", refused, 5, "2026-12-14T00:05:00Z"));
    let backoff = event(kubelet(pod, "BackOff", "Back-off restarting failed container app in pod loader", 4, "2026-12-14T00:04:00Z"));
    let events = [unhealthy, backoff.clone(), backoff];
    let found = failures(&events, &objects(pod), since);
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found[0].starts_with("Unhealthy on Pod loader-5d7bbdc85-zcsz2 (x5): Readiness probe failed"), "{found:?}");
    assert!(found[1].starts_with("BackOff on Pod loader-5d7bbdc85-zcsz2 (x4)"), "{found:?}");
    assert!(failures(&events, &objects("orders-1"), since).is_empty());
    assert!(failures(&events, &objects(pod), at("2026-12-14T00:06:00Z")).is_empty());
}

#[test]
fn the_latest_warnings_come_first_and_each_probe_is_named_once() {
    let events = [
        event(kubelet("web-1", "Unhealthy", "Readiness probe failed: EOF", 5, "2026-12-14T00:01:00Z")),
        event(kubelet("web-1", "Unhealthy", "Liveness probe failed: EOF", 2, "2026-12-14T00:05:00Z")),
        event(kubelet("web-1", "Unhealthy", "Readiness probe failed: connection refused", 1, "2026-12-14T00:03:00Z")),
        event(kubelet("web-1", "BackOff", "Back-off restarting failed container", 4, "2026-12-14T00:04:00Z")),
    ];
    let expected = [
        "Unhealthy on Pod web-1 (x2): Liveness probe failed: EOF",
        "BackOff on Pod web-1 (x4): Back-off restarting failed container",
        "Unhealthy on Pod web-1: Readiness probe failed: connection refused",
    ];
    assert_eq!(failures(&events, &BTreeSet::from([("Pod".to_string(), "web-1".to_string())]), at("2026-12-13T23:56:00Z")), expected);
}

#[test]
fn refused_pods_are_told_from_those_of_a_sibling_and_of_a_webhook_that_is_down() {
    let refused = |note: &str| {
        event(json!({
            "metadata": {"name": "rs.1"},
            "type": "Warning",
            "reason": "FailedCreate",
            "note": note,
            "regarding": {"kind": "ReplicaSet", "name": "search-6f5d7c8b9"},
            "deprecatedLastTimestamp": "2026-12-13T22:51:00Z"
        }))
    };
    let objects = BTreeSet::from([("ReplicaSet".to_string(), "search-6f5d7c8b9".to_string())]);
    let found = failures(&[refused("Error creating: pods \"search-6f5d7c8b9-\" is forbidden: violates PodSecurity")], &objects, at("2026-12-13T22:50:00Z"));
    assert!(found.len() == 1 && super::events::refused(&found[0]), "{found:?}");
    assert!(!super::events::refused("FailedCreatePodSandBox on Pod search-6f5d7c8b9-x2k4p: Failed to create pod sandbox"));
    let down = refused("Error creating: Internal error occurred: failed calling webhook \"mutate.guard.svc-fail\": no endpoints available for service \"guard-svc\"");
    assert!(failures(&[down], &objects, at("2026-12-13T22:50:00Z")).is_empty());
    assert!(replica_set("search", "search-6f5d7c8b9") && replica_set("search-exporter", "search-exporter-5d8f7c6b9"));
    assert!(!replica_set("search", "search-exporter-5d8f7c6b9") && !replica_set("search", "search"));
}

#[test]
fn webhook_failures_are_counted_over_their_events() {
    let failed = |name: &str, count: i32, last: &str| {
        event(json!({
            "metadata": {"name": name},
            "type": "Warning",
            "reason": "FailedCreate",
            "note": "Internal error occurred: failed calling webhook \"webhook.issuer.io\": failed to call webhook: no endpoints available for service \"issuer-webhook\"",
            "regarding": {"kind": "CertificateRequest", "name": name},
            "deprecatedCount": count,
            "deprecatedLastTimestamp": last
        }))
    };
    let events = [failed("web-1", 2, "2026-12-14T10:05:00Z"), failed("web-2", 5, "2026-12-14T10:02:00Z")];
    let calls = webhook_failures(&events, "webhook.issuer.io");
    assert_eq!((calls.count, calls.last), (7, Some(at("2026-12-14T10:05:00Z"))));
    assert!(calls.line.starts_with("FailedCreate on CertificateRequest web-1 (x2): Internal error occurred: failed calling webhook"), "{}", calls.line);
    assert_eq!(webhook_failures(&events, "validate.guard.svc"), FailedCalls::default());
}

#[test]
fn permission_lines_compare_by_shape() {
    let lines = |pod: &str, log: &str| permission_lines(log, pod, 1, &[]);
    let before = "{\"level\":\"warn\",\"pod\":\"node-agent-x2k4p\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-1678437981: read-only file system\"}\n\
        [aist#0:0/wmav2 @ 0x564846029d40] [dec:wmav2 @ 0x564846039980] Error submitting packet to decoder: Operation not permitted\nready";
    let after = "{\"level\":\"warn\",\"pod\":\"node-agent-q8w3z\",\"msg\":\"failed to create spill directory: mkdir /tmp/kubescape-spill-2984411: read-only file system\"}\n\
        [aist#0:0/wmav2 @ 0x7f1c2a0b9e40] [dec:wmav2 @ 0x7f1c2a0ba980] Error submitting packet to decoder: Operation not permitted\n\
        mkdir /config/cache: permission denied\nmkdir /config/cache: permission denied";
    let known: Vec<String> = shapes(&lines("node-agent-x2k4p", before)).into_iter().collect();
    assert_eq!(known.len(), 2);
    let later = lines("node-agent-q8w3z", after);
    assert_eq!(fresh(&known, &later), [(&later[2], false)]);
    assert!(fresh(&shapes(&later).into_iter().collect::<Vec<_>>(), &later).is_empty());
    assert!(permission_lines(after, "node-agent-q8w3z", 1, &["not permitted".into()]).iter().all(|line| line.text.contains("not permitted")));
}

#[test]
fn lines_repeat_when_the_same_container_logs_them_again_minutes_later() {
    let line = |source: usize, second: u32| permission_lines(&format!("2026-12-13T22:{:02}:{:02}.123456789Z mkdir /data: permission denied", 50 + second / 60, second % 60), "web-1", source, &[]);
    let repeated = |lines: &[Vec<Line>]| fresh(&[], &lines.concat()).iter().map(|(line, repeats)| (line.text.clone(), *repeats)).collect::<Vec<_>>();
    let text = "mkdir /data: permission denied".to_string();
    assert_eq!(repeated(&[line(1, 0), line(1, 179)]), [(text.clone(), false)]);
    assert_eq!(repeated(&[line(1, 0), line(1, 60), line(1, 180)]), [(text.clone(), true)]);
    assert_eq!(repeated(&[line(1, 0), line(2, 180)]), [(text, false)]);
}

#[test]
fn logs_reach_back_when_they_begin_with_their_container() {
    let started = Some(at("2026-12-13T22:50:00Z"));
    assert!(reaches_back("2026-12-13T22:50:02.5Z started\n2026-12-14T10:00:00Z ready", started));
    assert!(reaches_back("", started));
    assert!(!reaches_back("2026-12-14T10:00:00Z ready", started));
    assert!(!reaches_back("2026-12-13T22:50:02.5Z started", None));
    assert!(!reaches_back("failed to try resolving symlinks in path", started));
}

#[test]
fn webhooks_point_at_services_that_select_the_pods() {
    let configuration = json!({
        "metadata": {"name": "issuer-webhook"},
        "webhooks": [
            {"name": "webhook.issuer.io", "clientConfig": {"caBundle": "TFMwdExTMUNSVWRKVGlCRA==", "service": {"name": "issuer-webhook", "namespace": "issuer", "path": "/validate"}}},
            {"name": "url.example.io", "clientConfig": {"url": "https://example.invalid/hook"}},
            {"name": "empty.example.io", "clientConfig": {"caBundle": "", "service": {"name": "other", "namespace": "issuer"}}}
        ]
    });
    let found = hooks(&configuration);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0], Hook { name: "webhook.issuer.io".into(), namespace: "issuer".into(), service: "issuer-webhook".into(), ca: true });
    assert!(!found[1].ca);
    let labels = BTreeMap::from([("app.kubernetes.io/name".to_string(), "webhook".to_string()), ("app.kubernetes.io/instance".to_string(), "issuer".to_string())]);
    assert!(selects(&json!({"spec": {"selector": {"app.kubernetes.io/name": "webhook"}}}), &labels));
    assert!(!selects(&json!({"spec": {"selector": {"app.kubernetes.io/name": "cainjector"}}}), &labels));
    assert!(!selects(&json!({"spec": {}}), &labels));
    let slices = [json!({"endpoints": [{"addresses": ["pod"], "conditions": {"ready": true}}, {"addresses": ["pod"], "conditions": {"ready": false}}, {"addresses": ["pod"]}]})];
    assert_eq!(ready_endpoints(&slices), 2);
    assert_eq!(ready_endpoints(&[json!({"endpoints": null})]), 0);
}

#[test]
fn jobs_report_their_outcome() {
    let job = |conditions: Value| serde_json::from_value::<Job>(json!({"metadata": {"name": "report-29431245"}, "spec": {"template": {}}, "status": {"conditions": conditions}})).unwrap();
    assert_eq!(job_state(&job(json!([{"type": "SuccessCriteriaMet", "status": "True"}, {"type": "Complete", "status": "True"}]))), JobState::Succeeded);
    assert_eq!(
        job_state(&job(json!([{"type": "FailureTarget", "status": "True", "reason": "BackoffLimitExceeded", "message": "Job has reached the specified backoff limit"}]))),
        JobState::Failed("BackoffLimitExceeded: Job has reached the specified backoff limit".into())
    );
    assert_eq!(job_state(&job(json!([]))), JobState::Running);
}

fn template(image: &str) -> Value {
    json!({"containers": [{"name": "app", "image": image, "securityContext": {"runAsUser": 977}}], "securityContext": {}, "volumes": [{"name": "tmp", "emptyDir": {}}]})
}

fn changes(before: &Value, now: &Value, own: &[&str]) -> Vec<String> {
    let none = BTreeMap::new();
    others(&prints(before, &none, &none), &prints(now, &none, &none), &own.iter().copied().collect())
}

#[test]
fn changes_next_to_the_own_fields_are_told_apart() {
    let before = template("search:1");
    assert!(changes(&before, &before, &[]).is_empty());
    let mut hardened = before.clone();
    hardened["containers"][0]["securityContext"]["runAsGroup"] = json!(977);
    hardened["securityContext"] = json!({"seccompProfile": {"type": "RuntimeDefault"}});
    let own = ["/containers/app/securityContext/runAsGroup", "/securityContext/seccompProfile/type"];
    assert!(changes(&before, &hardened, &own).is_empty());
    assert_eq!(changes(&before, &hardened, &own[..1]), ["/securityContext/seccompProfile/type"]);
    let mut bumped = hardened.clone();
    bumped["containers"][0]["image"] = json!("search:2");
    assert_eq!(changes(&before, &bumped, &own), ["/containers/app/image"]);
    assert!(image_path("/containers/app/image") && image_path("/initContainers/init/image") && !image_path("/containers/app/imagePullPolicy"));
    let mut sidecar = hardened.clone();
    sidecar["containers"].as_array_mut().unwrap().push(json!({"name": "exporter", "image": "exporter:1"}));
    assert_eq!(changes(&before, &sidecar, &own), ["/containers/exporter/image", "/containers/exporter/name"]);
    assert_eq!(changes(&sidecar, &before, &own), ["/containers/exporter/image", "/containers/exporter/name"]);
}

#[test]
fn defaults_the_server_adds_to_an_own_object_belong_to_the_change() {
    let before = template("search:1");
    let mut probed = before.clone();
    probed["containers"][0]["livenessProbe"] = json!({"httpGet": {"path": "/healthz", "port": 8080, "scheme": "HTTP"}, "periodSeconds": 10, "timeoutSeconds": 1});
    let own = ["/containers/app/livenessProbe/httpGet/path", "/containers/app/livenessProbe/httpGet/port"];
    assert!(changes(&before, &probed, &own).is_empty());
    assert!(changes(&probed, &before, &own).is_empty());
    assert_eq!(changes(&before, &probed, &[]).len(), 5);
}

#[test]
fn leaves_are_stored_as_prints_without_their_values() {
    let labels = BTreeMap::from([("app.kubernetes.io/version".to_string(), "1.2.3".to_string())]);
    let annotations = BTreeMap::from([("checksum/config".to_string(), "abc=def".to_string()), ("kubectl.kubernetes.io/restartedAt".to_string(), "2026-12-14T10:00:00Z".to_string())]);
    let stored = prints(&json!({"containers": [{"name": "app", "env": [{"name": "PASSWORD", "value": "hunter2"}]}]}), &labels, &annotations);
    let paths: Vec<&str> = stored.iter().filter_map(|entry| entry.rsplit_once('=')).map(|(path, _)| path).collect();
    assert_eq!(
        paths,
        [
            "/containers/app/env/PASSWORD/name",
            "/containers/app/env/PASSWORD/value",
            "/containers/app/name",
            "/metadata/annotations/checksum~1config",
            "/metadata/labels/app.kubernetes.io~1version"
        ]
    );
    assert!(stored.iter().all(|entry| entry.rsplit_once('=').is_some_and(|(_, print)| print.len() == PRINT_LENGTH)), "{stored:?}");
    assert!(!stored.join(" ").contains("hunter2") && !stored.join(" ").contains("1.2.3"));
    let long: Vec<Value> = (0..=LEAF_LIMIT).map(|index| json!({"name": format!("V{index}")})).collect();
    assert!(prints(&json!({"containers": [{"name": "app", "env": long}]}), &labels, &annotations).is_empty());
}

#[test]
fn changed_fields_follow_containers_by_name() {
    let control = json!({"containers": [{"name": "app", "image": "search:1", "securityContext": {"runAsUser": 977, "capabilities": {"add": ["CHOWN"]}}}], "volumes": [{"name": "tmp", "emptyDir": {}}]});
    let candidate = json!({
        "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "app", "image": "search:1", "securityContext": {"runAsUser": 977, "runAsGroup": 977, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"memory": "512Mi", "cpu": "0.5"}}}],
        "volumes": [{"name": "tmp", "emptyDir": {}}]
    });
    let fields = changed_fields("Deployment office/search", &control, &candidate);
    let paths: Vec<(&str, &str)> = fields.iter().map(|field| (field.path.as_str(), field.value.as_deref().unwrap_or_default())).collect();
    assert_eq!(
        paths,
        [
            ("/containers/app/resources/limits/cpu", "\"0.5\""),
            ("/containers/app/resources/limits/memory", "\"512Mi\""),
            ("/containers/app/securityContext/capabilities/drop", "[\"ALL\"]"),
            ("/containers/app/securityContext/runAsGroup", "977"),
            ("/securityContext/seccompProfile/type", "\"RuntimeDefault\""),
            ("/containers/app/securityContext/capabilities/add", "null"),
        ]
    );
    let live = json!({
        "securityContext": {"seccompProfile": {"type": "RuntimeDefault"}},
        "containers": [{"name": "app", "image": "search:1", "imagePullPolicy": "IfNotPresent", "securityContext": {"runAsUser": 977, "runAsGroup": 977, "capabilities": {"drop": ["ALL"]}}, "resources": {"limits": {"memory": "512Mi", "cpu": "500m"}}}],
        "volumes": [{"name": "tmp", "emptyDir": {}}]
    });
    let all: Vec<&ExpectedField> = fields.iter().collect();
    assert!(missing(&live, &all).is_empty(), "{:?}", missing(&live, &all));
    assert_eq!(
        missing(&control, &all),
        [
            "/containers/app/resources/limits/cpu is not set, expected \"0.5\"",
            "/containers/app/resources/limits/memory is not set, expected \"512Mi\"",
            "/containers/app/securityContext/capabilities/drop is not set, expected [\"ALL\"]",
            "/containers/app/securityContext/runAsGroup is not set, expected 977",
            "/securityContext/seccompProfile/type is not set, expected \"RuntimeDefault\"",
            "/containers/app/securityContext/capabilities/add is still [\"CHOWN\"]",
        ]
    );
    assert!(changed_fields("x", &control, &control).is_empty());
}

#[test]
fn values_the_api_server_leaves_out_count_as_unset() {
    let control = json!({"hostNetwork": true, "containers": [{"name": "app", "securityContext": {"capabilities": {"add": ["CHOWN"]}}, "volumeMounts": [{"name": "data", "mountPath": "/data", "readOnly": true}]}]});
    let candidate = json!({
        "hostNetwork": false,
        "hostPID": false,
        "nodeSelector": {},
        "containers": [{
            "name": "app",
            "command": [],
            "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"add": []}},
            "volumeMounts": [{"name": "data", "mountPath": "/data", "readOnly": false}]
        }]
    });
    let fields = changed_fields("Deployment store/shop", &control, &candidate);
    let values: Vec<(&str, Option<&str>)> = fields.iter().map(|field| (field.path.as_str(), field.value.as_deref())).collect();
    assert_eq!(
        values,
        [
            ("/containers/app/command", None),
            ("/containers/app/securityContext/allowPrivilegeEscalation", Some("false")),
            ("/containers/app/securityContext/capabilities/add", Some("[]")),
            ("/containers/app/volumeMounts/data/readOnly", Some("false")),
            ("/hostNetwork", Some("false")),
            ("/hostPID", None),
            ("/nodeSelector", None),
        ]
    );
    let all: Vec<&ExpectedField> = fields.iter().collect();
    assert_eq!(
        missing(&control, &all),
        [
            "/containers/app/securityContext/allowPrivilegeEscalation is not set, expected false",
            "/containers/app/securityContext/capabilities/add is [\"CHOWN\"], expected []",
            "/containers/app/volumeMounts/data/readOnly is true, expected false",
            "/hostNetwork is true, expected false",
        ]
    );
    let live = json!({"containers": [{"name": "app", "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {}}, "volumeMounts": [{"name": "data", "mountPath": "/data"}]}]});
    assert!(missing(&live, &all).is_empty(), "{:?}", missing(&live, &all));
    let removed = changed_fields("Deployment store/shop", &json!({"nodeSelector": {"disk": "ssd"}, "tolerations": [{"key": "a"}]}), &json!({}));
    assert!(missing(&json!({"nodeSelector": {}, "tolerations": []}), &removed.iter().collect::<Vec<_>>()).is_empty());
    assert!(unset("/hostPort", Some(&json!(0))) && unset("/workingDir", Some(&json!(""))) && unset("/x", Some(&Value::Null)) && unset("/x", None));
    assert!(!unset("/runAsUser", Some(&json!(0))) && !unset("/hostPort", Some(&json!(80))) && !unset("/tty", Some(&json!(true))) && !unset("/privileged", Some(&json!(false))));
}

#[test]
fn quantities_compare_by_value() {
    assert!(same(&json!("0.5"), Some(&json!("500m"))));
    assert!(same(&json!("1Gi"), Some(&json!("1024Mi"))));
    assert!(same(&json!(1000), Some(&json!(1000))));
    assert!(!same(&json!("1Gi"), Some(&json!("1G"))));
    assert!(!same(&json!("RuntimeDefault"), Some(&json!("Unconfined"))));
    assert!(same(&json!(["NET_RAW", "ALL"]), Some(&json!(["ALL", "NET_RAW"]))));
    assert!(!same(&json!(["ALL"]), Some(&json!(["ALL", "NET_RAW"]))));
    assert!(same(&Value::Null, None));
}

#[test]
fn cron_schedules_give_the_next_run() {
    let start = at("2026-12-14T00:47:30Z");
    let until = at("2026-12-14T03:00:00Z");
    let next = |schedule: &str| Cron::parse(schedule).and_then(|cron| cron.next(start, until));
    assert_eq!(next("*/5 * * * *"), Some(at("2026-12-14T00:50:00Z")));
    assert_eq!(next("15 * * * *"), Some(at("2026-12-14T01:15:00Z")));
    assert_eq!(next("@hourly"), Some(at("2026-12-14T01:00:00Z")));
    assert_eq!(next("0 2-23 * * *"), Some(at("2026-12-14T02:00:00Z")));
    assert_eq!(next("30 3,15 * * *"), None);
    assert_eq!(next("0 1 * * 1-6"), Some(at("2026-12-14T01:00:00Z")));
    assert_eq!(next("0 1 * * SUN"), None);
    assert_eq!(next("CRON_TZ=Europe/Warsaw 0 1 * * MON"), Some(at("2026-12-14T01:00:00Z")));
    assert_eq!(next("0 1 15 * MON"), Some(at("2026-12-14T01:00:00Z")));
    assert_eq!(next("0 1 15 * *"), None);
    assert!(Cron::parse("61 * * * *").is_none() && Cron::parse("* * *").is_none() && Cron::parse("*/0 * * * *").is_none());
}
