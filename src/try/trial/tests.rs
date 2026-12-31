use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use chrono::{DateTime, TimeDelta, Utc};
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim, Service};
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::storage::v1::{CSIDriver, StorageClass};
use kube::{Client, Resource};
use serde_json::{Value, json};

use super::*;
use super::cleanup::sweep;
use super::watch::PATIENCE_SECONDS;
use crate::api::{LABEL_TRIAL_ROLE, PodOutcome, ProbeKind, RemediationPolicy, TrialPort, TrialProbe, TrialSpec, VolumeData, WorkloadRef};
use crate::base::settings::Settings;
use crate::context::tests::context;
use crate::modules::profilers::kubescape::tests::profile;
use crate::r#try::proposal::trials::{Outcome, combine, notes, result_of};
use crate::tools::probes::tests::unhealthy;
use crate::tools::trial::ports::tests::service;
use crate::tools::trial::seal::{self, Seal};
use crate::tools::trial::volumes::tests::{claim, library_server, without_capabilities};
use crate::tools::trial::{self, Role, volumes};

const TRIAL: &str = "library-0a1b2c3d4e";
const DRIVER: &str = "block.csi.example.com";
const LOCKED: &str = "sqlite3.OperationalError: attempt to write a readonly database\n";
const UNREACHED: &str = "starting\ncannot reach the catalog\n";

#[derive(Default)]
struct Cluster {
    objects: Mutex<BTreeMap<String, Value>>,
    logs: Mutex<BTreeMap<String, String>>,
    closed: AtomicBool,
    unread: AtomicBool,
    changed: AtomicBool,
    mute: Mutex<Option<&'static str>>,
}

fn path<K: Resource<DynamicType = ()>>(namespace: &str, name: &str) -> String {
    format!("{}/{name}", K::url_path(&(), Some(namespace)))
}

fn shared<K: Resource<DynamicType = ()>>(name: &str) -> String {
    format!("{}/{name}", K::url_path(&(), None))
}

fn listed(object: &str, collection: &str) -> bool {
    let Some((parent, _)) = object.rsplit_once('/') else {
        return false;
    };
    let everywhere = parent.split_once("/namespaces/").and_then(|(group, rest)| Some(format!("{group}/{}", rest.split_once('/')?.1)));
    parent == collection || everywhere.as_deref() == Some(collection)
}

fn selected(object: &Value, query: &str) -> bool {
    let part = |name: &str| query.split('&').find_map(|part| part.strip_prefix(name));
    if let Some(uid) = part("fieldSelector=regarding.uid%3D") {
        return object["regarding"]["uid"] == uid;
    }
    let Some(selector) = part("labelSelector=") else {
        return true;
    };
    let decoded = selector.replace("%2F", "/").replace("%3D", "=");
    let (key, value) = decoded.split_once('=').map_or((decoded.as_str(), None), |(key, value)| (key, Some(value)));
    let label = object["metadata"]["labels"].get(key).and_then(Value::as_str);
    label.is_some() && (value.is_none() || label == value)
}

impl Cluster {
    fn put<T: serde::Serialize>(&self, path: String, object: &T) {
        self.objects.lock().unwrap().insert(path, serde_json::to_value(object).unwrap());
    }

    fn names(&self, plural: &str) -> Vec<String> {
        let marker = format!("/namespaces/store/{plural}/");
        self.objects.lock().unwrap().keys().filter_map(|path| path.split_once(&marker).map(|(_, name)| name.to_string())).collect()
    }

    fn object(&self, path: &str) -> Value {
        self.objects.lock().unwrap().get(path).cloned().unwrap_or_else(|| panic!("{path} is missing"))
    }

    fn trial(&self) -> Trial {
        serde_json::from_value(self.object(&path::<Trial>("remediator", TRIAL))).unwrap()
    }

    fn create(&self, collection: &str, mut sent: Value) -> Value {
        let mut objects = self.objects.lock().unwrap();
        let name = sent["metadata"]["name"].as_str().unwrap_or("event").to_string();
        let uid = format!("uid-{name}");
        sent["metadata"]["uid"] = json!(uid);
        sent["metadata"]["creationTimestamp"] = json!(ago(90));
        for volume in sent["spec"]["volumes"].as_array().into_iter().flatten() {
            let Some(template) = volume.pointer("/ephemeral/volumeClaimTemplate") else {
                continue;
            };
            let copy = format!("{name}-{}", volume["name"].as_str().unwrap());
            let owner = json!([{"apiVersion": "v1", "kind": "Pod", "name": name, "uid": uid, "controller": true}]);
            let source = path::<PersistentVolumeClaim>("store", template["spec"]["dataSource"]["name"].as_str().unwrap());
            assert!(objects.contains_key(&source), "{source} is missing");
            let metadata = json!({"name": copy, "namespace": "store", "uid": format!("uid-{copy}"), "creationTimestamp": ago(90), "labels": template["metadata"]["labels"], "ownerReferences": owner});
            let object = json!({"metadata": metadata, "spec": template["spec"]});
            objects.insert(path::<PersistentVolumeClaim>("store", &copy), object);
        }
        objects.insert(format!("{collection}/{name}"), sent.clone());
        sent
    }

    fn delete(&self, path: &str) -> Option<Value> {
        let mut objects = self.objects.lock().unwrap();
        let removed = objects.remove(path)?;
        objects.retain(|_, object| object["metadata"]["ownerReferences"][0]["uid"].is_null() || object["metadata"]["ownerReferences"][0]["uid"] != removed["metadata"]["uid"]);
        Some(removed)
    }

    fn answer(&self, method: &Method, uri: &Uri, body: &[u8]) -> (StatusCode, Value) {
        let missing = || (StatusCode::NOT_FOUND, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404}));
        let sent: Value = serde_json::from_slice(body).unwrap_or_default();
        let path = uri.path();
        match *method {
            Method::GET if path.ends_with("/containerprofiles") && self.unread.load(Ordering::SeqCst) => {
                (StatusCode::INTERNAL_SERVER_ERROR, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "InternalError", "message": "no storage", "code": 500}))
            }
            Method::GET if path.ends_with("s") && !self.objects.lock().unwrap().contains_key(path) => {
                let query = uri.query().unwrap_or_default();
                let objects = self.objects.lock().unwrap();
                let items: Vec<Value> = objects.iter().filter(|(key, object)| listed(key, path) && selected(object, query)).map(|(_, object)| object.clone()).collect();
                (StatusCode::OK, json!({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": items}))
            }
            Method::GET => {
                let code = |object: &Value| object["code"].as_u64().and_then(|code| StatusCode::from_u16(code.try_into().ok()?).ok()).unwrap_or(StatusCode::OK);
                self.objects.lock().unwrap().get(path).cloned().map_or_else(missing, |object| (code(&object), object))
            }
            Method::POST if self.objects.lock().unwrap().contains_key(&format!("{path}/{}", sent["metadata"]["name"].as_str().unwrap_or_default())) => {
                (StatusCode::CONFLICT, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "AlreadyExists", "message": "the object already exists", "code": 409}))
            }
            Method::POST => (StatusCode::CREATED, self.create(path, sent)),
            Method::DELETE => self.delete(path).map_or_else(missing, |object| (StatusCode::OK, object)),
            Method::PATCH => {
                let mut objects = self.objects.lock().unwrap();
                if let Some(pod) = path.strip_suffix("/ephemeralcontainers") {
                    if self.changed.load(Ordering::SeqCst) {
                        return (StatusCode::CONFLICT, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Conflict", "message": "the object has been modified", "code": 409}));
                    }
                    if self.closed.load(Ordering::SeqCst) {
                        return (StatusCode::FORBIDDEN, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Forbidden", "message": "not here", "code": 403}));
                    }
                    let stored = objects.get_mut(pod).unwrap();
                    stored["spec"]["ephemeralContainers"] = sent["spec"]["ephemeralContainers"].clone();
                    return (StatusCode::OK, stored.clone());
                }
                let key = path.trim_end_matches("/status");
                let Some(stored) = objects.get_mut(key) else {
                    return missing();
                };
                match path.ends_with("/status") {
                    true => stored["status"] = sent["status"].clone(),
                    false => stored["metadata"]["finalizers"] = sent["metadata"]["finalizers"].clone(),
                }
                let answer = stored.clone();
                if !answer["metadata"]["deletionTimestamp"].is_null() && answer["metadata"]["finalizers"].as_array().is_none_or(Vec::is_empty) {
                    objects.remove(key);
                }
                (StatusCode::OK, answer)
            }
            _ => (StatusCode::METHOD_NOT_ALLOWED, Value::Null),
        }
    }
}

async fn handle(State(cluster): State<Arc<Cluster>>, method: Method, uri: Uri, body: Bytes) -> (StatusCode, Vec<u8>) {
    if let Some(pod) = uri.path().strip_suffix("/log").and_then(|path| path.rsplit('/').next()) {
        if cluster.mute.lock().unwrap().is_some_and(|mute| uri.query().unwrap_or_default().contains(mute)) {
            return (StatusCode::INTERNAL_SERVER_ERROR, Vec::new());
        }
        let logs = cluster.logs.lock().unwrap();
        let helper = uri.query().and_then(|query| query.split('&').find_map(|part| part.strip_prefix("container="))).and_then(|container| logs.get(&format!("{pod}/{container}")));
        let log = helper.or_else(|| logs.get(pod)).cloned().unwrap_or_else(|| "ready\n".into());
        return (StatusCode::OK, log.into_bytes());
    }
    let (status, value) = cluster.answer(&method, &uri, &body);
    (status, serde_json::to_vec(&value).unwrap())
}

thread_local! {
    static BEGUN: DateTime<Utc> = Utc::now();
}

fn ago(seconds: i64) -> String {
    (BEGUN.with(|begun| *begun) - TimeDelta::seconds(seconds)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

struct Case {
    cluster: Arc<Cluster>,
    ctx: Context,
    _root: tempfile::TempDir,
}

impl Case {
    async fn new(driver: &str, candidate: Value) -> Case {
        let cluster = Arc::new(Cluster::default());
        let spec = TrialSpec {
            remediation: "library".into(),
            proposal: "library".into(),
            candidate: "strict".into(),
            workload: WorkloadRef { kind: "Deployment".into(), namespace: "store".into(), name: "library".into(), ..WorkloadRef::default() },
            control_pod: library_server(),
            candidate_pod: candidate,
            timeout_seconds: 300,
            ready_seconds: 30,
            copy_volumes: true,
            copy_limit_gi: 10,
            storage_class_copy_limits_gi: BTreeMap::new(),
            prove_root: true,
            compare_starts: false,
        };
        let mut trial = Trial::new(TRIAL, spec);
        trial.metadata.finalizers = Some(vec![FINALIZER.into()]);
        cluster.put(path::<Trial>("remediator", TRIAL), &trial);
        cluster.put(path::<RemediationPolicy>("remediator", "default"), &RemediationPolicy::new("default", Default::default()));
        cluster.put(path::<PersistentVolumeClaim>("store", "library-data"), &claim("library-data", driver, "10Gi"));
        cluster.put(shared::<CSIDriver>(DRIVER), &json!({"metadata": {"name": DRIVER}, "spec": {}}));
        cluster.put(shared::<StorageClass>("block"), &json!({"metadata": {"name": "block"}, "provisioner": DRIVER, "reclaimPolicy": "Delete"}));
        cluster.put(shared::<PersistentVolume>("other"), &json!({"metadata": {"name": "other"}, "spec": {"storageClassName": "files"}}));
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(handle).with_state(cluster.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let root = tempfile::tempdir().unwrap();
        let base = context(root.path(), "exit 0");
        let client = Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap();
        let ctx = Context::new(client, Settings { volume_copies: true, ..base.settings.clone() }, base.metrics.clone());
        Case { cluster, ctx, _root: root }
    }

    async fn guarded() -> Case {
        let mut case = Case::new(DRIVER, strict()).await;
        case.ctx.settings.trial_policies = true;
        case.ctx.settings.seal = Some(Seal { image: "operator".into(), peer: (Ipv4Addr::LOCALHOST, 8080).into() });
        case.ctx.started = BEGUN.with(|begun| *begun) - TimeDelta::hours(1);
        case
    }

    async fn begun() -> Case {
        let case = Case::guarded().await;
        case.step().await;
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        case
    }

    fn deadline(&self) -> i64 {
        self.cluster.object(&self.pod(Role::Control))["spec"]["activeDeadlineSeconds"].as_i64().unwrap()
    }

    fn sealed(&self) -> bool {
        let first = |role: &Role| self.cluster.object(&self.pod(*role))["spec"]["initContainers"][0].clone();
        [Role::Control, Role::Candidate].iter().all(|role| first(role)["args"] == json!([seal::COMMAND, "127.0.0.1:8080"]))
    }

    fn check(&self, role: Role, state: Value) {
        let mut objects = self.cluster.objects.lock().unwrap();
        let status = json!({"name": seal::NAME, "image": "operator", "imageID": "", "ready": false, "restartCount": 0, "state": state});
        objects.get_mut(&self.pod(role)).unwrap()["status"]["initContainerStatuses"] = json!([status]);
    }

    async fn step(&self) -> Trial {
        step(&self.ctx, &self.cluster.trial()).await.unwrap();
        self.cluster.trial()
    }

    async fn poll(&self) -> Option<Trial> {
        step(&self.ctx, &self.cluster.trial()).await.unwrap();
        self.cluster.objects.lock().unwrap().get(&path::<Trial>("remediator", TRIAL)).map(|trial| serde_json::from_value(trial.clone()).unwrap())
    }

    fn delete_trial(&self) {
        self.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["metadata"]["deletionTimestamp"] = json!(ago(1));
    }

    fn pod(&self, role: Role) -> String {
        path::<Pod>("store", &trial::pod_name(TRIAL, role))
    }

    fn copy(role: Role) -> String {
        format!("{}-data", trial::pod_name(TRIAL, role))
    }

    fn bind(&self, role: Role, change: impl Fn(&mut Value)) {
        let mut objects = self.cluster.objects.lock().unwrap();
        let Some(claim) = objects.get_mut(&path::<PersistentVolumeClaim>("store", &Case::copy(role))) else {
            return;
        };
        let name = format!("pvc-{}", Case::copy(role));
        claim["spec"]["volumeName"] = json!(name);
        claim["status"] = json!({"phase": "Bound"});
        let spec = json!({"csi": {"driver": DRIVER, "volumeHandle": name, "volumeAttributes": {"storage.kubernetes.io/csiProvisionerIdentity": DRIVER}}, "persistentVolumeReclaimPolicy": "Delete"});
        let mut volume = json!({"metadata": {"name": name, "creationTimestamp": ago(80)}, "spec": spec});
        change(&mut volume);
        objects.insert(shared::<PersistentVolume>(&name), volume);
    }

    fn tell(&self, about: &str, reason: &str, note: &str) {
        let event = json!({"metadata": {"name": reason}, "regarding": {"uid": format!("uid-{about}")}, "reason": reason, "note": note, "deprecatedFirstTimestamp": ago(80), "deprecatedLastTimestamp": ago(1)});
        self.cluster.put(path::<Event>("store", &format!("{about}-{reason}")), &event);
    }

    fn recorded(&self, field: &str, value: Value) {
        self.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["status"][field] = value;
    }

    fn mounts(&self, kind: &str) -> bool {
        [Role::Control, Role::Candidate].iter().all(|role| self.cluster.object(&self.pod(*role))["spec"]["volumes"][0][kind].is_object())
    }

    fn report(&self, role: Role, ready: bool) {
        self.bind(role, |_| {});
        self.run(role, ready);
    }

    fn run(&self, role: Role, ready: bool) {
        let pod = self.pod(role);
        let mut objects = self.cluster.objects.lock().unwrap();
        let status = if ready { "True" } else { "False" };
        objects.get_mut(&pod).unwrap()["status"] = json!({
            "phase": "Running",
            "podIP": "10.0.0.7",
            "conditions": [{"type": "PodScheduled", "status": "True", "lastTransitionTime": ago(80)}, {"type": "Ready", "status": status, "lastTransitionTime": ago(60)}],
            "containerStatuses": [{"name": "app", "image": "app", "imageID": "", "ready": ready, "restartCount": 0, "state": {"running": {"startedAt": ago(70)}}, "user": {"linux": {"uid": 0, "gid": 1000}}}]
        });
    }

    fn hold(&self, role: Role, check: Option<Value>, app: Value, sandbox: bool) {
        let mut conditions = vec![json!({"type": "PodScheduled", "status": "True", "lastTransitionTime": ago(80)})];
        if sandbox {
            conditions.push(json!({"type": "PodReadyToStartContainers", "status": "True", "lastTransitionTime": ago(385)}));
        }
        let container = |name: &str, state: Value| json!({"name": name, "image": name, "imageID": "", "ready": false, "restartCount": 0, "state": state});
        let checks: Vec<Value> = check.into_iter().map(|state| container(seal::NAME, state)).collect();
        let status = json!({"phase": "Pending", "conditions": conditions, "initContainerStatuses": checks, "containerStatuses": [container("app", app)]});
        self.cluster.objects.lock().unwrap().get_mut(&self.pod(role)).unwrap()["status"] = status;
    }

    fn end(&self, role: Role, code: i32, begun: i64, ended: i64) {
        self.run(role, false);
        let (phase, reason) = if code == 0 { ("Succeeded", "Completed") } else { ("Failed", "Error") };
        let mut objects = self.cluster.objects.lock().unwrap();
        let status = &mut objects.get_mut(&self.pod(role)).unwrap()["status"];
        status["phase"] = json!(phase);
        status["containerStatuses"][0]["state"] = json!({"terminated": {"exitCode": code, "reason": reason, "startedAt": ago(begun), "finishedAt": ago(ended)}});
    }

    fn restart(&self, role: Role, ended: i64) {
        let mut objects = self.cluster.objects.lock().unwrap();
        let container = &mut objects.get_mut(&self.pod(role)).unwrap()["status"]["containerStatuses"][0];
        container["restartCount"] = json!(1);
        container["lastState"] = json!({"terminated": {"exitCode": 0, "reason": "Completed", "finishedAt": ago(ended)}});
    }

    fn fail_probe(&self, role: Role, note: &str, last: i64) {
        let pod = trial::pod_name(TRIAL, role);
        self.cluster.put(path::<Event>("store", &format!("{pod}-unhealthy")), &unhealthy(&pod, "app", note, 3, &ago(last)));
    }

    fn started(&self, role: Role, seconds: i64) {
        self.cluster.objects.lock().unwrap().get_mut(&self.pod(role)).unwrap()["status"]["startTime"] = json!(ago(seconds));
    }

    fn log(&self, role: Role, text: &'static str) {
        self.cluster.logs.lock().unwrap().insert(trial::pod_name(TRIAL, role), text.into());
    }

    fn helpers(&self, role: Role) -> Value {
        self.cluster.object(&self.pod(role))["spec"]["ephemeralContainers"].clone()
    }

    fn look(&self, role: Role, report: Value) {
        let helper = "trial-look-0";
        let status = json!({"name": helper, "image": "operator", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 0}}});
        self.cluster.objects.lock().unwrap().get_mut(&self.pod(role)).unwrap()["status"]["ephemeralContainerStatuses"] = json!([status]);
        self.cluster.logs.lock().unwrap().insert(format!("{}/{helper}", trial::pod_name(TRIAL, role)), report.to_string());
    }

    fn record(&self, writes: &[&str]) {
        let opens: Vec<Value> = writes.iter().map(|path| json!({"path": path, "flags": ["O_WRONLY", "O_CREAT"]})).collect();
        let recording = profile("library-app", "library", "app", &ago(600), "complete", json!({"opens": opens}));
        self.cluster.put("/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/store/containerprofiles/library-app".into(), &recording);
    }

    fn plan(&self, role: Role) -> Value {
        serde_json::from_str(self.helpers(role)[0]["args"][1].as_str().unwrap()).unwrap()
    }

    fn serve(&self, selector: &str, ports: Value) {
        let mut found = service("library", ports);
        found.spec.as_mut().unwrap().selector = Some(BTreeMap::from([("app".to_string(), selector.to_string())]));
        self.cluster.put(path::<Service>("store", "library"), &found);
        let template = json!({"metadata": {"labels": {"app": "library", "release": "library"}}, "spec": {"containers": [{"name": "app"}]}});
        let live = json!({"metadata": {"name": "library", "namespace": "store"}, "spec": {"selector": {"matchLabels": {"app": "library"}}, "template": template}});
        self.cluster.put(path::<Deployment>("store", "library"), &live);
    }

    fn change(&self, field: &str, value: Value) {
        self.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["spec"][field] = value;
    }

    fn probe(&self, role: Role) -> Value {
        self.cluster.object(&self.pod(role))["spec"]["containers"][0]["readinessProbe"].clone()
    }

    fn expire(&self) {
        self.recorded("startedAt", json!(ago(400)));
        let mut objects = self.cluster.objects.lock().unwrap();
        for volume in [Role::Control, Role::Candidate].map(|role| shared::<PersistentVolume>(&format!("pvc-{}", Case::copy(role)))) {
            objects.entry(volume).and_modify(|volume| volume["metadata"]["creationTimestamp"] = json!(ago(390)));
        }
        for pod in [Role::Control, Role::Candidate].map(|role| self.pod(role)) {
            let statuses = objects.get_mut(&pod).and_then(|pod| pod["status"]["containerStatuses"].as_array_mut());
            for running in statuses.into_iter().flatten().filter_map(|status| status["state"]["running"].as_object_mut()) {
                running.insert("startedAt".into(), json!(ago(390)));
            }
        }
    }

    fn left(&self) -> (Vec<String>, Vec<String>) {
        (self.cluster.names("pods"), self.cluster.names("persistentvolumeclaims"))
    }
}

fn strict() -> Value {
    without_capabilities(library_server(), &["NET_BIND_SERVICE"])
}

fn source() -> (Vec<String>, Vec<String>) {
    (Vec::new(), vec!["library-data".to_string()])
}

#[tokio::test]
async fn a_root_container_that_cannot_write_its_copied_data_fails_its_trial() {
    let case = Case::new(DRIVER, strict()).await;
    let status = case.step().await.status.unwrap();
    assert_eq!(status.phase, TrialPhase::Running);
    let expected = [("data", Some("library-data"), VolumeData::Copy), ("store", None, VolumeData::ReadOnly)];
    assert_eq!(status.volumes.iter().map(|volume| (volume.name.as_str(), volume.claim.as_deref(), volume.data)).collect::<Vec<_>>(), expected);
    let copies = [Role::Candidate, Role::Control].map(|role| format!("{TRIAL}-{}-data", role.label()));
    assert_eq!(case.left().1, [copies.as_slice(), &["library-data".to_string()]].concat());
    for role in [Role::Control, Role::Candidate] {
        let volumes = case.cluster.object(&case.pod(role))["spec"]["volumes"].clone();
        let template = &volumes[0]["ephemeral"]["volumeClaimTemplate"];
        assert_eq!(template["metadata"]["labels"], json!({LABEL_TRIAL: TRIAL, LABEL_TRIAL_ROLE: role.label()}));
        assert_eq!(template["spec"]["dataSource"], json!({"kind": "PersistentVolumeClaim", "name": "library-data"}));
        assert_eq!((&template["spec"]["storageClassName"], &template["spec"]["resources"]["requests"]["storage"]), (&json!("block"), &json!("10Gi")));
        assert_eq!(volumes[1]["nfs"]["readOnly"], true);
        case.report(role, true);
    }
    case.log(Role::Candidate, LOCKED);
    let trial = case.step().await;
    let status = trial.status.clone().unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some("the candidate logged 1 new permission error line that the current version did not")));
    assert_eq!(status.candidate.unwrap().excerpts, [LOCKED.trim()]);
    assert!(matches!(combine(&[result_of(&trial)]), Outcome::Failed(_)));
    assert_eq!(case.left(), source());
}

#[tokio::test]
async fn copies_go_away_when_the_trial_passes_fails_times_out_or_is_deleted() {
    for (ready, log, expired, phase) in [(true, "ready\n", false, TrialPhase::Passed), (true, LOCKED, false, TrialPhase::Failed), (false, "ready\n", true, TrialPhase::Failed)] {
        let case = Case::new(DRIVER, strict()).await;
        case.step().await;
        assert_eq!((case.left().0.len(), case.left().1.len()), (2, 3));
        case.report(Role::Control, true);
        case.report(Role::Candidate, ready);
        case.log(Role::Candidate, log);
        if expired {
            case.expire();
        }
        let status = case.step().await.status.unwrap();
        assert_eq!(status.phase, phase, "{:?}", status.reason);
        assert_eq!(case.left(), source(), "{phase:?}");
    }
    let case = Case::new(DRIVER, strict()).await;
    case.step().await;
    case.delete_trial();
    assert!(case.poll().await.is_none());
    assert_eq!(case.left(), source());
}

#[tokio::test]
async fn a_port_opened_by_both_by_one_or_by_neither_decides_the_trial() {
    let web = json!([{"port": 80, "targetPort": 8095}]);
    let note = "the trial covers `app` only up to the start, because the current version gets no further in a trial pod";
    let cases = [(true, true, TrialPhase::Passed, None), (true, false, TrialPhase::Failed, None), (false, false, TrialPhase::Passed, Some(note)), (false, true, TrialPhase::Passed, Some(note))];
    let mut hardened = library_server();
    hardened["containers"][0]["securityContext"] = json!({"allowPrivilegeEscalation": false});
    for (control, candidate, phase, expected) in cases {
        let case = Case::new(DRIVER, hardened.clone()).await;
        case.serve("library", web.clone());
        let status = case.step().await.status.unwrap();
        assert_eq!(status.control.unwrap().ports, [TrialPort { container: "app".into(), service: "library".into(), port: 8095, opened: false }]);
        for (role, ready) in [(Role::Control, control), (Role::Candidate, candidate)] {
            assert_eq!(case.probe(role)["tcpSocket"]["port"], 8095);
            case.report(role, ready);
        }
        if !(control && candidate) {
            assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
            case.expire();
        }
        let trial = case.step().await;
        let status = trial.status.clone().unwrap();
        assert_eq!(status.phase, phase, "{control} {candidate}: {:?}", status.reason);
        assert_eq!([status.control, status.candidate].map(|pod| pod.unwrap().ports[0].opened), [control, candidate]);
        assert_eq!(notes(&[result_of(&trial)], "strict", &Default::default()), expected.into_iter().collect::<Vec<_>>());
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn a_failing_probe_of_the_workload_itself_stays_inconclusive() {
    let own = |mut pod: Value| {
        pod["containers"][0]["readinessProbe"] = json!({"httpGet": {"path": "/health", "port": 8095}});
        pod
    };
    let case = Case::new(DRIVER, own(strict())).await;
    case.serve("library", json!([{"port": 80, "targetPort": 8095}]));
    case.change("controlPod", own(library_server()));
    assert!(case.step().await.status.unwrap().control.unwrap().ports.is_empty());
    for role in [Role::Control, Role::Candidate] {
        assert_eq!(case.probe(role), json!({"httpGet": {"path": "/health", "port": 8095}}));
        case.report(role, false);
    }
    case.expire();
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some("the current version never became ready in a trial pod, so the trial proves nothing")));
}

const REFUSED: &str = "Liveness probe failed: Get \"http://10.0.0.7:8095/health\": dial tcp 10.0.0.7:8095: connect: connection refused";
const SHOWN: &str = "Get \"http://<pod>:8095/health\": dial tcp <pod>:8095: connect: connection refused";
const LATE: &str = "Liveness probe failed: Get \"http://10.0.0.7:8095/health\": context deadline exceeded";

async fn alive(period: i32, mut candidate: Value) -> Case {
    let probe = json!({"httpGet": {"path": "/health", "port": 8095}, "periodSeconds": period});
    let mut control = library_server();
    for pod in [&mut control, &mut candidate] {
        pod["containers"][0]["livenessProbe"] = probe.clone();
    }
    let case = Case::new(DRIVER, candidate).await;
    case.change("controlPod", control);
    case.step().await;
    for role in [Role::Control, Role::Candidate] {
        case.report(role, true);
    }
    case
}

#[tokio::test]
async fn a_trial_lasts_until_the_liveness_probes_could_have_stopped_both_pods() {
    let case = alive(30, strict()).await;
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    case.expire();
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Passed, Some("the candidate became ready after 30 s and passed its health checks like the current version")));
    let checks = [TrialProbe { container: "app".into(), probe: ProbeKind::Liveness, ..TrialProbe::default() }];
    assert_eq!([status.control, status.candidate].map(|pod| pod.unwrap().probes), [checks.clone(), checks]);
}

#[tokio::test]
async fn a_candidate_that_its_own_health_check_stops_fails_and_the_probe_is_named() {
    let stopped = "the candidate stopped with exit code 137 (Error) while the current version became ready after 20 s and passed its health checks";
    let cases = [
        (REFUSED, TrialPhase::Failed, format!("{stopped}; the liveness probe of app failed: {SHOWN}")),
        (LATE, TrialPhase::Inconclusive, format!("{stopped}; the liveness probe of app failed: Get \"http://<pod>:8095/health\": context deadline exceeded, which a busy node can cause too")),
    ];
    for (note, phase, reason) in cases {
        let case = alive(15, strict()).await;
        case.end(Role::Candidate, 137, 70, 35);
        case.fail_probe(Role::Candidate, note, 37);
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason), (phase, Some(reason)));
        assert!(status.candidate.unwrap().probes[0].stopped);
        assert_eq!(case.left(), source());
    }
    let again = alive(15, strict()).await;
    again.expire();
    again.fail_probe(Role::Candidate, REFUSED, 37);
    again.restart(Role::Candidate, 35);
    let reason = format!("the candidate restarted 1 times, the current version 0; the liveness probe of app failed: {SHOWN}");
    let status = again.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason), (TrialPhase::Failed, Some(reason)));
    let blind = alive(15, strict()).await;
    blind.end(Role::Candidate, 137, 70, 35);
    blind.fail_probe(Role::Candidate, LATE, 37);
    let refused = |code: u16| json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Refused", "message": "not now", "code": code});
    blind.cluster.put(Event::url_path(&(), Some("store")), &refused(500));
    let error = step(&blind.ctx, &blind.cluster.trial()).await.unwrap_err();
    assert!(format!("{error:#}").contains("list the events of"), "{error:#}");
    assert_eq!(blind.cluster.trial().status.unwrap().phase, TrialPhase::Running);
    blind.cluster.put(Event::url_path(&(), Some("store")), &refused(403));
    let status = blind.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some(stopped)));
}

#[tokio::test]
async fn a_late_answer_excuses_a_candidate_only_when_nothing_else_speaks_against_it() {
    let hanging = async |candidate: Value| {
        let case = alive(10, candidate).await;
        case.end(Role::Candidate, 137, 70, 33);
        case.fail_probe(Role::Candidate, LATE, 35);
        case
    };
    assert_eq!(hanging(strict()).await.step().await.status.unwrap().phase, TrialPhase::Inconclusive);
    let denied = hanging(strict()).await;
    denied.log(Role::Candidate, LOCKED);
    assert_eq!(denied.step().await.status.unwrap().phase, TrialPhase::Failed);
    let beside = hanging(strict()).await;
    let proxy = json!({"name": "proxy", "image": "proxy", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 1, "reason": "Error", "startedAt": ago(70), "finishedAt": ago(65)}}});
    beside.cluster.objects.lock().unwrap().get_mut(&beside.pod(Role::Candidate)).unwrap()["status"]["containerStatuses"].as_array_mut().unwrap().push(proxy);
    assert_eq!(beside.step().await.status.unwrap().phase, TrialPhase::Failed);
    let mut unwritable = hanging(locked(&["/tmp"])).await;
    unwritable.ctx.settings.trial_looks = Some("operator".into());
    unwritable.serve("library", json!([{"port": 80, "targetPort": 8095}]));
    assert_eq!(unwritable.step().await.status.unwrap().phase, TrialPhase::Running);
    unwritable.look(Role::Control, report(200, Some(&["/app/cache", "/tmp"])));
    let status = unwritable.step().await.status.unwrap();
    let directories: Vec<&str> = status.directories.iter().map(|directory| directory.path.as_str()).collect();
    assert_eq!((status.phase, directories), (TrialPhase::Failed, vec!["/app/cache"]));
    assert!(status.reason.unwrap().ends_with("; with a read-only root the app needs an empty volume on /app/cache"));
}

#[tokio::test]
async fn the_current_version_has_to_run_longer_than_a_candidate_that_stopped() {
    let case = alive(15, strict()).await;
    case.end(Role::Candidate, 1, 70, 29);
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    case.end(Role::Candidate, 1, 70, 31);
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Failed);
}

#[tokio::test]
async fn a_server_that_its_health_check_stops_with_exit_code_0_proves_only_its_start() {
    let both = async |case: &Case, notes: [&str; 2]| {
        for (role, note) in [Role::Control, Role::Candidate].into_iter().zip(notes) {
            case.end(role, 0, 70, 35);
            case.fail_probe(role, note, 37);
            case.log(role, UNREACHED);
        }
        case.step().await
    };
    let strict = both(&alive(20, strict()).await, [REFUSED, REFUSED]).await.status.unwrap();
    let nothing = format!("the current version stopped with exit code 0 (Completed) in a trial pod, so the trial proves nothing; the liveness probe of app failed: {SHOWN}");
    assert_eq!((strict.phase, strict.reason), (TrialPhase::Inconclusive, Some(nothing)));
    let patched = async || {
        let mut candidate = library_server();
        candidate["containers"][0]["image"] = json!("ghcr.io/example/library:1.0.0-1");
        let case = alive(20, candidate).await;
        case.change("proveRoot", json!(false));
        case.change("compareStarts", json!(true));
        case
    };
    let alike = both(&patched().await, [REFUSED, REFUSED]).await.status.unwrap();
    assert_eq!((alike.phase, alike.reason.as_deref()), (TrialPhase::Passed, Some("like the current version, the candidate stopped with exit code 0 (Completed) and logged nothing new")));
    assert_eq!(alike.start_only, Some(vec!["app".to_string()]));
    let other = both(&patched().await, [REFUSED, "Liveness probe failed: HTTP probe failed with statuscode: 500"]).await.status.unwrap();
    let apart = format!("the liveness probe of app failed with \"HTTP probe failed with statuscode: 500\" in the candidate but with \"{SHOWN}\" in the current version, so the trial proves nothing");
    assert_eq!((other.phase, other.reason), (TrialPhase::Inconclusive, Some(apart)));
}

fn ended(code: i32) -> Value {
    json!({"terminated": {"exitCode": code, "reason": "Error"}})
}

async fn patched(served: bool) -> Case {
    let mut candidate = library_server();
    candidate["containers"][0]["image"] = json!("ghcr.io/example/library:1.0.0-1");
    let mut case = Case::new(DRIVER, candidate).await;
    case.ctx.settings.trial_looks = Some("operator".into());
    case.change("proveRoot", json!(false));
    case.change("compareStarts", json!(true));
    if served {
        case.serve("library", json!([{"port": 80, "targetPort": 8095}]));
    }
    case.step().await;
    for role in [Role::Control, Role::Candidate] {
        case.report(role, false);
        case.log(role, UNREACHED);
    }
    case
}

#[tokio::test]
async fn a_patched_image_that_fails_like_the_current_version_passes_for_its_start() {
    let case = patched(true).await;
    let beside = |role: Role, state: Value| {
        let mut objects = case.cluster.objects.lock().unwrap();
        let statuses = &mut objects.get_mut(&case.pod(role)).unwrap()["status"]["containerStatuses"];
        *statuses = json!([statuses[0].clone(), {"name": "proxy", "image": "proxy", "imageID": "", "ready": false, "restartCount": 0, "state": state}]);
    };
    case.hold(Role::Control, None, ended(1), true);
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.control.unwrap().outcome, status.candidate.unwrap().outcome), (TrialPhase::Running, PodOutcome::Crashed, PodOutcome::Waiting));
    case.hold(Role::Candidate, None, ended(1), true);
    for role in [Role::Control, Role::Candidate] {
        beside(role, json!({"waiting": {"reason": "ContainerCreating"}}));
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        beside(role, ended(1));
    }
    let trial = case.step().await;
    let status = trial.status.clone().unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Passed, Some("like the current version, the candidate stopped with exit code 1 (Error) and logged nothing new")));
    assert_eq!((status.start_only, status.looked_at), (Some(vec!["app".to_string()]), None));
    assert_eq!(notes(&[result_of(&trial)], "strict", &Default::default()), ["the trial covers `app` only up to the start, because the current version gets no further in a trial pod"]);
    assert_eq!(case.left(), source());
}

#[tokio::test]
async fn a_patched_image_that_starts_in_another_way_fails_or_proves_nothing() {
    let broken = "starting\nlibrary libssl is missing\n";
    let locked = "starting\nsqlite3.OperationalError: attempt to write a readonly database\ncannot reach the catalog\n";
    let blocked = json!({"waiting": {"reason": "CreateContainerError"}});
    let cases = [
        (ended(127), UNREACHED, None, TrialPhase::Failed, "app stopped with exit code 127 in the candidate but with 1 in the current version"),
        (ended(1), locked, None, TrialPhase::Failed, "the candidate logged 1 new permission error line that the current version did not"),
        (ended(1), broken, None, TrialPhase::Inconclusive, "app logged \"library libssl is missing\" only in the candidate, so the trial proves nothing"),
        (ended(1), "starting\n", None, TrialPhase::Inconclusive, "app logged \"cannot reach the catalog\" last in the current version but not in the candidate, so the trial proves nothing"),
        (ended(1), UNREACHED, Some("container=app"), TrialPhase::Inconclusive, "the log of app could not be read in full, so the trial proves nothing"),
        (blocked, UNREACHED, None, TrialPhase::Inconclusive, "the candidate could not start its containers (CreateContainerError), so the trial proves nothing"),
    ];
    for (state, log, mute, phase, reason) in cases {
        let case = patched(false).await;
        case.hold(Role::Control, None, ended(1), true);
        case.hold(Role::Candidate, None, state, true);
        case.log(Role::Candidate, log);
        *case.cluster.mute.lock().unwrap() = mute;
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (phase, Some(reason)));
        assert_eq!(case.left(), source());
    }
    let case = patched(false).await;
    case.hold(Role::Control, None, ended(1), true);
    case.run(Role::Candidate, true);
    let status = case.step().await.status.unwrap();
    let expected = "app became ready in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing";
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some(expected)));
}

#[tokio::test]
async fn a_log_that_was_cut_off_is_not_compared() {
    let alike = "like the current version, the candidate stopped with exit code 1 (Error) and logged nothing new";
    let unread = "the log of app could not be read in full, so the trial proves nothing";
    let cases = [
        ("waiting\n".repeat(1_999), TrialPhase::Passed, alike),
        ("waiting\n".repeat(2_000), TrialPhase::Inconclusive, unread),
        ("w".repeat(256 * 1024), TrialPhase::Inconclusive, unread),
    ];
    for (log, phase, reason) in cases {
        let case = patched(false).await;
        for role in [Role::Control, Role::Candidate] {
            case.hold(role, None, ended(1), true);
            case.cluster.logs.lock().unwrap().insert(trial::pod_name(TRIAL, role), log.clone());
        }
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (phase, Some(reason)));
    }
}

#[tokio::test]
async fn a_patched_image_that_never_becomes_ready_like_the_current_version_passes_for_its_start() {
    let case = patched(false).await;
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    case.expire();
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Passed, Some("like the current version, the candidate never became ready and logged nothing new")));
    assert_eq!(status.start_only, Some(vec!["app".to_string()]));
}

#[tokio::test]
async fn other_changes_and_pods_that_never_ran_do_not_wait_for_the_candidate() {
    let stopped = "the current version stopped with exit code 1 (Error) in a trial pod, so the trial proves nothing";
    let blocked = "the current version could not start its containers (CreateContainerError) in a trial pod, so the trial proves nothing";
    for (compared, state, reason) in [(false, ended(1), stopped), (true, json!({"waiting": {"reason": "CreateContainerError"}}), blocked)] {
        let case = patched(true).await;
        case.change("compareStarts", json!(compared));
        case.hold(Role::Control, None, state, true);
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref(), status.start_only), (TrialPhase::Inconclusive, Some(reason), Some(Vec::new())));
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn a_patched_job_whose_first_container_fails_alike_passes_for_all_containers_of_its_image() {
    let job = |image: &str| {
        let mut pod = library_server();
        pod["initContainers"] = json!([{"name": "sort", "image": image}]);
        pod["containers"][0]["image"] = json!(image);
        pod
    };
    let case = Case::new(DRIVER, job("ghcr.io/example/library:1.0.0-1")).await;
    case.change("controlPod", job("ghcr.io/example/library:1.0.0"));
    case.change("workload", json!({"apiVersion": "batch/v1", "kind": "CronJob", "namespace": "store", "name": "library"}));
    case.change("compareStarts", json!(true));
    case.step().await;
    for role in [Role::Control, Role::Candidate] {
        case.bind(role, |_| {});
        case.log(role, UNREACHED);
        case.hold(role, None, json!({"waiting": {"reason": "PodInitializing"}}), true);
        let mut objects = case.cluster.objects.lock().unwrap();
        let status = &mut objects.get_mut(&case.pod(role)).unwrap()["status"];
        status["phase"] = json!("Failed");
        status["initContainerStatuses"] = json!([{"name": "sort", "image": "library", "imageID": "", "ready": false, "restartCount": 0, "state": ended(1)}]);
    }
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.start_only), (TrialPhase::Passed, Some(vec!["sort".to_string(), "app".to_string()])), "{:?}", status.reason);
}

#[tokio::test]
async fn only_a_tcp_port_of_a_service_that_selects_the_workload_is_checked() {
    for (selector, ports) in [("other", json!([{"port": 8095}])), ("library", json!([{"port": 5353, "protocol": "UDP"}]))] {
        let case = Case::new(DRIVER, strict()).await;
        case.serve(selector, ports);
        assert!(case.step().await.status.unwrap().control.unwrap().ports.is_empty());
        assert_eq!([Role::Control, Role::Candidate].map(|role| case.probe(role)), [Value::Null, Value::Null]);
    }
}

#[tokio::test]
async fn a_claim_is_copied_only_by_its_own_csi_driver_and_a_class_that_deletes_its_volumes() {
    let class = |provisioner: &str, policy: &str| json!({"metadata": {"name": "block"}, "provisioner": provisioner, "reclaimPolicy": policy});
    let spare = json!({"metadata": {"name": "spare"}, "spec": {"storageClassName": "block"}});
    let forbidden = json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "Forbidden", "message": "not allowed", "code": 403});
    let cases = [
        (shared::<CSIDriver>(DRIVER), Some(forbidden.clone()), "the CSI driver block.csi.example.com cannot be read, so the claim library-data cannot be copied"),
        (PersistentVolume::url_path(&(), None), Some(forbidden), "the volumes of the cluster cannot be listed, so the claim library-data cannot be copied"),
        (shared::<CSIDriver>(DRIVER), None, "the CSI driver block.csi.example.com does not exist, so the claim library-data cannot be copied"),
        (shared::<StorageClass>("block"), None, "the storage class block does not exist, so the claim library-data cannot be copied"),
        (shared::<StorageClass>("block"), Some(class("example.com/local-path", "Delete")), "the storage class block belongs to example.com/local-path, but block.csi.example.com made the claim library-data"),
        (shared::<StorageClass>("block"), Some(class(DRIVER, "Retain")), "the storage class block keeps the volumes of deleted claims, so a copy would outlive its trial"),
        (shared::<PersistentVolume>("spare"), Some(spare), "the cluster would give the unclaimed volume spare of the storage class block to a copy of the claim library-data"),
        (path::<PersistentVolumeClaim>("store", "library-data"), None, "the claim library-data does not exist"),
    ];
    for (path, object, expected) in cases {
        let case = Case::new(DRIVER, strict()).await;
        case.cluster.objects.lock().unwrap().remove(&path);
        if let Some(object) = object {
            case.cluster.put(path, &object);
        }
        let volumes = case.step().await.status.unwrap().volumes;
        assert_eq!((volumes[0].data, volumes[0].reason.as_deref()), (VolumeData::Empty, Some(expected)));
        for role in [Role::Control, Role::Candidate] {
            assert!(case.cluster.object(&case.pod(role))["spec"]["volumes"][0]["emptyDir"].is_object());
        }
    }
}

#[tokio::test]
async fn data_is_copied_only_where_the_cluster_and_the_trial_allow_it() {
    let cases = [(true, true, VolumeData::Copy, None, 5_220), (false, true, VolumeData::Empty, Some(volumes::COPIES_OFF), 1_620), (true, false, VolumeData::Empty, Some(volumes::COPIES_OFF), 1_620)];
    for (cluster, trial, data, reason, deadline) in cases {
        let mut case = Case::new(DRIVER, strict()).await;
        case.ctx.settings.volume_copies = cluster;
        case.change("copyVolumes", json!(trial));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.volumes[0].data, status.volumes[0].reason.as_deref(), case.deadline()), (data, reason, deadline), "{cluster} {trial}");
    }
}

#[tokio::test]
async fn a_trial_stored_by_the_previous_version_still_copies_its_data() {
    let case = Case::new(DRIVER, strict()).await;
    if let Some(spec) = case.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).and_then(|trial| trial["spec"].as_object_mut()) {
        spec.remove("copyLimitGi");
        spec.insert("cephfsCloneLimitGi".into(), json!(10));
    }
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.volumes[0].data, status.volumes[0].reason.as_deref()), (TrialPhase::Running, VolumeData::Copy, None));
    assert!(case.mounts("ephemeral"));
}

#[tokio::test]
async fn a_class_that_cannot_clone_costs_one_restart_and_is_remembered() {
    let case = Case::new(DRIVER, strict()).await;
    let running = case.step().await;
    case.tell(&Case::copy(Role::Candidate), "ProvisioningFailed", "CSI driver does not support clone operations");
    let trial = case.step().await;
    let status = trial.status.clone().unwrap();
    let refused = "the claim library-data could not be copied: CSI driver does not support clone operations";
    assert_eq!((status.phase, status.started_at, status.reason.unwrap()), (TrialPhase::Pending, None, format!("Starting again with empty volumes: {refused}")));
    assert!(matches!(combine(&[result_of(&trial)]), Outcome::Running));
    assert_eq!(status.volumes.iter().map(|volume| (volume.name.as_str(), volume.data)).collect::<Vec<_>>(), [("store", VolumeData::ReadOnly), ("data", VolumeData::Empty)]);
    assert_eq!(case.left(), source());
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.volumes.len()), (TrialPhase::Running, 2));
    let data = status.volumes.iter().find(|volume| volume.name == "data").unwrap();
    assert_eq!((data.data, data.reason.as_deref()), (VolumeData::Empty, Some(refused)));
    assert!(case.mounts("emptyDir"));
    for role in [Role::Control, Role::Candidate] {
        case.report(role, true);
    }
    let status = case.step().await.status.unwrap();
    assert!(status.phase == TrialPhase::Untested && status.reason.as_ref().unwrap().contains(refused), "{status:?}");

    case.cluster.put(path::<Trial>("remediator", TRIAL), &Trial { status: None, ..running });
    let status = case.step().await.status.unwrap();
    let remembered = format!("an earlier copy from the storage class block failed: {refused}");
    assert_eq!((status.phase, status.volumes[0].reason.as_ref()), (TrialPhase::Running, Some(&remembered)));
    assert!(case.mounts("emptyDir"));
}

#[tokio::test]
async fn the_time_a_copy_takes_is_not_taken_from_the_application() {
    let case = Case::new(DRIVER, strict()).await;
    case.step().await;
    case.expire();
    for role in [Role::Control, Role::Candidate] {
        case.tell(&Case::copy(role), "ProvisioningFailed", "rpc error: code = Aborted desc = the copy is still in progress");
    }
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Running, Some("Copying library-data")));
    case.report(Role::Control, true);
    case.bind(Role::Candidate, |_| {});
    case.tell(&trial::pod_name(TRIAL, Role::Candidate), "FailedAttachVolume", &format!("AttachVolume.Attach failed for volume \"pvc-{}\" : rpc error: code = Aborted", Case::copy(Role::Candidate)));
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Running, Some("Copying library-data")));
    case.run(Role::Candidate, false);
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason, status.control.unwrap().seconds_to_ready), (TrialPhase::Running, None, Some(20)));
    case.expire();
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some("the candidate never became ready while the current version became ready after 30 s")));
    assert_eq!(case.left(), source());
}

fn sealed() -> Value {
    json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": ago(395), "finishedAt": ago(390)}})
}

#[tokio::test]
async fn a_slow_pull_holds_the_clock_of_its_pod_up_to_a_limit() {
    let initializing = || json!({"waiting": {"reason": "PodInitializing"}});
    for pulled in [false, true] {
        let case = Case::begun().await;
        case.report(Role::Control, true);
        case.check(Role::Control, sealed());
        case.bind(Role::Candidate, |_| {});
        case.hold(Role::Candidate, Some(initializing()), initializing(), true);
        case.expire();
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        case.started(Role::Candidate, 4_400);
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        if pulled {
            case.run(Role::Candidate, false);
            case.check(Role::Candidate, sealed());
            assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
            case.expire();
            let status = case.step().await.status.unwrap();
            assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some("the candidate never became ready while the current version became ready after 30 s")));
        } else {
            case.started(Role::Candidate, 4_500);
            let status = case.step().await.status.unwrap();
            let reason = "the candidate still waited for the image of the check that it is cut off 75 minutes after its pod started";
            assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some(reason)));
        }
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn only_a_pull_error_of_an_image_the_candidate_changed_fails_it() {
    let mut newer = strict();
    newer["containers"][0]["image"] = json!("ghcr.io/example/library:1.1.0");
    let waited = |who: &str| format!("{who} still waited for the image of app 75 minutes after its pod started");
    let cases = [
        (strict(), Role::Candidate, "ImagePullBackOff", Some(waited("the candidate"))),
        (strict(), Role::Control, "ErrImagePull", Some(waited("the current version"))),
        (newer, Role::Candidate, "ImagePullBackOff", None),
        (strict(), Role::Candidate, "CreateContainerConfigError", None),
    ];
    for (candidate, role, reason, waits) in cases {
        let case = Case::guarded().await;
        case.change("candidatePod", candidate);
        case.step().await;
        case.step().await;
        let other = if role == Role::Control { Role::Candidate } else { Role::Control };
        case.report(other, true);
        case.check(other, sealed());
        case.bind(role, |_| {});
        case.hold(role, Some(sealed()), json!({"waiting": {"reason": reason}}), true);
        if reason != "CreateContainerConfigError" {
            assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running, "{reason}");
            case.expire();
        }
        let status = case.step().await.status.unwrap();
        let Some(expected) = waits else {
            assert_eq!((status.phase, status.candidate.unwrap().outcome), (TrialPhase::Failed, PodOutcome::Blocked), "{reason}");
            continue;
        };
        assert_eq!(status.phase, TrialPhase::Running, "{reason}");
        case.started(role, 4_500);
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason), (TrialPhase::Inconclusive, Some(expected)));
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn a_mount_failure_that_names_no_volume_of_the_pod_is_waited_for() {
    let generic = "Unable to attach or mount volumes: unmounted volumes=[store], unattached volumes=[], failed to process volumes=[]: timed out waiting for the condition";
    let named = "MountVolume.SetUp failed for volume \"store\" : mount failed: exit status 32";
    for (note, phase) in [(generic, TrialPhase::Running), (named, TrialPhase::Failed)] {
        let case = Case::new(DRIVER, strict()).await;
        case.change("copyVolumes", json!(false));
        case.step().await;
        case.report(Role::Control, true);
        case.hold(Role::Candidate, None, json!({"waiting": {"reason": "ContainerCreating"}}), false);
        case.tell(&trial::pod_name(TRIAL, Role::Candidate), "FailedMount", note);
        case.expire();
        let status = case.step().await.status.unwrap();
        assert_eq!(status.phase, phase, "{note}: {:?}", status.reason);
        if phase == TrialPhase::Running {
            case.started(Role::Candidate, 900);
            let status = case.step().await.status.unwrap();
            let reason = "the candidate still waited for its volumes 15 minutes after its pod started";
            assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some(reason)));
        }
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn a_volume_that_is_no_copy_never_counts_as_one() {
    let existing: fn(&mut Value) = |volume| volume["metadata"]["annotations"] = json!({"pv.kubernetes.io/bound-by-controller": "yes"});
    let unmarked: fn(&mut Value) = |volume| volume["spec"]["csi"]["volumeAttributes"] = json!({});
    for (reason, change, wrong) in [("existed before", existing, Role::Candidate), ("not make the volume", unmarked, Role::Control)] {
        let case = Case::new(DRIVER, strict()).await;
        case.step().await;
        case.report(Role::Control, true);
        case.report(Role::Candidate, true);
        case.bind(wrong, change);
        assert_eq!((case.step().await.status.unwrap().phase, case.left()), (TrialPhase::Pending, source()));
        case.step().await;
        assert!(case.mounts("emptyDir"));
        case.report(Role::Control, true);
        case.report(Role::Candidate, true);
        let status = case.step().await.status.unwrap();
        assert!(status.phase == TrialPhase::Untested && status.reason.as_ref().unwrap().contains(reason), "{status:?}");
    }
}

#[tokio::test]
async fn a_start_removes_the_pods_of_an_earlier_one_first() {
    let case = Case::new(DRIVER, strict()).await;
    let trial = case.step().await;
    let pending = || case.cluster.put(path::<Trial>("remediator", TRIAL), &Trial { status: None, ..trial.clone() });
    pending();
    assert_eq!((case.step().await.status, case.left()), (None, source()));
    assert_eq!((case.step().await.status.unwrap().phase, case.left().0.len()), (TrialPhase::Running, 2));
    pending();
    case.cluster.objects.lock().unwrap().get_mut(&case.pod(Role::Control)).unwrap()["metadata"]["deletionTimestamp"] = json!(ago(590));
    assert_eq!((case.step().await.status, case.left().0), (None, vec![trial::pod_name(TRIAL, Role::Control)]));
    case.cluster.objects.lock().unwrap().get_mut(&case.pod(Role::Control)).unwrap()["metadata"]["deletionTimestamp"] = json!(ago(600));
    let status = case.step().await.status.unwrap();
    let reason = format!("the pod {} of an earlier start could not be removed", trial::pod_name(TRIAL, Role::Control));
    assert_eq!((status.phase, status.reason), (TrialPhase::Inconclusive, Some(reason)));
}

#[tokio::test]
async fn the_network_policy_of_a_trial_exists_before_its_pods_and_until_they_are_gone() {
    for deleted in [false, true] {
        let case = Case::guarded().await;
        let policies = || case.cluster.names("networkpolicies");
        assert_eq!((case.step().await.status, case.left().0, policies()), (None, Vec::new(), vec![TRIAL.to_string()]));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.volumes[0].data, case.left().0.len()), (TrialPhase::Running, VolumeData::Copy, 2));
        case.report(Role::Control, true);
        case.report(Role::Candidate, true);
        if deleted {
            case.delete_trial();
        }
        let trial = case.step().await;
        assert_eq!((trial.status.unwrap().phase.settled(), trial.metadata.finalizers.unwrap().len()), (!deleted, 1));
        assert_eq!((case.left(), policies()), (source(), vec![TRIAL.to_string()]));
        let trial = case.poll().await;
        assert_eq!((policies(), trial.map(|trial| trial.metadata.finalizers.unwrap().len())), (Vec::new(), (!deleted).then_some(1)));
    }
}

#[tokio::test]
async fn the_network_policy_of_a_trial_stays_as_long_as_a_pod_that_cannot_be_removed() {
    for deleted in [false, true] {
        let case = Case::guarded().await;
        case.step().await;
        case.step().await;
        if deleted {
            case.delete_trial();
        } else {
            case.recorded("phase", json!("Passed"));
        }
        let finalizers = |trial: Option<Trial>| trial.map(|trial| trial.metadata.finalizers.unwrap().len());
        for (since, left) in [(590, Some(1)), (600, (!deleted).then_some(1))] {
            case.cluster.objects.lock().unwrap().get_mut(&case.pod(Role::Control)).unwrap()["metadata"]["deletionTimestamp"] = json!(ago(since));
            assert_eq!((finalizers(case.poll().await), case.left().0.len(), case.cluster.names("networkpolicies").len()), (left, 1, 1), "{deleted} {since}");
        }
        let tidied = tokio::time::timeout(Duration::from_secs(1), tidy(&case.ctx, Duration::from_millis(10)));
        assert!(tidied.await.is_err());
        assert_eq!(case.cluster.names("networkpolicies").len(), 1);
        case.cluster.delete(&case.pod(Role::Control));
        if deleted {
            let tidied = tokio::time::timeout(Duration::from_secs(1), tidy(&case.ctx, Duration::from_millis(10)));
            assert!(tidied.await.is_err());
        } else {
            case.step().await;
        }
        assert_eq!(case.cluster.names("networkpolicies"), Vec::<String>::new());
    }
}

#[tokio::test]
async fn pods_the_network_can_reach_get_no_data() {
    let case = Case::guarded().await;
    let shared = json!({"metadata": {"name": "shared-dns", "namespace": "store"}, "spec": {"podSelector": {}, "egress": [{"ports": [{"port": 53}]}]}});
    case.step().await;
    case.cluster.put(path::<NetworkPolicy>("store", "shared-dns"), &shared);
    let status = case.step().await.status.unwrap();
    let open = "the network policy shared-dns lets traffic through to trial pods";
    assert_eq!(status.volumes.iter().map(|volume| (volume.data, volume.reason.as_deref())).collect::<Vec<_>>(), [(VolumeData::Empty, Some(open)); 2]);
    assert!(case.mounts("emptyDir") && !case.sealed());
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);

    let stopped = |status: TrialStatus| (status.phase, status.reason.unwrap());
    let case = Case::guarded().await;
    case.step().await;
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    case.cluster.put(path::<NetworkPolicy>("store", "shared-dns"), &shared);
    let reason = "the trial was stopped, because the network policy shared-dns lets traffic through to its pods";
    assert_eq!((stopped(case.step().await.status.unwrap()), case.left()), ((TrialPhase::Inconclusive, reason.into()), source()));

    let case = Case::guarded().await;
    case.step().await;
    case.step().await;
    case.cluster.delete(&path::<NetworkPolicy>("store", TRIAL));
    let reason = "the trial was stopped, because the network policy that cuts its pods off was removed or changed";
    assert_eq!((stopped(case.step().await.status.unwrap()), case.left()), ((TrialPhase::Inconclusive, reason.into()), source()));
}

#[tokio::test]
async fn every_trial_pod_waits_until_it_is_cut_off_and_its_time_starts_then() {
    let case = Case::guarded().await;
    case.change("copyVolumes", json!(false));
    case.step().await;
    assert_eq!((case.step().await.status.unwrap().phase, case.sealed(), case.deadline()), (TrialPhase::Running, true, 5_220));

    let case = Case::begun().await;
    assert!(case.sealed() && case.mounts("ephemeral"));
    for role in [Role::Control, Role::Candidate] {
        case.report(role, false);
        case.check(role, json!({"running": {"startedAt": ago(60)}}));
    }
    case.expire();
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    for role in [Role::Control, Role::Candidate] {
        case.run(role, true);
        case.check(role, json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": ago(70), "finishedAt": ago(65)}}));
    }
    let status = case.step().await.status.unwrap();
    let control = status.control.unwrap();
    assert_eq!((status.phase, control.seconds_to_ready, control.terminated, control.exit_code), (TrialPhase::Passed, Some(5), None, None));
}

#[tokio::test]
async fn a_check_that_did_not_face_the_running_operator_ends_the_trial() {
    let gone = "the check that trial pods are cut off looked for an operator that is gone, so it proves nothing";
    let earlier = "the check that trial pods are cut off began before the operator last started, so it proves nothing";
    for (replaced, restarted, reason) in [(true, false, gone), (false, true, earlier), (true, true, gone)] {
        let mut case = Case::begun().await;
        for role in [Role::Control, Role::Candidate] {
            case.report(role, true);
            case.check(role, json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": ago(70), "finishedAt": ago(65)}}));
        }
        if replaced {
            case.ctx.settings.seal = Some(Seal { image: "operator".into(), peer: (Ipv4Addr::LOCALHOST, 9090).into() });
        }
        if restarted {
            case.ctx.started = BEGUN.with(|begun| *begun) - TimeDelta::seconds(68);
        }
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref(), status.volumes[0].data), (TrialPhase::Inconclusive, Some(reason), VolumeData::Copy), "{replaced} {restarted}");
        assert_eq!(case.left(), source());
    }
    let mut case = Case::begun().await;
    case.ctx.settings.seal = Some(Seal { image: "operator".into(), peer: (Ipv4Addr::LOCALHOST, 9090).into() });
    case.ctx.started = BEGUN.with(|begun| *begun);
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref(), case.left()), (TrialPhase::Inconclusive, Some(gone), source()));
    let mut case = Case::begun().await;
    case.ctx.started = BEGUN.with(|begun| *begun) - TimeDelta::seconds(70);
    for role in [Role::Control, Role::Candidate] {
        case.report(role, true);
        case.check(role, json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": ago(70), "finishedAt": ago(65)}}));
    }
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Passed);
}

#[tokio::test]
async fn a_network_that_stays_open_takes_the_data_from_this_trial_and_later_ones() {
    let case = Case::begun().await;
    let first = case.cluster.trial();
    case.check(Role::Candidate, json!({"terminated": {"exitCode": 1, "reason": "Error"}}));
    let status = case.step().await.status.unwrap();
    let open = "trial pods could still reach the operator 60 s after they started";
    assert_eq!((status.phase, status.reason.unwrap(), status.volumes.len()), (TrialPhase::Pending, format!("Starting again without data: {open}"), 0));
    assert_eq!((case.left(), case.cluster.names("networkpolicies").len()), (source(), 1));
    for uid in ["uid-first", "uid-later"] {
        let mut trial = Trial { status: None, ..first.clone() };
        trial.metadata.uid = Some(uid.into());
        case.cluster.put(path::<Trial>("remediator", TRIAL), &trial);
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, case.mounts("emptyDir"), case.sealed()), (TrialPhase::Running, true, false), "{uid}");
        assert!(status.volumes.iter().all(|volume| volume.data == VolumeData::Empty && volume.reason.as_deref() == Some(open)), "{uid}");
        case.cluster.delete(&case.pod(Role::Control));
        case.cluster.delete(&case.pod(Role::Candidate));
    }
}

#[tokio::test]
async fn a_check_that_cannot_run_takes_the_data_from_its_own_trial_only() {
    let case = Case::begun().await;
    let first = case.cluster.trial();
    case.check(Role::Control, json!({"waiting": {"reason": "ErrImagePull"}}));
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    case.expire();
    let status = case.step().await.status.unwrap();
    let blocked = "Starting again without data: the check that trial pods are cut off could not start (ErrImagePull)";
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Pending, Some(blocked)));
    assert_eq!((case.step().await.status.unwrap().phase, case.mounts("emptyDir"), case.sealed()), (TrialPhase::Running, true, false));
    case.cluster.delete(&case.pod(Role::Control));
    case.cluster.delete(&case.pod(Role::Candidate));
    let mut later = Trial { status: None, ..first };
    later.metadata.uid = Some("uid-later".into());
    case.cluster.put(path::<Trial>("remediator", TRIAL), &later);
    assert_eq!((case.step().await.status.unwrap().phase, case.mounts("ephemeral"), case.sealed()), (TrialPhase::Running, true, true));
}

#[tokio::test]
async fn a_trial_without_its_network_policy_does_not_start() {
    let case = Case::guarded().await;
    let wider = json!({"metadata": {"name": TRIAL, "namespace": "store"}, "spec": {"podSelector": {}, "policyTypes": ["Ingress"]}});
    case.cluster.put(path::<NetworkPolicy>("store", TRIAL), &wider);
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some("the network policy of the trial could not be created: the object already exists")));
    case.step().await;
    assert_eq!((case.left(), case.cluster.names("networkpolicies")), (source(), vec![TRIAL.to_string()]));
}

#[tokio::test]
async fn the_sweep_at_start_removes_what_a_lost_trial_left_behind() {
    let case = Case::guarded().await;
    case.step().await;
    case.step().await;
    sweep(&case.ctx).await;
    assert_eq!((case.left().0.len(), case.cluster.names("networkpolicies").len()), (2, 1));
    case.cluster.objects.lock().unwrap().remove(&path::<Trial>("remediator", TRIAL));
    sweep(&case.ctx).await;
    assert_eq!((case.left(), case.cluster.names("networkpolicies")), (source(), Vec::new()));
}

#[tokio::test]
async fn the_sweep_keeps_the_policy_of_a_trial_that_exists_or_still_has_pods() {
    for (known, started, kept) in [(true, false, 1), (false, true, 1), (false, false, 0)] {
        let case = Case::guarded().await;
        case.step().await;
        if started {
            case.step().await;
        }
        if !known {
            case.cluster.objects.lock().unwrap().remove(&path::<Trial>("remediator", TRIAL));
        }
        network::sweep(&case.ctx, 1).await.unwrap();
        assert_eq!(case.cluster.names("networkpolicies").len(), kept, "{known} {started}");
    }
}

#[tokio::test]
async fn a_volume_of_the_current_version_alone_is_copied_and_recorded_too() {
    let mut candidate = library_server();
    candidate["volumes"][0] = json!({"name": "data", "emptyDir": {}});
    let case = Case::new(DRIVER, candidate).await;
    let volumes = case.step().await.status.unwrap().volumes;
    assert_eq!(volumes.iter().map(|volume| (volume.name.as_str(), volume.data)).collect::<Vec<_>>(), [("store", VolumeData::ReadOnly), ("data", VolumeData::Copy)]);
    assert_eq!(case.left().1, [format!("{TRIAL}-control-data"), "library-data".to_string()]);
}

#[tokio::test]
async fn a_root_container_whose_data_is_not_copied_stays_untested() {
    let case = Case::new("example.com/local-path", strict()).await;
    let status = case.step().await.status.unwrap();
    let refused = "the CSI driver example.com/local-path does not exist, so the claim library-data cannot be copied";
    assert_eq!((status.volumes[0].data, status.volumes[0].reason.as_deref()), (VolumeData::Empty, Some(refused)));
    assert_eq!(case.left().1, ["library-data"]);
    assert!(case.cluster.object(&case.pod(Role::Control))["spec"]["volumes"][0]["emptyDir"].is_object());
    case.report(Role::Control, true);
    case.report(Role::Candidate, true);
    let trial = case.step().await;
    let status = trial.status.clone().unwrap();
    assert_eq!(status.phase, TrialPhase::Untested);
    let reason = status.reason.unwrap();
    assert!(reason.starts_with("app runs as root, writes to data and store and would lose CHOWN, DAC_OVERRIDE and FOWNER") && reason.contains(refused), "{reason}");
    assert_eq!(status.untested.unwrap()[0].volumes, ["data", "store"]);
    assert!(matches!(combine(&[result_of(&trial)]), Outcome::Untested(_)));

    let startup = Case::new("example.com/local-path", without_capabilities(library_server(), &trial::STARTUP_CAPABILITIES)).await;
    startup.step().await;
    startup.report(Role::Control, true);
    startup.report(Role::Candidate, true);
    let status = startup.step().await.status.unwrap();
    assert_eq!((status.phase, status.untested.unwrap()[0].settings.clone()), (TrialPhase::Passed, vec!["capabilities".to_string()]));
}

fn locked(volumes: &[&str]) -> Value {
    let mut pod = library_server();
    pod["containers"][0]["securityContext"]["readOnlyRootFilesystem"] = json!(true);
    pod["volumes"].as_array_mut().unwrap().truncate(2);
    pod["containers"][0]["volumeMounts"].as_array_mut().unwrap().truncate(2);
    for (index, path) in volumes.iter().enumerate() {
        let name = format!("empty-{index}");
        pod["volumes"].as_array_mut().unwrap().push(json!({"name": name, "emptyDir": {}}));
        pod["containers"][0]["volumeMounts"].as_array_mut().unwrap().push(json!({"name": name, "mountPath": path}));
    }
    pod
}

async fn looking(candidate: Value) -> Case {
    let mut control = library_server();
    control["shareProcessNamespace"] = candidate["shareProcessNamespace"].clone();
    let mut case = Case::new(DRIVER, candidate).await;
    case.change("controlPod", control);
    case.ctx.settings.trial_looks = Some("operator".into());
    case.serve("library", json!([{"port": 80, "targetPort": 8095}]));
    case.step().await;
    for role in [Role::Control, Role::Candidate] {
        case.report(role, true);
    }
    case
}

fn report(status: u16, writes: Option<&[&str]>) -> Value {
    let writes = writes.map(|directories| json!({"directories": directories, "files": [], "complete": true}));
    json!({"look": 1, "pages": [{"port": 8095, "path": "/", "status": status}], "writes": writes})
}

#[tokio::test]
async fn a_trial_opens_the_app_and_learns_which_directories_it_writes() {
    type Case<'a> = (&'a [&'a str], u16, &'a [&'a str], TrialPhase, &'a str, &'a [&'a str]);
    let cases: [Case; 5] = [
        (&["/tmp"], 200, &["/tmp"], TrialPhase::Passed, "the candidate became ready after 20 s like the current version", &[]),
        (&[], 200, &[], TrialPhase::Failed, "with a read-only root the app needs an empty volume on /tmp", &["/tmp"]),
        (&["/tmp"], 200, &["/app/cache", "/tmp"], TrialPhase::Failed, "with a read-only root the app needs an empty volume on /app/cache", &["/app/cache"]),
        (&["/tmp"], 500, &[], TrialPhase::Failed, "the candidate answers / on port 8095 with HTTP 500 while the current version answers with HTTP 200", &[]),
        (
            &["/tmp"],
            500,
            &["/app/cache"],
            TrialPhase::Failed,
            "the candidate answers / on port 8095 with HTTP 500 while the current version answers with HTTP 200; with a read-only root the app needs an empty volume on /app/cache",
            &["/app/cache"],
        ),
    ];
    for (volumes, answer, writes, phase, reason, directories) in cases {
        let case = looking(locked(volumes)).await;
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.looked_at.is_some()), (TrialPhase::Running, true));
        let plans = [Role::Control, Role::Candidate].map(|role| serde_json::from_str::<Value>(case.helpers(role)[0]["args"][1].as_str().unwrap()).unwrap());
        let page = json!([{"port": 8095, "path": "/"}]);
        assert_eq!(plans, [true, false].map(|writes| json!({"address": "10.0.0.7", "pages": page, "writes": writes})));
        let rights = &case.helpers(Role::Control)[0];
        assert_eq!((&rights["image"], &rights["targetContainerName"], &rights["securityContext"]["runAsUser"], &rights["securityContext"]["runAsGroup"]), (&json!("operator"), &json!("app"), &json!(0), &json!(1000)));
        case.look(Role::Control, report(200, Some(writes)));
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        case.look(Role::Candidate, report(answer, None));
        let trial = case.step().await;
        let status = trial.status.clone().unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (phase, Some(reason)));
        assert_eq!(status.directories.iter().map(|directory| (directory.container.as_str(), directory.path.as_str())).collect::<Vec<_>>(), directories.iter().map(|path| ("app", *path)).collect::<Vec<_>>());
        assert_eq!(status.control.unwrap().looks[0].writes.as_ref().unwrap().directories, writes);
        assert_eq!(case.left(), source());
    }
}

#[tokio::test]
async fn a_read_only_root_that_nothing_proves_stays_untested() {
    let refused = looking(locked(&["/tmp"])).await;
    refused.cluster.closed.store(true, Ordering::SeqCst);
    let status = refused.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Untested, Some("nothing shows where app writes (the helper container was refused: not here)")));

    let late = looking(locked(&["/tmp"])).await;
    late.step().await;
    assert_eq!(late.step().await.status.unwrap().phase, TrialPhase::Running);
    late.recorded("lookedAt", json!(ago(310)));
    let status = late.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Untested, Some("nothing shows where app writes (the look did not finish in time)")));

    let mut shared = locked(&["/tmp"]);
    shared["shareProcessNamespace"] = json!(true);
    let shared = looking(shared).await;
    shared.step().await;
    for role in [Role::Control, Role::Candidate] {
        assert_eq!(serde_json::from_str::<Value>(shared.helpers(role)[0]["args"][1].as_str().unwrap()).unwrap()["writes"], false);
        shared.look(role, report(200, None));
    }
    let status = shared.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Untested, Some("nothing shows where app writes")));
}

#[tokio::test]
async fn a_server_that_only_stops_in_a_trial_proves_nothing_but_a_job_that_finishes_does() {
    for (kind, phase) in [("Deployment", TrialPhase::Inconclusive), ("CronJob", TrialPhase::Passed)] {
        let case = looking(locked(&["/tmp"])).await;
        case.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["spec"]["workload"]["kind"] = json!(kind);
        for role in [Role::Control, Role::Candidate] {
            case.cluster.objects.lock().unwrap().get_mut(&case.pod(role)).unwrap()["status"] = json!({
                "phase": "Succeeded",
                "conditions": [{"type": "PodScheduled", "status": "True", "lastTransitionTime": ago(80)}],
                "containerStatuses": [{"name": "app", "image": "app", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": ago(70), "finishedAt": ago(60)}}}]
            });
        }
        let status = case.step().await.status.unwrap();
        assert_eq!(status.phase, phase, "{kind}: {:?}", status.reason);
    }
}

#[tokio::test]
async fn an_update_that_brings_a_read_only_root_is_judged_by_its_pages_alone() {
    let case = looking(locked(&[])).await;
    case.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["spec"]["proveRoot"] = json!(false);
    case.step().await;
    for role in [Role::Control, Role::Candidate] {
        assert_eq!(serde_json::from_str::<Value>(case.helpers(role)[0]["args"][1].as_str().unwrap()).unwrap()["writes"], false);
        case.look(role, report(200, None));
    }
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.directories.len()), (TrialPhase::Passed, 0), "{:?}", status.reason);
}

#[tokio::test]
async fn a_recording_that_cannot_be_read_delays_a_trial_but_does_not_stop_it() {
    let case = looking(locked(&["/tmp"])).await;
    case.step().await;
    case.look(Role::Control, report(200, Some(&["/tmp"])));
    case.look(Role::Candidate, report(200, None));
    case.cluster.unread.store(true, Ordering::SeqCst);
    let error = step(&case.ctx, &case.cluster.trial()).await.unwrap_err();
    assert!(format!("{error:#}").contains("read what Deployment library was recorded doing"), "{error:#}");
    assert_eq!(case.cluster.trial().status.unwrap().phase, TrialPhase::Running);
    case.recorded("lookedAt", json!(ago(PATIENCE_SECONDS + 5)));
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Passed);
}

#[tokio::test]
async fn a_recorded_path_counts_by_where_its_write_lands() {
    type Case<'a> = (&'a [&'a str], &'a [&'a str], TrialPhase, &'a str, &'a [&'a str]);
    let cases: [Case; 3] = [
        (&["/spool/x"], &["/tmp"], TrialPhase::Passed, "the candidate became ready after 20 s like the current version", &[]),
        (&["/spool/x"], &["/spool", "/tmp"], TrialPhase::Failed, "with a read-only root the app needs an empty volume on /spool", &["/spool"]),
        (&[], &["/tmp"], TrialPhase::Failed, "app was recorded writing to /spool/x", &[]),
    ];
    for (followed, writes, phase, reason, directories) in cases {
        let case = looking(locked(&["/tmp"])).await;
        case.record(&["/tmp/x", "/spool/x"]);
        case.step().await;
        assert_eq!((&case.plan(Role::Control)["recorded"], case.plan(Role::Candidate).get("recorded")), (&json!(["/spool/x"]), None));
        case.look(Role::Control, {
            let mut report = report(200, Some(writes));
            report["writes"]["followed"] = json!(followed);
            report
        });
        case.look(Role::Candidate, report(200, None));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (phase, Some(reason)));
        assert_eq!(status.directories.iter().map(|directory| directory.path.as_str()).collect::<Vec<_>>(), directories);
    }
}

#[tokio::test]
async fn a_look_waits_for_the_recording_but_not_forever() {
    let case = looking(locked(&["/tmp"])).await;
    case.record(&["/spool/x"]);
    case.cluster.unread.store(true, Ordering::SeqCst);
    let error = step(&case.ctx, &case.cluster.trial()).await.unwrap_err();
    assert!(format!("{error:#}").contains("read what Deployment library was recorded doing"), "{error:#}");
    assert!(case.helpers(Role::Control).is_null());
    case.recorded("startedAt", json!(ago(PATIENCE_SECONDS + 5)));
    case.step().await;
    assert_eq!((&case.plan(Role::Control)["writes"], case.plan(Role::Control).get("recorded")), (&json!(true), None));
}

#[tokio::test]
async fn an_app_whose_pages_never_answer_in_a_trial_keeps_its_writable_root() {
    let mute = looking(locked(&["/tmp"])).await;
    mute.step().await;
    for role in [Role::Control, Role::Candidate] {
        mute.look(role, json!({"look": 1, "writes": {"directories": ["/app/cache"], "complete": true}}));
    }
    let status = mute.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some("no page of app answered well in the trial, so it only shows where app writes at its start")));
    assert!(status.directories.is_empty(), "{:?}", status.directories);
}

#[tokio::test]
async fn an_error_or_a_health_page_is_no_proof_that_an_app_works_with_a_read_only_root() {
    let main = |status: Value| json!({"kind": "Web", "port": 8095, "path": "/", "status": status});
    let health = json!({"kind": "Probe", "port": 8095, "path": "/healthz", "status": 200});
    let answers = [308, 400, 401, 403, 404].map(|status| (true, json!([main(json!(status))])));
    let others = [(true, json!([main(json!(500)), health])), (true, json!([health])), (false, json!([main(Value::Null), {"port": 9090, "path": "/", "status": 404}])), (false, json!([main(json!(200))]))];
    for (ready, pages) in answers.into_iter().chain(others) {
        let case = looking(locked(&["/tmp"])).await;
        for role in [Role::Control, Role::Candidate] {
            case.run(role, ready);
        }
        if !ready {
            case.step().await;
            case.expire();
        }
        assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
        case.look(Role::Control, json!({"look": 1, "pages": pages, "writes": {"directories": ["/tmp"], "complete": true}}));
        case.look(Role::Candidate, json!({"look": 1, "pages": pages}));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Failed, Some("no page of app answered well in the trial, so it only shows where app writes at its start")), "{ready} {pages}");
    }
}

#[tokio::test]
async fn an_empty_volume_must_not_hide_files_of_the_image() {
    let cases = [
        (Some(json!([])), TrialPhase::Passed, "the candidate became ready after 20 s like the current version"),
        (Some(json!(["/app/cache"])), TrialPhase::Failed, "an empty volume on /app/cache would hide files that the image of app keeps there"),
        (None, TrialPhase::Untested, "nothing shows whether the image of app keeps files in /app/cache"),
    ];
    for (filled, phase, reason) in cases {
        let case = looking(locked(&["/tmp", "/app/cache"])).await;
        let steps = |role: Role| case.cluster.object(&case.pod(role))["spec"]["initContainers"].clone();
        let names = |role: Role| steps(role).as_array().into_iter().flatten().map(|step| step["name"].as_str().unwrap().to_string()).filter(|name| name.starts_with("trial-")).collect::<Vec<_>>();
        assert_eq!((names(Role::Control), names(Role::Candidate)), (vec![], vec!["trial-image-copy".to_string(), "trial-image-0".to_string()]));
        assert_eq!((&steps(Role::Candidate)[0]["image"], &steps(Role::Candidate)[1]["args"]), (&json!("operator"), &json!(["look", "image", "/app/cache"])));
        case.step().await;
        if let Some(filled) = filled {
            case.cluster.logs.lock().unwrap().insert(format!("{}/trial-image-0", trial::pod_name(TRIAL, Role::Candidate)), json!({"look": 1, "filled": filled}).to_string());
        }
        case.look(Role::Control, report(200, Some(&["/app/cache", "/tmp"])));
        case.look(Role::Candidate, report(200, None));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref(), status.directories.len()), (phase, Some(reason), 0));
    }
}

#[tokio::test]
async fn a_look_into_the_image_that_fails_leaves_the_change_untested() {
    let case = looking(locked(&["/tmp", "/app/cache"])).await;
    let step = |name: &str, state: Value| json!({"name": name, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": state}});
    let steps = [step("trial-image-copy", json!({"exitCode": 0})), step("trial-image-0", json!({"exitCode": 128, "reason": "StartError"}))];
    case.cluster.objects.lock().unwrap().get_mut(&case.pod(Role::Candidate)).unwrap()["status"] = json!({"phase": "Failed", "initContainerStatuses": steps});
    let status = case.step().await.status.unwrap();
    assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Untested, Some("the look into the image of the app failed (exit code 128, StartError)")));
    assert_eq!(case.left(), source());
}

#[tokio::test]
async fn a_passing_problem_of_the_cluster_does_not_decide_a_trial() {
    let case = looking(locked(&["/tmp", "/app/cache"])).await;
    case.cluster.logs.lock().unwrap().insert(format!("{}/trial-image-0", trial::pod_name(TRIAL, Role::Candidate)), json!({"look": 1}).to_string());
    case.cluster.changed.store(true, Ordering::SeqCst);
    let error = step(&case.ctx, &case.cluster.trial()).await.unwrap_err();
    assert!(format!("{error:#}").contains("add the helper containers to pod"), "{error:#}");
    case.cluster.changed.store(false, Ordering::SeqCst);
    case.step().await;
    case.look(Role::Control, report(200, Some(&["/tmp"])));
    case.look(Role::Candidate, report(200, None));
    let mute = |container: Option<&'static str>| *case.cluster.mute.lock().unwrap() = container;
    mute(Some("trial-look-0"));
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Running);
    mute(Some("trial-image-0"));
    let error = step(&case.ctx, &case.cluster.trial()).await.unwrap_err();
    assert!(format!("{error:#}").contains("read what the image of app keeps"), "{error:#}");
    mute(None);
    assert_eq!(case.step().await.status.unwrap().phase, TrialPhase::Passed);
}

#[tokio::test]
async fn a_change_that_keeps_the_root_writable_still_has_its_page_compared() {
    for (answer, phase) in [(200, TrialPhase::Passed), (503, TrialPhase::Failed)] {
        let mut calm = library_server();
        calm["containers"][0]["securityContext"] = json!({"allowPrivilegeEscalation": false});
        let case = looking(calm).await;
        case.step().await;
        case.look(Role::Control, report(302, None));
        case.look(Role::Candidate, report(answer, None));
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.directories.len()), (phase, 0), "{:?}", status.reason);
    }
    let refused = looking({
        let mut calm = library_server();
        calm["containers"][0]["securityContext"] = json!({"allowPrivilegeEscalation": false});
        calm
    })
    .await;
    refused.cluster.closed.store(true, Ordering::SeqCst);
    assert_eq!(refused.step().await.status.unwrap().phase, TrialPhase::Passed);
}
