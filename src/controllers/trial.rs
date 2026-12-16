use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod, PodSpec, Service, Volume};
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use serde_json::json;
use tracing::warn;

use crate::api::{LABEL_TRIAL, PodOutcome, Trial, TrialPhase, TrialPod, TrialPort, TrialSpec, TrialStatus, TrialVolume, VolumeData};
use crate::context::{Context, Error, now};
use crate::flow;
use crate::metrics::TrialLabels;
use crate::modules::analysts::prompt;
use crate::research::exposure;
use crate::tools::process;
use crate::tools::trial::volumes::{self, Exposure, Plan};
use crate::tools::trial::{self, Clock, DEADLINE_MARGIN, Role, ports};

pub const FINALIZER: &str = "remediation.gucio1200.github.io/trial-pods";
const POLL: Duration = Duration::from_secs(15);
const SLOT_WAIT: Duration = Duration::from_secs(30);
const LOG_BYTES: i64 = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const REASON_LIMIT: usize = 400;
const WAITING: &str = "Waiting for a free trial slot";

pub async fn run(ctx: Arc<Context>) {
    sweep(&ctx).await;
    let namespace = ctx.settings.namespace.clone();
    let pods = Api::<Pod>::all(ctx.client.clone());
    Controller::new(ctx.api::<Trial>(), watcher::Config::default())
        .watches(pods, watcher::Config::default().labels(LABEL_TRIAL), move |pod: Pod| pod.labels().get(LABEL_TRIAL).map(|name| ObjectRef::new(name).within(&namespace)))
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, super::error_policy::<Trial>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(trial: Arc<Trial>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = step(&ctx, &trial).await;
    ctx.metrics.reconciled("trial", result.is_ok());
    if result.is_ok() {
        super::recovered(trial.as_ref());
    }
    Ok(result?)
}

async fn step(ctx: &Context, cached: &Trial) -> Result<Action> {
    let name = cached.name_any();
    let Some(trial) = ctx.api::<Trial>().get_opt(&name).await.with_context(|| format!("read trial {name}"))? else {
        return Ok(Action::await_change());
    };
    if trial.metadata.deletion_timestamp.is_some() {
        remove_pods(ctx, &trial).await?;
        release(ctx, &trial).await?;
        return Ok(Action::await_change());
    }
    let status = trial.status.clone().unwrap_or_default();
    match status.phase {
        phase if phase.settled() => {
            remove_pods(ctx, &trial).await?;
            Ok(Action::await_change())
        }
        TrialPhase::Pending => start(ctx, &trial, status).await,
        _ => watch(ctx, &trial, status).await,
    }
}

async fn start(ctx: &Context, trial: &Trial, mut status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    if let Some(problem) = trial::added_problems(&spec.control_pod, &spec.candidate_pod) {
        return conclude(ctx, trial, status, TrialPhase::Failed, format!("the candidate: {problem}"), 0).await;
    }
    let parsed = trial::pod_spec(&spec.control_pod).and_then(|control| Ok((control, trial::pod_spec(&spec.candidate_pod)?)));
    let (mut control, mut candidate) = match parsed {
        Ok(parsed) => parsed,
        Err(error) => return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("{error:#}"), 0).await,
    };
    if let Some(reason) = trial::untrialable(&control).or_else(|| trial::untrialable(&candidate)) {
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, format!("the pod cannot be tried safely: {reason}"), 0).await;
    }
    let policy = ctx.policy().await?;
    let running = ctx.api::<Trial>().list(&ListParams::default()).await.context("list the trials")?.items;
    let busy = running.iter().filter(|other| other.name_any() != name && other.status.as_ref().is_some_and(|status| status.phase == TrialPhase::Running)).count();
    if busy >= usize::try_from(policy.spec.trial.max_concurrent.max(1)).unwrap_or(1) {
        if status.reason.as_deref() != Some(WAITING) {
            status.reason = Some(WAITING.into());
            ctx.apply_status::<Trial, _>(&name, &status).await?;
        }
        return Ok(Action::requeue(SLOT_WAIT));
    }
    let namespace = &spec.workload.namespace;
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), namespace);
    let deadline = spec.timeout_seconds.saturating_add(DEADLINE_MARGIN);
    let services = services_of(ctx, spec).await?;
    let watched = |role: Role, ports: Vec<TrialPort>| Some(TrialPod { name: trial::pod_name(&name, role), ports, ..TrialPod::default() });
    let control_pod = watched(Role::Control, ports::add(&mut control, &services));
    let candidate_pod = watched(Role::Candidate, ports::add(&mut candidate, &services));
    let mut data = Vec::new();
    for (role, pod_spec) in [(Role::Control, control), (Role::Candidate, candidate)] {
        let (real, found) = volumes_for(ctx, trial, &pod_spec).await?;
        data = found;
        let pod = trial::trial_pod(pod_spec, &name, role, namespace, deadline, &real);
        match pods.create(&PostParams::default(), &pod).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_already_exists() => {}
            Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => {
                remove_pods(ctx, trial).await?;
                let reason = format!("the trial pods could not be created: {}", process::redact(&response.message));
                return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
            }
            Err(error) => return Err(error).with_context(|| format!("create the {} pod of trial {name}", role.label())),
        }
    }
    status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase: TrialPhase::Running,
        control: control_pod,
        candidate: candidate_pod,
        volumes: data,
        started_at: Some(now()),
        ..TrialStatus::default()
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = super::target_of(ctx, &spec.remediation).await;
    flow::trial_started(&target, trial);
    let note = format!("Trying candidate {} on {} {}/{}", spec.candidate, spec.workload.kind, spec.workload.namespace, spec.workload.name);
    ctx.event(trial, false, "Started", &note).await;
    Ok(Action::requeue(POLL))
}

async fn services_of(ctx: &Context, spec: &TrialSpec) -> Result<Vec<Service>> {
    if spec.pod_labels.is_empty() {
        return Ok(Vec::new());
    }
    let namespace = &spec.workload.namespace;
    match Api::<Service>::namespaced(ctx.client.clone(), namespace).list(&ListParams::default()).await {
        Ok(found) => Ok(found.items.into_iter().filter(|service| exposure::selects(service, &spec.pod_labels)).collect()),
        Err(kube::Error::Api(response)) if response.is_forbidden() => Ok(Vec::new()),
        Err(error) => Err(error).with_context(|| format!("list the Services in {namespace}")),
    }
}

async fn volumes_for(ctx: &Context, trial: &Trial, pod: &PodSpec) -> Result<(BTreeMap<String, Volume>, Vec<TrialVolume>)> {
    let spec = &trial.spec;
    let claims: Api<PersistentVolumeClaim> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let (mut real, mut data) = (BTreeMap::new(), Vec::new());
    for (name, plan) in volumes::plan(pod, &spec.workload, spec.copy_volumes) {
        match plan {
            Plan::Skip(skipped) => data.push(skipped),
            Plan::Mount(volume) => {
                data.push(volumes::read_only(&name));
                real.insert(name, *volume);
            }
            Plan::Copy(claim) => {
                let copied = match claims.get_opt(&claim).await {
                    Ok(Some(found)) => volumes::copy(&name, &found, spec.cephfs_clone_limit_gi),
                    Ok(None) => Err(format!("the claim {claim} does not exist")),
                    Err(kube::Error::Api(response)) if response.is_forbidden() => Err(format!("the claim {claim} cannot be read")),
                    Err(error) => return Err(error).with_context(|| format!("read claim {claim}")),
                };
                let (kind, reason) = match copied {
                    Ok(volume) => {
                        real.insert(name.clone(), volume);
                        (VolumeData::Copy, None)
                    }
                    Err(reason) => (VolumeData::Empty, Some(reason)),
                };
                data.push(TrialVolume { name, claim: Some(claim), data: kind, reason });
            }
        }
    }
    Ok((real, data))
}

fn epoch(at: Option<&str>) -> Option<i64> {
    at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.timestamp())
}

async fn watch(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    let current = Utc::now().timestamp();
    let started = epoch(status.started_at.as_deref()).unwrap_or(current);
    let clock = Clock { now: current, deadline: started + i64::from(spec.timeout_seconds), ready_seconds: spec.ready_seconds };
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let control_name = trial::pod_name(&name, Role::Control);
    let candidate_name = trial::pod_name(&name, Role::Candidate);
    let control_pod = pods.get_opt(&control_name).await.with_context(|| format!("read pod {control_name}"))?;
    let candidate_pod = pods.get_opt(&candidate_name).await.with_context(|| format!("read pod {candidate_name}"))?;
    let checks = |pod: Option<&TrialPod>| pod.map(|pod| pod.ports.clone()).unwrap_or_default();
    let (control, control_settled) = trial::observe(&control_name, control_pod.as_ref(), &clock, &checks(status.control.as_ref()));
    let (candidate, candidate_settled) = trial::observe(&candidate_name, candidate_pod.as_ref(), &clock, &checks(status.candidate.as_ref()));
    let hopeless = control_settled && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    if !(control_settled && candidate_settled) && !hopeless {
        let observed = TrialStatus { control: Some(control), candidate: Some(candidate), ..status.clone() };
        if observed != status {
            ctx.apply_status::<Trial, _>(&name, &observed).await?;
        }
        return Ok(Action::requeue(POLL));
    }
    let control_lines = permission_lines(&pods, control_pod.as_ref()).await;
    let candidate_lines = permission_lines(&pods, candidate_pod.as_ref()).await;
    let new = trial::new_lines(&control_lines, &candidate_lines);
    let control = TrialPod { permission_errors: count(control_lines.len()), excerpts: trial::excerpts(&control_lines), ..control };
    let candidate = TrialPod { permission_errors: count(candidate_lines.len()), excerpts: trial::excerpts(new.iter().copied()), ..candidate };
    let exposure = match (trial::pod_spec(&spec.control_pod), trial::pod_spec(&spec.candidate_pod)) {
        (Ok(before), Ok(after)) => volumes::exposure(&before, &after, &spec.workload, &status.volumes, &volumes::users(candidate_pod.as_ref())),
        _ => Exposure::default(),
    };
    let (phase, reason) = match (trial::verdict(&control, &candidate, new.len()), exposure.problem) {
        ((TrialPhase::Passed, _), Some(problem)) => (TrialPhase::Untested, problem),
        (verdict, _) => verdict,
    };
    let start_only = Some(trial::start_only(&control));
    let finished = TrialStatus { control: Some(control), candidate: Some(candidate), untested: Some(exposure.untested), start_only, ..status };
    let seconds = u64::try_from(current - started).unwrap_or(0);
    let action = conclude(ctx, trial, finished, phase, reason, seconds).await?;
    remove_pods(ctx, trial).await?;
    Ok(action)
}

fn count(lines: usize) -> u32 {
    u32::try_from(lines).unwrap_or(u32::MAX)
}

async fn permission_lines(pods: &Api<Pod>, pod: Option<&Pod>) -> Vec<String> {
    let Some(pod) = pod else {
        return Vec::new();
    };
    let Some(spec) = pod.spec.as_ref() else {
        return Vec::new();
    };
    let mut lines = Vec::new();
    for container in spec.init_containers.iter().flatten().chain(spec.containers.iter()) {
        let params = LogParams { container: Some(container.name.clone()), limit_bytes: Some(LOG_BYTES), tail_lines: Some(LOG_LINES), ..LogParams::default() };
        if let Ok(log) = pods.logs(&pod.name_any(), &params).await {
            lines.extend(volumes::own_errors(spec, container, trial::permission_lines(&log)));
        }
    }
    lines
}

async fn conclude(ctx: &Context, trial: &Trial, status: TrialStatus, phase: TrialPhase, reason: String, seconds: u64) -> Result<Action> {
    let name = trial.name_any();
    let status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase,
        reason: Some(prompt::clip(&reason, REASON_LIMIT)),
        finished_at: Some(now()),
        ..status
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = super::target_of(ctx, &trial.spec.remediation).await;
    flow::trial_finished(&target, trial, &status, seconds);
    ctx.metrics.trials.get_or_create(&TrialLabels { result: format!("{phase:?}"), candidate: trial.spec.candidate.clone() }).inc();
    ctx.event(trial, phase == TrialPhase::Failed, &format!("{phase:?}"), status.reason.as_deref().unwrap_or_default()).await;
    Ok(Action::await_change())
}

async fn remove_pods(ctx: &Context, trial: &Trial) -> Result<()> {
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &trial.spec.workload.namespace);
    let selector = format!("{LABEL_TRIAL}={}", trial.name_any());
    let found = pods.list(&ListParams::default().labels(&selector)).await.context("list the trial pods")?;
    for pod in found.items.iter().filter(|pod| pod.metadata.deletion_timestamp.is_none()) {
        match pods.delete(&pod.name_any(), &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.is_not_found() => {}
            Err(error) => return Err(error).with_context(|| format!("delete pod {}", pod.name_any())),
        }
    }
    Ok(())
}

async fn release(ctx: &Context, trial: &Trial) -> Result<()> {
    if !trial.finalizers().iter().any(|finalizer| finalizer == FINALIZER) {
        return Ok(());
    }
    let kept: Vec<&String> = trial.finalizers().iter().filter(|finalizer| *finalizer != FINALIZER).collect();
    let patch = json!({"metadata": {"finalizers": kept, "resourceVersion": trial.resource_version()}});
    ctx.api::<Trial>().patch(&trial.name_any(), &PatchParams::default(), &Patch::Merge(&patch)).await.context("remove the trial finalizer")?;
    Ok(())
}

async fn sweep(ctx: &Context) {
    let pods = Api::<Pod>::all(ctx.client.clone());
    let found = match pods.list(&ListParams::default().labels(LABEL_TRIAL)).await {
        Ok(found) => found.items,
        Err(error) => {
            warn!(error = %error, "trial pods could not be listed");
            return;
        }
    };
    let names: BTreeSet<String> = found.iter().filter_map(|pod| pod.labels().get(LABEL_TRIAL).cloned()).collect();
    for name in names {
        let active = match ctx.api::<Trial>().get_opt(&name).await {
            Ok(trial) => trial.is_some_and(|trial| trial.metadata.deletion_timestamp.is_none() && !trial.status.is_some_and(|status| status.phase.settled())),
            Err(error) => {
                warn!(trial = %name, error = %error, "trial could not be read");
                continue;
            }
        };
        if active {
            continue;
        }
        for pod in found.iter().filter(|pod| pod.labels().get(LABEL_TRIAL) == Some(&name)) {
            let api: Api<Pod> = Api::namespaced(ctx.client.clone(), &pod.namespace().unwrap_or_default());
            if let Err(error) = api.delete(&pod.name_any(), &DeleteParams::default()).await {
                warn!(pod = %pod.name_any(), error = %error, "leftover trial pod could not be deleted");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use chrono::TimeDelta;
    use kube::{Client, Resource};
    use serde_json::Value;

    use super::*;
    use crate::api::{LABEL_TRIAL_ROLE, RemediationPolicy, TrialSpec, WorkloadRef};
    use crate::context::tests::context;
    use crate::controllers::proposal::trials::{Outcome, combine, notes, result_of};
    use crate::tools::trial::ports::tests::service;
    use crate::tools::trial::volumes::tests::{claim, music_server, without_capabilities};

    const TRIAL: &str = "music-0a1b2c3d4e";
    const RBD: &str = "rook-ceph.rbd.csi.ceph.com";
    const LOCKED: &str = "sqlite3.OperationalError: attempt to write a readonly database\n";

    #[derive(Default)]
    struct Cluster {
        objects: Mutex<BTreeMap<String, Value>>,
        logs: Mutex<BTreeMap<String, &'static str>>,
    }

    fn path<K: Resource<DynamicType = ()>>(namespace: &str, name: &str) -> String {
        format!("{}/{name}", K::url_path(&(), Some(namespace)))
    }

    fn selected(object: &Value, query: &str) -> bool {
        let Some(selector) = query.split('&').find_map(|part| part.strip_prefix("labelSelector=")) else {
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
            let marker = format!("/namespaces/media/{plural}/");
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
                let source = path::<PersistentVolumeClaim>("media", template["spec"]["dataSource"]["name"].as_str().unwrap());
                assert!(objects.contains_key(&source), "{source} is missing");
                let object = json!({"metadata": {"name": copy, "namespace": "media", "labels": template["metadata"]["labels"], "ownerReferences": owner}, "spec": template["spec"]});
                objects.insert(path::<PersistentVolumeClaim>("media", &copy), object);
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
                Method::GET if path.ends_with("s") => {
                    let query = uri.query().unwrap_or_default();
                    let objects = self.objects.lock().unwrap();
                    let items: Vec<Value> = objects.iter().filter(|(key, object)| key.rsplit_once('/').is_some_and(|(parent, _)| parent == path) && selected(object, query)).map(|(_, object)| object.clone()).collect();
                    (StatusCode::OK, json!({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": items}))
                }
                Method::GET => self.objects.lock().unwrap().get(path).cloned().map_or_else(missing, |object| (StatusCode::OK, object)),
                Method::POST => (StatusCode::CREATED, self.create(path, sent)),
                Method::DELETE => self.delete(path).map_or_else(missing, |object| (StatusCode::OK, object)),
                Method::PATCH => {
                    let mut objects = self.objects.lock().unwrap();
                    let Some(stored) = objects.get_mut(path.trim_end_matches("/status")) else {
                        return missing();
                    };
                    match path.ends_with("/status") {
                        true => stored["status"] = sent["status"].clone(),
                        false => stored["metadata"]["finalizers"] = sent["metadata"]["finalizers"].clone(),
                    }
                    (StatusCode::OK, stored.clone())
                }
                _ => (StatusCode::METHOD_NOT_ALLOWED, Value::Null),
            }
        }
    }

    async fn handle(State(cluster): State<Arc<Cluster>>, method: Method, uri: Uri, body: Bytes) -> (StatusCode, Vec<u8>) {
        if let Some(pod) = uri.path().strip_suffix("/log").and_then(|path| path.rsplit('/').next()) {
            let log = cluster.logs.lock().unwrap().get(pod).copied().unwrap_or("ready\n");
            return (StatusCode::OK, log.into());
        }
        let (status, value) = cluster.answer(&method, &uri, &body);
        (status, serde_json::to_vec(&value).unwrap())
    }

    fn ago(seconds: i64) -> String {
        (Utc::now() - TimeDelta::seconds(seconds)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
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
                remediation: "music".into(),
                proposal: "music".into(),
                candidate: "strict".into(),
                workload: WorkloadRef { kind: "Deployment".into(), namespace: "media".into(), name: "music".into(), ..WorkloadRef::default() },
                control_pod: music_server(),
                candidate_pod: candidate,
                timeout_seconds: 300,
                ready_seconds: 30,
                copy_volumes: true,
                cephfs_clone_limit_gi: 10,
                pod_labels: BTreeMap::new(),
            };
            let mut trial = Trial::new(TRIAL, spec);
            trial.metadata.finalizers = Some(vec![FINALIZER.into()]);
            cluster.put(path::<Trial>("remediator", TRIAL), &trial);
            cluster.put(path::<RemediationPolicy>("remediator", "default"), &RemediationPolicy::new("default", Default::default()));
            cluster.put(path::<PersistentVolumeClaim>("media", "music-data"), &claim("music-data", driver, "10Gi"));
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let app = Router::new().fallback(handle).with_state(cluster.clone());
            tokio::spawn(async move { axum::serve(listener, app).await });
            let root = tempfile::tempdir().unwrap();
            let base = context(root.path(), "exit 0");
            let client = Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap();
            let ctx = Context::new(client, base.settings.clone(), base.metrics.clone());
            Case { cluster, ctx, _root: root }
        }

        async fn step(&self) -> Trial {
            step(&self.ctx, &self.cluster.trial()).await.unwrap();
            self.cluster.trial()
        }

        fn pod(&self, role: Role) -> String {
            path::<Pod>("media", &trial::pod_name(TRIAL, role))
        }

        fn report(&self, role: Role, ready: bool) {
            let pod = self.pod(role);
            let mut objects = self.cluster.objects.lock().unwrap();
            let status = if ready { "True" } else { "False" };
            objects.get_mut(&pod).unwrap()["status"] = json!({
                "phase": "Running",
                "conditions": [{"type": "PodScheduled", "status": "True", "lastTransitionTime": ago(80)}, {"type": "Ready", "status": status, "lastTransitionTime": ago(60)}],
                "containerStatuses": [{"name": "app", "image": "app", "imageID": "", "ready": ready, "restartCount": 0, "state": {"running": {"startedAt": ago(70)}}, "user": {"linux": {"uid": 0, "gid": 1000}}}]
            });
        }

        fn log(&self, role: Role, text: &'static str) {
            self.cluster.logs.lock().unwrap().insert(trial::pod_name(TRIAL, role), text);
        }

        fn serve(&self, selector: &str, ports: Value) {
            let mut found = service("music", ports);
            found.spec.as_mut().unwrap().selector = Some(BTreeMap::from([("app".to_string(), selector.to_string())]));
            self.cluster.put(path::<Service>("media", "music"), &found);
            self.change("podLabels", json!({"app": "music", "pod-template-hash": "0a1b2c"}));
        }

        fn change(&self, field: &str, value: Value) {
            self.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["spec"][field] = value;
        }

        fn probe(&self, role: Role) -> Value {
            self.cluster.object(&self.pod(role))["spec"]["containers"][0]["readinessProbe"].clone()
        }

        fn expire(&self) {
            let mut objects = self.cluster.objects.lock().unwrap();
            objects.get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["status"]["startedAt"] = json!(ago(400));
        }

        fn left(&self) -> (Vec<String>, Vec<String>) {
            (self.cluster.names("pods"), self.cluster.names("persistentvolumeclaims"))
        }
    }

    fn strict() -> Value {
        without_capabilities(music_server(), &["NET_BIND_SERVICE"])
    }

    fn source() -> (Vec<String>, Vec<String>) {
        (Vec::new(), vec!["music-data".to_string()])
    }

    #[tokio::test]
    async fn a_root_container_that_cannot_write_its_copied_data_fails_its_trial() {
        let case = Case::new(RBD, strict()).await;
        let status = case.step().await.status.unwrap();
        assert_eq!(status.phase, TrialPhase::Running);
        let expected = [("data", Some("music-data"), VolumeData::Copy), ("media", None, VolumeData::ReadOnly)];
        assert_eq!(status.volumes.iter().map(|volume| (volume.name.as_str(), volume.claim.as_deref(), volume.data)).collect::<Vec<_>>(), expected);
        let copies = [Role::Candidate, Role::Control].map(|role| format!("{TRIAL}-{}-data", role.label()));
        assert_eq!(case.left().1, [copies.as_slice(), &["music-data".to_string()]].concat());
        for role in [Role::Control, Role::Candidate] {
            let volumes = case.cluster.object(&case.pod(role))["spec"]["volumes"].clone();
            let template = &volumes[0]["ephemeral"]["volumeClaimTemplate"];
            assert_eq!(template["metadata"]["labels"], json!({LABEL_TRIAL: TRIAL, LABEL_TRIAL_ROLE: role.label()}));
            assert_eq!(template["spec"]["dataSource"], json!({"kind": "PersistentVolumeClaim", "name": "music-data"}));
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
            let case = Case::new(RBD, strict()).await;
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
        let case = Case::new(RBD, strict()).await;
        case.step().await;
        case.cluster.objects.lock().unwrap().get_mut(&path::<Trial>("remediator", TRIAL)).unwrap()["metadata"]["deletionTimestamp"] = json!(ago(1));
        assert_eq!(case.step().await.metadata.finalizers, Some(Vec::new()));
        assert_eq!(case.left(), source());
    }

    #[tokio::test]
    async fn a_port_opened_by_both_by_one_or_by_neither_decides_the_trial() {
        let web = json!([{"port": 80, "targetPort": 8095}]);
        let note = "the trial only covered the start of `app`, because the current version did not open its port there";
        let cases = [(true, true, TrialPhase::Passed, None), (true, false, TrialPhase::Failed, None), (false, false, TrialPhase::Passed, Some(note)), (false, true, TrialPhase::Passed, Some(note))];
        let mut hardened = music_server();
        hardened["containers"][0]["securityContext"] = json!({"allowPrivilegeEscalation": false});
        for (control, candidate, phase, expected) in cases {
            let case = Case::new(RBD, hardened.clone()).await;
            case.serve("music", web.clone());
            let status = case.step().await.status.unwrap();
            assert_eq!(status.control.unwrap().ports, [TrialPort { container: "app".into(), service: "music".into(), port: 8095, opened: false }]);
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
            assert_eq!(notes(&[result_of(&trial)], "strict"), expected.into_iter().collect::<Vec<_>>());
            assert_eq!(case.left(), source());
        }
    }

    #[tokio::test]
    async fn a_failing_probe_of_the_workload_itself_stays_inconclusive() {
        let own = |mut pod: Value| {
            pod["containers"][0]["readinessProbe"] = json!({"httpGet": {"path": "/health", "port": 8095}});
            pod
        };
        let case = Case::new(RBD, own(strict())).await;
        case.serve("music", json!([{"port": 80, "targetPort": 8095}]));
        case.change("controlPod", own(music_server()));
        assert!(case.step().await.status.unwrap().control.unwrap().ports.is_empty());
        for role in [Role::Control, Role::Candidate] {
            assert_eq!(case.probe(role), json!({"httpGet": {"path": "/health", "port": 8095}}));
            case.report(role, false);
        }
        case.expire();
        let status = case.step().await.status.unwrap();
        assert_eq!((status.phase, status.reason.as_deref()), (TrialPhase::Inconclusive, Some("the current version never became ready in a trial pod, so the trial proves nothing")));
    }

    #[tokio::test]
    async fn only_a_tcp_port_of_a_service_that_selects_the_workload_is_checked() {
        for (selector, ports) in [("other", json!([{"port": 8095}])), ("music", json!([{"port": 5353, "protocol": "UDP"}]))] {
            let case = Case::new(RBD, strict()).await;
            case.serve(selector, ports);
            assert!(case.step().await.status.unwrap().control.unwrap().ports.is_empty());
            assert_eq!([Role::Control, Role::Candidate].map(|role| case.probe(role)), [Value::Null, Value::Null]);
        }
    }

    #[tokio::test]
    async fn a_root_container_whose_data_is_not_copied_stays_untested() {
        let case = Case::new("nfs.csi.k8s.io", strict()).await;
        let status = case.step().await.status.unwrap();
        let refused = "the storage driver nfs.csi.k8s.io of the claim music-data is not known to clone volumes";
        assert_eq!((status.volumes[0].data, status.volumes[0].reason.as_deref()), (VolumeData::Empty, Some(refused)));
        assert_eq!(case.left().1, ["music-data"]);
        assert!(case.cluster.object(&case.pod(Role::Control))["spec"]["volumes"][0]["emptyDir"].is_object());
        case.report(Role::Control, true);
        case.report(Role::Candidate, true);
        let trial = case.step().await;
        let status = trial.status.clone().unwrap();
        assert_eq!(status.phase, TrialPhase::Untested);
        let reason = status.reason.unwrap();
        assert!(reason.starts_with("app runs as root, writes to data and media and would lose CHOWN, DAC_OVERRIDE and FOWNER") && reason.contains(refused), "{reason}");
        assert_eq!(status.untested.unwrap()[0].volumes, ["data", "media"]);
        assert!(matches!(combine(&[result_of(&trial)]), Outcome::Untested(_)));

        let startup = Case::new("nfs.csi.k8s.io", without_capabilities(music_server(), &trial::STARTUP_CAPABILITIES)).await;
        startup.step().await;
        startup.report(Role::Control, true);
        startup.report(Role::Candidate, true);
        let status = startup.step().await.status.unwrap();
        assert_eq!((status.phase, status.untested.unwrap()[0].settings.clone()), (TrialPhase::Passed, vec!["capabilities".to_string()]));
    }
}
