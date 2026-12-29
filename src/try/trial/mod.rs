use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, Utc};
use futures::StreamExt;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::watcher;
use serde_json::json;
use tracing::warn;

use self::data::Progress;
use crate::api::{LABEL_TRIAL, PodOutcome, Trial, TrialPhase, TrialPod, TrialPort, TrialSpec, TrialStatus, TrialVolume, VolumeData};
use crate::base::{Error, now};
use crate::context::Context;

use crate::base::metrics::TrialLabels;
use crate::decide::evidence::exposure;
use crate::tools::process;
use crate::tools::trial::copies::{Copied, Refusal, Subject};
use crate::tools::trial::network::Isolation;
use crate::tools::trial::seal;
use crate::tools::trial::volumes::{self, Exposure};
use crate::tools::trial::{self, Clock, Role};
use crate::tools::work;
use crate::base::retry;
use crate::r#try::log;
use crate::tools::text::clip;

mod data;
mod network;

pub const FINALIZER: &str = "remediation.gucio1200.github.io/trial-pods";
const POLL: Duration = Duration::from_secs(15);
const SLOT_WAIT: Duration = Duration::from_secs(30);
const CLEANUP_WAIT: Duration = Duration::from_secs(5);
const CLEANUP_SECONDS: i64 = 600;
const TIDY_WAIT: Duration = Duration::from_secs(60);
const LOG_BYTES: i64 = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const REASON_LIMIT: usize = 400;
const WAITING: &str = "Waiting for a free trial slot";

pub async fn run(ctx: Arc<Context>) {
    sweep(&ctx).await;
    let namespace = ctx.settings.namespace.clone();
    let pods = Api::<Pod>::all(ctx.client.clone());
    let controller = Controller::new(ctx.api::<Trial>(), watcher::Config::default())
        .watches(pods, watcher::Config::default().labels(LABEL_TRIAL), move |pod: Pod| pod.labels().get(LABEL_TRIAL).map(|name| ObjectRef::new(name).within(&namespace)))
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, retry::error_policy::<Trial, _>, ctx.clone())
        .for_each(|_| async {});
    tokio::select! {
        () = controller => {}
        () = tidy(&ctx, TIDY_WAIT) => {}
    }
}

async fn tidy(ctx: &Context, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        if ctx.settings.trial_policies
            && let Err(error) = network::sweep(ctx, 1).await
        {
            warn!(error = %format!("{error:#}"), "network policies of trials that are gone could not be removed");
        }
    }
}

async fn reconcile(trial: Arc<Trial>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = step(&ctx, &trial).await;
    ctx.metrics.reconciled("trial", result.is_ok());
    if result.is_ok() {
        retry::recovered(trial.as_ref());
    }
    Ok(result?)
}

async fn step(ctx: &Context, cached: &Trial) -> Result<Action> {
    let name = cached.name_any();
    let Some(trial) = ctx.api::<Trial>().get_opt(&name).await.with_context(|| format!("read trial {name}"))? else {
        return Ok(Action::await_change());
    };
    if trial.metadata.deletion_timestamp.is_some() {
        if !cleaned(ctx, &trial).await? {
            return Ok(Action::requeue(CLEANUP_WAIT));
        }
        release(ctx, &trial).await?;
        return Ok(Action::await_change());
    }
    let status = trial.status.clone().unwrap_or_default();
    match status.phase {
        phase if phase.settled() => Ok(if cleaned(ctx, &trial).await? { Action::await_change() } else { Action::requeue(CLEANUP_WAIT) }),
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
    let left = remove_pods(ctx, trial).await?;
    if let Some(pod) = left.iter().find(|pod| stuck(pod)) {
        let reason = format!("the pod {} of an earlier start could not be removed", pod.name_any());
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
    }
    if !left.is_empty() {
        return Ok(Action::requeue(CLEANUP_WAIT));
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
    let isolation = if ctx.settings.trial_policies { network::isolation(ctx, trial).await? } else { Isolation::Closed };
    let open = match isolation {
        Isolation::Missing => {
            if let Err(problem) = network::create(ctx, trial).await? {
                let reason = format!("the network policy of the trial could not be created: {problem}");
                return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, 0).await;
            }
            return Ok(Action::requeue(CLEANUP_WAIT));
        }
        Isolation::Fresh => return Ok(Action::requeue(CLEANUP_WAIT)),
        Isolation::Open(policy) => Some(format!("the network policy {policy} lets traffic through to trial pods")),
        Isolation::Closed => ctx.refusals.noted(&[Subject::Network, unsealed(trial)]),
    };
    let seal = ctx.settings.seal.as_ref().filter(|_| open.is_none());
    let denied = if spec.copy_volumes && ctx.settings.volume_copies { open.as_deref() } else { Some(volumes::COPIES_OFF) };
    let namespace = &spec.workload.namespace;
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), namespace);
    let services = exposure::services(ctx, &spec.workload).await?;
    let watched = |role: Role, ports: Vec<TrialPort>| Some(TrialPod { name: trial::pod_name(&name, role), ports, ..TrialPod::default() });
    let control_pod = watched(Role::Control, trial::ports::add(&mut control, &services));
    let candidate_pod = watched(Role::Candidate, trial::ports::add(&mut candidate, &services));
    let data = data::prepare(ctx, spec, [&control, &candidate], denied, &status.volumes).await?;
    let lifetime = trial::lifetime(spec.timeout_seconds, data.copies() || seal.is_some());
    for (role, mut pod_spec, real) in [(Role::Control, control, &data.control), (Role::Candidate, candidate, &data.candidate)] {
        if let Some(seal) = seal {
            seal.add(&mut pod_spec);
        }
        let pod = trial::trial_pod(pod_spec, &name, role, namespace, lifetime, real);
        match pods.create(&PostParams::default(), &pod).await {
            Ok(_) => {}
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
        volumes: data.volumes,
        started_at: Some(now()),
        ..TrialStatus::default()
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = ctx.target_of(&spec.remediation).await;
    log::trial_started(&target, trial);
    let note = format!("Trying candidate {} on {} {}/{}", spec.candidate, spec.workload.kind, spec.workload.namespace, spec.workload.name);
    ctx.event(trial, false, "Started", &note).await;
    Ok(Action::requeue(POLL))
}

fn unsealed(trial: &Trial) -> Subject {
    Subject::Trial(trial.uid().unwrap_or_else(|| trial.name_any()))
}

fn stuck(pod: &Pod) -> bool {
    pod.metadata.deletion_timestamp.as_ref().is_some_and(|since| Utc::now().timestamp() - since.0.as_second() >= CLEANUP_SECONDS)
}

fn epoch(at: Option<&str>) -> Option<i64> {
    at.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.timestamp())
}

fn clock(spec: &TrialSpec, started: i64, now: i64, progress: &Progress) -> Clock {
    let begun = [progress.ready, progress.launched].into_iter().flatten().fold(started, i64::max);
    let deadline = if progress.held().is_some() { i64::MAX } else { begun + i64::from(spec.timeout_seconds) };
    Clock { now, deadline, ready_seconds: spec.ready_seconds, copied: progress.ready }
}

async fn watch(ctx: &Context, trial: &Trial, status: TrialStatus) -> Result<Action> {
    let spec = &trial.spec;
    let name = trial.name_any();
    let current = Utc::now().timestamp();
    let started = epoch(status.started_at.as_deref()).unwrap_or(current);
    let seconds = u64::try_from(current - started).unwrap_or(0);
    if let Some(reason) = exposed(ctx, trial, &status).await? {
        remove_pods(ctx, trial).await?;
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, seconds).await;
    }
    let pods: Api<Pod> = Api::namespaced(ctx.client.clone(), &spec.workload.namespace);
    let control_name = trial::pod_name(&name, Role::Control);
    let candidate_name = trial::pod_name(&name, Role::Candidate);
    let control_pod = pods.get_opt(&control_name).await.with_context(|| format!("read pod {control_name}"))?;
    let candidate_pod = pods.get_opt(&candidate_name).await.with_context(|| format!("read pod {candidate_name}"))?;
    let templates = trial::pod_spec(&spec.control_pod).and_then(|before| Ok((before, trial::pod_spec(&spec.candidate_pod)?))).ok();
    let changed = templates.as_ref().map(|(before, after)| trial::changed_images(before, after)).unwrap_or_default();
    let control_data = data::follow(ctx, control_pod.as_ref(), current, &BTreeSet::new(), spec.timeout_seconds).await?;
    let candidate_data = data::follow(ctx, candidate_pod.as_ref(), current, &changed, spec.timeout_seconds).await?;
    if let Some(reason) = [&control_data.seal, &candidate_data.seal].into_iter().find_map(seal::State::stale) {
        remove_pods(ctx, trial).await?;
        return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason.into(), seconds).await;
    }
    let refused = [control_data.refused.as_slice(), &candidate_data.refused].concat();
    if !refused.is_empty() {
        return refuse(ctx, trial, status, &refused).await;
    }
    let [control_clock, candidate_clock] = [&control_data, &candidate_data].map(|data| clock(spec, started, current, data));
    for (seal, clock) in [(&control_data.seal, &control_clock), (&candidate_data.seal, &candidate_clock)] {
        if let Some(problem) = seal.problem(clock) {
            let how = format!("without data: {problem}");
            ctx.refusals.note(if *seal == seal::State::Open { Subject::Network } else { unsealed(trial) }, problem);
            return restart(ctx, trial, Vec::new(), &how).await;
        }
    }
    for (who, pod, data) in [("the current version", &control_pod, &control_data), ("the candidate", &candidate_pod, &candidate_data)] {
        if let Some(what) = data.held()
            && let Some(waited) = pod.as_ref().and_then(|pod| trial::waited_out(pod, spec.timeout_seconds, current))
        {
            remove_pods(ctx, trial).await?;
            let waited = if waited < 120 { format!("{waited} s") } else { format!("{} minutes", waited / 60) };
            let reason = format!("{who} still waited for {what} {waited} after its pod started");
            return conclude(ctx, trial, status, TrialPhase::Inconclusive, reason, seconds).await;
        }
    }
    let checks = |pod: Option<&TrialPod>| pod.map(|pod| pod.ports.clone()).unwrap_or_default();
    let (control, control_settled) = trial::observe(&control_name, control_pod.as_ref(), &control_clock, &checks(status.control.as_ref()));
    let (candidate, candidate_settled) = trial::observe(&candidate_name, candidate_pod.as_ref(), &candidate_clock, &checks(status.candidate.as_ref()));
    let hopeless = control_settled && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Running | PodOutcome::Completed);
    if !(control_settled && candidate_settled) && !hopeless {
        let copying: Vec<String> = control_data.copying.union(&candidate_data.copying).cloned().collect();
        let reason = (!copying.is_empty()).then(|| clip(&format!("Copying {}", volumes::listed(&copying)), REASON_LIMIT));
        let observed = TrialStatus { reason, control: Some(control), candidate: Some(candidate), ..status.clone() };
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
    let exposure = match &templates {
        Some((before, after)) => volumes::exposure(before, after, &spec.workload, &status.volumes, &volumes::users(candidate_pod.as_ref())),
        None => Exposure::default(),
    };
    let (phase, reason) = match (trial::verdict(&control, &candidate, new.len()), exposure.problem) {
        ((TrialPhase::Passed, _), Some(problem)) => (TrialPhase::Untested, problem),
        (verdict, _) => verdict,
    };
    let start_only = Some(trial::start_only(&control));
    let finished = TrialStatus { control: Some(control), candidate: Some(candidate), untested: Some(exposure.untested), start_only, ..status };
    let action = conclude(ctx, trial, finished, phase, reason, seconds).await?;
    remove_pods(ctx, trial).await?;
    Ok(action)
}

async fn exposed(ctx: &Context, trial: &Trial, status: &TrialStatus) -> Result<Option<String>> {
    if !ctx.settings.trial_policies {
        return Ok(None);
    }
    let real = status.volumes.iter().any(|volume| volume.data != VolumeData::Empty);
    Ok(match network::isolation(ctx, trial).await? {
        Isolation::Missing => Some("the trial was stopped, because the network policy that cuts its pods off was removed or changed".into()),
        Isolation::Open(policy) if real => Some(format!("the trial was stopped, because the network policy {policy} lets traffic through to its pods")),
        _ => None,
    })
}

async fn refuse(ctx: &Context, trial: &Trial, status: TrialStatus, refused: &[(Copied, Refusal)]) -> Result<Action> {
    let mut volumes = status.volumes;
    for (copied, refusal) in refused {
        ctx.refusals.remember(&trial.spec.workload.namespace, copied, refusal);
        volumes.retain(|volume| volume.claim.as_ref() != Some(&copied.source));
        volumes.push(TrialVolume { name: copied.volume.clone(), claim: Some(copied.source.clone()), data: VolumeData::Empty, reason: Some(refusal.reason.clone()) });
    }
    let reasons: BTreeSet<&str> = refused.iter().map(|(_, refusal)| refusal.reason.as_str()).collect();
    restart(ctx, trial, volumes, &format!("with empty volumes: {}", reasons.into_iter().collect::<Vec<_>>().join("; "))).await
}

async fn restart(ctx: &Context, trial: &Trial, volumes: Vec<TrialVolume>, how: &str) -> Result<Action> {
    let reason = clip(&format!("Starting again {how}"), REASON_LIMIT);
    let status = TrialStatus { observed_generation: trial.metadata.generation, reason: Some(reason.clone()), volumes, ..TrialStatus::default() };
    ctx.apply_status::<Trial, _>(&trial.name_any(), &status).await?;
    remove_pods(ctx, trial).await?;
    ctx.event(trial, true, "Restarted", &reason).await;
    Ok(Action::requeue(CLEANUP_WAIT))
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
        let name = pod.name_any();
        if let Ok(log) = pods.logs(&name, &params).await {
            let found = work::heavy(move || trial::permission_lines(&log, &name)).await.unwrap_or_default();
            lines.extend(volumes::own_errors(spec, container, found));
        }
    }
    lines
}

async fn conclude(ctx: &Context, trial: &Trial, status: TrialStatus, phase: TrialPhase, reason: String, seconds: u64) -> Result<Action> {
    let name = trial.name_any();
    let status = TrialStatus {
        observed_generation: trial.metadata.generation,
        phase,
        reason: Some(clip(&reason, REASON_LIMIT)),
        finished_at: Some(now()),
        ..status
    };
    ctx.apply_status::<Trial, _>(&name, &status).await?;
    let target = ctx.target_of(&trial.spec.remediation).await;
    log::trial_finished(&target, trial, &status, seconds);
    ctx.metrics.trials.get_or_create(&TrialLabels { result: format!("{phase:?}"), candidate: trial.spec.candidate.clone() }).inc();
    ctx.event(trial, phase == TrialPhase::Failed, &format!("{phase:?}"), status.reason.as_deref().unwrap_or_default()).await;
    Ok(Action::await_change())
}

async fn remove_pods(ctx: &Context, trial: &Trial) -> Result<Vec<Pod>> {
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
    Ok(found.items)
}

async fn cleaned(ctx: &Context, trial: &Trial) -> Result<bool> {
    let left = remove_pods(ctx, trial).await?;
    if !ctx.settings.trial_policies {
        return Ok(true);
    }
    if !left.is_empty() {
        return Ok(left.iter().all(stuck));
    }
    network::remove(ctx, &trial.spec.workload.namespace, &trial.name_any()).await?;
    Ok(true)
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
    if ctx.settings.trial_policies
        && let Err(error) = network::sweep(ctx, network::SWEEP_TRIES).await
    {
        warn!(error = %format!("{error:#}"), "leftover network policies of trials could not be removed");
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri};
    use chrono::TimeDelta;
    use k8s_openapi::api::apps::v1::Deployment;
    use k8s_openapi::api::core::v1::{PersistentVolume, PersistentVolumeClaim, Service};
    use k8s_openapi::api::events::v1::Event;
    use k8s_openapi::api::networking::v1::NetworkPolicy;
    use k8s_openapi::api::storage::v1::{CSIDriver, StorageClass};
    use kube::{Client, Resource};
    use serde_json::Value;

    use super::*;
    use crate::api::{LABEL_TRIAL_ROLE, RemediationPolicy, WorkloadRef};
    use crate::base::settings::Settings;
    use crate::context::tests::context;
    use crate::r#try::proposal::trials::{Outcome, combine, notes, result_of};
    use crate::tools::trial::seal::Seal;
    use crate::tools::trial::ports::tests::service;
    use crate::tools::trial::volumes::tests::{claim, library_server, without_capabilities};

    const TRIAL: &str = "library-0a1b2c3d4e";
    const DRIVER: &str = "block.csi.example.com";
    const LOCKED: &str = "sqlite3.OperationalError: attempt to write a readonly database\n";

    #[derive(Default)]
    struct Cluster {
        objects: Mutex<BTreeMap<String, Value>>,
        logs: Mutex<BTreeMap<String, &'static str>>,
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
                Method::GET if path.ends_with("s") && !self.objects.lock().unwrap().contains_key(path) => {
                    let query = uri.query().unwrap_or_default();
                    let objects = self.objects.lock().unwrap();
                    let items: Vec<Value> = objects.iter().filter(|(key, object)| listed(key, path) && selected(object, query)).map(|(_, object)| object.clone()).collect();
                    (StatusCode::OK, json!({"kind": "List", "apiVersion": "v1", "metadata": {}, "items": items}))
                }
                Method::GET => self.objects.lock().unwrap().get(path).cloned().map_or_else(missing, |object| (if object["code"] == 403 { StatusCode::FORBIDDEN } else { StatusCode::OK }, object)),
                Method::POST if self.objects.lock().unwrap().contains_key(&format!("{path}/{}", sent["metadata"]["name"].as_str().unwrap_or_default())) => {
                    (StatusCode::CONFLICT, json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "AlreadyExists", "message": "the object already exists", "code": 409}))
                }
                Method::POST => (StatusCode::CREATED, self.create(path, sent)),
                Method::DELETE => self.delete(path).map_or_else(missing, |object| (StatusCode::OK, object)),
                Method::PATCH => {
                    let mut objects = self.objects.lock().unwrap();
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
            let log = cluster.logs.lock().unwrap().get(pod).copied().unwrap_or("ready\n");
            return (StatusCode::OK, log.into());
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

        fn started(&self, role: Role, seconds: i64) {
            self.cluster.objects.lock().unwrap().get_mut(&self.pod(role)).unwrap()["status"]["startTime"] = json!(ago(seconds));
        }

        fn log(&self, role: Role, text: &'static str) {
            self.cluster.logs.lock().unwrap().insert(trial::pod_name(TRIAL, role), text);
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
        let note = "the trial only covered the start of `app`, because the current version did not open its port there";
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
        let cases = [(true, true, VolumeData::Copy, None, 4_920), (false, true, VolumeData::Empty, Some(volumes::COPIES_OFF), 1_320), (true, false, VolumeData::Empty, Some(volumes::COPIES_OFF), 1_320)];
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
        assert_eq!((case.step().await.status.unwrap().phase, case.sealed(), case.deadline()), (TrialPhase::Running, true, 4_920));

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
}
