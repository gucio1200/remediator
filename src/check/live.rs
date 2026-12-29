use std::collections::BTreeMap;

use anyhow::{Context as _, bail};
use chrono::{DateTime, TimeDelta, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ContainerStatus, Pod, PodSpec};
use k8s_openapi::api::events::v1::Event;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::ResourceExt;
use kube::api::{Api, ListParams};
use kube::core::Selector;
use serde_json::Value;
use tracing::warn;

use super::signals::{self, JobState, Seen};
use super::{label, stamp, unique};
use crate::api::{ImageTarget, WorkloadRef};
use crate::context::Context;
use crate::tools::image::ImageRef;
use crate::tools::trial;
use crate::tools::workload::{self, Live, Progress, Schedule, View};

pub const RESTART_WINDOW: TimeDelta = TimeDelta::hours(1);
const STARTING: [&str; 2] = ["ContainerCreating", "PodInitializing"];

pub struct Workload {
    pub progress: Progress,
    pub selector: Selector,
    pub template: PodSpec,
    pub pod: Value,
    pub labels: Labels,
    pub annotations: Labels,
    pub cron: Option<Schedule>,
}

pub type Labels = BTreeMap<String, String>;
type Unchecked = String;

impl Workload {
    pub fn read(object: &Value) -> anyhow::Result<Workload> {
        let view = View::of(object).context("it has no pod template")?;
        let cron = view.schedule();
        let (progress, selector) = if cron.is_some() { (Progress::default(), Selector::default()) } else { (view.progress()?, pod_selector(view.selector())?) };
        let template = trial::pod_spec(view.pod)?;
        let pod = serde_json::to_value(&template).unwrap_or(Value::Null);
        Ok(Workload { progress, selector, template, pod, labels: view.labels(), annotations: view.annotations(), cron })
    }

    pub fn prints(&self) -> Vec<String> {
        signals::prints(&self.pod, &self.labels, &self.annotations)
    }
}

pub async fn load(ctx: &Context, workload: &WorkloadRef) -> anyhow::Result<Result<(Workload, Vec<Pod>), Unchecked>> {
    let read = match workload::live(&ctx.client, workload).await? {
        Live::Found(object) => Workload::read(&object).map_err(|reason| format!("{reason:#}")),
        Live::Missing => Err("not found".to_string()),
        Live::Unreadable(reason) => Err(reason),
    };
    let state = match read {
        Ok(state) if state.cron.is_none() => state,
        settled => return Ok(settled.map(|state| (state, Vec::new()))),
    };
    let pods = Api::<Pod>::namespaced(ctx.client.clone(), &workload.namespace).list(&ListParams::default().labels_from(&state.selector)).await.context("listing its pods")?;
    Ok(Ok((state, pods.items.into_iter().filter(|pod| pod.metadata.deletion_timestamp.is_none() && !ended(pod)).collect())))
}

pub fn rolls_out(workload: &WorkloadRef) -> bool {
    workload::rolls_out(&workload.api_version, &workload.kind)
}

pub async fn jobs_of(ctx: &Context, workload: &WorkloadRef, schedule: &Schedule) -> Vec<Job> {
    let api = Api::<Job>::namespaced(ctx.client.clone(), &workload.namespace);
    match api.list(&ListParams::default()).await {
        Ok(list) => {
            let mut jobs: Vec<Job> = list.items.into_iter().filter(|job| job.owner_references().iter().any(|owner| owner.uid == schedule.uid)).collect();
            jobs.sort_by_key(created_job);
            jobs
        }
        Err(error) => {
            warn!(workload = %label(workload), error = %format!("{error:#}"), "the jobs could not be listed");
            Vec::new()
        }
    }
}

pub async fn job_pods(ctx: &Context, namespace: &str, job: &str) -> Vec<Pod> {
    let api = Api::<Pod>::namespaced(ctx.client.clone(), namespace);
    match api.list(&ListParams::default().labels(&format!("job-name={job}"))).await {
        Ok(list) => list.items,
        Err(_) => Vec::new(),
    }
}

pub fn created_job(job: &Job) -> Option<DateTime<Utc>> {
    job.metadata.creation_timestamp.as_ref().and_then(|time| DateTime::from_timestamp(time.0.as_second(), 0))
}

pub fn created(pod: &Pod) -> Option<DateTime<Utc>> {
    pod.metadata.creation_timestamp.as_ref().and_then(|time| DateTime::from_timestamp(time.0.as_second(), 0))
}

pub fn pod_condition(pod: &Pod, kind: &str) -> bool {
    pod.status.as_ref().and_then(|status| status.conditions.as_ref()).is_some_and(|conditions| conditions.iter().any(|condition| condition.type_ == kind && condition.status == "True"))
}

pub fn ended(pod: &Pod) -> bool {
    pod.status.as_ref().and_then(|status| status.phase.as_deref()).is_some_and(|phase| matches!(phase, "Succeeded" | "Failed"))
}

pub fn containers(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten().chain(status.container_statuses.iter().flatten()))
}

pub fn waiting(container: &ContainerStatus) -> Option<&str> {
    container.state.as_ref()?.waiting.as_ref()?.reason.as_deref()
}

pub fn restarts(pod: &Pod) -> i32 {
    containers(pod).map(|container| container.restart_count).sum()
}

fn ended_at(container: &ContainerStatus) -> Option<DateTime<Utc>> {
    let finished = container.last_state.as_ref()?.terminated.as_ref()?.finished_at.as_ref()?;
    DateTime::from_timestamp(finished.0.as_second(), 0)
}

pub fn restarted(pod: &Pod) -> Option<DateTime<Utc>> {
    containers(pod).filter_map(ended_at).max()
}

pub fn crashes(pod: &Pod) -> impl Iterator<Item = (&ContainerStatus, DateTime<Utc>)> {
    let initial = |container: &ContainerStatus| pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten()).any(|init| init.name == container.name);
    containers(pod).filter_map(move |container| {
        let last = container.last_state.as_ref()?.terminated.as_ref()?;
        let by_node = last.exit_code == 255 && last.reason.as_deref() == Some("Unknown");
        let finished = last.exit_code == 0 && initial(container);
        Some((container, ended_at(container).filter(|_| !by_node && !finished)?))
    })
}

pub fn crashed_again(pod: &Pod) -> Option<DateTime<Utc>> {
    let again = |container: &ContainerStatus| !container.ready && container.restart_count + i32::from(waiting(container).is_some()) > 1;
    crashes(pod).filter(|(container, _)| again(container)).map(|(_, at)| at).max()
}

pub fn resumed(pod: &Pod) -> Option<DateTime<Utc>> {
    crashes(pod).map(|(container, at)| at.max(started(pod, &container.name).unwrap_or_default())).max()
}

pub fn started(pod: &Pod, container: &str) -> Option<DateTime<Utc>> {
    let state = containers(pod).find(|status| status.name == container)?.state.as_ref()?;
    let running = state.running.as_ref().and_then(|running| running.started_at.as_ref());
    let time = running.or_else(|| state.terminated.as_ref()?.started_at.as_ref())?;
    DateTime::from_timestamp(time.0.as_second(), 0)
}

pub fn pod_value(pod: &Pod) -> Value {
    pod.spec.as_ref().and_then(|spec| serde_json::to_value(spec).ok()).unwrap_or(Value::Null)
}

#[derive(Default)]
pub struct Events {
    pub namespaces: BTreeMap<String, Vec<Seen>>,
    pub everywhere: Option<Vec<Seen>>,
}

impl Events {
    pub async fn namespace(&mut self, ctx: &Context, namespace: &str) -> Vec<Seen> {
        if let Some(found) = self.namespaces.get(namespace) {
            return found.clone();
        }
        let found = warnings(Api::<Event>::namespaced(ctx.client.clone(), namespace)).await;
        self.namespaces.insert(namespace.to_string(), found.clone());
        found
    }

    pub async fn everywhere(&mut self, ctx: &Context) -> Vec<Seen> {
        if let Some(found) = &self.everywhere {
            return found.clone();
        }
        let found = warnings(Api::<Event>::all(ctx.client.clone())).await;
        self.everywhere = Some(found.clone());
        found
    }
}

async fn warnings(api: Api<Event>) -> Vec<Seen> {
    match api.list(&ListParams::default().fields("type=Warning")).await {
        Ok(list) => list.items.iter().filter_map(signals::seen).collect(),
        Err(error) => {
            warn!(error = %format!("{error:#}"), "warning events could not be listed");
            Vec::new()
        }
    }
}

pub fn examine(workload: &WorkloadRef, state: &Workload, pods: &[Pod], now: DateTime<Utc>) -> Vec<String> {
    let mut problems = Vec::new();
    let (rolled_out, progress) = state.progress.verdict();
    if !rolled_out {
        problems.push(progress);
    }
    for pod in pods {
        if !pod_condition(pod, "Ready") {
            problems.push(format!("pod {} is not ready", pod.name_any()));
        }
        if let Some(restarted) = restarted(pod).filter(|at| now - *at <= RESTART_WINDOW) {
            problems.push(format!("pod {} restarted at {}, {} restarts", pod.name_any(), stamp(restarted), restarts(pod)));
        }
        problems.extend(container_errors(pod));
    }
    problems.into_iter().map(|problem| format!("{}: {problem}", label(workload))).collect()
}

pub fn last_finished(jobs: &[Job]) -> Option<&Job> {
    jobs.iter().rev().find(|job| signals::job_state(job) != JobState::Running)
}

pub async fn healthy(ctx: &Context, workloads: &[WorkloadRef]) -> bool {
    let mut checked = false;
    for workload in &unique(workloads) {
        let (state, pods) = match load(ctx, workload).await {
            Ok(Ok(found)) => found,
            Ok(Err(_)) if !rolls_out(workload) => continue,
            _ => return false,
        };
        let sound = match &state.cron {
            Some(schedule) => last_finished(&jobs_of(ctx, workload, schedule).await).is_some_and(|job| signals::job_state(job) == JobState::Succeeded),
            None => examine(workload, &state, &pods, Utc::now()).is_empty(),
        };
        if !sound {
            return false;
        }
        checked = true;
    }
    checked
}

pub fn container_errors(pod: &Pod) -> Vec<String> {
    let error = |container: &ContainerStatus| waiting(container).filter(|reason| !STARTING.contains(reason)).map(|reason| format!("{} {}: {reason}", pod.name_any(), container.name));
    containers(pod).filter_map(error).collect()
}

pub fn missing_images(template: Option<&PodSpec>, expected: &[ImageTarget]) -> Vec<String> {
    let deployed: Vec<ImageRef> = template
        .into_iter()
        .flat_map(|spec| spec.init_containers.iter().flatten().chain(spec.containers.iter()))
        .filter_map(|container| container.image.as_deref().and_then(ImageRef::parse))
        .collect();
    expected.iter().filter(|wanted| !deployed.iter().any(|image| deployed_as(wanted, image))).map(ToString::to_string).collect()
}

pub fn deployed_as(wanted: &ImageTarget, image: &ImageRef) -> bool {
    let same_name = ImageRef::parse(&wanted.name).is_some_and(|name| name.name() == image.name());
    same_name
        && match (&wanted.digest, &wanted.tag) {
            (Some(digest), _) => image.digest.as_ref() == Some(digest),
            (None, Some(tag)) => image.tag.as_ref() == Some(tag),
            (None, None) => true,
        }
}

pub fn pod_selector(selector: LabelSelector) -> anyhow::Result<Selector> {
    let selector = Selector::try_from(selector).context("the pod selector is not valid")?;
    if selector.selects_all() {
        bail!("the pod selector is empty");
    }
    Ok(selector)
}
