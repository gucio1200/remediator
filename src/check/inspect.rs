use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{Pod, PodSpec};
use kube::ResourceExt;
use serde_json::Value;

use super::expected::checked_fields;
use super::facts::{JobFacts, PodFacts, WorkloadFacts};
use super::live::{
    Events, Workload, container_errors, containers, crashed_again, created_job, deployed_as, job_pods, jobs_of, load, missing_images, pod_condition, restarts, resumed,
    rolls_out, waiting,
};
use super::pages::Visit;
use super::signals::events::{failures, replica_set};
use super::signals::hooks::Consumer;
use super::signals::jobs::{Cron, JobState, job_state};
use super::signals::{parse_time, template};
use super::{LAG, deadline_of, label};
use crate::api::{Baseline, ExpectedField, ImageTarget, VerificationSpec, VerificationStatus, WorkloadRef};
use crate::context::Context;
use crate::tools::events::Seen;
use crate::tools::image::ImageRef;
use crate::tools::probes::{self, FailedProbe};
use crate::tools::text::fingerprint;
use crate::tools::trial;
use crate::tools::workload::Schedule;

pub const UNFIXABLE: [&str; 2] = ["CreateContainerConfigError", "InvalidImageName"];

pub async fn inspect(
    ctx: &Context,
    workload: &WorkloadRef,
    spec: &VerificationSpec,
    previous: &VerificationStatus,
    markers: &[Vec<String>],
    events: &mut Events,
    now: DateTime<Utc>,
) -> (WorkloadFacts, Option<Consumer>) {
    let label = label(workload);
    let unknown = Baseline::default();
    let baseline = previous.baseline.as_ref().unwrap_or(&unknown);
    let mut facts = WorkloadFacts { label: label.clone(), ..WorkloadFacts::default() };
    let Some((state, pods)) = read(ctx, workload, baseline, &mut facts).await else {
        return (facts, None);
    };
    let change = Change::of(&label, workload, &state, spec, baseline);
    let own_images = own_images(&state, &change.fields, change.images);
    facts.missing = change.missing(&state);
    facts.touches = change.touches();
    facts.others = others(&state, baseline, &label, &own_images, markers);
    facts.recent = baseline.leaves.iter().find(|entry| entry.workload == label).and_then(|entry| entry.recent.clone());
    let consumer = Some(Consumer { namespace: workload.namespace.clone(), labels: state.labels.clone() });
    let applied_at = previous.applied_at.as_deref().and_then(parse_time);
    let seen = events.namespace(ctx, &workload.namespace).await;
    if let Some(schedule) = &state.cron {
        let applied = applied_at.filter(|_| facts.missing.is_empty());
        let job = match first_job(ctx, &change, schedule, applied, deadline_of(previous, spec, ctx.started, now)).await {
            Ok(job) => job,
            Err(reason) => return (WorkloadFacts { job: Some(reason), ..facts }, consumer),
        };
        let pods = job_pods(ctx, &workload.namespace, &job.name_any()).await;
        facts.pods = pods.iter().map(|pod| pod_facts(pod, true, &own_images)).collect();
        facts.job = Some(job_facts(&job));
    } else {
        facts.progress = Some(state.progress.verdict());
        let failed = probes::failed(&seen);
        let failed_probes = |pod: &Pod| -> Vec<FailedProbe> { failed.iter().filter(|probe| pod.metadata.uid.as_ref() == Some(&probe.pod)).cloned().collect() };
        facts.pods = pods.iter().map(|pod| PodFacts { failed_probes: failed_probes(pod), ..pod_facts(pod, change.carried_by(pod), &own_images) }).collect();
        facts.pages = if previous.live_since.is_some() { broken_pages(ctx, &change, &pods).await } else { None };
    }
    let objects = own_objects(workload, &facts, &seen);
    facts.events = applied_at.map(|applied| failures(&seen, &objects, applied)).unwrap_or_default();
    (facts, consumer)
}

async fn read(ctx: &Context, workload: &WorkloadRef, baseline: &Baseline, facts: &mut WorkloadFacts) -> Option<(Workload, Vec<Pod>)> {
    match load(ctx, workload).await {
        Ok(Ok(found)) => return Some(found),
        Ok(Err(reason)) if !rolls_out(workload) && baseline.leaves.iter().all(|entry| entry.workload != facts.label) => facts.skipped = Some(format!("not checked: {reason}")),
        Ok(Err(reason)) => facts.problem = Some(reason),
        Err(error) => facts.problem = Some(format!("could not be read: {error:#}")),
    }
    None
}

struct Change<'a> {
    label: &'a str,
    workload: &'a WorkloadRef,
    baseline: &'a Baseline,
    fields: Vec<&'a ExpectedField>,
    images: &'a [ImageTarget],
    moved: bool,
}

impl<'a> Change<'a> {
    fn of(label: &'a str, workload: &'a WorkloadRef, state: &Workload, spec: &'a VerificationSpec, baseline: &'a Baseline) -> Change<'a> {
        let print = format!("{label}={}", fingerprint(&state.pod.to_string()));
        let moved = baseline.templates.iter().any(|entry| entry.split_once('=').is_some_and(|(known, _)| known == label) && *entry != print);
        Change { label, workload, baseline, fields: checked_fields(&baseline.fields, label), images: &spec.expected_images, moved }
    }

    fn known(&self) -> bool {
        !self.fields.is_empty() || !self.images.is_empty()
    }

    fn touches(&self) -> bool {
        let rendered = self.baseline.leaves.iter().any(|entry| entry.workload == self.label && entry.rendered);
        let spared = rendered && self.baseline.fields.iter().all(|field| field.workload != self.label);
        self.known() || (self.moved && !spared)
    }

    fn missing(&self, state: &Workload) -> Vec<String> {
        let images = missing_images(Some(&state.template), self.images).into_iter().map(|image| format!("image {image} is not deployed"));
        template::missing(&state.pod, &self.fields).into_iter().chain(images).collect()
    }

    fn carried_by(&self, pod: &Pod) -> bool {
        self.reached(pod.spec.as_ref(), &pod.name_any())
    }

    fn reached(&self, pod: Option<&PodSpec>, name: &str) -> bool {
        if self.known() {
            let value = pod.and_then(|pod| serde_json::to_value(pod).ok()).unwrap_or(Value::Null);
            template::missing(&value, &self.fields).is_empty() && missing_images(pod, self.images).is_empty()
        } else if self.moved && self.baseline.before {
            !self.baseline.pods.contains(&format!("{}/{name}", self.workload.namespace))
        } else {
            true
        }
    }
}

async fn broken_pages(ctx: &Context, change: &Change<'_>, pods: &[Pod]) -> Option<Vec<String>> {
    let before = change.baseline.pages.get(change.label)?;
    Visit::of(change.workload, pods.iter().filter(|pod| change.carried_by(pod)))?.broken(ctx, before).await
}

async fn first_job(ctx: &Context, change: &Change<'_>, schedule: &Schedule, applied: Option<DateTime<Utc>>, deadline: DateTime<Utc>) -> Result<Job, JobFacts> {
    if schedule.suspended {
        return Err(JobFacts::Suspended);
    }
    let Some(applied) = applied else {
        return Err(JobFacts::Pending);
    };
    let pod = |job: &Job| job.spec.as_ref().and_then(|spec| spec.template.spec.clone());
    let jobs = jobs_of(ctx, change.workload, schedule).await;
    let first = jobs.into_iter().find(|job| created_job(job).is_some_and(|at| at >= applied - LAG) && change.reached(pod(job).as_ref(), ""));
    let next = || Cron::parse(&schedule.schedule).and_then(|cron| cron.next(applied, deadline));
    first.ok_or_else(|| deleted_success(schedule, applied).map_or_else(|| JobFacts::Waiting(next()), JobFacts::Deleted))
}

fn deleted_success(schedule: &Schedule, applied: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let (run, success) = (parse_time(&schedule.last_run)?, parse_time(&schedule.last_success)?);
    (run >= applied && success >= run).then_some(run)
}

fn job_facts(job: &Job) -> JobFacts {
    match job_state(job) {
        JobState::Running => JobFacts::Running(job.name_any()),
        outcome => JobFacts::Finished(job.name_any(), outcome),
    }
}

fn own_objects(workload: &WorkloadRef, facts: &WorkloadFacts, seen: &[Seen]) -> BTreeSet<(String, String)> {
    let mut objects = BTreeSet::from([(workload.kind.clone(), workload.name.clone())]);
    if let Some(JobFacts::Running(job) | JobFacts::Finished(job, _)) = &facts.job {
        objects.insert(("Job".to_string(), job.clone()));
    } else {
        objects.extend(seen.iter().filter(|event| event.kind == "ReplicaSet" && replica_set(&workload.name, &event.name)).map(|event| (event.kind.clone(), event.name.clone())));
    }
    objects.extend(facts.pods.iter().filter(|pod| pod.carries).map(|pod| ("Pod".to_string(), pod.name.clone())));
    objects
}

pub fn own_images(state: &Workload, fields: &[&ExpectedField], images: &[ImageTarget]) -> BTreeSet<String> {
    let expected = |image: &Value| image.as_str().and_then(ImageRef::parse).is_some_and(|image| images.iter().any(|wanted| deployed_as(wanted, &image)));
    let own = |path: &str, image: &Value| template::image_path(path) && (fields.iter().any(|field| field.path == path) || expected(image));
    template::leaves(&state.pod).into_iter().filter(|(path, image)| own(path, image)).map(|(path, _)| path).collect()
}

pub fn others(state: &Workload, baseline: &Baseline, label: &str, images: &BTreeSet<String>, markers: &[Vec<String>]) -> Vec<String> {
    let Some(before) = baseline.leaves.iter().find(|entry| entry.workload == label).filter(|_| baseline.before) else {
        return Vec::new();
    };
    let own: BTreeSet<&str> = baseline.fields.iter().filter(|field| field.workload == label).map(|field| field.path.as_str()).collect();
    let mut others = template::others(&before.leaves, &state.prints(), &own);
    if !before.rendered {
        let named = |path: &str| markers.iter().any(|marker| marker.iter().all(|part| path.split('/').any(|segment| segment == part)));
        others.retain(|path| !images.contains(path) && !named(path));
    }
    others
}

pub fn pod_facts(pod: &Pod, carries: bool, own_images: &BTreeSet<String>) -> PodFacts {
    let own = |container: &str| own_images.iter().any(|path| path.split('/').nth(2) == Some(container));
    let pulls_other = containers(pod).any(|container| waiting(container).is_some_and(|reason| trial::PULLING.contains(&reason)) && !own(&container.name));
    PodFacts {
        name: pod.name_any(),
        uid: pod.uid().unwrap_or_default(),
        carries,
        ready: pod_condition(pod, "Ready"),
        failing: !pulls_other && containers(pod).any(|container| !container.ready),
        blocked: containers(pod).filter_map(waiting).any(|reason| UNFIXABLE.contains(&reason)),
        restarts: restarts(pod),
        resumed: resumed(pod),
        crashed_again: crashed_again(pod),
        errors: container_errors(pod),
        probed: pod.spec.as_ref().is_some_and(probes::declared),
        failed_probes: Vec::new(),
    }
}
