use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ContainerStatus, Pod};

use super::job::RUNNER;
use super::runner::Outcome;
use crate::tools::image::ImageRef;

const BLOCKED: [&str; 6] = ["ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "RunContainerError"];

pub enum Finished {
    Complete,
    Failed(String),
}

pub fn finished(job: &Job) -> Option<Finished> {
    let conditions = job.status.as_ref()?.conditions.as_ref()?;
    let active = |kind: &str| conditions.iter().find(|condition| condition.type_ == kind && condition.status == "True");
    if active("Complete").is_some() {
        return Some(Finished::Complete);
    }
    active("Failed").map(|condition| {
        let reason = condition.reason.clone().unwrap_or_else(|| "Failed".into());
        Finished::Failed(match condition.message.as_deref() {
            Some(message) if !message.is_empty() => format!("{reason}: {message}"),
            _ => reason,
        })
    })
}

fn statuses(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    let status = pod.status.as_ref();
    let init = status.and_then(|status| status.init_container_statuses.as_ref()).into_iter().flatten();
    let main = status.and_then(|status| status.container_statuses.as_ref()).into_iter().flatten();
    init.chain(main)
}

fn container<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerStatus> {
    statuses(pod).find(|status| status.name == name)
}

pub fn started(pod: &Pod, name: &str) -> bool {
    container(pod, name).and_then(|status| status.state.as_ref()).is_some_and(|state| state.running.is_some() || state.terminated.is_some())
}

pub fn terminated(pod: &Pod, name: &str) -> bool {
    container(pod, name).and_then(|status| status.state.as_ref()).is_some_and(|state| state.terminated.is_some())
}

pub fn restarts(pod: &Pod, name: &str) -> i32 {
    container(pod, name).map_or(0, |status| status.restart_count)
}

pub fn outcome(pod: &Pod) -> Outcome {
    let terminated = container(pod, RUNNER).and_then(|status| status.state.as_ref()).and_then(|state| state.terminated.as_ref());
    let Some(terminated) = terminated else {
        return Outcome { error: Some("the patch container did not run".into()), ..Outcome::default() };
    };
    terminated.message.as_deref().and_then(Outcome::parse).unwrap_or_else(|| Outcome {
        error: Some(format!("the patch container stopped with {} and exit code {}", terminated.reason.as_deref().unwrap_or("no reason"), terminated.exit_code)),
        ..Outcome::default()
    })
}

pub fn blocked(pod: &Pod) -> Option<String> {
    statuses(pod).find_map(|status| {
        let waiting = status.state.as_ref()?.waiting.as_ref()?;
        let reason = waiting.reason.as_deref().filter(|reason| BLOCKED.contains(reason))?;
        Some(format!("{} is {reason}: {}", status.name, waiting.message.as_deref().unwrap_or_default()))
    })
}

fn unscheduled(pod: &Pod) -> Option<&str> {
    let conditions = pod.status.as_ref()?.conditions.as_ref()?;
    let condition = conditions.iter().find(|condition| condition.type_ == "PodScheduled" && condition.status == "False")?;
    Some(condition.message.as_deref().unwrap_or("unschedulable"))
}

pub fn unstarted(pod: Option<&Pod>) -> Option<String> {
    let Some(pod) = pod else {
        return Some("it has no pod".into());
    };
    if started(pod, RUNNER) {
        return None;
    }
    let cause = unscheduled(pod).map(|cause| format!("no node takes its pod: {cause}")).or_else(|| blocked(pod));
    Some(cause.unwrap_or_else(|| "its pod has not started".into()))
}

pub fn progress(pod: Option<&Pod>, job: &str, base: &ImageRef) -> String {
    let Some(pod) = pod else {
        return format!("Job {job} is waiting for its pod");
    };
    if let Some(cause) = unscheduled(pod) {
        return format!("Job {job} is waiting for a node: {cause}");
    }
    if let Some(problem) = blocked(pod) {
        return format!("Job {job} is waiting: {problem}");
    }
    if started(pod, RUNNER) {
        return format!("Job {job} runs Copa on {base}");
    }
    format!("Job {job} is starting BuildKit")
}
