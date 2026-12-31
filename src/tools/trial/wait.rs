use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{ContainerState, ContainerStatus, Pod, PodSpec};

use super::look::image;
use super::pod::containers;
use super::status::{Clock, PULLING, STUCK, seconds, statuses};
use super::{copies, helps, seal};

const DEADLINE_MARGIN: u32 = 420;
const WAIT_SECONDS: u32 = 900;
const LIFETIME_LIMIT: u32 = 7_200;

pub fn lifetime(timeout_seconds: u32, waits: bool) -> u32 {
    let plain = timeout_seconds.saturating_add(DEADLINE_MARGIN);
    let extra = if waits { WAIT_SECONDS.saturating_add(copies::LIMIT_SECONDS) } else { WAIT_SECONDS };
    plain.saturating_add(extra).min(LIFETIME_LIMIT).max(plain)
}

fn budget(pod: &Pod, timeout_seconds: u32) -> Option<i64> {
    let budget = pod.spec.as_ref()?.active_deadline_seconds? - i64::from(timeout_seconds) - i64::from(DEADLINE_MARGIN);
    (budget > 0).then_some(budget)
}

pub fn waited_out(pod: &Pod, timeout_seconds: u32, now: i64) -> Option<i64> {
    let started = pod.status.as_ref().and_then(|status| status.start_time.as_ref()).or(pod.metadata.creation_timestamp.as_ref()).map(seconds)?;
    let budget = budget(pod, timeout_seconds)?;
    (now - started >= budget).then_some(now - started)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    Volumes,
    Image(String),
}

impl std::fmt::Display for Wait {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wait::Volumes => formatter.write_str("its volumes"),
            Wait::Image(container) if container == seal::NAME => formatter.write_str("the image of the check that it is cut off"),
            Wait::Image(container) => write!(formatter, "the image of {container}"),
        }
    }
}

pub fn waiting(pod: &Pod, changed: &BTreeSet<String>, timeout_seconds: u32) -> Option<Wait> {
    budget(pod, timeout_seconds)?;
    let (spec, status) = (pod.spec.as_ref()?, pod.status.as_ref()?);
    let condition = |kind: &str| status.conditions.iter().flatten().any(|condition| condition.type_ == kind && condition.status == "True");
    if matches!(status.phase.as_deref(), Some("Succeeded" | "Failed")) || !condition("PodScheduled") {
        return None;
    }
    let states: BTreeMap<&str, &ContainerState> = statuses(pod).filter_map(|status| Some((status.name.as_str(), status.state.as_ref()?))).collect();
    for (name, state) in &states {
        let reason = state.waiting.as_ref().and_then(|waiting| waiting.reason.as_deref()).unwrap_or_default();
        let own = [seal::NAME, image::COPIER].contains(name) || changed.contains(*name);
        if state.terminated.as_ref().is_some_and(|ended| ended.exit_code != 0) || STUCK.contains(&reason) || (own && PULLING.contains(&reason)) {
            return None;
        }
    }
    let started = |name: &str| states.get(name).is_some_and(|state| state.running.is_some() || state.terminated.is_some());
    let wait = |name: &str| if condition("PodReadyToStartContainers") || states.keys().any(|other| started(other)) { Wait::Image(name.into()) } else { Wait::Volumes };
    for init in spec.init_containers.iter().flatten() {
        if !started(&init.name) {
            return Some(wait(&init.name));
        }
        if init.restart_policy.as_deref() != Some("Always") && states.get(init.name.as_str()).is_none_or(|state| state.terminated.is_none()) {
            return None;
        }
    }
    spec.containers.iter().find(|container| !started(&container.name)).map(|container| wait(&container.name))
}

pub fn changed_images(control: &PodSpec, candidate: &PodSpec) -> BTreeSet<String> {
    let before: BTreeMap<&str, Option<&String>> = containers(control).map(|container| (container.name.as_str(), container.image.as_ref())).collect();
    containers(candidate).filter(|container| before.get(container.name.as_str()) != Some(&container.image.as_ref())).map(|container| container.name.clone()).collect()
}

pub fn outlived(control: &Pod, candidate: &Pod, clock: &Clock) -> bool {
    let running = |name: &str| {
        let status = control.status.as_ref()?.container_statuses.iter().flatten().find(|status| status.name == name)?;
        status.state.as_ref()?.running.as_ref()?.started_at.as_ref().map(seconds)
    };
    let lived = |status: &ContainerStatus| {
        let ended = status.state.as_ref()?.terminated.as_ref()?;
        Some(seconds(ended.finished_at.as_ref()?) - seconds(ended.started_at.as_ref()?))
    };
    let ended = candidate.status.iter().flat_map(|status| status.container_statuses.iter().flatten()).filter_map(|status| Some((status.name.as_str(), lived(status)?)));
    ended.filter_map(|(name, lived)| Some((running(name)?, lived))).all(|(started, lived)| clock.now - started >= lived + i64::from(clock.ready_seconds))
}

pub fn launched(pod: &Pod) -> Option<i64> {
    let first = |container: &ContainerStatus| {
        let state = container.state.as_ref().filter(|_| container.restart_count == 0 && !helps(&container.name))?;
        state.running.as_ref().and_then(|running| running.started_at.as_ref()).or_else(|| state.terminated.as_ref()?.started_at.as_ref()).map(seconds)
    };
    statuses(pod).filter_map(first).max()
}
