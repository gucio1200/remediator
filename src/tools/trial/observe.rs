use k8s_openapi::api::core::v1::{ContainerStateTerminated, ContainerStatus, Pod, PodCondition, PodStatus};

use super::status::{Clock, PULLING, STUCK, ready_since, seconds};
use super::{helps, ports, probes};
use crate::api::{PodOutcome, TrialPod, TrialPort};
use crate::tools::probes::FailedProbe;
use crate::tools::text::clip;

const SCHEDULING_LIMIT: usize = 120;

#[derive(Default)]
pub struct Known<'a> {
    pub ports: &'a [TrialPort],
    pub failed: &'a [FailedProbe],
    pub ends: bool,
}

pub fn observe(name: &str, pod: Option<&Pod>, clock: &Clock, known: &Known) -> (TrialPod, bool) {
    let Some(pod) = pod else {
        return (TrialPod { name: name.to_string(), ports: known.ports.to_vec(), outcome: PodOutcome::Missing, ..TrialPod::default() }, true);
    };
    let status = pod.status.clone().unwrap_or_default();
    let facts = Facts::of(pod, &status);
    let ended = facts.ended();
    let mut seen = TrialPod {
        name: name.to_string(),
        scheduled: facts.condition("PodScheduled").is_some(),
        ready: facts.condition("Ready").is_some(),
        seconds_to_ready: facts.seconds_to_ready(clock),
        ports: ports::opened(known.ports, &facts.containers),
        restarts: facts.restarts(),
        terminated: ended.and_then(|state| state.reason.clone()),
        exit_code: ended.map(|state| state.exit_code),
        ..TrialPod::default()
    };
    let (outcome, settled) = facts.outcome(&mut seen, clock);
    if settled {
        seen.probes = probes::checks(pod, known, clock.now);
    }
    let proven = known.ends && !seen.probes.iter().any(|check| check.stopped && facts.main.iter().any(|status| status.name == check.container));
    seen.outcome = if outcome == PodOutcome::Completed && !proven { PodOutcome::Crashed } else { outcome };
    (seen, settled)
}

struct Facts<'a> {
    pod: &'a Pod,
    status: &'a PodStatus,
    main: Vec<&'a ContainerStatus>,
    containers: Vec<&'a ContainerStatus>,
}

impl<'a> Facts<'a> {
    fn of(pod: &'a Pod, status: &'a PodStatus) -> Facts<'a> {
        let init = status.init_container_statuses.iter().flatten().filter(|container| !helps(&container.name));
        let main: Vec<_> = status.container_statuses.iter().flatten().collect();
        let containers = init.chain(main.iter().copied()).collect();
        Facts { pod, status, main, containers }
    }

    fn condition(&self, kind: &str) -> Option<&'a PodCondition> {
        self.status.conditions.iter().flatten().find(|condition| condition.type_ == kind && condition.status == "True")
    }

    fn seconds_to_ready(&self, clock: &Clock) -> Option<u32> {
        let created = self.pod.metadata.creation_timestamp.as_ref().or(self.status.start_time.as_ref()).map(seconds);
        let begun = created.max(clock.copied)?;
        u32::try_from(ready_since(self.pod)? - begun).ok()
    }

    fn stays_ready(&self, clock: &Clock) -> bool {
        let long = ready_since(self.pod).is_some_and(|since| clock.now - since >= i64::from(clock.ready_seconds));
        long && self.containers.iter().filter_map(|container| probes::due(self.pod, container)).all(|due| clock.now >= due)
    }

    fn restarts(&self) -> u32 {
        let restarts: i32 = self.containers.iter().map(|container| container.restart_count).sum();
        u32::try_from(restarts).unwrap_or(0)
    }

    fn ended(&self) -> Option<&'a ContainerStateTerminated> {
        self.containers.iter().filter_map(|container| container.state.as_ref().and_then(|state| state.terminated.as_ref())).max_by_key(|state| state.exit_code != 0)
    }

    fn crashed(&self) -> bool {
        self.main.iter().any(|container| container.state.as_ref().and_then(|state| state.terminated.as_ref()).is_some_and(|state| state.exit_code != 0))
    }

    fn waiting_for(&self, reasons: &[&str]) -> Option<String> {
        let mut waiting = self.containers.iter().filter_map(|container| container.state.as_ref().and_then(|state| state.waiting.as_ref()).and_then(|waiting| waiting.reason.as_deref()));
        waiting.find(|reason| reasons.contains(reason)).map(|reason| reason.to_string())
    }

    fn unscheduled(&self) -> Option<String> {
        let waiting = self.status.conditions.iter().flatten().find(|condition| condition.type_ == "PodScheduled").and_then(|condition| condition.message.as_deref());
        waiting.map(|message| clip(message, SCHEDULING_LIMIT))
    }

    fn outcome(&self, seen: &mut TrialPod, clock: &Clock) -> (PodOutcome, bool) {
        match self.status.phase.as_deref() {
            Some("Succeeded") => (PodOutcome::Completed, true),
            Some("Failed") => {
                if seen.terminated.is_none() {
                    seen.terminated = self.status.reason.clone();
                }
                (PodOutcome::Crashed, true)
            }
            _ if self.crashed() => (PodOutcome::Crashed, true),
            _ if self.waiting_for(&STUCK).is_some() => {
                seen.terminated = self.waiting_for(&STUCK);
                (PodOutcome::Blocked, true)
            }
            _ if seen.ready && self.stays_ready(clock) => (PodOutcome::Healthy, true),
            _ if clock.now < clock.deadline => (PodOutcome::Waiting, false),
            _ if !seen.scheduled => {
                seen.terminated = self.unscheduled();
                (PodOutcome::Unscheduled, true)
            }
            _ if seen.ready => (PodOutcome::Healthy, true),
            _ if self.waiting_for(&PULLING).is_some() => {
                seen.terminated = self.waiting_for(&PULLING);
                (PodOutcome::Blocked, true)
            }
            _ if ports::only_closed(&seen.ports, &self.containers) => (PodOutcome::Running, true),
            _ => (PodOutcome::NotReady, true),
        }
    }
}
