use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::candidates::{Origin, Shape};
use super::probe::Probed;
use super::render::Rendered;
use super::verdict::{Extra, token_verdict, verdict};
use super::{CONTAINER_CHECKS, RuntimeEvidence, Slot};
use crate::modules::platforms::release::{dotted, pointer};
use crate::tools::posture::{self, Check};
use crate::tools::trial;

#[derive(Default)]
pub struct Plan {
    pub safe: BTreeMap<Check, BTreeSet<Slot>>,
    pub add_back: BTreeMap<Slot, BTreeSet<String>>,
    pub tmp: BTreeSet<Slot>,
    pub concerns: BTreeMap<Slot, Vec<String>>,
    pub waiting: BTreeSet<Slot>,
}

impl Plan {
    pub fn accepts(&self, check: Check, slot: &Slot) -> bool {
        self.safe.get(&check).is_some_and(|slots| slots.contains(slot))
    }
}

pub fn decide(rendered: &Rendered, evidence: &RuntimeEvidence, seccomp_default: bool, tried: bool) -> Plan {
    let mut plan = Plan::default();
    for workload in &rendered.workloads {
        let key = workload.key();
        if tried && let Some(reason) = trial::pod_spec(&workload.pod).ok().and_then(|spec| trial::untrialable(&spec)) {
            plan.concerns.entry((key.clone(), None)).or_default().push(format!("{key} cannot be tried in the cluster: {reason}"));
            continue;
        }
        let profiles = evidence.get(&key);
        let mut seen = Vec::new();
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            let found = profiles.and_then(|profiles| profiles.get(&container.name));
            seen.push((container.name.clone(), found));
            for check in CONTAINER_CHECKS.into_iter().filter(|check| !posture.compliant(*check) && !(seccomp_default && *check == Check::Seccomp)) {
                match verdict(check, &format!("{} in {key}", container.name), &posture, found) {
                    Ok(extra) => {
                        plan.safe.entry(check).or_default().insert(slot.clone());
                        match extra {
                            Extra::AddBack(capabilities) if !capabilities.is_empty() => {
                                plan.add_back.insert(slot.clone(), capabilities);
                            }
                            Extra::Tmp => {
                                plan.tmp.insert(slot.clone());
                            }
                            _ => {}
                        }
                    }
                    Err(refusal) => {
                        if refusal.waiting {
                            plan.waiting.insert(slot.clone());
                        }
                        plan.concerns.entry(slot.clone()).or_default().push(refusal.reason);
                    }
                }
            }
        }
        if workload.automount(&rendered.accounts) {
            let slot = (key.clone(), None);
            match token_verdict(workload, &seen) {
                Ok(()) => {
                    plan.safe.entry(Check::ServiceAccountToken).or_default().insert(slot);
                }
                Err(refusal) => {
                    if refusal.waiting {
                        plan.waiting.insert(slot.clone());
                    }
                    plan.concerns.entry(slot).or_default().push(refusal.reason);
                }
            }
        }
    }
    plan
}

pub fn intended(plan: &mut Plan, probes: &[Probed], merged: &Value) {
    for probed in probes.iter().filter(|probed| probed.candidate.shape == Shape::PodField && probed.candidate.origin == Origin::Release) {
        let field = probed.candidate.path.last().map(String::as_str).unwrap_or_default();
        let enabled = merged.pointer(&pointer(&probed.candidate.path)).and_then(Value::as_bool) == Some(true);
        let Some(effect) = probed.effect.as_ref().filter(|_| enabled && matches!(field, "automountServiceAccountToken" | "automount")) else {
            continue;
        };
        for slot in effect.changed(Check::ServiceAccountToken) {
            if plan.safe.get_mut(&Check::ServiceAccountToken).is_some_and(|slots| slots.remove(&slot)) {
                plan.concerns.entry(slot.clone()).or_default().push(format!("the values of the release set {} to true for {}", dotted(&probed.candidate.path), slot.0));
            }
        }
    }
}
