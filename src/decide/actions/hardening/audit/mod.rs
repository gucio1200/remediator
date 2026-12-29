mod allowed;
mod candidates;
mod changes;
mod chart;
mod corrections;
mod difference;
mod effect;
mod ids;
mod patch;
mod place;
mod plan;
mod probe;
mod render;
mod values;
mod verdict;
mod verify;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};

use super::provenance::Owned;
use crate::api::{AllowedKey, ValueChange};
use crate::modules::platforms::{Deployed, Patching};
use crate::tools::posture::{self, Check, ContainerEvidence, Gap};
use crate::tools::repo::Files;

use allowed::allowed_keys;
use candidates::{discover, worth};
use changes::{Bundle, Context};
use corrections::corrections;
use ids::derive_ids;
use patch::Leftovers;
use place::{Spot, place, shared};
use plan::{decide, intended};
use probe::{Probed, probe};
use render::{MAX_PROBES, Rendered, Renderer};
use values::merge;
use verify::verify;

pub use chart::{Chart, HelmChart};
pub use corrections::corrected_pull;
pub use ids::{Images, RegistryImages};
pub use patch::{describe_patch, is_patch, rewrite_patch};

const TMP: &str = "/tmp";
const ERROR_LIMIT: usize = 200;
const CONTAINER_CHECKS: [Check; 6] = [Check::Seccomp, Check::RunAsNonRoot, Check::PrivilegeEscalation, Check::Capabilities, Check::AddedCapabilities, Check::ReadOnlyRoot];

const FIXABLE: [Check; 7] = [
    Check::Seccomp,
    Check::RunAsNonRoot,
    Check::PrivilegeEscalation,
    Check::Capabilities,
    Check::AddedCapabilities,
    Check::ReadOnlyRoot,
    Check::ServiceAccountToken,
];

pub type RuntimeEvidence = BTreeMap<String, BTreeMap<String, ContainerEvidence>>;
pub type Slot = (String, Option<String>);

pub struct Subject<'a> {
    pub files: &'a Files,
    pub deployed: &'a Deployed,
    pub evidence: &'a RuntimeEvidence,
    pub scope: Option<&'a str>,
    pub seccomp_default: bool,
    pub trial: bool,
    pub images: &'a dyn Images,
    pub owned: &'a [Owned],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub workload: String,
    pub gap: Gap,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Fixed {
    pub workload: String,
    pub container: Option<String>,
    pub check: Check,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Correction {
    pub pull: u64,
    pub file: String,
    pub key: String,
    pub from: String,
    pub to: u32,
}

#[derive(Debug, Default)]
pub struct Audit {
    pub workloads: Vec<String>,
    pub gaps: Vec<Found>,
    pub fixed: Vec<Fixed>,
    pub changes: Vec<ValueChange>,
    pub corrections: Vec<Correction>,
    pub concerns: Vec<String>,
    pub notes: Vec<String>,
    pub allowed: Vec<AllowedKey>,
    pub waiting: bool,
}

impl Audit {
    pub fn checks(&self) -> BTreeSet<Check> {
        self.fixed.iter().map(|fixed| fixed.check).collect()
    }

    fn concern(&mut self, concern: String) {
        if !concern.is_empty() && !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

pub async fn audit(chart: &dyn Chart, subject: &Subject<'_>) -> Result<Audit> {
    let release = &subject.deployed.release;
    let values = release.merged();
    let mut renderer = Renderer { chart, renderers: subject.deployed.live_renderers.clone(), probes: 0 };
    let baseline = renderer.rendered(&values, &[]).await.context("the chart could not be rendered with the release values")?;
    let in_scope = |workload: &str| subject.scope.is_none_or(|scope| scope == workload);
    let mut audit = Audit::default();
    for workload in baseline.workloads.iter().filter(|workload| in_scope(&workload.key())) {
        audit.workloads.push(workload.key());
        let gaps = workload.gaps(&baseline.accounts).into_iter().filter(|gap| !(subject.seccomp_default && gap.check == Check::Seccomp));
        audit.gaps.extend(gaps.map(|gap| Found { workload: workload.key(), gap }));
    }
    if audit.workloads.is_empty() {
        if let Some(scope) = subject.scope {
            audit.notes.push(format!("The chart renders no {scope}"));
        }
        return Ok(audit);
    }
    let mut plan = decide(&baseline, subject.evidence, subject.seccomp_default, subject.trial);
    let ids = derive_ids(&baseline, subject.images).await;
    for workload in baseline.workloads.iter().filter(|workload| in_scope(&workload.key())) {
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let slot = (workload.key(), Some(container.name.clone()));
            if let Some(found) = ids.get(&slot).filter(|_| !posture.compliant(Check::RootGroup)) {
                audit.notes.push(found.note(&format!("{} in {}", container.name, workload.key())));
            }
        }
    }
    let corrected = corrections(&renderer, subject, &mut audit).await;
    let mut merged = chart.defaults().clone();
    merge(&mut merged, &values);
    let candidates = discover(chart.defaults(), &values, chart.schema());
    let mut probes = Vec::new();
    let mut unprobed = 0;
    for candidate in candidates.into_iter().filter(|candidate| worth(candidate, &baseline)) {
        let found = place(subject.deployed, &candidate.path);
        let spot = found.clone().map(|place| Spot::at(place, subject.files, &candidate.path));
        let shared = found.as_ref().ok().zip(spot.as_ref().ok()).is_some_and(|(place, spot)| shared(subject.files, place, &spot.key));
        match probe(&mut renderer, &values, &baseline, &candidate).await {
            Some(effect) => probes.push(Probed { candidate, effect, shared, spot }),
            None => unprobed += 1,
        }
    }
    if unprobed > 0 {
        audit.notes.push(format!("{unprobed} more values keys were not tried because the render budget of {MAX_PROBES} was spent"));
    }
    intended(&mut plan, &probes, &merged);
    let mut targets: BTreeMap<Check, BTreeSet<Slot>> = BTreeMap::new();
    for found in audit.gaps.iter().filter(|found| FIXABLE.contains(&found.gap.check)) {
        let slot = (found.workload.clone(), found.gap.container.clone());
        if plan.accepts(found.gap.check, &slot) {
            targets.entry(found.gap.check).or_default().insert(slot);
        }
    }
    let concerns: Vec<String> = plan.concerns.iter().filter(|(slot, _)| in_scope(&slot.0)).flat_map(|(_, concerns)| concerns.clone()).collect();
    for concern in concerns {
        audit.concern(concern);
    }
    audit.waiting = plan.waiting.iter().any(|slot| in_scope(&slot.0));
    audit.allowed = allowed_keys(subject, &probes, &baseline, &ids);
    let context = Context { subject, plan: &plan, probes: &probes, baseline: &baseline, merged: &merged, corrected: &corrected.leaves };
    let mut accepted = Bundle::default();
    let mut current: Option<Rendered> = None;
    let mut leftovers = Leftovers::new();
    for check in FIXABLE {
        let Some(slots) = targets.get(&check) else {
            continue;
        };
        let (steps, mut uncovered, blocked) = context.steps(check, slots);
        for step in steps {
            let trial = accepted.merged(&step);
            match verify(&renderer, &context, &trial).await {
                Ok(after) => {
                    accepted = trial;
                    current = Some(after);
                }
                Err(violations) => {
                    for violation in violations {
                        audit.concern(violation);
                    }
                    uncovered.extend(step.fixed.iter().filter(|fixed| fixed.check == check).map(|fixed| (fixed.workload.clone(), fixed.container.clone())));
                }
            }
        }
        for (workload, container) in uncovered {
            let fixed = Fixed { workload: workload.clone(), container: container.clone(), check };
            if current.as_ref().is_some_and(|after| after.holds(&fixed, &plan)) {
                accepted.fixed.push(fixed);
                continue;
            }
            let reasons = blocked.get(&(workload.clone(), container.clone())).filter(|_| matches!(subject.deployed.patching, Patching::Refused(_)));
            if let Some(reasons) = reasons {
                for reason in reasons {
                    audit.concern(reason.clone());
                }
                continue;
            }
            leftovers.entry(workload).or_default().entry(container).or_default().insert(check);
        }
    }
    let (patches, uncovered) = context.patches(leftovers);
    for concern in uncovered {
        audit.concern(concern);
    }
    if !patches.changes.is_empty() {
        let trial = accepted.merged(&patches);
        match verify(&renderer, &context, &trial).await {
            Ok(_) => accepted = trial,
            Err(violations) => {
                for violation in violations {
                    audit.concern(violation);
                }
            }
        }
    }
    if !corrected.bundle.changes.is_empty() {
        let trial = accepted.merged(&corrected.bundle);
        match verify(&renderer, &context, &trial).await {
            Ok(_) => {
                accepted = trial;
                audit.corrections = corrected.found;
            }
            Err(violations) => {
                for violation in violations {
                    audit.concern(violation);
                }
            }
        }
    }
    accepted.fixed.sort();
    accepted.fixed.dedup();
    audit.changes = accepted.changes;
    audit.fixed = accepted.fixed;
    Ok(audit)
}

#[cfg(test)]
mod tests;
