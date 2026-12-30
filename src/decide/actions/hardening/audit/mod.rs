mod allowed;
mod candidates;
mod changes;
mod chart;
mod corrections;
mod difference;
mod effect;
mod ids;
mod leftovers;
mod patch;
mod place;
mod plan;
mod probe;
mod proof;
mod render;
mod syscalls;
mod values;
mod verdict;
mod verify;
mod volumes;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};

use super::provenance::Owned;
use crate::api::{AllowedKey, ValueChange};
use crate::modules::platforms::Deployed;
use crate::tools::posture::{Check, ContainerEvidence, Gap};
use crate::tools::repo::Files;

use allowed::allowed_keys;
use changes::{Bundle, Context};
use corrections::{corrections, writable_tmp};
use ids::{derive_ids, id_notes};
use plan::{Plan, decide, intended};
use probe::probes;
use proof::Proof;
use render::{Rendered, Renderer};
use values::merge;

pub use chart::{Chart, HelmChart};
pub use corrections::{corrected_pull, furnished_pull};
pub use ids::{Images, RegistryImages};
pub use patch::{describe_patch, is_patch, rewrite_patch};
pub use volumes::{empty_volumes, mounts};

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
    pub provable: Option<&'a BTreeSet<Slot>>,
    pub scope: Option<&'a str>,
    pub seccomp_default: bool,
    pub trial: bool,
    pub images: &'a dyn Images,
    pub owned: &'a [Owned],
}

impl Subject<'_> {
    fn covers(&self, workload: &str) -> bool {
        self.scope.is_none_or(|scope| scope == workload)
    }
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
pub enum Correction {
    Id { pull: u64, file: String, key: String, from: String, to: u32 },
    Temporary { pull: u64, workload: String, containers: Vec<String> },
}

impl Correction {
    pub fn pull(&self) -> u64 {
        match self {
            Correction::Id { pull, .. } | Correction::Temporary { pull, .. } => *pull,
        }
    }
}

#[derive(Debug, Default)]
pub struct Audit {
    pub workloads: Vec<String>,
    pub gaps: Vec<Found>,
    pub fixed: Vec<Fixed>,
    pub changes: Vec<ValueChange>,
    pub corrections: Vec<Correction>,
    pub repairs: Vec<ValueChange>,
    pub concerns: Vec<String>,
    pub notes: Vec<String>,
    pub allowed: Vec<AllowedKey>,
    pub waiting: bool,
}

impl Audit {
    fn of(subject: &Subject<'_>, baseline: &Rendered) -> Audit {
        let mut audit = Audit::default();
        for workload in baseline.workloads.iter().filter(|workload| subject.covers(&workload.key())) {
            audit.workloads.push(workload.key());
            let gaps = workload.gaps(&baseline.accounts).into_iter().filter(|gap| !(subject.seccomp_default && gap.check == Check::Seccomp));
            audit.gaps.extend(gaps.map(|gap| Found { workload: workload.key(), gap }));
        }
        audit
    }

    pub fn checks(&self) -> BTreeSet<Check> {
        self.fixed.iter().map(|fixed| fixed.check).collect()
    }

    fn explain(&mut self, subject: &Subject<'_>, plan: &Plan) {
        for concern in plan.concerns.iter().filter(|(slot, _)| subject.covers(&slot.0)).flat_map(|(_, concerns)| concerns) {
            self.concern(concern.clone());
        }
        self.waiting = plan.waiting.iter().any(|slot| subject.covers(&slot.0));
    }

    fn concern(&mut self, concern: String) {
        if !concern.is_empty() && !self.concerns.contains(&concern) {
            self.concerns.push(concern);
        }
    }
}

pub async fn audit(chart: &dyn Chart, subject: &Subject<'_>) -> Result<Audit> {
    let values = subject.deployed.release.merged();
    let mut renderer = Renderer::new(chart, subject.deployed);
    let baseline = renderer.rendered(&values, &[]).await.context("the chart could not be rendered with the release values")?;
    let mut audit = Audit::of(subject, &baseline);
    if audit.workloads.is_empty() {
        audit.notes.extend(subject.scope.map(|scope| format!("The chart renders no {scope}")));
        return Ok(audit);
    }
    let mut plan = decide(&baseline, subject.evidence, subject.provable, subject.seccomp_default, subject.trial);
    let ids = derive_ids(&baseline, subject.images).await;
    audit.notes.extend(id_notes(subject, &baseline, &ids));
    let corrected = corrections(&renderer, subject, &mut audit).await;
    let furnished = writable_tmp(&renderer, subject, &baseline, &mut audit).await;
    let probes = probes(&mut renderer, subject, &values, &baseline, &mut audit).await;
    let mut merged = chart.defaults().clone();
    merge(&mut merged, &values);
    intended(&mut plan, &probes, &merged);
    audit.explain(subject, &plan);
    audit.allowed = allowed_keys(subject, &probes, &baseline, &ids);
    let context = Context { subject, plan: &plan, probes: &probes, baseline: &baseline, merged: &merged, corrected: &corrected.leaves };
    let mut repair = Proof::new(&renderer, &context, &mut audit);
    repair.corrections(&corrected).await;
    repair.corrections(&furnished).await;
    audit.repairs = repair.finish().changes;
    let mut proof = Proof::new(&renderer, &context, &mut audit);
    let leftovers = proof.values().await;
    proof.patches(leftovers).await;
    let Bundle { changes, fixed } = proof.finish();
    (audit.changes, audit.fixed) = (changes, fixed);
    Ok(audit)
}

#[cfg(test)]
mod tests;
