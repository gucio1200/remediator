use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::Value;

use super::changes::{Bundle, Context};
use super::difference::{benign, check_value, expected, stray};
use super::patch::is_patch;
use super::plan::Plan;
use super::render::{Rendered, Renderer};
use super::verdict::covers_tmp;
use super::{CONTAINER_CHECKS, Fixed};
use crate::tools::posture::{self, Check, Workload};
use crate::tools::yamledit;

const STRAY_LIMIT: usize = 3;

impl Rendered {
    pub fn holds(&self, fixed: &Fixed, plan: &Plan) -> bool {
        let Some(workload) = self.workload(&fixed.workload) else {
            return false;
        };
        match &fixed.container {
            None => !workload.automount(&self.accounts),
            Some(name) => workload.posture(name).is_some_and(|posture| {
                let slot = (fixed.workload.clone(), fixed.container.clone());
                posture.compliant(fixed.check) && (fixed.check != Check::ReadOnlyRoot || !plan.tmp.contains(&slot) || covers_tmp(&posture))
            }),
        }
    }
}

pub async fn verify(renderer: &Renderer<'_>, context: &Context<'_>, bundle: &Bundle) -> Result<Rendered, Vec<String>> {
    let subject = context.subject;
    let plan = context.plan;
    let mut files = subject.files.clone();
    for change in &bundle.changes {
        let Some(content) = files.get(&change.file) else {
            return Err(vec![format!("{} is not in the repository", change.file)]);
        };
        match yamledit::set(content, change.document.as_deref(), &change.key, &change.value) {
            Ok(updated) => {
                files.insert(change.file.clone(), updated);
            }
            Err(error) => return Err(vec![format!("{} cannot be written in {}: {error:#}", change.key, change.file)]),
        }
    }
    let Some(changed) = subject.deployed.read(&files) else {
        return Err(vec!["the changed values could not be read".into()]);
    };
    let added: Vec<Value> = bundle.changes.iter().filter(|change| is_patch(change)).filter_map(|change| serde_saphyr::from_str::<Value>(&change.value).ok()).collect();
    let after = match renderer.rendered(&changed.merged(), &added).await {
        Ok(after) => after,
        Err(error) => return Err(vec![format!("the chart could not be rendered with the proposed values: {error:#}")]),
    };
    let mut violations = Vec::new();
    for problem in after.invalid.iter().filter(|problem| !context.baseline.invalid.contains(problem)) {
        violations.push(format!("the proposed change renders a manifest that Kubernetes rejects: {problem}"));
    }
    for fixed in &bundle.fixed {
        if !after.holds(fixed, plan) {
            let target = fixed.container.as_ref().map_or_else(|| fixed.workload.clone(), |name| format!("{name} in {}", fixed.workload));
            violations.push(format!("the proposed change did not set {} for {target}", fixed.check.field().unwrap_or_default()));
        }
    }
    let before: BTreeSet<String> = context.baseline.workloads.iter().map(Workload::key).collect();
    for workload in after.workloads.iter().filter(|workload| !before.contains(&workload.key())) {
        violations.push(format!("the proposed change adds {}", workload.key()));
    }
    for old in &context.baseline.workloads {
        let key = old.key();
        let Some(new) = after.workload(&key) else {
            violations.push(format!("the proposed change removes {key}"));
            continue;
        };
        for container in old.containers() {
            let Some(changed) = new.posture(&container.name) else {
                violations.push(format!("the proposed change removes {} from {key}", container.name));
                continue;
            };
            let previous = posture::posture(&old.pod, container.spec);
            let slot = (key.clone(), Some(container.name.clone()));
            for check in CONTAINER_CHECKS {
                let moved = check_value(check, &previous) != check_value(check, &changed);
                let kept = check == Check::AddedCapabilities && previous.added.iter().all(|capability| changed.added.contains(capability));
                if moved && !kept && !(plan.accepts(check, &slot) && changed.compliant(check)) {
                    violations.push(format!("the proposed change also changes {} of {} in {key}", check.field().unwrap_or_default(), container.name));
                }
            }
            let allowed: BTreeSet<&String> = previous.added.iter().chain(plan.add_back.get(&slot).into_iter().flatten()).collect();
            if changed.added.iter().any(|capability| !allowed.contains(capability)) {
                violations.push(format!("the proposed change adds capabilities to {} in {key}", container.name));
            }
            let mut paths = changed.mounts.clone();
            paths.sort();
            if paths.windows(2).any(|pair| pair[0] == pair[1]) {
                violations.push(format!("the proposed change mounts the same path twice in {} of {key}", container.name));
            }
        }
        let token = old.automount(&context.baseline.accounts) != new.automount(&after.accounts);
        if token && !(plan.accepts(Check::ServiceAccountToken, &(key.clone(), None)) && !new.automount(&after.accounts)) {
            violations.push(format!("the proposed change also changes the service account token of {key}"));
        }
        let old_leaves = old.signature(&context.baseline.accounts);
        let new_leaves = new.signature(&after.accounts);
        for leaf in stray(old, new, &old_leaves, &new_leaves).into_iter().take(STRAY_LIMIT) {
            violations.push(format!("the proposed change also changes {leaf} of {key}"));
        }
        let names: BTreeSet<&String> = old_leaves.keys().chain(new_leaves.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| old_leaves.get(*leaf) != new_leaves.get(*leaf)) {
            let corrected = context.corrected.get(&(key.clone(), leaf.clone())).is_some_and(|id| new_leaves.get(leaf) == Some(id));
            if !expected(leaf) && !benign(leaf, old_leaves.get(leaf), new_leaves.get(leaf), &new_leaves) && !corrected {
                violations.push(format!("the proposed change also changes {leaf} of {key}"));
            }
        }
    }
    if violations.is_empty() { Ok(after) } else { Err(violations) }
}
