use std::collections::BTreeSet;

use serde_json::Value;

use super::changes::{Bundle, Context};
use super::difference::{benign, check_value, expected, stray};
use super::patch::is_patch;
use super::plan::Plan;
use super::render::{Rendered, Renderer};
use super::verdict::covers_tmp;
use super::{CONTAINER_CHECKS, Fixed, Subject};
use crate::tools::posture::{self, Check, Container, Posture, Workload};
use crate::tools::repo::Files;
use crate::tools::yamledit;

const STRAY_LIMIT: usize = 3;

pub async fn verify(renderer: &Renderer<'_>, context: &Context<'_>, bundle: &Bundle) -> Result<Rendered, Vec<String>> {
    let after = applied(renderer, context.subject, bundle).await.map_err(|error| vec![error])?;
    let violations = violations(context, bundle, &after);
    if violations.is_empty() { Ok(after) } else { Err(violations) }
}

async fn applied(renderer: &Renderer<'_>, subject: &Subject<'_>, bundle: &Bundle) -> Result<Rendered, String> {
    let files = written(subject.files, bundle)?;
    let changed = subject.deployed.read(&files).ok_or("the changed values could not be read")?;
    let added: Vec<Value> = bundle.changes.iter().filter(|change| is_patch(change)).filter_map(|change| serde_saphyr::from_str::<Value>(&change.value).ok()).collect();
    renderer.rendered(&changed.merged(), &added).await.map_err(|error| format!("the chart could not be rendered with the proposed values: {error:#}"))
}

fn written(files: &Files, bundle: &Bundle) -> Result<Files, String> {
    let mut files = files.clone();
    for change in &bundle.changes {
        let content = files.get(&change.file).ok_or_else(|| format!("{} is not in the repository", change.file))?;
        let updated = yamledit::set(content, change.document.as_deref(), &change.key, &change.value)
            .map_err(|error| format!("{} cannot be written in {}: {error:#}", change.key, change.file))?;
        files.insert(change.file.clone(), updated);
    }
    Ok(files)
}

fn violations(context: &Context<'_>, bundle: &Bundle, after: &Rendered) -> Vec<String> {
    let baseline = context.baseline;
    let mut violations = Vec::new();
    for problem in after.invalid.iter().filter(|problem| !baseline.invalid.contains(problem)) {
        violations.push(format!("the proposed change renders a manifest that Kubernetes rejects: {problem}"));
    }
    for fixed in bundle.fixed.iter().filter(|fixed| !after.holds(fixed, context.plan)) {
        let target = fixed.container.as_ref().map_or_else(|| fixed.workload.clone(), |name| format!("{name} in {}", fixed.workload));
        violations.push(format!("the proposed change did not set {} for {target}", fixed.check.field().unwrap_or_default()));
    }
    let before: BTreeSet<String> = baseline.workloads.iter().map(Workload::key).collect();
    for workload in after.workloads.iter().filter(|workload| !before.contains(&workload.key())) {
        violations.push(format!("the proposed change adds {}", workload.key()));
    }
    for old in &baseline.workloads {
        match after.workload(&old.key()) {
            Some(new) => violations.extend(Pair { context, after, key: old.key(), old, new }.violations()),
            None => violations.push(format!("the proposed change removes {}", old.key())),
        }
    }
    violations
}

struct Pair<'a> {
    context: &'a Context<'a>,
    after: &'a Rendered,
    key: String,
    old: &'a Workload,
    new: &'a Workload,
}

impl Pair<'_> {
    fn violations(&self) -> Vec<String> {
        let mut violations = Vec::new();
        for container in self.old.containers() {
            match self.new.posture(&container.name) {
                Some(changed) => violations.extend(self.container(&container, &changed)),
                None => violations.push(format!("the proposed change removes {} from {}", container.name, self.key)),
            }
        }
        violations.extend(self.token());
        violations.extend(self.leaves());
        violations
    }

    fn container(&self, container: &Container<'_>, changed: &Posture) -> Vec<String> {
        let (key, name, plan) = (&self.key, &container.name, self.context.plan);
        let slot = (key.clone(), Some(name.clone()));
        let previous = posture::posture(&self.old.pod, container.spec);
        let mut violations = Vec::new();
        for check in CONTAINER_CHECKS {
            let moved = check_value(check, &previous) != check_value(check, changed);
            let kept = check == Check::AddedCapabilities && previous.added.iter().all(|capability| changed.added.contains(capability));
            if moved && !kept && !(plan.accepts(check, &slot) && changed.compliant(check)) {
                violations.push(format!("the proposed change also changes {} of {name} in {key}", check.field().unwrap_or_default()));
            }
        }
        let allowed: BTreeSet<&String> = previous.added.iter().chain(plan.add_back.get(&slot).into_iter().flatten()).collect();
        if changed.added.iter().any(|capability| !allowed.contains(capability)) {
            violations.push(format!("the proposed change adds capabilities to {name} in {key}"));
        }
        let mut paths = changed.mounts.clone();
        paths.sort();
        if paths.windows(2).any(|pair| pair[0] == pair[1]) {
            violations.push(format!("the proposed change mounts the same path twice in {name} of {key}"));
        }
        violations
    }

    fn token(&self) -> Option<String> {
        let mounted = self.new.automount(&self.after.accounts);
        let moved = self.old.automount(&self.context.baseline.accounts) != mounted;
        let wanted = self.context.plan.accepts(Check::ServiceAccountToken, &(self.key.clone(), None)) && !mounted;
        (moved && !wanted).then(|| format!("the proposed change also changes the service account token of {}", self.key))
    }

    fn leaves(&self) -> Vec<String> {
        let before = self.old.signature(&self.context.baseline.accounts);
        let after = self.new.signature(&self.after.accounts);
        let mut found = stray(self.old, self.new, &before, &after);
        found.truncate(STRAY_LIMIT);
        let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
        for leaf in names.into_iter().filter(|leaf| before.get(*leaf) != after.get(*leaf)) {
            let corrected = self.context.corrected.get(&(self.key.clone(), leaf.clone())).is_some_and(|id| after.get(leaf) == Some(id));
            if !expected(leaf) && !benign(leaf, before.get(leaf), after.get(leaf), &after) && !corrected {
                found.push(leaf.clone());
            }
        }
        found.into_iter().map(|leaf| format!("the proposed change also changes {leaf} of {}", self.key)).collect()
    }
}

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
