use std::collections::BTreeSet;

use anyhow::{Context as _, ensure};
use tracing::info;

use super::{audit, provenance};
use crate::api::{ActionKind, ObjectRef, PageKind, RemediationOption, WorkloadRef};
use crate::context::Context;
use crate::decide::actions::Input;
use crate::decide::evidence::{pages, runtime};
use crate::modules::forges::Merged;
use crate::modules::platforms::{self, Deployed, Release};
use crate::tools::posture::Check;
use crate::tools::repo::Files;
use crate::tools::text::clip;
use crate::tools::trial;
use crate::tools::workload::{self, View};

const NOTE_LIMIT: usize = 12;
const ERROR_LIMIT: usize = 200;
const RELEASE_GUIDANCE: &str = "allowedKeys lists the values keys that a render of the chart showed to change the pod or container securityContext or the service account token of this release; change only fields under those keys";

pub async fn release_options(input: &Input<'_>, owner: &ObjectRef, workload: Option<&WorkloadRef>) -> anyhow::Result<Vec<RemediationOption>> {
    let found = audited(input, owner, workload).await.inspect_err(|error| {
        info!(release = %owner.name, namespace = %owner.namespace.as_deref().unwrap_or_default(), "no hardening option: {error:#}");
    })?;
    Ok(audit_options(workload.map_or(&owner.name, |workload| &workload.name), &found))
}

async fn audited(input: &Input<'_>, owner: &ObjectRef, workload: Option<&WorkloadRef>) -> anyhow::Result<audit::Audit> {
    let (client, files) = (&input.ctx.client, &input.snapshot.files);
    let deployed = platforms::release(Some(client), &input.policy.spec.repository, files, owner).await?;
    let mut deployed = deployed.with_context(|| format!("{} {} is not in the repository", owner.kind, owner.name))?;
    platforms::share(client, &input.policy.spec.repository, files, &mut deployed).await?;
    let workloads: BTreeSet<WorkloadRef> = match workload {
        Some(workload) => BTreeSet::from([workload.clone()]),
        None => input.findings.iter().flat_map(|finding| finding.workloads.iter().cloned()).collect(),
    };
    let known = Known { evidence: collect_evidence(client, workloads.iter()).await, provable: provable(input, workloads.iter()).await? };
    let scope = workload.map(|workload| format!("{}/{}", workload.kind, workload.name));
    let (merged, unread) = merged_pulls(input, &deployed.release).await;
    let mut found = audit_release(&deployed, files, &known, scope.as_deref(), mode(input), &merged).await?;
    if let Some(scope) = scope {
        ensure!(!found.workloads.is_empty(), "the chart renders no {scope}");
    }
    found.notes.extend(unread);
    Ok(found)
}

fn mode(input: &Input<'_>) -> Mode {
    Mode { seccomp_default: input.policy.spec.sources.seccomp_default, trial: input.policy.spec.trial.enabled }
}

async fn merged_pulls(input: &Input<'_>, release: &Release) -> (Vec<Merged>, Option<String>) {
    let prefix = &input.policy.spec.repository.branch_prefix;
    let paths: Vec<String> = release.sources.iter().map(|source| source.place.file.clone()).collect();
    if prefix.is_empty() || paths.is_empty() {
        return (Vec::new(), None);
    }
    let branch = format!("{prefix}{}", input.name);
    let read = async { input.ctx.forge(input.policy).await?.merged(&branch, &paths).await };
    match read.await {
        Ok(merged) => (merged, None),
        Err(error) => {
            let reason = clip(&format!("{error:#}"), ERROR_LIMIT);
            (Vec::new(), Some(format!("The pull requests merged from {branch} could not be read, so no run-as id they set is corrected: {reason}")))
        }
    }
}

pub async fn collect_evidence<'w>(client: &kube::Client, workloads: impl Iterator<Item = &'w WorkloadRef>) -> audit::RuntimeEvidence {
    let api = runtime::ApiServer::read(client).await.ok();
    let mut evidence = audit::RuntimeEvidence::new();
    for workload in workloads {
        let reference = WorkloadRef { container: None, ..workload.clone() };
        if let Ok(found) = runtime::container_evidence(client, &reference, api.as_ref()).await {
            evidence.entry(format!("{}/{}", reference.kind, reference.name)).or_default().extend(found);
        }
    }
    evidence
}

pub async fn provable<'w>(input: &Input<'_>, workloads: impl Iterator<Item = &'w WorkloadRef>) -> anyhow::Result<Option<BTreeSet<audit::Slot>>> {
    if !input.policy.spec.trial.enabled || input.ctx.settings.trial_looks.is_none() {
        return Ok(None);
    }
    let mut found = BTreeSet::new();
    for workload in workloads {
        let reference = WorkloadRef { container: None, ..workload.clone() };
        found.extend(opened(input.ctx, &reference).await?.into_iter().map(|container| (format!("{}/{}", reference.kind, reference.name), Some(container))));
    }
    Ok(Some(found))
}

async fn opened(ctx: &Context, reference: &WorkloadRef) -> anyhow::Result<BTreeSet<String>> {
    let live = workload::readable(&ctx.client, reference).await;
    let Some(spec) = live.as_ref().and_then(|live| trial::pod_spec(View::of(live)?.pod).ok()) else {
        return Ok(BTreeSet::new());
    };
    let found = pages::pages(ctx, reference, &spec).await.with_context(|| format!("read which pages {} {} serves", reference.kind, reference.name))?;
    Ok(found.into_iter().filter(|opening| opening.page.kind == PageKind::Web).map(|opening| opening.container).collect())
}

#[derive(Debug, Default)]
pub struct Known {
    pub evidence: audit::RuntimeEvidence,
    pub provable: Option<BTreeSet<audit::Slot>>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Mode {
    pub seccomp_default: bool,
    pub trial: bool,
}

pub async fn audit_release(
    deployed: &Deployed,
    files: &Files,
    known: &Known,
    scope: Option<&str>,
    mode: Mode,
    merged: &[Merged],
) -> anyhow::Result<audit::Audit> {
    let release = &deployed.release;
    let chart = release.chart.as_ref().with_context(|| format!("the chart of {} {} is not known", release.owner.kind, release.owner.name))?;
    let helm = audit::HelmChart::pull(chart, &release.name, &release.namespace).await?.skipping_schema(release.skip_schema);
    let images = audit::RegistryImages::new();
    let owned = provenance::owned(release, merged);
    let subject = audit::Subject {
        files,
        deployed,
        evidence: &known.evidence,
        provable: known.provable.as_ref(),
        scope,
        seccomp_default: mode.seccomp_default,
        trial: mode.trial,
        images: &images,
        owned: &owned,
    };
    audit::audit(&helm, &subject).await
}

fn check_ids(checks: impl IntoIterator<Item = Check>) -> String {
    let ids: BTreeSet<&str> = checks.into_iter().map(Check::id).collect();
    ids.into_iter().collect::<Vec<_>>().join("+")
}

pub fn correction_ids(corrections: &[audit::Correction]) -> String {
    let ids: BTreeSet<&str> = corrections
        .iter()
        .map(|correction| match correction {
            audit::Correction::Id { .. } => "corrected-ids",
            audit::Correction::Temporary { .. } => "writable-tmp",
        })
        .collect();
    ids.into_iter().collect::<Vec<_>>().join("+")
}

fn describe_correction(correction: &audit::Correction) -> String {
    match correction {
        audit::Correction::Id { pull, key, from, to, .. } => format!("Sets {} from {from} to {to}, the id its evidence gives, as a correction of PR #{pull}", platforms::values_key(key)),
        audit::Correction::Temporary { pull, workload, containers } => format!("Mounts an empty volume on /tmp for {} in {workload}, because PR #{pull} made the root filesystem read-only", containers.join(", ")),
    }
}

fn describe_fixed(fixed: &audit::Fixed) -> String {
    let field = fixed.check.field().unwrap_or_default();
    match &fixed.container {
        Some(container) => format!("{field} for {container} in {}", fixed.workload),
        None => format!("{field} for {}", fixed.workload),
    }
}

pub fn audit_options(name: &str, found: &audit::Audit) -> Vec<RemediationOption> {
    let fixed: BTreeSet<(&str, Option<&str>, Check)> = found.fixed.iter().map(|fixed| (fixed.workload.as_str(), fixed.container.as_deref(), fixed.check)).collect();
    let open: Vec<&audit::Found> = found
        .gaps
        .iter()
        .filter(|item| !matches!(item.gap.check, Check::Resources | Check::ReadOnlyRoot) && !fixed.contains(&(item.workload.as_str(), item.gap.container.as_deref(), item.gap.check)))
        .collect();
    let mut options = Vec::new();
    if !found.repairs.is_empty() {
        let pulls: BTreeSet<u64> = found.corrections.iter().map(audit::Correction::pull).collect();
        options.push(RemediationOption {
            id: format!("harden:{}", correction_ids(&found.corrections)),
            action: ActionKind::Hardening,
            changes: found.repairs.clone(),
            notes: found.corrections.iter().take(NOTE_LIMIT).map(describe_correction).collect(),
            rank: 5,
            corrects: pulls.into_iter().collect(),
            ..RemediationOption::default()
        });
    }
    if !found.changes.is_empty() {
        let checks = found.checks();
        let fields: Vec<&str> = checks.iter().filter_map(|check| check.field()).collect();
        let mut notes = vec![format!("Sets {} for {name} without an analyst; a render of the chart with the new values confirmed every setting", fields.join(", "))];
        notes.extend(found.fixed.iter().take(NOTE_LIMIT).map(describe_fixed));
        options.push(RemediationOption {
            id: format!("harden:{}", check_ids(checks)),
            action: ActionKind::Hardening,
            changes: found.changes.clone(),
            notes,
            rank: 10,
            ..RemediationOption::default()
        });
    }
    if !open.is_empty() && !found.allowed.is_empty() {
        let mut notes = vec![RELEASE_GUIDANCE.to_string()];
        notes.extend(found.concerns.iter().take(NOTE_LIMIT).cloned());
        notes.extend(open.iter().take(NOTE_LIMIT).map(|item| format!("{}: {}", item.workload, item.gap.detail)));
        if found.waiting {
            notes.push("Some runtime profiles are not complete yet; waiting lets the research decide more settings without an analyst".into());
        }
        notes.extend(found.notes.iter().cloned());
        let checks: BTreeSet<Check> = open.iter().map(|item| item.gap.check).chain(found.checks()).collect();
        options.push(RemediationOption {
            id: format!("harden-review:{}", check_ids(checks)),
            action: ActionKind::Hardening,
            requires_analyst: true,
            changes: found.changes.clone(),
            notes,
            rank: 15,
            allowed_keys: found.allowed.clone(),
            ..RemediationOption::default()
        });
    }
    options
}
