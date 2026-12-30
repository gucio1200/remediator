pub mod audit;
mod controls;
pub mod ladder;
mod manifest;
pub mod node_defaults;
mod observed;
pub mod provenance;
pub mod release;
mod review;
mod site;
pub mod text;
mod yaml;

use anyhow::anyhow;
use async_trait::async_trait;
use serde_json::Value;
use tracing::info;

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Candidate, Decision, Location, LocationForm, ObjectRef, RemediationOption, TargetType, ValueChange};
use crate::modules::platforms::release::charted;
use crate::tools::repo::Files;
use crate::tools::trial;
use crate::tools::workload::{self, View};

use controls::{needs_container_names, needs_containers, relevant_controls};
use manifest::{Facts, plan};
use release::{collect_evidence, provable, release_options};
use text::{body, release_body, release_rendered, rendered};

pub struct Hardening;

#[async_trait]
impl ActionModule for Hardening {
    fn kind(&self) -> ActionKind {
        ActionKind::Hardening
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        if let Some(owner) = input.target.release.as_ref().filter(|_| input.target.kind == TargetType::Release) {
            let open = input.findings.iter().any(|finding| !finding.controls.is_empty());
            return if open { release_options(input, owner, None).await } else { Ok(Vec::new()) };
        }
        let Some(workload) = input.target.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let controls = relevant_controls(input.findings);
        if controls.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(owner) = helm_owner(input.locations) {
            return if input.policy.spec.sources.values_audit.enabled { Ok(Vec::new()) } else { release_options(input, owner, Some(workload)).await };
        }
        if input.policy.spec.trial.enabled
            && let Some(reason) = workload::readable(&input.ctx.client, workload).await.as_ref().and_then(untrialable)
        {
            info!(workload = %workload.name, namespace = %workload.namespace, "no hardening option: the pod cannot be tried in the cluster: {reason}");
            return Ok(Vec::new());
        }
        let mut live = None;
        if needs_container_names(&controls) {
            live = workload::readable(&input.ctx.client, workload).await;
        }
        let mut containers = audit::RuntimeEvidence::new();
        if needs_containers(&controls) {
            containers = collect_evidence(&input.ctx.client, std::iter::once(workload)).await;
        }
        let provable = provable(input, std::iter::once(workload)).await?.map(|slots| slots.into_iter().filter_map(|(_, container)| container).collect());
        let facts = Facts {
            workload,
            locations: input.locations,
            files: &input.snapshot.files,
            evidence: input.evidence,
            live: live.as_ref(),
            containers: &containers,
            provable,
        };
        Ok(plan(&controls, &facts))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        let (name, release) = match (input.target.release.as_ref(), input.target.workload.as_ref()) {
            (Some(release), _) => (release.name.as_str(), true),
            (None, Some(workload)) => (workload.name.as_str(), helm_owner(input.locations).is_some()),
            (None, None) => return Err(anyhow!("the remediation has no workload target")),
        };
        let hosts = input.ctx.hosts().await?;
        let strict = if release { release_rendered(name, option, decision, &hosts)? } else { rendered(name, option, decision, &hosts)? };
        let describe = |changes: &[ValueChange]| if release { release_body(name, changes, &option.changes) } else { body(name, changes) };
        Ok(laddered(strict, &input.snapshot.files, describe))
    }
}

fn laddered(strict: Rendered, files: &Files, describe: impl Fn(&[ValueChange]) -> anyhow::Result<String>) -> Rendered {
    let fallbacks = ladder::rungs(&strict.changes, files)
        .into_iter()
        .skip(1)
        .filter_map(|rung| Some(Candidate { name: rung.name.into(), body: describe(&rung.changes).ok()?, changes: rung.changes, ..Candidate::default() }))
        .collect();
    Rendered { candidate: ladder::STRICT.into(), fallbacks, ..strict }
}

fn untrialable(object: &Value) -> Option<String> {
    trial::untrialable(&trial::pod_spec(View::of(object)?.pod).ok()?)
}

fn helm_owner(locations: &[Location]) -> Option<&ObjectRef> {
    if locations.iter().any(|location| location.form == LocationForm::Manifest) {
        return None;
    }
    locations.iter().filter(|location| charted(location)).find_map(|location| location.owner.as_ref())
}

#[cfg(test)]
mod tests;
