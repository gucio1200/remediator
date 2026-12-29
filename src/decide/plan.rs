use anyhow::{Context as _, Result};

use super::investigate::files_hash;
use crate::api::{Finding, Known, Proposal, Reason, Remediation, RemediationPolicy, RemediationStatus, Research};
use crate::context::Context;
use crate::find::known::Round;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Start,
    Missing,
    Mode,
    Changed,
    Due,
    Rebuilt,
    Sources,
    Files,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Current,
    Outdated,
    Dropped,
}

pub async fn plan(ctx: &Context, policy: &RemediationPolicy, proposal: &Proposal) -> Result<Plan> {
    let name = &proposal.spec.remediation;
    let Some(remediation) = ctx.api::<Remediation>().get_opt(name).await.with_context(|| format!("read remediation {name}"))? else {
        return Ok(Plan::Current);
    };
    let status = remediation.status.clone().unwrap_or_default();
    match status.state() {
        Reason::Testing | Reason::Open => {}
        reason if reason.phase().settled() => return Ok(Plan::Dropped),
        _ => return Ok(Plan::Outdated),
    }
    let findings = remediation.spec.findings.unwrap_or_default();
    if findings.is_empty() {
        let opened = proposal.status.as_ref().is_some_and(|status| status.pull_request.is_some());
        return Ok(if opened { Plan::Current } else { Plan::Outdated });
    }
    let cause = outdated(ctx, policy, name, &status, &findings, &round(&status, &findings)).await?;
    Ok(if cause.is_some() { Plan::Outdated } else { Plan::Current })
}

pub fn round(status: &RemediationStatus, findings: &[Finding]) -> Round {
    match status.state() {
        Reason::Testing | Reason::Open => Round::new(Known::of(findings), &status.rejected),
        _ => Round::next(status.known.as_ref(), findings, &status.rejected),
    }
}

pub fn stale(ctx: &Context, policy: &RemediationPolicy, status: &RemediationStatus, findings: &[Finding], round: &Round) -> Option<Cause> {
    let rebuilt = ctx.settings.build.as_ref().is_some_and(|build| status.build.as_ref() != Some(build));
    if findings.is_empty() {
        None
    } else if status.seed.as_ref() != Some(&round.seed) {
        Some(Cause::Changed)
    } else if status.sources.as_deref().is_some_and(|planned| planned != policy.spec.fingerprint()) {
        Some(Cause::Sources)
    } else {
        rebuilt.then_some(Cause::Rebuilt)
    }
}

pub async fn outdated(ctx: &Context, policy: &RemediationPolicy, name: &str, status: &RemediationStatus, findings: &[Finding], round: &Round) -> Result<Option<Cause>> {
    let cause = stale(ctx, policy, status, findings, round);
    if cause.is_some() || findings.is_empty() {
        return Ok(cause);
    }
    let research = ctx.api::<Research>().get_opt(name).await?;
    let Some((planned, locations)) = research.and_then(|research| research.status).and_then(|status| Some((status.files_hash?, status.locations))) else {
        return Ok(None);
    };
    let snapshot = ctx.snapshot(policy).await?;
    Ok((files_hash(&snapshot.files, &locations) != Some(planned)).then_some(Cause::Files))
}
