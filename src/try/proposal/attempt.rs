use std::ops::ControlFlow;
use std::time::Duration;

use anyhow::Result;
use kube::api::DeleteParams;
use tracing::warn;

use super::gate::{Gate, applied, branch_problems, count, gate, screen, verdict};
use super::kustomize::{Kustomize, Render};
use super::pull::{Followed, failed_before, finished, followed, keep, label, retire};
use super::trials::{self, MAX_WORKLOADS, Outcome, Pair, Templates};
use super::{OUTDATED, POLL, RETRY, TRIAL_POLL, policed, settle};
use crate::api::{
    GateCheck, Mode, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicy, RemediationPolicySpec, RepositorySpec, Trial, TrialPhase,
    TrialResult, TrialSettings,
};
use crate::base::current;
use crate::base::metrics::CheckLabels;
use crate::context::Context;
use crate::decide::plan::{self, Plan};
use crate::modules::forges::{Checks, Forge, Refused};
use crate::r#try::rejections::{self, APPLIED, DROPPED, UNNEEDED, WITHDRAWN};
use crate::tools::repo::Files;
use crate::tools::sanitize::Hosts;

pub const SLOT_WAIT: Duration = Duration::from_secs(1800);
pub const RECHECK: Duration = Duration::from_secs(15);
const SCHEMA: &str = "schema";
const REPLAN_POLL: Duration = Duration::from_secs(30);

pub async fn evaluate(ctx: &Context, proposal: &Proposal, status: &mut ProposalStatus) -> Option<Duration> {
    let previous = std::mem::take(&mut status.trials);
    let followed = followed(proposal, status);
    *status = ProposalStatus { observed_generation: proposal.metadata.generation, ..ProposalStatus::default() };
    let wait = match attempt(ctx, proposal, followed.as_ref(), status).await {
        Ok(wait) => {
            abandon(ctx, &previous, &status.trials).await;
            wait
        }
        Err(error) => setback(status, &error),
    };
    match followed {
        Some(followed) if status.pull_request.is_none() && failed_before(proposal, status) => {
            retire(ctx, proposal, followed, status, wait, WITHDRAWN, "with a candidate that failed its trial was closed").await
        }
        Some(followed) if status.phase == ProposalPhase::Unneeded => {
            let comment = format!("{}.", status.message.as_deref().unwrap_or(DROPPED));
            retire(ctx, proposal, followed, status, wait, &comment, "was closed").await
        }
        Some(followed) if status.pull_request.is_none() => keep(status, followed.pull, wait),
        _ => wait,
    }
}

async fn abandon(ctx: &Context, previous: &[TrialResult], current: &[TrialResult]) {
    let api = ctx.api::<Trial>();
    let unused = previous.iter().filter(|record| !record.trial.is_empty() && !record.phase.settled() && current.iter().all(|kept| kept.trial != record.trial));
    for record in unused {
        match api.delete(&record.trial, &DeleteParams::default()).await {
            Ok(_) => {}
            Err(kube::Error::Api(response)) if response.code == 404 => {}
            Err(error) => warn!(trial = %record.trial, error = %error, "a trial the proposal no longer waits for could not be deleted"),
        }
    }
}

pub fn setback(status: &mut ProposalStatus, error: &anyhow::Error) -> Option<Duration> {
    if error.downcast_ref::<Refused>().is_some() {
        settle(status, ProposalPhase::Failed, format!("{error:#}"));
        return None;
    }
    settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: {error:#}"));
    Some(RETRY)
}

pub async fn attempt(ctx: &Context, proposal: &Proposal, followed: Option<&Followed>, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let spec = &proposal.spec;
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    let hosts = ctx.hosts().await?;
    if let Some(number) = spec.revert_of {
        return revert(spec, number, forge.as_ref(), &hosts, status).await;
    }
    if misconfigured(&spec.branch, &policy.spec.repository, status) {
        return Ok(None);
    }
    let held = held_back(spec, &policy.spec);
    let spec = held.as_ref().unwrap_or(spec);
    status.sources = Some(policy.spec.fingerprint());
    let Some(policed) = policed(spec, &policy.spec) else {
        settle(status, ProposalPhase::Unneeded, UNNEEDED.into());
        return Ok(None);
    };
    let spec = &policed;
    let opening = Opening { ctx, proposal, followed, policy: &policy, forge: forge.as_ref() };
    let waits = proposal.status.as_ref().is_some_and(|before| before.phase == ProposalPhase::Outdated && current(proposal, before.observed_generation));
    if waits && let ControlFlow::Break(wait) = opening.planned(status).await? {
        return Ok(wait);
    }
    let snapshot = ctx.snapshot(&policy).await?;
    if applied(spec, &snapshot.files) {
        settle(status, ProposalPhase::Unneeded, APPLIED.into());
        return Ok(None);
    }
    if finished(ctx, followed, status).await? {
        return Ok(None);
    }
    let renderer = Kustomize::new(ctx);
    let templates = trials::Cluster::new(ctx, &spec.remediation).await?;
    if spec.dry_run {
        let gate = checked(ctx, spec, &snapshot.files, &policy, &renderer).await?;
        let (gate, _) = validated(ctx, gate, &templates, &snapshot.files).await?;
        if let Some(reason) = repeated(ctx, &policy, forge.as_ref(), &snapshot.files, &gate).await? {
            return Ok(refuse(status, &gate, reason));
        }
        let wait = opening.submit(spec, &gate, &snapshot.sha, status).await?;
        if held.is_some() && status.phase == ProposalPhase::DryRun {
            settle(status, ProposalPhase::DryRun, format!("Dry run: the policy does not allow {:?} pull requests, the change passed every check", spec.action));
        }
        return Ok(wait);
    }
    let mut ended = Vec::new();
    for candidate in spec.candidates() {
        let content = spec.with_candidate(&candidate);
        if applied(&content, &snapshot.files) {
            continue;
        }
        let gate = checked(ctx, &content, &snapshot.files, &policy, &renderer).await?;
        let (mut gate, pairs) = validated(ctx, gate, &templates, &snapshot.files).await?;
        if !gate.passed() {
            return opening.submit(&content, &gate, &snapshot.sha, status).await;
        }
        status.candidate = Some(candidate.name.clone());
        let trial = Attempt { ctx, proposal, settings: &policy.spec.trial, candidate: &candidate.name };
        let outcome = match repeated(ctx, &policy, forge.as_ref(), &snapshot.files, &gate).await? {
            Some(reason) if ended.is_empty() => return Ok(refuse(status, &gate, reason)),
            Some(reason) => Outcome::Failed(reason),
            None => trial.run(&templates, &snapshot.files, &gate.changed, pairs, &mut status.trials).await?,
        };
        match outcome {
            Outcome::NotNeeded | Outcome::Passed => {
                gate.notes.extend(trials::notes(&status.trials, &candidate.name, &hosts));
                return opening.submit(&content, &gate, &snapshot.sha, status).await;
            }
            Outcome::Running => {
                status.gate = gate.checks.clone();
                status.diff = gate.diff.clone();
                settle(status, ProposalPhase::Trialing, format!("Trying candidate {} in the cluster next to the current version", candidate.name));
                return Ok(Some(TRIAL_POLL));
            }
            Outcome::Inconclusive(reason) => {
                status.gate = gate.checks.clone();
                status.diff = gate.diff.clone();
                settle(status, ProposalPhase::Inconclusive, format!("Candidate {} could not be tried in the cluster: {reason}", candidate.name));
                return Ok(None);
            }
            outcome => ended.push((candidate.name, outcome)),
        }
    }
    let (phase, message) = exhausted(&ended);
    settle(status, phase, message);
    Ok(None)
}

pub fn exhausted(ended: &[(String, Outcome)]) -> (ProposalPhase, String) {
    let (mut phase, mut reasons) = (ProposalPhase::TrialFailed, Vec::new());
    for (candidate, outcome) in ended {
        if let Outcome::Untested(_) = outcome {
            phase = ProposalPhase::Inconclusive;
        }
        if let Outcome::Failed(reason) | Outcome::Untested(reason) = outcome {
            reasons.push(format!("{candidate}: {reason}"));
        }
    }
    (phase, format!("No candidate passed its trial in the cluster ({})", reasons.join("; ")))
}

struct Opening<'a> {
    ctx: &'a Context,
    proposal: &'a Proposal,
    followed: Option<&'a Followed>,
    policy: &'a RemediationPolicy,
    forge: &'a dyn Forge,
}

impl Opening<'_> {
    async fn planned(&self, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>>> {
        Ok(match plan::plan(self.ctx, self.policy, self.proposal).await? {
            Plan::Current => ControlFlow::Continue(()),
            Plan::Outdated => {
                settle(status, ProposalPhase::Outdated, OUTDATED.into());
                ControlFlow::Break(Some(REPLAN_POLL))
            }
            Plan::Dropped => {
                settle(status, ProposalPhase::Unneeded, DROPPED.into());
                ControlFlow::Break(None)
            }
        })
    }

    async fn submit(&self, spec: &ProposalSpec, gate: &Gate, base: &str, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        let limit = self.policy.spec.limits.max_open_pull_requests;
        if let ControlFlow::Break(wait) = admit(spec, gate, base, limit, self.forge, status).await? {
            return Ok(wait);
        }
        match self.planned(status).await? {
            ControlFlow::Break(wait) => Ok(wait),
            ControlFlow::Continue(()) if finished(self.ctx, self.followed, status).await? => Ok(None),
            ControlFlow::Continue(()) => open(spec, gate, base, self.forge, status).await,
        }
    }
}

async fn repeated(ctx: &Context, policy: &RemediationPolicy, forge: &dyn Forge, base: &Files, gate: &Gate) -> Result<Option<String>> {
    if !gate.passed() {
        return Ok(None);
    }
    let number = rejections::repeated(ctx, forge, &policy.spec.repository.branch_prefix, base, &gate.changed).await?;
    Ok(number.map(|number| format!("The change repeats all of PR #{number}, which was closed without merging")))
}

fn refuse(status: &mut ProposalStatus, gate: &Gate, reason: String) -> Option<Duration> {
    status.gate = gate.checks.clone();
    status.diff = gate.diff.clone();
    settle(status, ProposalPhase::Repeated, reason);
    None
}

async fn checked(ctx: &Context, spec: &ProposalSpec, base: &Files, policy: &RemediationPolicy, renderer: &dyn Render) -> Result<Gate> {
    let hosts = ctx.hosts().await?;
    let gate = gate(spec, base, &policy.spec.repository, renderer, &hosts).await?;
    for check in &gate.checks {
        counted(ctx, check);
    }
    Ok(gate)
}

fn counted(ctx: &Context, check: &GateCheck) {
    let result = if check.passed { "passed" } else { "failed" };
    ctx.metrics.gate_checks.get_or_create(&CheckLabels { check: check.name.clone(), result: result.into() }).inc();
}

pub async fn validated(ctx: &Context, gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
    let (gate, pairs) = schema_gate(gate, templates, base).await?;
    if let Some(check) = gate.checks.last().filter(|check| check.name == SCHEMA) {
        counted(ctx, check);
    }
    Ok((gate, pairs))
}

pub async fn schema_gate(mut gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
    if !gate.passed() {
        return Ok((gate, Vec::new()));
    }
    let mut files = base.clone();
    files.extend(gate.changed.iter().map(|(path, content)| (path.clone(), content.clone())));
    let compared = trials::compared(templates.renderings(base, &files, &gate.changed).await?).await?;
    let success = match compared.renders {
        0 => "the change touches no rendered manifests".to_string(),
        rendered => format!("{} with no new schema problems", count(rendered, "render", "renders")),
    };
    gate.checks.push(verdict(SCHEMA, compared.invalid, success));
    Ok((gate, compared.pairs))
}

pub struct Attempt<'a> {
    pub ctx: &'a Context,
    pub proposal: &'a Proposal,
    pub settings: &'a TrialSettings,
    pub candidate: &'a str,
}

impl Attempt<'_> {
    pub async fn run(&self, templates: &dyn Templates, base: &Files, changed: &Files, pairs: Vec<Pair>, records: &mut Vec<TrialResult>) -> Result<Outcome> {
        if !self.settings.enabled {
            return Ok(trials::unproven(&pairs).map_or(Outcome::NotNeeded, Outcome::Untested));
        }
        let unread = templates.unrendered(base, changed).await?;
        let results = match pairs.len() {
            _ if !unread.is_empty() => unread.into_iter().map(|reason| self.noted(TrialPhase::Inconclusive, reason)).collect(),
            0 => vec![self.noted(TrialPhase::Passed, "the change does not touch a pod template".into())],
            count if count > MAX_WORKLOADS => vec![self.noted(TrialPhase::Inconclusive, format!("the change touches {count} workloads and at most {MAX_WORKLOADS} are tried"))],
            _ => {
                let mut results = Vec::new();
                for pair in pairs {
                    let trial = trials::trial_object(self.proposal, self.settings, self.ctx.settings.volume_copies, self.candidate, pair);
                    let found = trials::ensure(self.ctx, &trial).await?;
                    results.push(TrialResult { candidate: self.candidate.to_string(), ..trials::result_of(&found) });
                }
                results
            }
        };
        records.retain(|known| known.candidate != self.candidate);
        records.extend(results.iter().cloned());
        Ok(trials::combine(&results))
    }

    fn noted(&self, phase: TrialPhase, reason: String) -> TrialResult {
        TrialResult { candidate: self.candidate.to_string(), workload: String::new(), trial: String::new(), phase, reason: Some(reason), untested: Some(Vec::new()), start_only: Some(Vec::new()) }
    }
}

pub fn held_back(spec: &ProposalSpec, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    let allowed = spec.dry_run || spec.revert_of.is_some() || policy.mode(spec.action) == Mode::Propose;
    (!allowed).then(|| ProposalSpec { dry_run: true, ..spec.clone() })
}

pub fn misconfigured(branch: &str, repository: &RepositorySpec, status: &mut ProposalStatus) -> bool {
    let problems = branch_problems(branch, repository);
    if problems.is_empty() {
        return false;
    }
    settle(status, ProposalPhase::Failed, format!("Configuration error: {}", problems.join("; ")));
    true
}

pub async fn admit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>>> {
    status.gate = gate.checks.clone();
    status.diff = gate.diff.clone();
    if !gate.passed() {
        status.blocked_by_hostnames = gate.hostnames;
        settle(status, ProposalPhase::Blocked, gate.problems());
        return Ok(ControlFlow::Break(None));
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, "Dry run: the change passed every check, no pull request was opened".into());
        return Ok(ControlFlow::Break(None));
    }
    let own = forge.open_pull_request(&spec.branch).await?;
    if own.is_none() && forge.open_pull_requests().await? >= limit {
        settle(status, ProposalPhase::Gated, "Waiting for a free pull request slot".into());
        return Ok(ControlFlow::Break(Some(SLOT_WAIT)));
    }
    if forge.head().await? != base {
        settle(status, ProposalPhase::Pending, "The base branch moved, checking the change again".into());
        return Ok(ControlFlow::Break(Some(RECHECK)));
    }
    Ok(ControlFlow::Continue(()))
}

pub async fn open(spec: &ProposalSpec, gate: &Gate, base: &str, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let pull = forge.propose(&gate.draft(spec, base)).await?;
    let message = format!("PR #{} waits for checks", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Draft, message);
    Ok(Some(POLL))
}

pub async fn revert(spec: &ProposalSpec, number: u64, forge: &dyn Forge, hosts: &Hosts, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let named = !screen(spec, hosts).passed && screen(spec, &Hosts::default()).passed;
    let plain = ProposalSpec { title: format!("Revert PR #{number}"), ..spec.clone() };
    let spec = if named { &plain } else { spec };
    let screened = screen(spec, hosts);
    status.gate = vec![screened.clone()];
    status.diff = None;
    if !screened.passed {
        settle(status, ProposalPhase::Blocked, format!("{}: {}", screened.name, screened.message));
        return Ok(None);
    }
    if spec.dry_run {
        settle(status, ProposalPhase::DryRun, format!("Dry run: PR #{number} would be reverted"));
        return Ok(None);
    }
    let pull = match forge.open_revert(number).await? {
        Some(pull) => pull,
        None => forge.revert(number, &spec.title, &spec.body).await?,
    };
    let message = format!("PR #{} reverts PR #{number}", pull.number);
    status.pull_request = Some(PullRequestRef { checks: label(Checks::Pending).into(), ..pull });
    settle(status, ProposalPhase::Open, message);
    Ok(Some(POLL))
}
