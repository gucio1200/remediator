use std::collections::BTreeSet;
use std::ops::ControlFlow;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::api::DeleteParams;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;
use serde_json::Value;
use tracing::{info, warn};

use crate::api::{
    FileChange, GateCheck, Mode, Proposal, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicy, RemediationPolicySpec, Replacement,
    RepositorySpec, Trial, TrialPhase, TrialResult, TrialSettings, ValueChange,
};
use crate::context::{Context, Error, current};
use crate::controllers::rejections::{self, Closing};
use crate::controllers::remediation::{self, Plan};
use crate::flow;
use crate::metrics::{CheckLabels, TransitionLabels};
use crate::modules::actions::hardening::node_defaults;
use crate::modules::forges::{self, Checks, Draft, Forge, PullState, Refused, Withdrawal};
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::{render, work, yamledit};

pub mod trials;

use trials::{MAX_WORKLOADS, Outcome, Pair, Templates};

const POLL: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(300);
const SLOT_WAIT: Duration = Duration::from_secs(1800);
const RECHECK: Duration = Duration::from_secs(15);
const DIFF_LIMIT: usize = 8 * 1024;
const DIFF_NOTE: &str = "... the diff is cut at 8 KB\n";
const DIFF_CELLS: usize = 1_000_000;
const CONTEXT_LINES: usize = 3;
const MESSAGE_LIMIT: usize = 600;
const RENDER_TAIL: usize = 400;
const KUSTOMIZATIONS: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];
const NOTED_PATHS: usize = 3;
const SCHEMA: &str = "schema";
const TRIAL_POLL: Duration = Duration::from_secs(30);
const REVERT_POLL: Duration = Duration::from_secs(60);
pub(super) const WITHDRAWN: &str = "The operator tried this change in the cluster next to the current version and could not confirm that the workload keeps running with it, so it withdraws this pull request.";
pub(super) const INVALID: &str = "The operator rendered this change and found manifests that Kubernetes would reject, so it withdraws this pull request.";
const REPLAN_POLL: Duration = Duration::from_secs(30);
pub(super) const UNNEEDED: &str = "The nodes already apply the default seccomp profile, so nothing is left to change";
pub(super) const APPLIED: &str = "The repository already has this change, so nothing is left to change";
pub(super) const DROPPED: &str = "The remediation no longer proposes this change";
pub(super) const OUTDATED: &str = "The findings, files, policy or operator changed since this change was planned, so it is planned again first";

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Proposal>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, super::error_policy::<Proposal>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(proposal: Arc<Proposal>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = refresh(&ctx, &proposal).await;
    ctx.metrics.reconciled("proposal", result.is_ok());
    if result.is_ok() {
        super::recovered(proposal.as_ref());
    }
    Ok(result?)
}

async fn refresh(ctx: &Context, cached: &Proposal) -> Result<Action> {
    if let Some(action) = idle(cached, Utc::now()) {
        return Ok(action);
    }
    let name = cached.name_any();
    let latest = ctx.api::<Proposal>().get_opt(&name).await.with_context(|| format!("read proposal {name}"))?;
    let Some(proposal) = latest else {
        return Ok(Action::await_change());
    };
    if let Some(action) = idle(&proposal, Utc::now()) {
        return Ok(action);
    }
    step(ctx, &proposal).await
}

fn idle(proposal: &Proposal, now: DateTime<Utc>) -> Option<Action> {
    if proposal.metadata.deletion_timestamp.is_some() {
        return Some(Action::await_change());
    }
    let status = proposal.status.as_ref().filter(|status| current(proposal, status.observed_generation))?;
    if settled(status) {
        return Some(Action::await_change());
    }
    super::remaining(status.retry_at.as_deref(), now).map(Action::requeue)
}

pub(super) fn settled(status: &ProposalStatus) -> bool {
    match status.phase {
        ProposalPhase::Merged | ProposalPhase::Closed => true,
        ProposalPhase::Blocked
        | ProposalPhase::DryRun
        | ProposalPhase::Failed
        | ProposalPhase::TrialFailed
        | ProposalPhase::Inconclusive
        | ProposalPhase::Unneeded
        | ProposalPhase::Repeated => status.pull_request.is_none(),
        _ => false,
    }
}

pub(super) async fn step(ctx: &Context, proposal: &Proposal) -> Result<Action> {
    let before = proposal.status.clone().unwrap_or_default();
    let fresh = current(proposal, before.observed_generation);
    let mut status = before.clone();
    let ended = match (before.phase, &before.pull_request) {
        (ProposalPhase::Outdated, Some(pull)) if fresh => watch(ctx, pull, &mut status).await?.is_none(),
        _ => false,
    };
    let wait = match (before.phase, &before.pull_request) {
        _ if ended => None,
        (ProposalPhase::Draft | ProposalPhase::Open, Some(pull)) if (fresh || proposal.spec.dry_run) && !repoliced(ctx, proposal, &before).await => {
            status.observed_generation = proposal.metadata.generation;
            follow(ctx, proposal, pull, &mut status).await
        }
        (ProposalPhase::Trialing, _) if fresh && !repoliced(ctx, proposal, &before).await && running(ctx, &mut status.trials).await => Some(TRIAL_POLL),
        (
            ProposalPhase::Blocked
            | ProposalPhase::DryRun
            | ProposalPhase::Failed
            | ProposalPhase::TrialFailed
            | ProposalPhase::Inconclusive
            | ProposalPhase::Unneeded
            | ProposalPhase::Repeated,
            Some(pull),
        ) if fresh => hold(ctx, proposal, pull, &mut status).await?,
        _ if fresh && settled(&before) => None,
        _ => evaluate(ctx, proposal, &mut status).await,
    };
    let wait = if proposal.spec.revert_of.is_some() { wait.map(|wait| wait.min(REVERT_POLL)) } else { wait };
    if let Some(status) = changed(&before, status, wait, Utc::now()) {
        save(ctx, proposal, &before, &status).await?;
    }
    Ok(wait.map_or_else(Action::await_change, Action::requeue))
}

struct Followed {
    pull: PullRequestRef,
    status: ProposalStatus,
}

fn followed(proposal: &Proposal, status: &ProposalStatus) -> Option<Followed> {
    if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
        return None;
    }
    let pull = status.pull_request.clone()?;
    let delivered = current(proposal, status.observed_generation) && !status.earlier_change;
    let status = if delivered {
        status.clone()
    } else {
        ProposalStatus { observed_generation: proposal.metadata.generation, pull_request: Some(pull.clone()), earlier_change: true, ..ProposalStatus::default() }
    };
    Some(Followed { pull, status })
}

async fn evaluate(ctx: &Context, proposal: &Proposal, status: &mut ProposalStatus) -> Option<Duration> {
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

async fn repoliced(ctx: &Context, proposal: &Proposal, status: &ProposalStatus) -> bool {
    if !node_defaults::profiled(&proposal.spec) {
        return false;
    }
    let Ok(policy) = ctx.policy().await else {
        return false;
    };
    status.sources.as_deref() != Some(policy.spec.fingerprint().as_str())
}

pub(super) fn delivered(proposal: &Proposal, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    let status = proposal.status.as_ref().filter(|status| current(proposal, status.observed_generation) && !status.earlier_change)?;
    if node_defaults::profiled(&proposal.spec) && status.sources.as_deref() != Some(policy.fingerprint().as_str()) {
        return None;
    }
    let spec = policed(&proposal.spec, policy)?;
    let name = status.candidate.as_deref().unwrap_or_else(|| spec.candidate_name());
    let candidate = spec.candidates().into_iter().find(|candidate| candidate.name == name)?;
    Some(spec.with_candidate(&candidate))
}

fn policed(spec: &ProposalSpec, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    if policy.sources.seccomp_default { node_defaults::without_seccomp(spec) } else { Some(spec.clone()) }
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

fn failed_before(proposal: &Proposal, status: &ProposalStatus) -> bool {
    let unfit = matches!(status.phase, ProposalPhase::Blocked | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated);
    !proposal.spec.failed_candidates.is_empty() && unfit
}

async fn retire(ctx: &Context, proposal: &Proposal, followed: Followed, status: &mut ProposalStatus, wait: Option<Duration>, comment: &str, ended: &str) -> Option<Duration> {
    let Followed { pull, status: mut latest } = followed;
    let reason = status.message.take().unwrap_or_default();
    match withdrawn(ctx, proposal, &pull, &mut latest, comment).await {
        Ok(true) => {
            status.message = Some(short(&format!("{reason}; PR #{} {ended}", pull.number)));
            wait
        }
        Ok(false) => {
            *status = latest;
            None
        }
        Err(error) => {
            *status = latest;
            settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: PR #{} could not be closed: {error:#}; {reason}", pull.number));
            Some(RETRY)
        }
    }
}

async fn withdrawn(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus, comment: &str) -> Result<bool> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    let ended = match forge.close(pull.number, comment).await? {
        Withdrawal::Done => false,
        Withdrawal::WasMerged => true,
        Withdrawal::WasClosed => rejections::read(forge.as_ref(), &proposal.spec.branch, pull.number).await? != Closing::Withdrawn,
    };
    if ended && watch(ctx, pull, status).await?.is_some() {
        bail!("PR #{} is open again", pull.number);
    }
    Ok(!ended)
}

fn keep(status: &mut ProposalStatus, pull: PullRequestRef, wait: Option<Duration>) -> Option<Duration> {
    let reason = status.message.take().unwrap_or_default();
    status.message = Some(short(&format!("{}{reason}", kept(pull.number))));
    status.pull_request = Some(pull);
    status.earlier_change = true;
    wait.or(Some(POLL))
}

async fn hold(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let wait = watch(ctx, pull, status).await?;
    if wait.is_none() || !status.earlier_change || !overtaken(ctx, pull.number).await {
        return Ok(wait);
    }
    if withdrawn(ctx, proposal, pull, status, &format!("{APPLIED}.")).await? {
        let message = status.message.take().unwrap_or_default();
        let reason = message.strip_prefix(&kept(pull.number)).unwrap_or(&message);
        status.message = Some(short(&format!("{reason}; PR #{} was closed, the repository already has its change", pull.number)));
        status.pull_request = None;
        status.earlier_change = false;
        info!(number = pull.number, "closed a pull request whose change the repository already has");
    }
    Ok(None)
}

async fn overtaken(ctx: &Context, number: u64) -> bool {
    let compared = async {
        let policy = ctx.policy().await?;
        let files = ctx.forge(&policy).await?.changes(number).await?;
        anyhow::Ok(rejections::applied(&files, &ctx.snapshot(&policy).await?.files))
    };
    compared.await.unwrap_or_else(|error| {
        if error.downcast_ref::<Refused>().is_none() {
            warn!(number, error = %format!("{error:#}"), "the change of the pull request could not be compared with the base branch");
        }
        false
    })
}

fn kept(number: u64) -> String {
    format!("PR #{number} keeps the previous change: ")
}

fn setback(status: &mut ProposalStatus, error: &anyhow::Error) -> Option<Duration> {
    if error.downcast_ref::<Refused>().is_some() {
        settle(status, ProposalPhase::Failed, format!("{error:#}"));
        return None;
    }
    settle(status, ProposalPhase::Pending, format!("Retrying in 5 minutes: {error:#}"));
    Some(RETRY)
}

async fn attempt(ctx: &Context, proposal: &Proposal, followed: Option<&Followed>, status: &mut ProposalStatus) -> Result<Option<Duration>> {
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

fn exhausted(ended: &[(String, Outcome)]) -> (ProposalPhase, String) {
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
        Ok(match remediation::plan(self.ctx, self.policy, self.proposal).await? {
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

fn tried(spec: &ProposalSpec, policy: &RemediationPolicy) -> bool {
    policy.spec.trial.enabled && !spec.dry_run && spec.revert_of.is_none()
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

async fn validated(ctx: &Context, gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
    let (gate, pairs) = schema_gate(gate, templates, base).await?;
    if let Some(check) = gate.checks.last().filter(|check| check.name == SCHEMA) {
        counted(ctx, check);
    }
    Ok((gate, pairs))
}

async fn schema_gate(mut gate: Gate, templates: &dyn Templates, base: &Files) -> Result<(Gate, Vec<Pair>)> {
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

struct Attempt<'a> {
    ctx: &'a Context,
    proposal: &'a Proposal,
    settings: &'a TrialSettings,
    candidate: &'a str,
}

impl Attempt<'_> {
    async fn run(&self, templates: &dyn Templates, base: &Files, changed: &Files, pairs: Vec<Pair>, records: &mut Vec<TrialResult>) -> Result<Outcome> {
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

async fn running(ctx: &Context, records: &mut [TrialResult]) -> bool {
    for record in records.iter_mut().filter(|record| !record.phase.settled()) {
        match ctx.api::<Trial>().get_opt(&record.trial).await {
            Ok(Some(trial)) => {
                let found = trials::result_of(&trial);
                record.phase = found.phase;
                record.reason = found.reason;
                record.untested = found.untested;
                record.start_only = found.start_only;
            }
            Ok(None) => return false,
            Err(_) => return true,
        }
    }
    records.iter().any(|record| !record.phase.settled())
}

fn held_back(spec: &ProposalSpec, policy: &RemediationPolicySpec) -> Option<ProposalSpec> {
    let allowed = spec.dry_run || spec.revert_of.is_some() || policy.mode(spec.action) == Mode::Propose;
    (!allowed).then(|| ProposalSpec { dry_run: true, ..spec.clone() })
}

fn misconfigured(branch: &str, repository: &RepositorySpec, status: &mut ProposalStatus) -> bool {
    let problems = branch_problems(branch, repository);
    if problems.is_empty() {
        return false;
    }
    settle(status, ProposalPhase::Failed, format!("Configuration error: {}", problems.join("; ")));
    true
}

async fn follow(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Option<Duration> {
    let wait = match track(ctx, pull, status).await {
        Ok(wait) => wait,
        Err(error) => {
            status.message = Some(short(&format!("PR #{} could not be checked, retrying: {error:#}", pull.number)));
            return Some(POLL);
        }
    };
    if !matches!(status.phase, ProposalPhase::Draft | ProposalPhase::Open) {
        return wait;
    }
    match review(ctx, proposal, pull, status).await {
        Ok(None) => wait,
        Ok(Some(next)) => Some(wait.map_or(next, |wait| wait.min(next))),
        Err(error) => {
            status.message = Some(short(&format!("PR #{} could not be tried in the cluster, retrying: {error:#}", pull.number)));
            wait
        }
    }
}

async fn review(ctx: &Context, proposal: &Proposal, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let (spec, number) = (&proposal.spec, pull.number);
    let policy = ctx.policy().await?;
    if !tried(spec, &policy) || status.earlier_change {
        return Ok(None);
    }
    let Some(policed) = policed(spec, &policy.spec) else {
        return Ok(None);
    };
    let spec = &policed;
    let name = status.candidate.clone().unwrap_or_else(|| spec.candidate_name().to_string());
    let Some(candidate) = spec.candidates().into_iter().find(|candidate| candidate.name == name) else {
        return Ok(None);
    };
    let recorded = |status: &ProposalStatus| status.trials.iter().filter(|record| record.candidate == name && !trials::unmeasured(record)).cloned().collect::<Vec<_>>();
    let outcome = match trials::combine(&recorded(status)) {
        Outcome::Passed | Outcome::Inconclusive(_) => return Ok(None),
        Outcome::Failed(reason) => {
            if withdrawn(ctx, proposal, pull, status, WITHDRAWN).await? {
                status.pull_request = None;
                settle(status, ProposalPhase::TrialFailed, format!("Candidate {name} failed its trial in the cluster ({reason}); PR #{number} was closed"));
            }
            return Ok(None);
        }
        Outcome::Untested(reason) => {
            if withdrawn(ctx, proposal, pull, status, WITHDRAWN).await? {
                status.pull_request = None;
                settle(status, ProposalPhase::Inconclusive, format!("Candidate {name} could not be tested ({reason}); PR #{number} was closed"));
            }
            return Ok(None);
        }
        Outcome::Running if running(ctx, &mut status.trials).await => return Ok(Some(TRIAL_POLL)),
        Outcome::Running => {
            let refreshed = trials::combine(&recorded(status));
            if refreshed == Outcome::Running {
                status.trials.retain(|record| record.candidate != name);
            }
            refreshed
        }
        Outcome::NotNeeded => {
            let snapshot = ctx.snapshot(&policy).await?;
            let renderer = Kustomize::new(ctx);
            let hosts = ctx.hosts().await?;
            let gate = gate(&spec.with_candidate(&candidate), &snapshot.files, &policy.spec.repository, &renderer, &hosts).await?;
            if !gate.passed() {
                return Ok(None);
            }
            let templates = trials::Cluster::new(ctx, &spec.remediation).await?;
            let (gate, pairs) = validated(ctx, gate, &templates, &snapshot.files).await?;
            if !gate.passed() {
                if withdrawn(ctx, proposal, pull, status, INVALID).await? {
                    status.pull_request = None;
                    status.gate = gate.checks.clone();
                    settle(status, ProposalPhase::Blocked, format!("{}; PR #{number} was closed", gate.problems()));
                }
                return Ok(None);
            }
            status.candidate = Some(name.clone());
            let trial = Attempt { ctx, proposal, settings: &policy.spec.trial, candidate: &name };
            trial.run(&templates, &snapshot.files, &gate.changed, pairs, &mut status.trials).await?
        }
    };
    let hosts = ctx.hosts().await?;
    match outcome {
        Outcome::Running => Ok(Some(TRIAL_POLL)),
        Outcome::Failed(reason) => {
            status.message = Some(short(&format!("Candidate {name} in PR #{number} failed its trial in the cluster: {reason}")));
            Ok(Some(POLL))
        }
        Outcome::Untested(reason) => {
            status.message = Some(short(&format!("Candidate {name} in PR #{number} could not be tested: {reason}")));
            Ok(Some(POLL))
        }
        Outcome::Passed if !trials::notes(&status.trials, &name, &hosts).is_empty() => Ok(evaluate(ctx, proposal, status).await),
        _ => Ok(None),
    }
}

async fn finished(ctx: &Context, followed: Option<&Followed>, status: &mut ProposalStatus) -> Result<bool> {
    let Some(followed) = followed else {
        return Ok(false);
    };
    let mut latest = followed.status.clone();
    if watch(ctx, &followed.pull, &mut latest).await?.is_some() {
        return Ok(false);
    }
    *status = latest;
    Ok(true)
}

async fn watch(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let mut latest = ProposalStatus { phase: ProposalPhase::Open, ..status.clone() };
    let wait = track(ctx, pull, &mut latest).await?;
    match wait {
        Some(_) => status.pull_request = latest.pull_request,
        None => *status = latest,
    }
    Ok(wait)
}

async fn track(ctx: &Context, pull: &PullRequestRef, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let policy = ctx.policy().await?;
    let forge = ctx.forge(&policy).await?;
    poll(pull, forge.as_ref(), status).await
}

fn changed(before: &ProposalStatus, status: ProposalStatus, wait: Option<Duration>, now: DateTime<Utc>) -> Option<ProposalStatus> {
    let status = ProposalStatus { updated_at: before.updated_at.clone(), retry_at: before.retry_at.clone(), ..status };
    if status == *before {
        return None;
    }
    Some(ProposalStatus { updated_at: Some(super::stamp(now)), retry_at: wait.and_then(|wait| super::after(now, wait)), ..status })
}

async fn save(ctx: &Context, proposal: &Proposal, before: &ProposalStatus, status: &ProposalStatus) -> Result<()> {
    ctx.apply_status::<Proposal, _>(&proposal.name_any(), status).await?;
    if status.phase != before.phase {
        let target = super::target_of(ctx, &proposal.spec.remediation).await;
        flow::proposal_phase(&target, proposal, before.phase, status);
        let labels = TransitionLabels { phase: format!("{:?}", status.phase), action: format!("{:?}", proposal.spec.action) };
        ctx.metrics.proposal_transitions.get_or_create(&labels).inc();
        let warning = matches!(status.phase, ProposalPhase::Blocked | ProposalPhase::TrialFailed | ProposalPhase::Closed | ProposalPhase::Failed);
        ctx.event(proposal, warning, &format!("{:?}", status.phase), status.message.as_deref().unwrap_or_default()).await;
    }
    Ok(())
}

async fn admit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<ControlFlow<Option<Duration>>> {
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

async fn open(spec: &ProposalSpec, gate: &Gate, base: &str, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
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

pub async fn poll(pull: &PullRequestRef, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
    let state = forge.pull_request(pull.number).await?;
    let number = state.number;
    status.pull_request = Some(PullRequestRef {
        number,
        url: if state.url.is_empty() { pull.url.clone() } else { state.url.clone() },
        head_sha: state.head_sha.clone(),
        checks: label(state.checks).into(),
        merged_sha: state.merged_sha.clone(),
    });
    let (phase, message) = match state.state {
        PullState::Merged => (ProposalPhase::Merged, format!("PR #{number} was merged")),
        PullState::Closed => (ProposalPhase::Closed, format!("PR #{number} was closed without merging")),
        PullState::Open => match (status.phase, state.draft, state.checks) {
            (ProposalPhase::Draft, true, Checks::Success) => {
                forge.ready(number).await?;
                (ProposalPhase::Open, format!("PR #{number} passed its checks and is ready for review"))
            }
            (ProposalPhase::Draft, true, Checks::Failure) => (ProposalPhase::Draft, format!("Checks failed on PR #{number}")),
            (ProposalPhase::Draft, true, _) => (ProposalPhase::Draft, format!("PR #{number} waits for checks")),
            (_, _, Checks::Failure) => (ProposalPhase::Open, format!("Checks failed on PR #{number}")),
            _ => (ProposalPhase::Open, format!("PR #{number} is ready for review")),
        },
    };
    let wait = matches!(phase, ProposalPhase::Draft | ProposalPhase::Open).then_some(POLL);
    settle(status, phase, message);
    Ok(wait)
}

fn settle(status: &mut ProposalStatus, phase: ProposalPhase, message: String) {
    status.phase = phase;
    status.message = Some(short(&message));
}

fn label(checks: Checks) -> &'static str {
    match checks {
        Checks::None => "none",
        Checks::Pending => "pending",
        Checks::Success => "success",
        Checks::Failure => "failure",
    }
}

pub struct Gate {
    pub checks: Vec<GateCheck>,
    pub changed: Files,
    pub diff: Option<String>,
    pub notes: Vec<String>,
    pub hostnames: bool,
}

impl Gate {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn problems(&self) -> String {
        self.checks.iter().filter(|check| !check.passed).map(|check| format!("{}: {}", check.name, check.message)).collect::<Vec<_>>().join("; ")
    }

    fn draft(&self, spec: &ProposalSpec, base: &str) -> Draft {
        Draft {
            branch: spec.branch.clone(),
            base_sha: base.to_string(),
            title: spec.title.clone(),
            body: self.notes.iter().fold(spec.body.clone(), |body, note| noted(&body, note)),
            files: self.changed.iter().map(|(path, content)| (path.clone(), Some(content.clone()))).collect(),
            labels: spec.labels.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    pub directory: String,
    pub error: String,
}

#[async_trait]
pub trait Render: Send + Sync {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>>;
}

pub async fn gate(spec: &ProposalSpec, base: &Files, repository: &RepositorySpec, renderer: &dyn Render, hosts: &Hosts) -> Result<Gate> {
    let mut files = base.clone();
    let mut overrides = Vec::new();
    let protected = forges::protected(repository.provider);
    let mut checks = vec![
        verdict("paths", path_problems(spec, &repository.path_prefix, protected), within(&repository.path_prefix, protected)),
        verdict("replacements", replace(&mut files, &spec.replacements), count(spec.replacements.len(), "replacement matched", "replacements matched")),
        verdict("values", set_values(&mut files, &spec.changes, &mut overrides), set_message(spec.changes.len(), &overrides, hosts)),
        verdict("new-files", create(&mut files, &spec.files), count(spec.files.len(), "new file", "new files")),
    ];
    let changed: Files = files.iter().filter(|(path, content)| base.get(*path) != Some(*content)).map(|(path, content)| (path.clone(), content.clone())).collect();
    let added = added_text(base, &changed);
    let secrets = findings(&added, sanitize::secrets);
    let leaks = !secrets.is_empty();
    let empty = if changed.is_empty() { vec!["the change does not modify any file".to_string()] } else { Vec::new() };
    checks.push(verdict("yaml", yaml_problems(base, &changed), "every changed YAML file parses".into()));
    checks.push(verdict("not-empty", empty, count(changed.len(), "file changes", "files change")));
    let written: Vec<String> = spec.files.iter().filter_map(|file| file.content.as_deref()).flat_map(sanitize::qualifiers).collect();
    let hosts = &hosts.published_in(changed.keys().filter_map(|path| base.get(path)).chain(&spec.names).chain(&written).map(String::as_str));
    let public = |hosts: &Hosts| {
        [screen(spec, hosts), verdict("public-files", findings(&added, |text| sanitize::public_text(text, hosts)), "the added lines are safe to publish".into())]
    };
    let passed = |checks: &[GateCheck]| checks.iter().all(|check| check.passed);
    let screened = public(hosts);
    let hostnames = !leaks && passed(&checks) && !passed(&screened) && passed(&public(&Hosts::default()));
    checks.extend(screened);
    checks.push(verdict("secrets", secrets, "no secret-like text is added".into()));
    if checks.iter().all(|check| check.passed) {
        checks.push(render_check(renderer, base, &files, &changed).await?);
    }
    let diff = (!leaks).then(|| diff(base, &changed));
    Ok(Gate { checks, changed, diff, notes: shared_note(&overrides, hosts).into_iter().collect(), hostnames })
}

fn applied(spec: &ProposalSpec, base: &Files) -> bool {
    let text = |path: &str| base.get(path).map(String::as_str);
    let replaced = spec.replacements.iter().all(|change| {
        let content = text(&change.file).unwrap_or_default();
        !change.find.is_empty() && !content.contains(&change.find) && !change.replace.is_empty() && content.matches(change.replace.as_str()).count() == change.count as usize
    });
    let created = spec.files.iter().all(|file| file.content.is_some() && file.content.as_deref() == text(&file.path));
    let planned = !(spec.replacements.is_empty() && spec.changes.is_empty() && spec.files.is_empty());
    if !(planned && replaced && created) {
        return false;
    }
    let mut files = base.clone();
    set_values(&mut files, &spec.changes, &mut Vec::new()).is_empty() && files == *base
}

pub fn changed_files(spec: &ProposalSpec, base: &Files) -> Files {
    let mut files = base.clone();
    replace(&mut files, &spec.replacements);
    set_values(&mut files, &spec.changes, &mut Vec::new());
    create(&mut files, &spec.files);
    files.into_iter().filter(|(path, content)| base.get(path) != Some(content)).collect()
}

pub fn screen(spec: &ProposalSpec, hosts: &Hosts) -> GateCheck {
    let problems = [("title", &spec.title), ("body", &spec.body), ("branch", &spec.branch)]
        .into_iter()
        .filter_map(|(field, text)| {
            let found = sanitize::public_text(text, hosts);
            (!found.is_empty()).then(|| format!("the {field} has {}", found.join(", ")))
        })
        .collect();
    verdict("public-text", problems, "the title, body and branch are safe to publish".into())
}

fn verdict(name: &str, problems: Vec<String>, success: String) -> GateCheck {
    let passed = problems.is_empty();
    let message = if passed { success } else { short(&problems.join("; ")) };
    GateCheck { name: name.into(), passed, message }
}

fn count(number: usize, one: &str, many: &str) -> String {
    if number == 1 { format!("1 {one}") } else { format!("{number} {many}") }
}

fn within(prefix: &str, protected: &[&str]) -> String {
    if prefix.is_empty() { format!("every path is outside {}", protected.join(" and ")) } else { format!("every path is under {prefix}") }
}

fn branch_problems(branch: &str, repository: &RepositorySpec) -> Vec<String> {
    let prefix = repository.branch_prefix.as_str();
    let mut problems = Vec::new();
    if prefix.is_empty() {
        problems.push("the policy has no branch prefix".to_string());
    } else if !branch.starts_with(prefix) || branch.len() == prefix.len() {
        problems.push(format!("{branch} is not a branch under {prefix}"));
    }
    if branch == repository.base_branch {
        problems.push(format!("{branch} is the base branch"));
    }
    if !valid_branch(branch) {
        problems.push(format!("\"{branch}\" is not a valid branch name"));
    }
    problems
}

fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && branch.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '/'))
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("/.")
        && !branch.starts_with(['.', '/', '-'])
        && !branch.ends_with(['.', '/'])
        && !branch.ends_with(".lock")
}

fn path_problems(spec: &ProposalSpec, prefix: &str, protected: &[&str]) -> Vec<String> {
    let touched: BTreeSet<&str> = spec
        .replacements
        .iter()
        .map(|replacement| replacement.file.as_str())
        .chain(spec.changes.iter().map(|change| change.file.as_str()))
        .chain(spec.files.iter().map(|file| file.path.as_str()))
        .collect();
    touched.into_iter().filter_map(|path| path_problem(path, prefix, protected)).collect()
}

fn path_problem(path: &str, prefix: &str, protected: &[&str]) -> Option<String> {
    if path.starts_with('/') || path.contains('\\') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        Some(format!("\"{path}\" is not a clean relative path"))
    } else if let Some(name) = path.split('/').find(|part| protected.contains(part)) {
        Some(format!("{path} is protected: the code host reads {name}"))
    } else if !path.starts_with(prefix) {
        Some(format!("{path} is outside {prefix}"))
    } else {
        None
    }
}

fn replace(files: &mut Files, replacements: &[Replacement]) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, replacement) in replacements.iter().enumerate() {
        let label = format!("replacement {} in {}", index + 1, replacement.file);
        let Some(content) = files.get_mut(&replacement.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        if replacement.find.is_empty() {
            problems.push(format!("{label}: the search text is empty"));
            continue;
        }
        let found = content.matches(replacement.find.as_str()).count();
        if found != replacement.count as usize {
            problems.push(format!("{label}: found {}, expected {}", count(found, "time", "times"), replacement.count));
            continue;
        }
        *content = content.replace(&replacement.find, &replacement.replace);
    }
    problems
}

fn set_values(files: &mut Files, changes: &[ValueChange], overrides: &mut Vec<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for change in changes {
        let label = format!("{} in {}", change.key, change.file);
        let Some(content) = files.get_mut(&change.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        match yamledit::edit(content, change.document.as_deref(), &change.key, &change.value) {
            Ok(edited) => {
                *content = edited.text;
                for path in edited.overrides {
                    if !overrides.contains(&path) {
                        overrides.push(path);
                    }
                }
            }
            Err(error) => problems.push(format!("{label}: {error:#}")),
        }
    }
    problems
}

fn set_message(changes: usize, overrides: &[String], hosts: &Hosts) -> String {
    let set = count(changes, "value set", "values set");
    match shared_note(overrides, hosts) {
        Some(note) => format!("{set}; {note}"),
        None => set,
    }
}

fn shared_note(paths: &[String], hosts: &Hosts) -> Option<String> {
    let named: Vec<String> = paths.iter().take(NOTED_PATHS).map(|path| sanitize::code(path)).collect();
    let subject = match (named.as_slice(), paths.len().saturating_sub(NOTED_PATHS)) {
        ([], _) => return None,
        ([only], 0) => only.clone(),
        ([rest @ .., last], 0) => format!("{} and {last}", rest.join(", ")),
        (named, more) => format!("{} and {}", named.join(", "), count(more, "other value", "other values")),
    };
    let note = if paths.len() == 1 {
        format!("{subject} was shared through a YAML anchor and is now overridden locally")
    } else {
        format!("{subject} were shared through a YAML anchor and are now overridden locally")
    };
    if paths.iter().all(|path| sanitize::key(path)) && sanitize::public_text(&note, hosts).is_empty() {
        return Some(note);
    }
    Some(if paths.len() == 1 { "a value shared through a YAML anchor is now overridden locally" } else { "values shared through a YAML anchor are now overridden locally" }.into())
}

fn noted(body: &str, note: &str) -> String {
    let mut characters = note.chars();
    let capitalized: String = characters.next().map(|first| first.to_uppercase().chain(characters).collect()).unwrap_or_default();
    let ending = if body.ends_with('\n') { "\n" } else { "" };
    format!("{}\n- {capitalized}{ending}", body.trim_end())
}

fn create(files: &mut Files, created: &[FileChange]) -> Vec<String> {
    let mut problems = Vec::new();
    for file in created {
        let Some(content) = &file.content else {
            problems.push(format!("{} has no content", file.path));
            continue;
        };
        if !is_yaml(&file.path) {
            problems.push(format!("{} must be a .yaml or .yml file", file.path));
        } else if files.contains_key(&file.path) {
            problems.push(format!("{} already exists", file.path));
        } else {
            files.insert(file.path.clone(), content.clone());
        }
    }
    problems
}

fn yaml_problems(base: &Files, changed: &Files) -> Vec<String> {
    changed
        .iter()
        .filter(|(path, _)| is_yaml(path))
        .filter(|(path, _)| base.get(*path).is_none_or(|before| parse(before).is_ok()))
        .filter_map(|(path, content)| parse(content).err().map(|error| format!("{path} no longer parses: {error}")))
        .collect()
}

fn parse(text: &str) -> Result<(), String> {
    serde_saphyr::from_multiple::<Value>(text).map(drop).map_err(|error| error.to_string().lines().next().unwrap_or_default().to_string())
}

fn added_text(base: &Files, changed: &Files) -> Vec<(String, String)> {
    changed.iter().map(|(path, content)| (path.clone(), added_lines(base.get(path).map(String::as_str).unwrap_or_default(), content))).collect()
}

fn findings(added: &[(String, String)], scan: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    added
        .iter()
        .filter_map(|(path, lines)| {
            let found = scan(lines);
            (!found.is_empty()).then(|| format!("{path} adds {}", found.join(", ")))
        })
        .collect()
}

fn is_yaml(path: &str) -> bool {
    path.ends_with(".yaml") || path.ends_with(".yml")
}

fn is_kustomization(path: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| path == *name || path.ends_with(&format!("/{name}")))
}

async fn render_check(renderer: &dyn Render, base: &Files, files: &Files, changed: &Files) -> Result<GateCheck> {
    let directories = app_directories(files, changed);
    if directories.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: "no kustomization covers the changed files".into() });
    }
    let broken = renderer.render(files, &directories).await?;
    if broken.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: format!("kustomize build passed for {}", directories.join(", ")) });
    }
    let existing: Vec<String> = broken.iter().map(|item| item.directory.clone()).filter(|directory| has_kustomization(base, directory)).collect();
    let inherited = renderer.render(base, &existing).await?;
    let caused: Vec<Broken> = broken.into_iter().filter(|item| !inherited.iter().any(|old| old.directory == item.directory)).collect();
    if caused.is_empty() {
        bail!("The base does not render: {}", describe(&inherited));
    }
    Ok(GateCheck { name: "render".into(), passed: false, message: describe(&caused) })
}

fn describe(broken: &[Broken]) -> String {
    let text = broken.iter().map(|item| format!("kustomize build {}: {}", item.directory, item.error)).collect::<Vec<_>>().join("; ");
    tail(&text, RENDER_TAIL)
}

fn app_directories(files: &Files, changed: &Files) -> Vec<String> {
    changed.keys().filter_map(|path| nearest_kustomization(files, path)).collect::<BTreeSet<_>>().into_iter().collect()
}

fn nearest_kustomization(files: &Files, path: &str) -> Option<String> {
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if has_kustomization(files, parent) {
            return Some(parent.to_string());
        }
        current = parent;
    }
    None
}

fn has_kustomization(files: &Files, directory: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| files.contains_key(&format!("{directory}/{name}")))
}

struct Kustomize {
    binary: PathBuf,
    workdir: PathBuf,
}

impl Kustomize {
    fn new(ctx: &Context) -> Kustomize {
        Kustomize { binary: ctx.settings.kustomize.clone(), workdir: ctx.settings.workdir.join("proposals") }
    }
}

#[async_trait]
impl Render for Kustomize {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
        if directories.is_empty() {
            return Ok(Vec::new());
        }
        tokio::fs::create_dir_all(&self.workdir).await.with_context(|| format!("create {}", self.workdir.display()))?;
        let tree = tempfile::Builder::new().prefix("proposal-").tempdir_in(&self.workdir).context("create a directory for rendering")?;
        let (root, copy) = (tree.path().to_path_buf(), files.clone());
        work::heavy(move || write_copy(&root, copy)).await.context("write the files for rendering")??;
        let mut broken = Vec::new();
        for directory in directories {
            match render::kustomize_build(&self.binary, tree.path(), directory).await {
                Ok(_) => {}
                Err(error) if environmental(&error) => return Err(error.context(format!("kustomize build {directory} could not run"))),
                Err(error) => broken.push(Broken { directory: directory.clone(), error: relative(&format!("{error:#}"), tree.path()) }),
            }
        }
        Ok(broken)
    }
}

fn relative(error: &str, root: &Path) -> String {
    let mut roots = vec![root.to_string_lossy().into_owned()];
    roots.extend(std::fs::canonicalize(root).ok().map(|real| real.to_string_lossy().into_owned()));
    roots.sort_by_key(|root| std::cmp::Reverse(root.len()));
    let text = roots.iter().fold(error.to_string(), |text, root| text.replace(&format!("{root}/"), "").replace(root.as_str(), "."));
    match text.split_once(": ...") {
        Some((head, cut)) => format!("{head}: ...{}", cut.split_once(char::is_whitespace).map_or("", |(_, rest)| rest)),
        None => text,
    }
}

fn environmental(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<std::io::Error>() || cause.is::<tokio::time::error::Elapsed>())
}

fn write_copy(root: &Path, mut files: Files) -> Result<()> {
    for path in placeholders(&files) {
        files.entry(path).or_default();
    }
    write_tree(root, &files)
}

fn write_tree(root: &Path, files: &Files) -> Result<()> {
    for (path, content) in files {
        let relative = Path::new(path);
        if !relative.components().all(|part| matches!(part, Component::Normal(_))) {
            bail!("{path} is not a clean relative path");
        }
        let target = root.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("create the directory of {path}"))?;
        }
        std::fs::write(&target, content).with_context(|| format!("write {path}"))?;
    }
    Ok(())
}

fn placeholders(files: &Files) -> Vec<String> {
    files
        .iter()
        .filter(|(path, _)| is_kustomization(path))
        .flat_map(|(path, content)| generator_inputs(path, content))
        .filter(|input| !files.contains_key(input))
        .collect()
}

fn generator_inputs(path: &str, content: &str) -> Vec<String> {
    let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    let Ok(document) = serde_saphyr::from_str::<Value>(content) else {
        return Vec::new();
    };
    let generators = ["configMapGenerator", "secretGenerator"].into_iter().flat_map(|key| document.get(key).and_then(Value::as_array)).flatten();
    let mut inputs = Vec::new();
    for generator in generators {
        let files = strings(generator, "files").map(|entry| entry.split_once('=').map_or(entry, |(_, file)| file));
        let envs = strings(generator, "envs").chain(generator.get("env").and_then(Value::as_str));
        inputs.extend(files.chain(envs).filter_map(|input| resolve(directory, input)));
    }
    inputs
}

fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    value.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

fn resolve(directory: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = directory.split('/').filter(|part| !part.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Edit<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

fn edits<'a>(before: &'a str, after: &'a str) -> Vec<Edit<'a>> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let head = old.iter().zip(&new).take_while(|(left, right)| left == right).count();
    let tail = old[head..].iter().rev().zip(new[head..].iter().rev()).take_while(|(left, right)| left == right).count();
    let mut result: Vec<Edit> = old[..head].iter().copied().map(Edit::Same).collect();
    result.extend(middle(&old[head..old.len() - tail], &new[head..new.len() - tail]));
    result.extend(old[old.len() - tail..].iter().copied().map(Edit::Same));
    result
}

fn middle<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Edit<'a>> {
    if old.len().saturating_mul(new.len()) > DIFF_CELLS {
        return old.iter().copied().map(Edit::Removed).chain(new.iter().copied().map(Edit::Added)).collect();
    }
    let width = new.len() + 1;
    let mut common = vec![0u32; (old.len() + 1) * width];
    for row in (0..old.len()).rev() {
        for column in (0..new.len()).rev() {
            common[row * width + column] = if old[row] == new[column] {
                common[(row + 1) * width + column + 1] + 1
            } else {
                common[(row + 1) * width + column].max(common[row * width + column + 1])
            };
        }
    }
    let (mut row, mut column) = (0, 0);
    let mut result = Vec::new();
    while row < old.len() && column < new.len() {
        if old[row] == new[column] {
            result.push(Edit::Same(old[row]));
            row += 1;
            column += 1;
        } else if common[(row + 1) * width + column] >= common[row * width + column + 1] {
            result.push(Edit::Removed(old[row]));
            row += 1;
        } else {
            result.push(Edit::Added(new[column]));
            column += 1;
        }
    }
    result.extend(old[row..].iter().copied().map(Edit::Removed));
    result.extend(new[column..].iter().copied().map(Edit::Added));
    result
}

fn added_lines(before: &str, after: &str) -> String {
    edits(before, after)
        .into_iter()
        .filter_map(|edit| match edit {
            Edit::Added(line) => Some(line),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn diff(base: &Files, changed: &Files) -> String {
    let text: String = changed.iter().map(|(path, content)| unified(path, base.get(path).map(String::as_str), content)).collect();
    cap(text, DIFF_LIMIT)
}

fn unified(path: &str, before: Option<&str>, after: &str) -> String {
    let edits = edits(before.unwrap_or_default(), after);
    let source = if before.is_some() { format!("a/{path}") } else { "/dev/null".to_string() };
    let mut text = format!("--- {source}\n+++ b/{path}\n");
    for (start, end) in hunks(&edits) {
        text.push_str(&hunk(&edits[..start], &edits[start..end]));
    }
    text
}

fn hunks(edits: &[Edit]) -> Vec<(usize, usize)> {
    let mut groups: Vec<(usize, usize)> = Vec::new();
    for (index, _) in edits.iter().enumerate().filter(|(_, edit)| !matches!(edit, Edit::Same(_))) {
        match groups.last_mut() {
            Some((_, last)) if index - *last <= 2 * CONTEXT_LINES + 1 => *last = index,
            _ => groups.push((index, index)),
        }
    }
    groups.into_iter().map(|(first, last)| (first.saturating_sub(CONTEXT_LINES), (last + CONTEXT_LINES + 1).min(edits.len()))).collect()
}

fn hunk(earlier: &[Edit], lines: &[Edit]) -> String {
    let old = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Added(_))).count();
    let new = |edits: &[Edit]| edits.iter().filter(|edit| !matches!(edit, Edit::Removed(_))).count();
    let mut text = format!("@@ -{} +{} @@\n", span(old(earlier), old(lines)), span(new(earlier), new(lines)));
    for edit in lines {
        let (mark, line) = match edit {
            Edit::Same(line) => (' ', line),
            Edit::Removed(line) => ('-', line),
            Edit::Added(line) => ('+', line),
        };
        text.push(mark);
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn span(before: usize, length: usize) -> String {
    match length {
        0 => format!("{before},0"),
        1 => format!("{}", before + 1),
        _ => format!("{},{length}", before + 1),
    }
}

fn cap(text: String, limit: usize) -> String {
    if text.len() <= limit {
        return text;
    }
    let room = limit.saturating_sub(DIFF_NOTE.len());
    let keep = text.as_bytes()[..room].iter().rposition(|byte| *byte == b'\n').map_or(0, |index| index + 1);
    format!("{}{DIFF_NOTE}", &text[..keep])
}

fn short(text: &str) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MESSAGE_LIMIT { flat } else { format!("{}...", flat.chars().take(MESSAGE_LIMIT).collect::<String>()) }
}

fn tail(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let length = flat.chars().count();
    if length <= limit { flat } else { format!("...{}", flat.chars().skip(length - limit).collect::<String>()) }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Mutex;

    use super::trials::Rendering;
    use super::*;
    use crate::api::{ActionKind, ActionsSpec, Candidate, ImageTarget, RemediationOption, RepositoryProvider};
    use crate::modules::actions;
    use crate::modules::forges::PullRequestState;
    use crate::tools::engine;
    use crate::tools::image::ImageRef;

    pub async fn submit(spec: &ProposalSpec, gate: &Gate, base: &str, limit: u32, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        match admit(spec, gate, base, limit, forge, status).await? {
            ControlFlow::Break(wait) => Ok(wait),
            ControlFlow::Continue(()) => open(spec, gate, base, forge, status).await,
        }
    }

    const APP: &str = "k8s/apps/store/shop/app";
    const HELMRELEASE: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    image:\n      repository: ghcr.io/example/shop\n      tag: 4.0.11\n";
    const KUSTOMIZATION: &str = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources:\n  - ./helmrelease.yaml\n";

    #[derive(Default)]
    struct FakeForge {
        open: u32,
        head: String,
        pull: Option<PullRequestState>,
        own: Option<PullRequestRef>,
        reverting: Option<PullRequestRef>,
        proposed: Mutex<Vec<Draft>>,
        readied: Mutex<Vec<u64>>,
        reverted: Mutex<Vec<(u64, String, String)>>,
    }

    #[async_trait::async_trait]
    impl Forge for FakeForge {
        async fn head(&self) -> Result<String> {
            Ok(self.head.clone())
        }

        async fn snapshot(&self, _sha: &str) -> Result<Files> {
            Ok(Files::new())
        }

        async fn open_pull_requests(&self) -> Result<u32> {
            Ok(self.open)
        }

        async fn propose(&self, draft: &Draft) -> Result<PullRequestRef> {
            self.proposed.lock().unwrap().push(draft.clone());
            Ok(PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), head_sha: "c0ffee".into(), ..PullRequestRef::default() })
        }

        async fn pull_request(&self, _number: u64) -> Result<PullRequestState> {
            self.pull.clone().context("no pull request")
        }

        async fn ready(&self, number: u64) -> Result<()> {
            self.readied.lock().unwrap().push(number);
            Ok(())
        }

        async fn revert(&self, number: u64, title: &str, body: &str) -> Result<PullRequestRef> {
            self.reverted.lock().unwrap().push((number, title.into(), body.into()));
            Ok(PullRequestRef { number: 9, url: "https://github.com/o/r/pull/9".into(), head_sha: "beef".into(), ..PullRequestRef::default() })
        }

        async fn open_pull_request(&self, _branch: &str) -> Result<Option<PullRequestRef>> {
            Ok(self.own.clone())
        }

        async fn open_revert(&self, _number: u64) -> Result<Option<PullRequestRef>> {
            Ok(self.reverting.clone())
        }

        async fn contains(&self, _sha: &str, _ancestor: &str) -> Result<bool> {
            anyhow::bail!("not used")
        }

        async fn close(&self, _number: u64, _comment: &str) -> Result<Withdrawal> {
            anyhow::bail!("not used")
        }
    }

    #[derive(Default)]
    struct FakeRender {
        breaks_on: Option<&'static str>,
        error: String,
        unavailable: bool,
        seen: Mutex<Vec<String>>,
    }

    impl FakeRender {
        fn breaking(text: &'static str, error: &str) -> FakeRender {
            FakeRender { breaks_on: Some(text), error: error.into(), ..FakeRender::default() }
        }
    }

    #[async_trait::async_trait]
    impl Render for FakeRender {
        async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
            self.seen.lock().unwrap().extend(directories.iter().cloned());
            if self.unavailable {
                anyhow::bail!("create /tmp/remediator/proposals: No space left on device");
            }
            let breaks = |directory: &String| {
                self.breaks_on.is_some_and(|text| files.iter().any(|(path, content)| path.starts_with(&format!("{directory}/")) && content.contains(text)))
            };
            Ok(directories.iter().filter(|directory| breaks(directory)).map(|directory| Broken { directory: directory.clone(), error: self.error.clone() }).collect())
        }
    }

    async fn gate(spec: &ProposalSpec, base: &Files, repository: &RepositorySpec, renderer: &dyn Render) -> Result<Gate> {
        super::gate(spec, base, repository, renderer, &Hosts::default()).await
    }

    async fn revert(spec: &ProposalSpec, number: u64, forge: &dyn Forge, status: &mut ProposalStatus) -> Result<Option<Duration>> {
        super::revert(spec, number, forge, &Hosts::default(), status).await
    }

    fn shared_note(paths: &[String]) -> Option<String> {
        super::shared_note(paths, &Hosts::default())
    }

    fn repository(prefix: &str) -> RepositorySpec {
        RepositorySpec {
            owner: "gucio1200".into(),
            name: "home-infra".into(),
            base_branch: "main".into(),
            path_prefix: prefix.into(),
            branch_prefix: "remediation/".into(),
            credentials_secret: "github".into(),
            ..RepositorySpec::default()
        }
    }

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn base() -> Files {
        files(&[
            (&format!("{APP}/helmrelease.yaml"), HELMRELEASE),
            (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
            (".github/workflows/ci.yaml", "on: push\n"),
            ("k8s/apps/store/broken.yaml", "a: [unclosed\n"),
        ])
    }

    fn replacement(file: &str, find: &str, replace: &str, count: u32) -> Replacement {
        Replacement { file: file.into(), find: find.into(), replace: replace.into(), count }
    }

    fn bump() -> ProposalSpec {
        ProposalSpec {
            remediation: "shop-0a1b2c3d4e".into(),
            action: ActionKind::ImageBump,
            title: "Bump shop to 4.0.12".into(),
            body: "Issue:\n- The image is out of date\n\nSolution:\n- Use the newer release\n".into(),
            branch: "remediation/shop-0a1b2c3d4e".into(),
            replacements: vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1)],
            labels: vec!["remediation".into()],
            ..ProposalSpec::default()
        }
    }

    async fn run_gate(spec: &ProposalSpec) -> Gate {
        gate(spec, &base(), &repository("k8s/"), &FakeRender::default()).await.unwrap()
    }

    async fn gate_with(hosts: &[&str], spec: &ProposalSpec) -> Gate {
        super::gate(spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts.iter().collect()).await.unwrap()
    }

    fn check<'a>(gate: &'a Gate, name: &str) -> &'a GateCheck {
        gate.checks.iter().find(|check| check.name == name).unwrap_or_else(|| panic!("no {name} check in {:?}", gate.checks))
    }

    fn open_pull(draft: bool, checks: Checks) -> PullRequestState {
        PullRequestState { number: 7, url: "https://github.com/o/r/pull/7".into(), state: PullState::Open, draft, head_sha: "c0ffee".into(), merged_sha: None, checks }
    }

    fn with_phase(phase: ProposalPhase) -> ProposalStatus {
        ProposalStatus { phase, ..ProposalStatus::default() }
    }

    fn pull_ref() -> PullRequestRef {
        PullRequestRef { number: 7, url: "https://github.com/o/r/pull/7".into(), ..PullRequestRef::default() }
    }

    struct FakeTemplates {
        renderings: Vec<Rendering>,
        calls: Mutex<usize>,
    }

    #[async_trait::async_trait]
    impl Templates for FakeTemplates {
        async fn renderings(&self, _: &Files, files: &Files, changed: &Files) -> Result<Vec<Rendering>> {
            assert!(changed.iter().all(|(path, content)| files.get(path) == Some(content)));
            *self.calls.lock().unwrap() += 1;
            Ok(self.renderings.clone())
        }
    }

    const RENDERED: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: shop\nspec:\n  selector:\n    matchLabels:\n      app: shop\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers:\n        - name: app\n          image: ghcr.io/example/shop:4.0.12\n";

    fn rendering(control: &str, candidate: &str) -> Rendering {
        Rendering { source: "HelmRelease store/shop".into(), namespace: Some("store".into()), control: control.into(), candidate: candidate.into() }
    }

    #[test]
    fn a_change_that_could_not_be_tested_is_held_and_one_that_failed_is_rejected() {
        let ended = |outcomes: &[(&str, Outcome)]| exhausted(&outcomes.iter().map(|(name, outcome)| (name.to_string(), outcome.clone())).collect::<Vec<_>>());
        let failed = Outcome::Failed("it crashed".into());
        let untested = Outcome::Untested("no trial copied its data".into());
        assert_eq!(ended(&[("strict", failed.clone())]), (ProposalPhase::TrialFailed, "No candidate passed its trial in the cluster (strict: it crashed)".into()));
        let held = (ProposalPhase::Inconclusive, "No candidate passed its trial in the cluster (strict: no trial copied its data; minimal: it crashed)".to_string());
        assert_eq!(ended(&[("strict", untested.clone()), ("minimal", failed.clone())]), held);
        assert_eq!(ended(&[("strict", failed), ("minimal", untested)]).0, ProposalPhase::Inconclusive);
    }

    #[tokio::test]
    async fn the_pull_request_body_says_what_was_not_tested() {
        let mut gate = run_gate(&bump()).await;
        assert_eq!(gate.draft(&bump(), "base").body, bump().body);
        gate.notes = vec!["not tested: whether `app` can still use its volume `store` with the new `capabilities`".into(), "a second note".into()];
        assert_eq!(gate.draft(&bump(), "base").body, format!("{}- Not tested: whether `app` can still use its volume `store` with the new `capabilities`\n- A second note\n", bump().body));
    }

    #[test]
    fn a_change_counts_as_applied_only_when_every_part_is_in_the_files() {
        let release = format!("{APP}/helmrelease.yaml");
        let bumped: Files = [(release.clone(), HELMRELEASE.replace("tag: 4.0.11", "tag: 4.0.12"))].into();
        assert!(!applied(&bump(), &base()));
        assert!(applied(&bump(), &bumped));
        assert!(!applied(&bump(), &[(release.clone(), HELMRELEASE.replace("tag: 4.0.11", "tag: 4.0.13"))].into()));
        let value = |value: &str| ValueChange { file: release.clone(), document: Some("HelmRelease/shop".into()), key: "spec.values.image.tag".into(), value: value.into(), reason: String::new() };
        let set = |value: ValueChange| ProposalSpec { changes: vec![value], ..bump() };
        assert!(applied(&set(value("4.0.12")), &bumped));
        assert!(!applied(&set(value("4.0.13")), &bumped));
        assert!(!applied(&set(ValueChange { file: "k8s/missing.yaml".into(), ..value("4.0.12") }), &bumped));
        let file = FileChange { path: "k8s/policy.yaml".into(), content: Some("a: 1\n".into()) };
        let created = ProposalSpec { files: vec![file], ..bump() };
        assert!(!applied(&created, &bumped));
        let mut written = bumped.clone();
        written.insert("k8s/policy.yaml".into(), "a: 1\n".into());
        assert!(applied(&created, &written));
        assert!(!applied(&ProposalSpec { replacements: Vec::new(), ..bump() }, &bumped));
    }

    #[test]
    fn the_delivered_change_is_the_one_the_pull_request_carries() {
        let change = |key: &str, value: &str| ValueChange {
            file: format!("{APP}/helmrelease.yaml"),
            document: Some("HelmRelease/shop".into()),
            key: format!("spec.values.controllers.shop.containers.app.securityContext.{key}"),
            value: value.into(),
            reason: String::new(),
        };
        let strict = vec![change("readOnlyRootFilesystem", "true"), change("seccompProfile.type", "RuntimeDefault")];
        let minimal = Candidate { name: "minimal".into(), body: "Minimal".into(), changes: vec![change("allowPrivilegeEscalation", "false")], ..Candidate::default() };
        let spec = ProposalSpec { candidate: "strict".into(), replacements: Vec::new(), changes: strict.clone(), fallbacks: vec![minimal.clone()], ..bump() };
        let mut policy = RemediationPolicySpec::default();
        let sources = policy.sources.fingerprint();
        let carried = |spec: &ProposalSpec, policy: &RemediationPolicySpec, status: ProposalStatus| {
            let mut proposal = Proposal::new("shop", spec.clone());
            proposal.metadata.generation = Some(2);
            proposal.status = Some(ProposalStatus { observed_generation: status.observed_generation.or(Some(2)), ..status });
            delivered(&proposal, policy).map(|spec| spec.changes)
        };
        let opened = |candidate: &str| ProposalStatus { candidate: Some(candidate.into()), sources: Some(sources.clone()), ..ProposalStatus::default() };
        assert_eq!(carried(&spec, &policy, opened("strict")), Some(strict.clone()));
        assert_eq!(carried(&spec, &policy, opened("minimal")), Some(minimal.changes.clone()));
        assert_eq!(carried(&spec, &policy, ProposalStatus { candidate: None, ..opened("") }), Some(strict));
        assert_eq!(carried(&spec, &policy, opened("gone")), None);
        assert_eq!(carried(&spec, &policy, ProposalStatus { earlier_change: true, ..opened("strict") }), None);
        assert_eq!(carried(&spec, &policy, ProposalStatus { observed_generation: Some(1), ..opened("strict") }), None);

        policy.sources.seccomp_default = true;
        assert_eq!(carried(&spec, &policy, opened("strict")), None);
        let current = ProposalStatus { sources: Some(policy.sources.fingerprint()), ..opened("strict") };
        assert_eq!(carried(&spec, &policy, current), Some(vec![change("readOnlyRootFilesystem", "true")]));
        let plain = ProposalSpec { changes: minimal.changes.clone(), fallbacks: Vec::new(), ..spec };
        assert_eq!(carried(&plain, &policy, opened("strict")), Some(minimal.changes));
    }

    #[tokio::test]
    async fn changes_that_render_fields_kubernetes_rejects_are_blocked() {
        let misplaced = RENDERED.replace("        runAsNonRoot: true\n", "        runAsNonRoot: true\n        allowPrivilegeEscalation: false\n");
        let templates = FakeTemplates { renderings: vec![rendering(RENDERED, &misplaced)], calls: Mutex::new(0) };
        let (blocked, pairs) = schema_gate(run_gate(&bump()).await, &templates, &base()).await.unwrap();
        assert!(!blocked.passed());
        assert_eq!(pairs.len(), 1);
        assert_eq!(blocked.problems(), "schema: HelmRelease store/shop: Deployment/shop: /spec/template/spec/securityContext has unknown fields allowPrivilegeEscalation");
        let mut status = ProposalStatus::default();
        let forge = FakeForge::default();
        submit(&bump(), &blocked, "c0ffee", 5, &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Blocked);
        assert!(status.pull_request.is_none());

        let inherited = FakeTemplates { renderings: vec![rendering(&misplaced, &misplaced.replace("4.0.12", "4.0.13"))], calls: Mutex::new(0) };
        let (passed, _) = schema_gate(run_gate(&bump()).await, &inherited, &base()).await.unwrap();
        assert!(passed.passed(), "{}", passed.problems());
        assert_eq!(check(&passed, "schema").message, "1 render with no new schema problems");

        let mut spec = bump();
        spec.replacements[0].find = "tag: 9.9.9".into();
        let (failed, pairs) = schema_gate(run_gate(&spec).await, &templates, &base()).await.unwrap();
        assert!(pairs.is_empty());
        assert!(failed.checks.iter().all(|check| check.name != "schema"));
        assert_eq!(*templates.calls.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn clean_bump_passes_every_check() {
        let renderer = FakeRender::default();
        let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
        assert!(gate.passed(), "{}", gate.problems());
        let names: Vec<&str> = gate.checks.iter().map(|check| check.name.as_str()).collect();
        assert_eq!(names, ["paths", "replacements", "values", "new-files", "yaml", "not-empty", "public-text", "public-files", "secrets", "render"]);
        assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string()]);
        assert_eq!(check(&gate, "render").message, format!("kustomize build passed for {APP}"));
        assert_eq!(gate.changed.len(), 1);
        let diff = gate.diff.expect("diff");
        assert_eq!(
            diff,
            format!(
                "--- a/{APP}/helmrelease.yaml\n+++ b/{APP}/helmrelease.yaml\n@@ -6,4 +6,4 @@\n   values:\n     image:\n       repository: ghcr.io/example/shop\n-      tag: 4.0.11\n+      tag: 4.0.12\n"
            )
        );
    }

    #[tokio::test]
    async fn paths_stay_under_the_prefix_and_outside_github() {
        let mut spec = bump();
        spec.replacements.push(replacement(".github/workflows/ci.yaml", "push", "pull_request", 1));
        spec.files.push(FileChange { path: "nodes/patch.yaml".into(), content: Some("a: 1\n".into()) });
        spec.files.push(FileChange { path: "k8s/../secret.yaml".into(), content: Some("a: 1\n".into()) });
        let renderer = FakeRender::default();
        let blocked = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
        let paths = check(&blocked, "paths");
        assert!(!paths.passed);
        assert!(paths.message.contains(".github/workflows/ci.yaml is protected: the code host reads .github"), "{}", paths.message);
        assert!(paths.message.contains("nodes/patch.yaml is outside k8s/"), "{}", paths.message);
        assert!(paths.message.contains("\"k8s/../secret.yaml\" is not a clean relative path"), "{}", paths.message);
        assert!(blocked.checks.iter().all(|check| check.name != "render"));
        assert!(renderer.seen.lock().unwrap().is_empty());

        let mut spec = bump();
        spec.replacements = vec![replacement(".github/workflows/ci.yaml", "push", "pull_request", 1)];
        let unprefixed = gate(&spec, &base(), &repository(""), &FakeRender::default()).await.unwrap();
        assert!(!check(&unprefixed, "paths").passed);
    }

    #[test]
    fn names_the_code_host_reads_are_protected_at_any_depth() {
        let github = forges::protected(RepositoryProvider::GitHub);
        let several = [".ci", "pipelines"];
        let cases = [
            ("shop/app.yaml", "", github, None),
            (".github/workflows/ci.yaml", "", github, Some(".github/workflows/ci.yaml is protected: the code host reads .github")),
            ("k8s/web/.github/ci.yaml", "k8s/", github, Some("k8s/web/.github/ci.yaml is protected: the code host reads .github")),
            ("k8s/.github", "k8s/", github, Some("k8s/.github is protected: the code host reads .github")),
            ("k8s/.github-web/app.yaml", "k8s/", github, None),
            ("web/app.yaml", "k8s/", github, Some("web/app.yaml is outside k8s/")),
            ("k8s/pipelines/web.yaml", "k8s/", &several, Some("k8s/pipelines/web.yaml is protected: the code host reads pipelines")),
            (".github/workflows/ci.yaml", "", &several, None),
        ];
        for (path, prefix, protected, problem) in cases {
            assert_eq!(path_problem(path, prefix, protected).as_deref(), problem, "{path} below {prefix:?} without {protected:?}");
        }
        assert_eq!(within("", github), "every path is outside .github");
        assert_eq!(within("", &several), "every path is outside .ci and pipelines");
        assert_eq!(within("k8s/", github), "every path is under k8s/");
    }

    #[test]
    fn bad_branch_settings_fail_instead_of_blocking() {
        let mut status = ProposalStatus::default();
        assert!(misconfigured("main", &repository("k8s/"), &mut status));
        assert_eq!(status.phase, ProposalPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("Configuration error: main is not a branch under remediation/; main is the base branch"));
        for branch in ["remediation/a..b", "remediation/", "remediation/x y", ""] {
            assert!(misconfigured(branch, &repository("k8s/"), &mut ProposalStatus::default()), "{branch}");
        }
        let unprefixed = RepositorySpec { branch_prefix: String::new(), ..repository("k8s/") };
        let mut status = ProposalStatus::default();
        assert!(misconfigured("remediation/shop-0a1b2c3d4e", &unprefixed, &mut status));
        assert_eq!(status.message.as_deref(), Some("Configuration error: the policy has no branch prefix"));
        let mut status = ProposalStatus::default();
        assert!(!misconfigured("remediation/shop-0a1b2c3d4e", &repository("k8s/"), &mut status));
        assert_eq!(status, ProposalStatus::default());
    }

    #[tokio::test]
    async fn replacements_match_exactly_their_count() {
        let mut spec = bump();
        spec.replacements = vec![
            replacement(&format!("{APP}/helmrelease.yaml"), "shop", "orders", 1),
            replacement(&format!("{APP}/missing.yaml"), "a", "b", 1),
            replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12", 1),
        ];
        let gate = run_gate(&spec).await;
        let replacements = check(&gate, "replacements");
        assert!(!replacements.passed);
        assert_eq!(
            replacements.message,
            format!("replacement 1 in {APP}/helmrelease.yaml: found 2 times, expected 1; replacement 2 in {APP}/missing.yaml: the file does not exist")
        );
        assert!(!gate.passed());

        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "shop", "orders", 2)];
        let gate = run_gate(&spec).await;
        assert!(gate.passed(), "{}", gate.problems());
        assert_eq!(gate.changed[&format!("{APP}/helmrelease.yaml")].matches("orders").count(), 2);
    }

    #[tokio::test]
    async fn new_files_may_only_be_created() {
        let mut spec = bump();
        spec.replacements.clear();
        spec.files = vec![
            FileChange { path: format!("{APP}/kustomization.yaml"), content: Some("resources: []\n".into()) },
            FileChange { path: format!("{APP}/README.md"), content: Some("hello\n".into()) },
            FileChange { path: format!("{APP}/empty.yaml"), content: None },
        ];
        let gate = run_gate(&spec).await;
        let created = check(&gate, "new-files");
        assert!(!created.passed);
        assert_eq!(
            created.message,
            format!("{APP}/kustomization.yaml already exists; {APP}/README.md must be a .yaml or .yml file; {APP}/empty.yaml has no content")
        );

        let policy = "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: shop\n";
        spec.files = vec![FileChange { path: format!("{APP}/networkpolicy.yaml"), content: Some(policy.into()) }];
        let gate = run_gate(&spec).await;
        assert!(gate.passed(), "{}", gate.problems());
        assert_eq!(gate.diff.expect("diff"), format!("--- /dev/null\n+++ b/{APP}/networkpolicy.yaml\n@@ -0,0 +1,4 @@\n+apiVersion: networking.k8s.io/v1\n+kind: NetworkPolicy\n+metadata:\n+  name: shop\n"));
    }

    #[tokio::test]
    async fn value_changes_need_an_existing_file() {
        let mut spec = bump();
        spec.changes = vec![ValueChange { file: format!("{APP}/values.yaml"), key: "image.tag".into(), value: "4.0.12".into(), ..ValueChange::default() }];
        let gate = run_gate(&spec).await;
        let values = check(&gate, "values");
        assert!(!values.passed);
        assert_eq!(values.message, format!("image.tag in {APP}/values.yaml: the file does not exist"));
    }

    #[tokio::test]
    async fn shared_values_are_overridden_locally_and_named_in_the_body() {
        let release = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app: &container\n            image:\n              repository: ghcr.io/example/shop\n            securityContext:\n              readOnlyRootFilesystem: true\n      cleanup:\n        containers:\n          app:\n            <<: *container\n            args: [clean]\n";
        let mut snapshot = base();
        snapshot.insert(format!("{APP}/helmrelease.yaml"), release.into());
        let mut spec = bump();
        spec.replacements.clear();
        spec.changes = vec![ValueChange {
            file: format!("{APP}/helmrelease.yaml"),
            key: "spec.values.controllers.cleanup.containers.app.securityContext.seccompProfile.type".into(),
            value: "RuntimeDefault".into(),
            ..ValueChange::default()
        }];
        let gate = gate(&spec, &snapshot, &repository("k8s/"), &FakeRender::default()).await.unwrap();
        assert!(gate.passed(), "{}", gate.problems());
        let note = "`spec.values.controllers.cleanup.containers.app.securityContext` was shared through a YAML anchor and is now overridden locally";
        assert_eq!(check(&gate, "values").message, format!("1 value set; {note}"));
        let content = &gate.changed[&format!("{APP}/helmrelease.yaml")];
        let local = "            <<: *container\n            args: [clean]\n            securityContext:\n              readOnlyRootFilesystem: true\n              seccompProfile:\n                type: RuntimeDefault\n";
        assert!(content.ends_with(local), "{content}");
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap();
        let body = forge.proposed.lock().unwrap()[0].body.clone();
        assert_eq!(body, format!("Issue:\n- The image is out of date\n\nSolution:\n- Use the newer release\n- {note}\n"));
        assert!(sanitize::public_text(&body, &Hosts::default()).is_empty());

        let plain = run_gate(&bump()).await;
        assert_eq!(check(&plain, "values").message, "0 values set");
        assert_eq!(plain.draft(&bump(), "base").body, bump().body);
    }

    #[test]
    fn notes_name_the_overridden_values_only_when_they_are_safe_to_publish() {
        let paths = |items: &[&str]| items.iter().map(|item| item.to_string()).collect::<Vec<_>>();
        assert_eq!(shared_note(&[]), None);
        assert_eq!(shared_note(&paths(&["a.b"])).as_deref(), Some("`a.b` was shared through a YAML anchor and is now overridden locally"));
        assert_eq!(shared_note(&paths(&["a.b", "c[0]"])).as_deref(), Some("`a.b` and `c[0]` were shared through a YAML anchor and are now overridden locally"));
        assert_eq!(
            shared_note(&paths(&["a", "b", "c", "d", "e"])).as_deref(),
            Some("`a`, `b`, `c` and 2 other values were shared through a YAML anchor and are now overridden locally")
        );
        assert_eq!(shared_note(&paths(&["spec.values.app.internal"])).as_deref(), Some("a value shared through a YAML anchor is now overridden locally"));
        assert_eq!(shared_note(&paths(&["a", "\"b.c/d\""])).as_deref(), Some("values shared through a YAML anchor are now overridden locally"));
        let hosts: Hosts = ["web.shop"].into_iter().collect();
        assert_eq!(super::shared_note(&paths(&["web.shop"]), &hosts).as_deref(), Some("a value shared through a YAML anchor is now overridden locally"));
        assert_eq!(noted("Solution:\n- Set it", "a value shared through a YAML anchor is now overridden locally"), "Solution:\n- Set it\n- A value shared through a YAML anchor is now overridden locally");
        assert_eq!(noted("Solution:\n- Set it\n", "a second line"), "Solution:\n- Set it\n- A second line\n");
    }

    #[tokio::test]
    async fn changed_yaml_must_still_parse() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: [4.0.12", 1)];
        let gate = run_gate(&spec).await;
        let yaml = check(&gate, "yaml");
        assert!(!yaml.passed);
        assert!(yaml.message.starts_with(&format!("{APP}/helmrelease.yaml no longer parses")), "{}", yaml.message);

        spec.replacements = vec![replacement("k8s/apps/store/broken.yaml", "a:", "b:", 1)];
        let gate = run_gate(&spec).await;
        assert!(check(&gate, "yaml").passed, "{}", gate.problems());
    }

    #[tokio::test]
    async fn empty_changes_are_blocked() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.11", 1)];
        let gate = run_gate(&spec).await;
        let empty = check(&gate, "not-empty");
        assert!(!empty.passed);
        assert_eq!(empty.message, "the change does not modify any file");
    }

    #[tokio::test]
    async fn hostnames_of_the_cluster_are_checked_in_the_texts_and_the_added_lines() {
        let hosts: Hosts = ["web.shop", "shop.example.org"].into_iter().collect();
        let mut spec = bump();
        let passed = super::gate(&spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
        assert!(passed.passed(), "{}", passed.problems());
        spec.title = "Move web.shop to 4.0.12".into();
        spec.body = "Solution:\n- See https://shop.example.org/status".into();
        spec.replacements[0].replace = "tag: 4.0.12 # http://web.shop:80".into();
        let refused = super::gate(&spec, &base(), &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
        assert_eq!(check(&refused, "public-text").message, "the title has the internal hostname web.shop; the body has the internal hostname shop.example.org");
        assert_eq!(check(&refused, "public-files").message, format!("{APP}/helmrelease.yaml adds the internal hostname web.shop"));
        assert!(!check(&refused, "public-text").passed && !check(&refused, "public-files").passed);
    }

    #[tokio::test]
    async fn a_hostname_that_the_changed_files_already_contain_is_no_news() {
        let hosts: Hosts = ["images.example.org", "web.shop"].into_iter().collect();
        let mut files = base();
        let release = format!("{APP}/helmrelease.yaml");
        let used = files[&release].replace("ghcr.io/example/", "images.example.org/");
        assert_ne!(used, files[&release]);
        let mut spec = bump();
        spec.body = "Solution:\n- Update images.example.org/shop to 4.0.12".into();
        spec.replacements[0].replace = "tag: 4.0.12 # images.example.org/shop".into();
        let run = async |spec: &ProposalSpec, files: &Files| super::gate(spec, files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
        let refused = run(&spec, &files).await;
        assert_eq!(check(&refused, "public-text").message, "the body has the internal hostname images.example.org");
        assert!(!check(&refused, "public-files").passed);

        files.insert("k8s/apps/other.yaml".into(), "image: images.example.org/other:1".into());
        assert!(!check(&run(&spec, &files).await, "public-text").passed);

        files.insert(release.clone(), used.clone());
        let named = run(&spec, &files).await;
        assert!(named.passed(), "{}", named.problems());

        spec.body = "Solution:\n- Update images.example.org/shop for data.images.example.org and http://web.shop".into();
        let problems = check(&run(&spec, &files).await, "public-text").message.clone();
        assert_eq!(problems, "the body has the internal hostname data.images.example.org, the internal hostname web.shop");

        files.insert(release, format!("{used}# nas.local\n"));
        spec.body = "Solution:\n- See nas.local".into();
        assert_eq!(check(&run(&spec, &files).await, "public-text").message, "the body has the internal hostname nas.local");
    }

    #[tokio::test]
    async fn only_a_host_that_a_changed_file_names_itself_may_be_named() {
        let cases = [
            ("web.shop", "url: http://web.shop.svc.cluster.local", "web.shop", false),
            ("web.shop", "url: http://data.web.shop", "web.shop", false),
            ("web.shop", "url: http://web.shop-old", "web.shop", false),
            ("web.shop", "key: my_web.shop", "web.shop", false),
            ("web.shop", "host: nas.lan", "nas.lan", false),
            ("*.example.org", "host: \"*.example.org\"", "api.example.org", false),
            ("*.example.org", "host: web.example.org", "api.example.org", false),
            ("auth.example.org", "host: other.example.com", "auth.example.org", false),
            ("web.shop", "glob: web.shop-*", "web.shop", true),
            ("*.example.org", "host: \"*.example.org\"", "example.org", true),
            ("example.org", "mail: me@example.org", "example.org", true),
            ("auth.example.org", "host: Auth.Example.ORG", "auth.example.org", true),
            ("auth.example.org", "# see https://auth.example.org/admin", "auth.example.org", true),
        ];
        for (host, line, text, named) in cases {
            let mut files = base();
            files.insert(format!("{APP}/helmrelease.yaml"), format!("{HELMRELEASE}    {line}\n"));
            let spec = ProposalSpec { body: format!("Solution:\n- See {text}"), ..bump() };
            let gate = super::gate(&spec, &files, &repository("k8s/"), &FakeRender::default(), &[host].iter().collect()).await.unwrap();
            let problems = if named { String::new() } else { format!("public-text: the body has the internal hostname {text}") };
            assert_eq!(gate.problems(), problems, "{line}");
        }
    }

    #[tokio::test]
    async fn the_registries_of_the_images_a_change_is_about_are_no_news() {
        let release = format!("{APP}/helmrelease.yaml");
        let (running, patched, worker) = ("ghcr.io/example/shop", "registry.example/patched/ghcr.io/example/shop", "registry.example/team/worker");
        let moved = |find: &str, replace: &str| replacement(&release, find, replace, 1);
        let patch = ProposalSpec {
            body: format!("Solution:\n- Move {running} to {patched}:4.0.11-patched"),
            replacements: vec![moved(&format!("repository: {running}"), &format!("repository: {patched}")), moved("tag: 4.0.11", "tag: 4.0.11-patched")],
            ..bump()
        };
        let default = ProposalSpec { body: format!("Solution:\n- Override {worker} from 4.0.11 to 4.0.12 in the HelmRelease values"), ..bump() };
        for host in ["ghcr.io", "*.io"] {
            let named = gate_with(&[host], &ProposalSpec { body: format!("Solution:\n- Update {running} from 4.0.11 to 4.0.12"), ..bump() }).await;
            assert!(named.passed(), "{host}: {}", named.problems());
        }
        let image = |name: &str| Some(ImageTarget { name: name.into(), ..ImageTarget::default() });
        for (spec, base, target) in [(patch, running, patched), (default, worker, worker)] {
            for hosts in [["registry.example", "web.shop"], ["*.registry.example", "web.shop"]] {
                let refused = gate_with(&hosts, &spec).await;
                assert_eq!(check(&refused, "public-text").message, "the body has the internal hostname registry.example");
                let option = RemediationOption { base: image(base), target: image(target), ..RemediationOption::default() };
                let about = ProposalSpec { names: actions::names(&option), ..spec.clone() };
                let passed = gate_with(&hosts, &about).await;
                assert!(passed.passed(), "{}", passed.problems());
                let strayed = ProposalSpec { body: format!("{} next to cdn.registry.example and web.shop", spec.body), ..about };
                let problems = gate_with(&hosts, &strayed).await.problems();
                assert_eq!(problems, "public-text: the body has the internal hostname cdn.registry.example, the internal hostname web.shop");
            }
        }
        let short = engine::image_target(&ImageRef::parse("redis:7.2").unwrap());
        let mut elsewhere = base();
        elsewhere.insert(release.clone(), HELMRELEASE.replace(&format!("      repository: {running}\n"), ""));
        elsewhere.insert(format!("{APP}/values.yaml"), format!("image:\n  repository: {worker}\n"));
        let other = ImageTarget { name: worker.into(), ..short.clone() };
        for (files, host, image) in [(base(), "docker.io", short), (elsewhere, "registry.example", other)] {
            let hosts: Hosts = [host].into_iter().collect();
            let spec = ProposalSpec { body: format!("Solution:\n- Update {} to the newer build", image.name), ..bump() };
            let refused = super::gate(&spec, &files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
            assert_eq!(check(&refused, "public-text").message, format!("the body has the internal hostname {host}"));
            let option = RemediationOption { base: Some(image.clone()), target: Some(image), ..RemediationOption::default() };
            let about = ProposalSpec { names: actions::names(&option), ..spec };
            let passed = super::gate(&about, &files, &repository("k8s/"), &FakeRender::default(), &hosts).await.unwrap();
            assert!(passed.passed(), "{host}: {}", passed.problems());
        }
    }

    #[tokio::test]
    async fn a_hostname_is_not_allowed_because_an_analyst_put_it_into_a_change() {
        let hosts = ["registry.example", "web.shop"];
        let image = |name: &str| Some(ImageTarget { name: name.into(), ..ImageTarget::default() });
        let option = RemediationOption { base: image("ghcr.io/example/shop"), target: image("ghcr.io/example/shop"), ..RemediationOption::default() };
        let about = ProposalSpec { names: actions::names(&option), ..bump() };
        assert!(gate_with(&hosts, &about).await.passed());
        let summary = ProposalSpec { body: "Solution:\n- Update shop as registry.example asks".into(), ..about.clone() };
        assert_eq!(gate_with(&hosts, &summary).await.problems(), "public-text: the body has the internal hostname registry.example");
        let release = format!("{APP}/helmrelease.yaml");
        let value = |value: &str| ValueChange { file: release.clone(), document: Some("HelmRelease/shop".into()), key: "spec.values.url".into(), value: value.into(), reason: String::new() };
        for (value, host) in [(value("registry.example/team/web"), "registry.example"), (value("{apiVersion: web.shop/v1}"), "web.shop"), (value("{web.shop/team: store}"), "web.shop")] {
            let changed = ProposalSpec { replacements: Vec::new(), changes: vec![value], ..about.clone() };
            assert_eq!(gate_with(&hosts, &changed).await.problems(), format!("public-files: {release} adds the internal hostname {host}"));
        }
    }

    const POLICY: &str = concat!(
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: web\n  labels:\n    example.org/team: store\n",
        "spec:\n  podSelector:\n    matchLabels:\n      app.kubernetes.io/name: web\n    matchExpressions:\n      - key: example.net/tier\n        operator: Exists\n  policyTypes:\n    - Egress\n"
    );

    fn network_policy(content: &str) -> ProposalSpec {
        ProposalSpec {
            title: "Add a network policy for web".into(),
            body: "Solution:\n- Add a network policy for web from its observed traffic".into(),
            replacements: vec![replacement(&format!("{APP}/kustomization.yaml"), "  - ./helmrelease.yaml", "  - ./helmrelease.yaml\n  - ./networkpolicy.yaml", 1)],
            files: vec![FileChange { path: format!("{APP}/networkpolicy.yaml"), content: Some(content.into()) }],
            ..bump()
        }
    }

    #[tokio::test]
    async fn api_groups_and_key_prefixes_of_a_new_file_are_no_news() {
        for host in ["shop.example.org", "*.io", "k8s.io", "*.k8s.io", "networking.k8s.io", "kubernetes.io", "example.org", "*.example.org", "example.net"] {
            let gate = gate_with(&[host], &network_policy(POLICY)).await;
            assert!(gate.passed(), "{host}: {}", gate.problems());
        }
    }

    #[tokio::test]
    async fn names_that_a_new_file_took_from_the_cluster_stay_refused() {
        let hosts = ["web.shop", "example.org"];
        let cases = [
            ("example.org/team: store", "example.org/team: web.shop", "web.shop"),
            ("  labels:\n", "  annotations:\n    example.org/docs: https://wiki.example.org/web\n  labels:\n", "wiki.example.org"),
            ("example.org/team: store", "example.org/web.shop: store", "web.shop"),
            ("key: example.net/tier", "key: web.shop", "web.shop"),
            ("operator: Exists", "operator: In\n        values: [web.shop/a]", "web.shop"),
            ("spec:\n", "spec:\n  # talks to web.shop\n", "web.shop"),
        ];
        for (from, to, host) in cases {
            assert_eq!(POLICY.matches(from).count(), 1, "{from}");
            let gate = gate_with(&hosts, &network_policy(&POLICY.replace(from, to))).await;
            assert_eq!(gate.problems(), format!("public-files: {APP}/networkpolicy.yaml adds the internal hostname {host}"), "{to}");
            assert!(gate.hostnames, "{to}");
        }
    }

    #[tokio::test]
    async fn only_a_change_refused_for_nothing_but_hostnames_of_the_cluster_may_be_tried_again() {
        let titled = |title: &str| ProposalSpec { title: title.into(), ..bump() };
        let release = format!("{APP}/helmrelease.yaml");
        let added = |text: &str| ProposalSpec { replacements: vec![replacement(&release, "tag: 4.0.11", &format!("tag: 4.0.12 {text}"), 1)], ..bump() };
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let key = "AKIAABCDEFGHIJKLMNOP\u{2460}";
        let cases = [
            (bump(), true, false),
            (titled("Bump web.shop to 4.0.12"), false, true),
            (added("# web.shop"), false, true),
            (ProposalSpec { title: "Bump web.shop to 4.0.12".into(), ..added("# web.shop") }, false, true),
            (titled("Bump web.shop to 4.0.12 for CVE-2099-0001"), false, false),
            (titled("Bump web.shop on nas.local"), false, false),
            (titled("Bump web.shop on 192.0.2.10"), false, false),
            (ProposalSpec { title: "Bump web.shop to 4.0.12".into(), ..added("# 192.0.2.10") }, false, false),
            (added(&format!("# web.shop {token}")), false, false),
            (added(&format!("# web.shop {key}")), false, false),
            (ProposalSpec { replacements: vec![replacement(&release, "tag: 9.9.9", "tag: 4.0.12", 1)], ..titled("Bump web.shop to 4.0.12") }, false, false),
            (titled("Bump nas.local to 4.0.12"), false, false),
        ];
        for (spec, passed, hostnames) in cases {
            let gate = gate_with(&["web.shop"], &spec).await;
            assert_eq!((gate.passed(), gate.hostnames), (passed, hostnames), "{}: {}", spec.title, gate.problems());
            let mut status = ProposalStatus::default();
            submit(&spec, &gate, "", 5, &FakeForge::default(), &mut status).await.unwrap();
            assert_eq!((status.phase == ProposalPhase::Blocked, status.blocked_by_hostnames), (!passed, hostnames), "{}", spec.title);
        }
        let broken = FakeRender::breaking("tag: 4.0.12", "missing.yaml not found");
        let gate = gate(&bump(), &base(), &repository("k8s/"), &broken).await.unwrap();
        assert!(!gate.passed() && !gate.hostnames);
    }

    #[tokio::test]
    async fn public_text_is_checked_on_title_body_and_branch() {
        let mut spec = bump();
        spec.title = "Fix CVE-2099-0001 in shop".into();
        spec.body = "Removes 3 critical findings".into();
        let gate = run_gate(&spec).await;
        let public = check(&gate, "public-text");
        assert!(!public.passed);
        assert_eq!(public.message, "the title has CVE id CVE-2099-0001; the body has the severity count \"3 critical\"");
    }

    #[tokio::test]
    async fn added_secrets_block_and_hide_the_diff() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", &format!("tag: 4.0.12\n      auth: {token}"), 1)];
        let gate = run_gate(&spec).await;
        let secrets = check(&gate, "secrets");
        assert!(!secrets.passed);
        assert_eq!(secrets.message, format!("{APP}/helmrelease.yaml adds a GitHub token"));
        assert!(gate.diff.is_none());
        assert!(!gate.problems().contains(&token));
    }

    #[tokio::test]
    async fn added_lines_must_be_safe_to_publish() {
        let mut spec = bump();
        spec.replacements = vec![replacement(&format!("{APP}/helmrelease.yaml"), "tag: 4.0.11", "tag: 4.0.12 # drops CVE-2099-0001", 1)];
        let blocked = run_gate(&spec).await;
        let public = check(&blocked, "public-files");
        assert!(!public.passed);
        assert_eq!(public.message, format!("{APP}/helmrelease.yaml adds CVE id CVE-2099-0001"));
        assert!(blocked.checks.iter().all(|check| check.name != "render"));

        let hosted = HELMRELEASE.replace("    image:\n", "    url: http://shop.store.svc.cluster.local\n    image:\n");
        let tree = files(&[(&format!("{APP}/helmrelease.yaml"), &hosted), (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)]);
        let untouched = gate(&bump(), &tree, &repository("k8s/"), &FakeRender::default()).await.unwrap();
        assert!(untouched.passed(), "{}", untouched.problems());
    }

    #[tokio::test]
    async fn render_errors_block_with_their_tail() {
        let renderer = FakeRender::breaking("tag: 4.0.12", &format!("{} accumulating resources: missing.yaml not found", "noise ".repeat(100)));
        let gate = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.unwrap();
        let render = check(&gate, "render");
        assert!(!render.passed);
        assert!(render.message.ends_with("accumulating resources: missing.yaml not found"), "{}", render.message);
        assert!(render.message.chars().count() <= RENDER_TAIL + 3);
        assert!(gate.problems().starts_with("render: ..."));
        assert_eq!(*renderer.seen.lock().unwrap(), vec![APP.to_string(), APP.to_string()]);
    }

    #[tokio::test]
    async fn a_base_that_does_not_render_is_retried() {
        let renderer = FakeRender::breaking("shop", "accumulating resources: missing.yaml not found");
        let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
        assert_eq!(format!("{error:#}"), format!("The base does not render: kustomize build {APP}: accumulating resources: missing.yaml not found"));
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &error), Some(RETRY));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert!(status.message.as_deref().unwrap_or_default().starts_with("Retrying in 5 minutes: The base does not render"));
    }

    #[tokio::test]
    async fn a_base_failure_status_is_stable_between_attempts() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::tempdir().unwrap();
        let fake = scratch.path().join("kustomize");
        std::fs::write(&fake, "#!/bin/sh\necho \"Error: accumulating resources: open $3/missing.yaml: no such file or directory\" >&2\nexit 1\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let renderer = Kustomize { binary: fake, workdir: scratch.path().join("proposals") };
        let mut statuses = Vec::new();
        for _ in 0..2 {
            let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
            let mut status = ProposalStatus::default();
            assert_eq!(setback(&mut status, &error), Some(RETRY));
            statuses.push(status);
        }
        assert_eq!(statuses[0], statuses[1]);
        let message = statuses[0].message.clone().unwrap_or_default();
        assert!(message.contains(&format!("open {APP}/missing.yaml")) && !message.contains(&*scratch.path().to_string_lossy()), "{message}");
    }

    #[test]
    fn render_errors_name_paths_inside_the_repository() {
        let root = Path::new("/tmp/remediator/proposals/proposal-AbC123");
        let other = Path::new("/tmp/remediator/proposals/proposal-XyZ789");
        let full = "kustomize build failed: open /tmp/remediator/proposals/proposal-AbC123/k8s/apps/a.yaml: no such file or directory";
        assert_eq!(relative(full, root), "kustomize build failed: open k8s/apps/a.yaml: no such file or directory");
        assert_eq!(relative("kustomize build failed: lstat /tmp/remediator/proposals/proposal-AbC123: not found", root), "kustomize build failed: lstat .: not found");
        let cut = |rest: &str| format!("kustomize build failed: ...{rest}/k8s/apps/a.yaml: no such file or directory");
        assert_eq!(relative(&cut("bC123"), root), "kustomize build failed: ...no such file or directory");
        assert_eq!(relative(&cut("yZ789"), other), relative(&cut("bC123"), root));
        assert_eq!(relative("kustomize build failed: missing.yaml not found", root), "kustomize build failed: missing.yaml not found");
    }

    #[test]
    fn a_scheduled_retry_waits_until_it_is_due() {
        let start = DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc);
        let later = |seconds| start + chrono::TimeDelta::seconds(seconds);
        let mut proposal = Proposal::new("shop-0a1b2c3d4e", bump());
        proposal.metadata.generation = Some(3);
        let pending = ProposalStatus { observed_generation: Some(3), retry_at: crate::controllers::after(start, RETRY), ..with_phase(ProposalPhase::Pending) };
        proposal.status = Some(pending.clone());
        assert_eq!(idle(&proposal, later(60)), Some(Action::requeue(Duration::from_secs(240))));
        assert_eq!(idle(&proposal, later(300)), None);
        proposal.metadata.generation = Some(4);
        assert_eq!(idle(&proposal, later(60)), None);
        proposal.metadata.generation = Some(3);
        let kept = ProposalStatus { phase: ProposalPhase::Blocked, pull_request: Some(pull_ref()), ..pending.clone() };
        proposal.status = Some(kept.clone());
        assert_eq!(idle(&proposal, later(60)), Some(Action::requeue(Duration::from_secs(240))));
        proposal.status = Some(ProposalStatus { pull_request: None, ..kept });
        assert_eq!(idle(&proposal, later(60)), Some(Action::await_change()));
        proposal.status = Some(ProposalStatus { phase: ProposalPhase::Merged, pull_request: Some(pull_ref()), ..pending });
        assert_eq!(idle(&proposal, later(0)), Some(Action::await_change()));
        proposal.status = None;
        assert_eq!(idle(&proposal, later(0)), None);
    }

    #[test]
    fn only_a_changed_status_is_written_with_its_retry_time() {
        let now = DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc);
        let before = ProposalStatus {
            observed_generation: Some(3),
            message: Some("Retrying in 5 minutes: GitHub answered 502 Bad Gateway".into()),
            updated_at: Some("2026-12-11T09:55:00Z".into()),
            retry_at: Some("2026-12-11T10:00:00Z".into()),
            ..with_phase(ProposalPhase::Pending)
        };
        let again = ProposalStatus { updated_at: None, retry_at: None, ..before.clone() };
        assert_eq!(changed(&before, again, Some(RETRY), now), None);
        let moved = ProposalStatus { message: Some("The base branch moved, checking the change again".into()), ..before.clone() };
        let written = changed(&before, moved, Some(RECHECK), now).unwrap();
        assert_eq!(written.updated_at.as_deref(), Some("2026-12-11T10:00:00Z"));
        assert_eq!(written.retry_at.as_deref(), Some("2026-12-11T10:00:15Z"));
        let blocked = ProposalStatus { phase: ProposalPhase::Blocked, ..before.clone() };
        assert_eq!(changed(&before, blocked, None, now).unwrap().retry_at, None);
    }

    #[tokio::test]
    async fn render_infrastructure_problems_are_retried() {
        let renderer = FakeRender { unavailable: true, ..FakeRender::default() };
        let error = gate(&bump(), &base(), &repository("k8s/"), &renderer).await.err().expect("an error");
        assert!(format!("{error:#}").contains("No space left on device"));
    }

    #[tokio::test]
    async fn new_directories_that_do_not_render_are_blocked() {
        let directory = "k8s/apps/store/extra";
        let mut spec = bump();
        spec.replacements.clear();
        spec.files = vec![
            FileChange { path: format!("{directory}/kustomization.yaml"), content: Some("resources:\n  - ./policy.yaml\n".into()) },
            FileChange { path: format!("{directory}/policy.yaml"), content: Some("kind: Broken\n".into()) },
        ];
        let renderer = FakeRender::breaking("kind: Broken", "no matches for kind Broken");
        let gate = gate(&spec, &base(), &repository("k8s/"), &renderer).await.unwrap();
        let render = check(&gate, "render");
        assert!(!render.passed);
        assert_eq!(render.message, format!("kustomize build {directory}: no matches for kind Broken"));
        assert_eq!(*renderer.seen.lock().unwrap(), vec![directory.to_string()]);
    }

    #[tokio::test]
    async fn missing_tools_and_timeouts_are_environmental() {
        let missing = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound)).context("run kustomize");
        assert!(environmental(&missing));
        let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>()).await.unwrap_err();
        assert!(environmental(&anyhow::Error::new(elapsed).context("kustomize build timed out after 120s")));
        let killed = std::io::Error::new(std::io::ErrorKind::Interrupted, "kustomize build was stopped by signal 9");
        assert!(environmental(&anyhow::Error::new(killed)));
        assert!(!environmental(&anyhow::anyhow!("kustomize build failed: accumulating resources: missing.yaml not found")));
        assert!(!environmental(&anyhow::anyhow!("kustomize build failed: fetching https://example.com: request timed out after 30s")));
    }

    #[test]
    fn refusals_fail_and_other_errors_retry() {
        let refused = anyhow::Error::new(Refused("GitHub refused to open the pull request: 422 Validation Failed".into())).context("propose the change");
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &refused), None);
        assert_eq!(status.phase, ProposalPhase::Failed);
        assert_eq!(status.message.as_deref(), Some("propose the change: GitHub refused to open the pull request: 422 Validation Failed"));
        let mut status = ProposalStatus::default();
        assert_eq!(setback(&mut status, &anyhow::anyhow!("read branch main: GitHub answered 502 Bad Gateway")), Some(RETRY));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert_eq!(status.message.as_deref(), Some("Retrying in 5 minutes: read branch main: GitHub answered 502 Bad Gateway"));
    }

    #[test]
    fn the_nearest_kustomization_is_rendered() {
        let tree = files(&[
            ("k8s/apps/store/kustomization.yaml", "resources: []\n"),
            ("k8s/apps/store/shop/ks.yaml", "a: 1\n"),
            (&format!("{APP}/kustomization.yaml"), KUSTOMIZATION),
            (&format!("{APP}/resources/config.yaml"), "a: 1\n"),
            ("k8s/bootstrap/nodes/config.yaml", "a: 1\n"),
        ]);
        let changed = files(&[
            ("k8s/apps/store/shop/ks.yaml", "a: 2\n"),
            (&format!("{APP}/resources/config.yaml"), "a: 2\n"),
            ("k8s/bootstrap/nodes/config.yaml", "a: 2\n"),
        ]);
        assert_eq!(app_directories(&tree, &changed), vec!["k8s/apps/store".to_string(), APP.to_string()]);
    }

    #[test]
    fn generator_inputs_get_placeholders() {
        let kustomization = "configMapGenerator:\n  - name: scripts\n    files:\n      - watchdog.sh\n      - config.json=./resources/config.json\n      - present.yaml\n    envs:\n      - ../shared/app.env\nsecretGenerator:\n  - name: extra\n    env: ./secret.env\n";
        let tree = files(&[(&format!("{APP}/kustomization.yaml"), kustomization), (&format!("{APP}/present.yaml"), "a: 1\n")]);
        assert_eq!(
            placeholders(&tree),
            vec![
                format!("{APP}/watchdog.sh"),
                format!("{APP}/resources/config.json"),
                "k8s/apps/store/shop/shared/app.env".to_string(),
                format!("{APP}/secret.env"),
            ]
        );
        assert_eq!(resolve("k8s", "../../escape"), None);
    }

    #[test]
    fn the_tree_is_written_inside_its_root() {
        let root = tempfile::tempdir().unwrap();
        write_tree(root.path(), &files(&[(&format!("{APP}/kustomization.yaml"), KUSTOMIZATION)])).unwrap();
        assert_eq!(std::fs::read_to_string(root.path().join(APP).join("kustomization.yaml")).unwrap(), KUSTOMIZATION);
        assert!(write_tree(root.path(), &files(&[("../outside.yaml", "a: 1\n")])).is_err());
    }

    #[test]
    fn distant_changes_get_separate_hunks() {
        let before: String = (1..=20).map(|line| format!("line {line}\n")).collect();
        let after = before.replace("line 2\n", "line two\n").replace("line 19\n", "line nineteen\n");
        let text = unified("k8s/a.yaml", Some(&before), &after);
        let headers: Vec<&str> = text.lines().filter(|line| line.starts_with("@@")).collect();
        assert_eq!(headers, ["@@ -1,5 +1,5 @@", "@@ -16,5 +16,5 @@"]);
        let close = before.replace("line 5\n", "line five\n");
        let close = close.replace("line 11\n", "line eleven\n");
        let text = unified("k8s/a.yaml", Some(&before), &close);
        assert_eq!(text.lines().filter(|line| line.starts_with("@@")).collect::<Vec<_>>(), ["@@ -2,13 +2,13 @@"]);
        let removed = unified("k8s/a.yaml", Some("a: 1\nb: 2\n"), "a: 1\n");
        assert_eq!(removed, "--- a/k8s/a.yaml\n+++ b/k8s/a.yaml\n@@ -1,2 +1 @@\n a: 1\n-b: 2\n");
    }

    #[test]
    fn long_diffs_are_cut_at_a_line() {
        let text: String = (0..2000).map(|line| format!("line {line}\n")).collect();
        let capped = cap(text, DIFF_LIMIT);
        assert!(capped.len() <= DIFF_LIMIT);
        assert!(capped.ends_with(DIFF_NOTE));
        assert!(capped.trim_end_matches(DIFF_NOTE).ends_with('\n'));
        assert_eq!(cap("short\n".into(), DIFF_LIMIT), "short\n");
    }

    #[tokio::test]
    async fn blocked_gates_do_not_reach_the_forge() {
        let mut spec = bump();
        spec.replacements[0].count = 2;
        let gate = run_gate(&spec).await;
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Blocked);
        assert!(status.message.as_deref().unwrap_or_default().starts_with("replacements: replacement 1"));
        assert!(!status.gate.is_empty());
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn dry_runs_stop_after_the_gate() {
        let spec = ProposalSpec { dry_run: true, ..bump() };
        let gate = run_gate(&spec).await;
        let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&spec, &gate, "base", 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::DryRun);
        assert!(status.diff.as_deref().unwrap_or_default().contains("+      tag: 4.0.12"));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn pull_requests_the_policy_does_not_allow_are_dry_runs() {
        let spec = bump();
        assert!(held_back(&spec, &RemediationPolicySpec::default()).is_none());
        let dry_run = RemediationPolicySpec { dry_run: true, ..RemediationPolicySpec::default() };
        let disabled = RemediationPolicySpec { actions: ActionsSpec { image_bump: Mode::Disabled, ..ActionsSpec::default() }, ..RemediationPolicySpec::default() };
        for policy in [&dry_run, &disabled] {
            let held = held_back(&spec, policy).unwrap();
            assert!(held.dry_run);
            assert_eq!(serde_json::to_value(ProposalSpec { dry_run: false, ..held.clone() }).unwrap(), serde_json::to_value(&spec).unwrap());
            let forge = FakeForge { head: "base".into(), ..FakeForge::default() };
            let mut status = ProposalStatus::default();
            assert_eq!(submit(&held, &run_gate(&held).await, "base", 5, &forge, &mut status).await.unwrap(), None);
            assert_eq!(status.phase, ProposalPhase::DryRun);
            assert!(forge.proposed.lock().unwrap().is_empty());
        }
        assert!(held_back(&ProposalSpec { dry_run: true, ..bump() }, &dry_run).is_none());
        assert!(held_back(&ProposalSpec { revert_of: Some(7), ..bump() }, &disabled).is_none());
    }

    #[tokio::test]
    async fn full_slots_wait_for_a_free_one() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { open: 5, head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(SLOT_WAIT));
        assert_eq!(status.phase, ProposalPhase::Gated);
        assert_eq!(status.message.as_deref(), Some("Waiting for a free pull request slot"));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_own_open_pull_request_is_updated_even_when_slots_are_full() {
        let gate = run_gate(&bump()).await;
        let own = PullRequestRef { number: 3, url: "https://github.com/o/r/pull/3".into(), ..PullRequestRef::default() };
        let forge = FakeForge { open: 5, head: "base".into(), own: Some(own), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert!(status.pull_request.is_some());
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_moved_base_is_checked_again() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { head: "newer".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(RECHECK));
        assert_eq!(status.phase, ProposalPhase::Pending);
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_passing_gate_opens_a_draft() {
        let gate = run_gate(&bump()).await;
        let forge = FakeForge { open: 4, head: "base".into(), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(submit(&bump(), &gate, "base", 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
        let pull = status.pull_request.expect("pull request");
        assert_eq!((pull.number, pull.checks.as_str(), pull.head_sha.as_str()), (7, "pending", "c0ffee"));
        let proposed = forge.proposed.lock().unwrap();
        assert_eq!(proposed.len(), 1);
        assert_eq!(proposed[0].branch, "remediation/shop-0a1b2c3d4e");
        assert_eq!(proposed[0].base_sha, "base");
        assert_eq!(proposed[0].labels, vec!["remediation".to_string()]);
        let content = proposed[0].files[&format!("{APP}/helmrelease.yaml")].as_deref().unwrap_or_default();
        assert!(content.contains("tag: 4.0.12") && !content.contains("tag: 4.0.11"));
    }

    #[tokio::test]
    async fn passing_checks_make_a_draft_ready() {
        let forge = FakeForge { pull: Some(open_pull(true, Checks::Success)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("success"));
        assert_eq!(*forge.readied.lock().unwrap(), vec![7]);
    }

    #[tokio::test]
    async fn failing_or_pending_checks_keep_the_draft() {
        let forge = FakeForge { pull: Some(open_pull(true, Checks::Failure)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("Checks failed on PR #7"));
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("failure"));

        let forge = FakeForge { pull: Some(open_pull(true, Checks::Pending)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Draft);
        assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));
        assert!(forge.readied.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_draft_marked_ready_by_hand_is_open() {
        let forge = FakeForge { pull: Some(open_pull(false, Checks::None)), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        poll(&pull_ref(), &forge, &mut status).await.unwrap();
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.pull_request.as_ref().map(|pull| pull.checks.as_str()), Some("none"));
        assert!(forge.readied.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn merged_and_closed_pull_requests_end_polling() {
        let merged = PullRequestState { state: PullState::Merged, merged_sha: Some("feed".into()), checks: Checks::None, ..open_pull(false, Checks::None) };
        let forge = FakeForge { pull: Some(merged), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Open);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Merged);
        assert_eq!(status.pull_request.as_ref().and_then(|pull| pull.merged_sha.as_deref()), Some("feed"));

        let closed = PullRequestState { state: PullState::Closed, ..open_pull(true, Checks::Failure) };
        let forge = FakeForge { pull: Some(closed), ..FakeForge::default() };
        let mut status = with_phase(ProposalPhase::Draft);
        assert_eq!(poll(&pull_ref(), &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Closed);
        assert_eq!(status.message.as_deref(), Some("PR #7 was closed without merging"));
    }

    #[tokio::test]
    async fn reverts_skip_the_file_gate() {
        let spec = ProposalSpec {
            title: "Revert \"Bump shop to 4.0.12\"".into(),
            body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
            branch: "remediation/shop-0a1b2c3d4e-revert".into(),
            revert_of: Some(5),
            ..ProposalSpec::default()
        };
        let forge = FakeForge::default();
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.message.as_deref(), Some("PR #9 reverts PR #5"));
        assert_eq!(status.gate.len(), 1);
        assert!(status.gate[0].passed);
        assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((9, "pending")));
        assert_eq!(*forge.reverted.lock().unwrap(), vec![(5, spec.title.clone(), spec.body.clone())]);
    }

    #[tokio::test]
    async fn an_open_revert_is_reused() {
        let spec = ProposalSpec {
            title: "Revert \"Bump shop to 4.0.12\"".into(),
            body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
            branch: "remediation/shop-0a1b2c3d4e-revert".into(),
            revert_of: Some(5),
            ..ProposalSpec::default()
        };
        let open = PullRequestRef { number: 11, url: "https://github.com/o/r/pull/11".into(), head_sha: "d00d".into(), ..PullRequestRef::default() };
        let forge = FakeForge { reverting: Some(open), ..FakeForge::default() };
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), Some(POLL));
        assert_eq!(status.phase, ProposalPhase::Open);
        assert_eq!(status.message.as_deref(), Some("PR #11 reverts PR #5"));
        assert_eq!(status.pull_request.as_ref().map(|pull| (pull.number, pull.checks.as_str())), Some((11, "pending")));
        assert!(forge.reverted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_revert_whose_title_names_a_host_of_the_cluster_gets_a_plain_title() {
        let hosts: Hosts = ["web.shop"].into_iter().collect();
        let named = "Revert \"Harden the Helm values of web\"";
        for (title, sent) in [(named, named), ("Revert \"Harden the Helm values of web.shop\"", "Revert PR #5")] {
            let spec = ProposalSpec { title: title.into(), revert_of: Some(5), ..bump() };
            let (forge, mut status) = (FakeForge::default(), ProposalStatus::default());
            super::revert(&spec, 5, &forge, &hosts, &mut status).await.unwrap();
            assert_eq!(status.phase, ProposalPhase::Open, "{:?}", status.message);
            assert_eq!(*forge.reverted.lock().unwrap(), vec![(5, sent.to_string(), spec.body)]);
        }
    }

    #[tokio::test]
    async fn reverts_with_unsafe_text_are_blocked() {
        let spec = ProposalSpec { title: "Revert the change on 192.0.2.10".into(), branch: "remediation/x-revert".into(), revert_of: Some(5), ..ProposalSpec::default() };
        let forge = FakeForge::default();
        let mut status = ProposalStatus::default();
        assert_eq!(revert(&spec, 5, &forge, &mut status).await.unwrap(), None);
        assert_eq!(status.phase, ProposalPhase::Blocked);
        assert_eq!(status.message.as_deref(), Some("public-text: the title has the IP address 192.0.2.10"));
        assert!(forge.reverted.lock().unwrap().is_empty());
    }

    #[test]
    fn only_a_pull_request_whose_own_candidate_failed_is_closed_for_a_new_change() {
        let mut proposal = Proposal::new("app", bump());
        let ended = |phase| ProposalStatus { phase, ..ProposalStatus::default() };
        assert!(!failed_before(&proposal, &ended(ProposalPhase::TrialFailed)));
        proposal.spec.failed_candidates = vec!["strict".into()];
        for phase in [ProposalPhase::Blocked, ProposalPhase::TrialFailed, ProposalPhase::Inconclusive, ProposalPhase::Repeated] {
            assert!(failed_before(&proposal, &ended(phase)), "{phase:?}");
        }
        for phase in [ProposalPhase::DryRun, ProposalPhase::Failed, ProposalPhase::Draft, ProposalPhase::Trialing] {
            assert!(!failed_before(&proposal, &ended(phase)), "{phase:?}");
        }
    }

    struct Unrendered(Vec<String>);

    #[async_trait::async_trait]
    impl Templates for Unrendered {
        async fn renderings(&self, _: &Files, _: &Files, _: &Files) -> Result<Vec<Rendering>> {
            Ok(Vec::new())
        }

        async fn unrendered(&self, _: &Files, _: &Files) -> Result<Vec<String>> {
            Ok(self.0.clone())
        }
    }

    #[tokio::test]
    async fn a_change_to_a_release_that_cannot_be_rendered_is_not_counted_as_tried() {
        let root = tempfile::tempdir().unwrap();
        let ctx = crate::context::tests::context(root.path(), "exit 0");
        let proposal = Proposal::new("shop-0a1b2c3d4e", bump());
        let settings = TrialSettings::default();
        let attempt = Attempt { ctx: &ctx, proposal: &proposal, settings: &settings, candidate: "strict" };
        let reason = "Application web keeps its values as text, so no key of them can be changed";
        let mut records = Vec::new();
        let outcome = attempt.run(&Unrendered(vec![reason.into()]), &Files::new(), &Files::new(), Vec::new(), &mut records).await.unwrap();
        assert_eq!(outcome, Outcome::Inconclusive(reason.into()));
        assert_eq!(records.iter().map(|record| (record.phase, record.reason.as_deref())).collect::<Vec<_>>(), [(TrialPhase::Inconclusive, Some(reason))]);
        let outcome = attempt.run(&Unrendered(Vec::new()), &Files::new(), &Files::new(), Vec::new(), &mut records).await.unwrap();
        assert_eq!(outcome, Outcome::Passed);
        assert_eq!(records.iter().map(|record| (record.phase, record.reason.as_deref())).collect::<Vec<_>>(), [(TrialPhase::Passed, Some("the change does not touch a pod template"))]);
    }
}
