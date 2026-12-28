use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use futures::{Stream, StreamExt};
use kube::api::{DeleteParams, ListParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::reflector::ObjectRef;
use kube::runtime::{PredicateConfig, WatchStreamExt, predicates, watcher};
use kube::ResourceExt;
use tracing::{info, warn};

use crate::api::*;
use crate::context::{Context, Error, HOSTS_UNKNOWN, child_meta, current, now, unpublishable};
use crate::controllers::proposal;
use crate::controllers::proposal::trials::{self, Outcome};
use crate::controllers::rejections::{self, Closing};
use crate::controllers::verification;
use crate::flow::{self, Trigger};
use crate::metrics::{DecisionLabels, ReasonLabel, TransitionLabels};
use crate::modules::actions::{self, Input};
use crate::modules::forges::{PullState, Refused, Withdrawal};
use crate::modules::notifiers::{self, Message};
use crate::modules::platforms;
use crate::research::files_hash;

mod known;

use known::Round;

const HISTORY: usize = 20;
const SOON: Duration = Duration::from_secs(5);
const REREAD: Duration = Duration::from_secs(300);
const FORGET_DAYS: i64 = 7;
pub(super) const REFRESHED: &str = "The operator checked this change again and has nothing left to propose here, so it closes this pull request.";
const UNOBSERVED: &str = "No finding names this target any more, so no pull request opens";

pub async fn run(ctx: Arc<Context>) {
    let config = watcher::Config::default();
    Controller::new(ctx.api::<Remediation>(), config.clone())
        .owns(ctx.api::<Research>(), config.clone())
        .owns(ctx.api::<Analysis>(), config.clone())
        .owns(ctx.api::<Patch>(), config.clone())
        .owns(ctx.api::<Proposal>(), config.clone())
        .owns(ctx.api::<Verification>(), config.clone())
        .watches(ctx.api::<Finding>(), config, by_target)
        .reconcile_all_on(policy_changes(&ctx))
        .run(reconcile, super::error_policy::<Remediation>, ctx)
        .for_each(|_| async {})
        .await;
}

fn policy_changes(ctx: &Context) -> impl Stream<Item = ()> + Send + 'static {
    let config = watcher::Config::default().fields(&format!("metadata.name={}", ctx.settings.policy));
    watcher(ctx.api::<RemediationPolicy>(), config)
        .default_backoff()
        .applied_objects()
        .predicate_filter(predicates::generation, PredicateConfig::default().ttl(Duration::MAX))
        .filter_map(|changed| async move {
            match changed {
                Ok(policy) => {
                    info!(policy = %policy.name_any(), generation = policy.metadata.generation.unwrap_or_default(), "policy changed, checking every remediation");
                    Some(())
                }
                Err(error) => {
                    warn!(error = %error, "policy changes are not watched");
                    None
                }
            }
        })
}

fn by_target(finding: Finding) -> Option<ObjectRef<Remediation>> {
    let namespace = finding.namespace()?;
    let target = finding.labels().get(LABEL_TARGET)?.clone();
    Some(ObjectRef::new(&target).within(&namespace))
}

async fn reconcile(remediation: Arc<Remediation>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = advance(&ctx, &remediation).await;
    ctx.metrics.reconciled("remediation", result.is_ok());
    Ok(result?)
}

async fn advance(ctx: &Context, remediation: &Remediation) -> Result<Action> {
    let result = Orchestrator::new(ctx, remediation).step().await;
    if let Some(reason) = result.as_ref().err().and_then(unpublishable) {
        let mut held = Orchestrator::new(ctx, remediation);
        held.note(&reason);
        held.save(None, None).await?;
    }
    result
}

fn plain(message: String) -> Option<String> {
    if message.starts_with(HOSTS_UNKNOWN) { message.split_once("; ").map(|(_, rest)| rest.to_string()) } else { Some(message) }
}

fn policy_note(action: ActionKind, mode: Mode) -> Option<String> {
    let in_cluster = actions::find(action).is_some_and(|module| module.in_cluster());
    match mode {
        Mode::Propose if in_cluster => Some(format!("Policy now allows {action:?} in the cluster")),
        Mode::Propose => Some(format!("Policy now allows {action:?} pull requests")),
        Mode::DryRun => Some(format!("Policy now runs {action:?} as a dry run")),
        Mode::Disabled => None,
    }
}

const NO_PULL: &str = "No pull request: ";
const STILL_FAILING: &str = " rollout still failing after ";
const FORGOTTEN: &str = "Forgot the rejection of ";
const REJECTING: [&str; 3] = ["Pending", "Rejected", "Reverting"];
const DISABLED: &str = " is disabled in the policy";
const DEFERRED: &str = ", which applies at the next evaluation because the stored research or analysis is gone; ";

fn deferred_note(action: ActionKind, mode: Mode) -> String {
    let now = match mode {
        Mode::Propose => "allowed",
        Mode::DryRun => "a dry run",
        Mode::Disabled => "disabled",
    };
    format!("{action:?} is now {now} in the policy")
}

#[derive(Clone)]
enum Choice {
    Analyst(Box<Decision>, Option<String>),
    Fallback(Option<String>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cause {
    Start,
    Missing,
    Changed,
    Due,
    Rebuilt,
    Sources,
    Files,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Plan {
    Current,
    Outdated,
    Dropped,
}

pub(super) async fn plan(ctx: &Context, policy: &RemediationPolicy, proposal: &Proposal) -> Result<Plan> {
    let name = &proposal.spec.remediation;
    let Some(remediation) = ctx.api::<Remediation>().get_opt(name).await.with_context(|| format!("read remediation {name}"))? else {
        return Ok(Plan::Current);
    };
    let orchestrator = Orchestrator::new(ctx, &remediation);
    match orchestrator.phase() {
        Phase::Proposing | Phase::Proposed => {}
        phase if phase.settled() => return Ok(Plan::Dropped),
        _ => return Ok(Plan::Outdated),
    }
    let findings = orchestrator.findings().await?;
    if findings.is_empty() {
        let opened = proposal.status.as_ref().is_some_and(|status| status.pull_request.is_some());
        return Ok(if opened { Plan::Current } else { Plan::Outdated });
    }
    let cause = orchestrator.outdated(policy, &findings, &orchestrator.round(&findings)).await?;
    Ok(if cause.is_some() { Plan::Outdated } else { Plan::Current })
}

fn trigger(cause: Cause, before: &RemediationStatus, previous: Option<&ResearchSpec>, findings: &[Finding], rejected: &[String]) -> Trigger {
    let names: Vec<String> = findings.iter().map(|finding| finding.name_any()).collect();
    let (added, removed): (Vec<String>, Vec<String>) = match previous {
        Some(previous) => (
            names.iter().filter(|name| !previous.findings.contains(name)).cloned().collect(),
            previous.findings.iter().filter(|name| !names.contains(name)).cloned().collect(),
        ),
        None => (Vec::new(), Vec::new()),
    };
    let newly_rejected: Vec<&str> =
        previous.map(|previous| rejected.iter().filter(|id| !previous.rejected.contains(id)).map(String::as_str).collect()).unwrap_or_default();
    let (reason, detail) = match cause {
        Cause::Start if before.phase.is_none() => ("new", format!("{} findings name this target", names.len())),
        Cause::Start => ("retry", before.message.clone().filter(|message| !message.is_empty()).unwrap_or_else(|| "the remediation started again".into())),
        Cause::Missing => ("research-missing", "the Research object disappeared".into()),
        Cause::Due => (
            "re-evaluation",
            match &before.next_evaluation {
                Some(at) => format!("the evaluation planned for {at} is due"),
                None => "no evaluation was planned".into(),
            },
        ),
        Cause::Rebuilt => ("operator-updated", "another operator build planned the change".into()),
        Cause::Sources => ("sources-changed", "the sources settings of the policy changed since the change was planned".into()),
        Cause::Files => ("files-changed", "the files of the target changed since the change was planned".into()),
        Cause::Changed if before.seed.is_none() => ("new", format!("{} findings name this target", names.len())),
        Cause::Changed if !newly_rejected.is_empty() => ("option-rejected", format!("rejected {}", newly_rejected.join(", "))),
        Cause::Changed => match &before.known {
            Some(known) => ("findings-changed", Known::of(findings).changes(known).join("; ")),
            None => ("operator-updated", "an older version of the operator checked this target last".into()),
        },
    };
    Trigger { reason, detail, added, removed }
}

fn waited_for_origin(message: &str) -> bool {
    message.contains(STILL_FAILING) && platforms::still_applying(message)
}

fn analysis_reason(existing: Option<&Analysis>, evidence_hash: &str) -> &'static str {
    let Some(existing) = existing else {
        return "first";
    };
    let phase = existing.status.as_ref().filter(|status| current(existing, status.observed_generation)).map(|status| status.phase);
    match phase {
        Some(StepPhase::Failed) => "previous-failed",
        _ if existing.spec.evidence_hash != evidence_hash => "evidence-changed",
        Some(StepPhase::Completed) => "evidence-unchanged",
        _ => "in-progress",
    }
}

struct Orchestrator<'a> {
    ctx: &'a Context,
    remediation: &'a Remediation,
    name: String,
    before: RemediationStatus,
    status: RemediationStatus,
    notice: Option<Message>,
}

impl<'a> Orchestrator<'a> {
    fn new(ctx: &'a Context, remediation: &'a Remediation) -> Orchestrator<'a> {
        let before = remediation.status.clone().unwrap_or_default();
        let status = RemediationStatus { message: before.message.clone().and_then(plain), ..before.clone() };
        Orchestrator { ctx, remediation, name: remediation.name_any(), before, status, notice: None }
    }

    fn phase(&self) -> Phase {
        self.status.phase.unwrap_or_default()
    }

    async fn step(mut self) -> Result<Action> {
        if self.remediation.spec.suspend {
            return Ok(Action::await_change());
        }
        let active = self.phase().active();
        let Some(policy) = self.ctx.find_policy().await? else {
            if active {
                return Ok(Action::requeue(Duration::from_secs(600)));
            }
            self.transition(Phase::Failed, format!("RemediationPolicy {} is missing", self.ctx.settings.policy));
            return self.save(None, Some(Duration::from_secs(600))).await;
        };
        let reread = self.look_up_closings(&policy).await;
        let findings = self.findings().await?;
        if findings.is_empty() && !active {
            if !self.status.refreshing {
                return self.unobserved(&policy).await;
            }
            self.keep("No finding names this target any more");
            self.status.seed = None;
        }
        self.status.unobserved_since = None;
        self.forget_origin_wait(&policy, &findings).await;
        let round = self.round(&findings);
        let wait = match self.phase() {
            Phase::Pending => self.research(&findings, &round, Cause::Start).await?,
            Phase::Researching => self.researching(&policy, &findings, &round).await?,
            Phase::Analyzing => self.analyzing(&policy, &findings).await?,
            Phase::Patching => self.patching(&policy, &findings).await?,
            Phase::Proposing | Phase::Proposed => self.proposing(&policy, &findings, &round).await?,
            Phase::Verifying => self.verifying(&policy).await?,
            Phase::Reverting => self.reverting(&policy).await?,
            _ if self.status.seed.as_ref() != Some(&round.seed) => self.research(&findings, &round, Cause::Changed).await?,
            _ if self.due() => self.research(&findings, &Round::new(Known::of(&findings), &self.status.rejected), Cause::Due).await?,
            _ => self.revisit(&policy, &findings).await?,
        };
        if self.status.refreshing {
            self.refreshed(&policy).await?;
        }
        self.save(Some(&policy), wait.into_iter().chain(reread).min()).await
    }

    async fn unobserved(mut self, policy: &RemediationPolicy) -> Result<Action> {
        let since = self.status.unobserved_since.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        let Some(since) = since else {
            self.status.unobserved_since = Some(now());
            let note = format!("The target is no longer observed, the remediation is removed after {FORGET_DAYS} days unless it returns");
            self.ctx.event(self.remediation, false, "Unobserved", &note).await;
            return self.save(Some(policy), Some(Duration::from_secs(6 * 3600))).await;
        };
        let left = since.with_timezone(&Utc) + chrono::Duration::days(FORGET_DAYS) - Utc::now();
        if let Ok(left) = left.to_std()
            && !left.is_zero()
        {
            return self.save(Some(policy), Some(left.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600)))).await;
        }
        info!(remediation = %self.name, "target is no longer observed");
        if policy.spec.mode(ActionKind::Exception) != Mode::Disabled
            && let Err(error) = actions::withdraw_exception(self.ctx, &self.name).await
        {
            warn!(remediation = %self.name, "{error:#}");
        }
        self.ctx.api::<Remediation>().delete(&self.name, &DeleteParams::default()).await?;
        Ok(Action::await_change())
    }

    async fn findings(&self) -> Result<Vec<Finding>> {
        let selector = format!("{LABEL_TARGET}={}", self.name);
        let mut findings = self.ctx.api::<Finding>().list(&ListParams::default().labels(&selector)).await?.items;
        findings.sort_by_key(|finding| finding.name_any());
        Ok(findings)
    }

    fn round(&self, findings: &[Finding]) -> Round {
        match self.phase() {
            Phase::Proposing | Phase::Proposed => Round::new(Known::of(findings), &self.status.rejected),
            _ => Round::next(self.status.known.as_ref(), findings, &self.status.rejected),
        }
    }

    fn due(&self) -> bool {
        self.status
            .next_evaluation
            .as_deref()
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .is_none_or(|at| at.with_timezone(&Utc) <= Utc::now())
    }

    fn transition(&mut self, phase: Phase, message: impl Into<String>) {
        let message = message.into();
        if self.status.phase != Some(phase) {
            self.status.history.push(Transition { at: now(), phase: format!("{phase:?}"), message: message.clone() });
            let excess = self.status.history.len().saturating_sub(HISTORY);
            self.status.history.drain(..excess);
        }
        self.status.phase = Some(phase);
        self.status.message = Some(message);
    }

    fn settle(&mut self, policy: &RemediationPolicy, phase: Phase, message: impl Into<String>) {
        let hours = match phase {
            Phase::Failed => 6,
            _ => policy.spec.limits.evaluation_interval_hours.max(1),
        };
        let next = Utc::now() + chrono::Duration::hours(i64::from(hours));
        self.status.next_evaluation = Some(next.to_rfc3339_opts(SecondsFormat::Secs, true));
        self.transition(phase, message);
    }

    fn conclude(&mut self, policy: &RemediationPolicy, phase: Phase, message: String) {
        self.settle(policy, phase, message);
        if self.status.decision.is_none() {
            self.status.next_evaluation = Some(now());
        }
    }

    fn reject(&mut self, option: &str) {
        if !option.is_empty() && !self.status.rejected.iter().any(|id| id == option) {
            if self.status.rejected.is_empty() {
                self.status.rejections.get_or_insert_default();
            }
            self.status.rejected.push(option.to_string());
        }
    }

    fn branch(&self, policy: &RemediationPolicy) -> String {
        format!("{}{}", policy.spec.repository.branch_prefix, self.name)
    }

    async fn look_up_closings(&mut self, policy: &RemediationPolicy) -> Option<Duration> {
        if !rejections::owed(&self.status) {
            return None;
        }
        let found = async { rejections::look_up(self.ctx.forge(policy).await?.as_ref(), &self.branch(policy)).await }.await;
        let closings = match found {
            Ok(closings) => closings,
            Err(error) => {
                warn!(remediation = %self.name, "its closed pull requests could not be looked up: {error:#}");
                return error.downcast_ref::<Refused>().is_none().then_some(REREAD);
            }
        };
        for (number, option) in rejections::mistaken(&self.status.history, &closings) {
            if self.status.rejected.contains(&option) {
                self.forget(&option);
                let note = format!("Lifted the rejection of {option}: it does not follow from closed PR #{number}");
                info!(remediation = %self.name, "{note}");
                self.ctx.event(self.remediation, false, "RejectionLifted", &note).await;
                self.remember(note);
            }
        }
        self.status.rejections = Some(rejections::recorded(closings));
        None
    }

    async fn closing(&self, policy: &RemediationPolicy, number: Option<u64>) -> Result<Closing> {
        match number {
            Some(number) => rejections::read(self.ctx.forge(policy).await?.as_ref(), &self.branch(policy), number).await,
            None => Ok(Closing::Unread),
        }
    }

    fn record(&mut self, closing: Closing) {
        if let Closing::Rejected(rejection) = closing
            && !rejections::owed(&self.status)
        {
            let known = self.status.rejections.get_or_insert_default();
            known.retain(|known| known.pull_request != rejection.pull_request);
            known.push(rejection);
        }
    }

    fn declined(&mut self, pull: &str, closing: Closing, option: &str) -> String {
        let covered = !option.is_empty() && closing.covers(option);
        self.record(closing);
        if !covered {
            return format!("{pull} was closed, its change will not be proposed again");
        }
        self.reject(option);
        format!("{pull} was closed, option {option} will not be proposed again")
    }

    async fn closed_meanwhile(&mut self, policy: &RemediationPolicy, number: u64) -> Result<bool> {
        let closing = self.closing(policy, Some(number)).await?;
        if !matches!(closing, Closing::Rejected(_)) {
            return Ok(false);
        }
        let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
        let earlier = proposal.and_then(|proposal| proposal.status).is_some_and(|status| status.earlier_change);
        let planned = self.planned().filter(|_| !earlier).map(|decision| decision.option).unwrap_or_default();
        let note = self.declined(&format!("PR #{number}"), closing, &planned);
        self.unfollow().await?;
        self.explain(&note);
        Ok(true)
    }

    fn remember(&mut self, message: String) {
        self.status.history.push(Transition { at: now(), phase: format!("{:?}", self.phase()), message });
        let excess = self.status.history.len().saturating_sub(HISTORY);
        self.status.history.drain(..excess);
    }

    async fn forget_origin_wait(&mut self, policy: &RemediationPolicy, findings: &[Finding]) {
        let Some(option) = self.origin_wait_rejection().filter(|option| self.status.rejected.contains(option)) else {
            return;
        };
        if !self.running_well(policy, findings).await {
            return;
        }
        self.forget(&option);
        self.status.next_evaluation = None;
        let note = format!("{FORGOTTEN}{option}: its rollout check only waited for a later commit, and the workloads run well on the current state");
        info!(remediation = %self.name, %option, "forgot a rejection from a rollout check that only waited for a later commit");
        self.ctx.event(self.remediation, false, "RejectionForgotten", &note).await;
        self.remember(note);
    }

    async fn running_well(&self, policy: &RemediationPolicy, findings: &[Finding]) -> bool {
        let workloads: Vec<WorkloadRef> = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
        let mut in_sync = false;
        for platform in platforms::select(self.ctx, policy).await {
            match platform.in_sync(self.ctx, &workloads).await {
                Ok(found) => in_sync |= found,
                Err(error) => warn!(remediation = %self.name, platform = platform.name(), error = %format!("{error:#}"), "the owners could not be checked"),
            }
        }
        in_sync && verification::healthy(self.ctx, &workloads).await
    }

    fn origin_wait_rejection(&self) -> Option<String> {
        let index = self.status.history.iter().rposition(|entry| entry.phase == "Reverting" && waited_for_origin(&entry.message))?;
        let later = &self.status.history[index + 1..];
        if later.iter().any(|entry| entry.message.starts_with(FORGOTTEN)) {
            return None;
        }
        if later.iter().all(|entry| matches!(entry.phase.as_str(), "Reverted" | "Unverified")) {
            return Some(self.chosen());
        }
        let rejecting = later.iter().any(|entry| REJECTING.contains(&entry.phase.as_str()) || entry.message.starts_with(NO_PULL));
        if rejecting { None } else { self.status.rejected.last().cloned() }
    }

    fn forget(&mut self, option: &str) {
        self.status.rejected.retain(|id| id != option);
    }

    fn chosen(&self) -> String {
        self.status.decision.as_ref().map(|decision| decision.option.clone()).unwrap_or_default()
    }

    fn announce(&mut self, title: String, lines: Vec<String>) {
        self.notice = Some(Message { title, lines, url: self.status.pull_request_url.clone() });
    }

    fn planned(&self) -> Option<DecisionSummary> {
        let replaced = self.before.phase == Some(Phase::Patching);
        self.before.proposed_decision.clone().or_else(|| self.before.decision.clone().filter(|_| !replaced))
    }

    async fn restart(&mut self, message: String) -> Result<Option<Duration>> {
        if self.status.refreshing {
            self.status.decision = self.planned();
        }
        self.transition(Phase::Pending, message);
        Ok(Some(SOON))
    }

    async fn research(&mut self, findings: &[Finding], round: &Round, cause: Cause) -> Result<Option<Duration>> {
        let api = self.ctx.api::<Research>();
        let existing = api.get_opt(&self.name).await?;
        if let Some(existing) = &existing {
            let finished = existing.status.as_ref().is_some_and(|status| {
                matches!(status.phase, StepPhase::Completed | StepPhase::Failed) && current(existing, status.observed_generation)
            });
            if finished && existing.spec.seed == round.seed {
                api.delete(&self.name, &DeleteParams::default()).await?;
            }
        }
        let trigger = trigger(cause, &self.before, existing.as_ref().map(|research| &research.spec), findings, &self.status.rejected);
        let research = Research {
            metadata: child_meta(self.remediation, &self.name),
            spec: ResearchSpec {
                remediation: self.name.clone(),
                target: self.remediation.spec.target.clone(),
                findings: findings.iter().map(|finding| finding.name_any()).collect(),
                seed: round.seed.clone(),
                rejected: self.status.rejected.clone(),
            },
            status: None,
        };
        self.ctx.apply(&research).await?;
        flow::research_requested(&self.name, &self.remediation.spec.target, &trigger, self.before.phase, findings, &self.status.rejected, &round.seed);
        self.ctx.metrics.research_requests.get_or_create(&ReasonLabel { reason: trigger.reason.into() }).inc();
        self.status.known = Some(round.known.clone());
        self.status.seed = Some(round.seed.clone());
        self.status.research = Some(self.name.clone());
        let message = match self.status.pull_request.filter(|_| self.status.refreshing) {
            Some(number) => format!("Checking PR #{number} again: collecting evidence and remediation options"),
            None => {
                self.status.decision = None;
                self.status.pull_request = None;
                self.status.pull_request_url = None;
                "Collecting evidence and remediation options".to_string()
            }
        };
        self.transition(Phase::Researching, message);
        Ok(None)
    }

    fn stale(&self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Option<Cause> {
        let rebuilt = self.ctx.settings.build.as_ref().is_some_and(|build| self.status.build.as_ref() != Some(build));
        if findings.is_empty() {
            None
        } else if self.status.seed.as_ref() != Some(&round.seed) {
            Some(Cause::Changed)
        } else if self.status.sources.as_deref().is_some_and(|planned| planned != policy.spec.fingerprint()) {
            Some(Cause::Sources)
        } else {
            rebuilt.then_some(Cause::Rebuilt)
        }
    }

    async fn outdated(&self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Result<Option<Cause>> {
        let cause = self.stale(policy, findings, round);
        if cause.is_some() || findings.is_empty() {
            return Ok(cause);
        }
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let Some((planned, locations)) = research.and_then(|research| research.status).and_then(|status| Some((status.files_hash?, status.locations))) else {
            return Ok(None);
        };
        let snapshot = self.ctx.snapshot(policy).await?;
        Ok((files_hash(&snapshot.files, &locations) != Some(planned)).then_some(Cause::Files))
    }

    async fn refresh(&mut self, policy: &RemediationPolicy, findings: &[Finding], round: &Round, cause: Cause) -> Result<Option<Duration>> {
        self.status.refreshing = true;
        self.status.proposed_decision = self.status.decision.clone();
        self.status.sources = Some(policy.spec.fingerprint());
        self.research(findings, round, cause).await
    }

    fn resume(&mut self, message: String) {
        self.status.refreshing = false;
        self.status.decision = self.planned();
        self.status.build = self.ctx.settings.build.clone();
        self.transition(Phase::Proposed, message);
    }

    fn keep(&mut self, reason: &str) {
        let pull = self.status.pull_request.map(|number| format!("PR #{number}")).unwrap_or_else(|| "The pull request".into());
        self.resume(format!("{pull} keeps its change: {reason}"));
    }

    fn ended(&mut self, number: u64, state: PullState) {
        let ended = if state == PullState::Merged { "merged" } else { "closed" };
        self.resume(format!("PR #{number} was {ended} while it was checked again"));
    }

    async fn recorded_end(&self, number: u64) -> Result<Option<PullState>> {
        let status = self.ctx.api::<Proposal>().get_opt(&self.name).await?.and_then(|proposal| proposal.status);
        let followed = status.filter(|status| status.pull_request.as_ref().is_some_and(|pull| pull.number == number));
        Ok(followed.and_then(|status| match status.phase {
            ProposalPhase::Merged => Some(PullState::Merged),
            ProposalPhase::Closed => Some(PullState::Closed),
            _ => None,
        }))
    }

    async fn withdraw(&self, policy: &RemediationPolicy, number: u64) -> Result<Withdrawal> {
        self.ctx.forge(policy).await?.close(number, REFRESHED).await
    }

    async fn unfollow(&mut self) -> Result<()> {
        self.drop_pending_verification().await?;
        self.status.refreshing = false;
        Ok(())
    }

    fn setback(&mut self, option: &str, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.reject(option);
            self.transition(Phase::Pending, message);
        }
    }

    fn held(&mut self, policy: &RemediationPolicy, phase: Phase, message: String) {
        if self.status.refreshing {
            self.keep(&message);
        } else {
            self.settle(policy, phase, message);
        }
    }

    async fn refreshed(&mut self, policy: &RemediationPolicy) -> Result<()> {
        let phase = self.phase();
        match (phase, self.status.pull_request) {
            (Phase::Proposed, _) | (_, None) => self.status.refreshing = false,
            (Phase::Failed, Some(_)) => {
                let reason = self.status.message.clone().unwrap_or_default();
                self.keep(&reason);
            }
            (_, Some(number)) if phase.settled() => match self.withdraw(policy, number).await? {
                Withdrawal::WasMerged => self.ended(number, PullState::Merged),
                Withdrawal::WasClosed if self.closed_meanwhile(policy, number).await? => {}
                _ => {
                    self.unfollow().await?;
                    self.explain(&format!("PR #{number} was closed"));
                }
            },
            _ => {}
        }
        Ok(())
    }

    async fn researching(&mut self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Result<Option<Duration>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return self.research(findings, round, Cause::Missing).await;
        };
        if research.spec.seed != round.seed {
            return self.research(findings, round, Cause::Changed).await;
        }
        let Some(status) = research.status.clone().filter(|status| current(&research, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            StepPhase::Completed if status.clean => {
                self.status.decision = None;
                self.settle(policy, Phase::Clean, "No serious findings remain");
            }
            StepPhase::Completed if status.locations.is_empty() => {
                self.held(policy, Phase::Unmanaged, "The target was not found in the repository".into())
            }
            StepPhase::Completed => self.choose(policy, &research, findings).await?,
            StepPhase::Failed => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Research failed".into())),
            StepPhase::Running => {
                if let Some(message) = status.message.filter(|message| !message.is_empty()) {
                    self.transition(Phase::Researching, message);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn choose(&mut self, policy: &RemediationPolicy, research: &Research, findings: &[Finding]) -> Result<()> {
        let status = research.status.clone().unwrap_or_default();
        let options: Vec<RemediationOption> = status.options.into_iter().filter(|option| !self.status.rejected.contains(&option.id)).collect();
        if options.is_empty() {
            self.status.decision = None;
            self.settle(policy, Phase::Waiting, "No remediation option is available yet");
            return Ok(());
        }
        let actionable = options.iter().any(|option| !matches!(option.action, ActionKind::Wait | ActionKind::NoAction));
        if !actionable {
            let option = options.into_iter().next().unwrap_or_default();
            return self.decide(policy, research, findings, option, Choice::Fallback(None)).await;
        }
        if !policy.spec.analysts.is_empty() {
            let api = self.ctx.api::<Analysis>();
            let evidence_hash = status.evidence_hash.unwrap_or_default();
            let existing = api.get_opt(&self.name).await?;
            let reason = analysis_reason(existing.as_ref(), &evidence_hash);
            if let Some(existing) = existing {
                let failed = existing
                    .status
                    .as_ref()
                    .is_some_and(|status| status.phase == StepPhase::Failed && current(&existing, status.observed_generation));
                if failed {
                    api.delete(&self.name, &DeleteParams::default()).await?;
                }
            }
            let analysis = Analysis {
                metadata: child_meta(self.remediation, &self.name),
                spec: AnalysisSpec { remediation: self.name.clone(), research: self.name.clone(), evidence_hash: evidence_hash.clone() },
                status: None,
            };
            self.ctx.apply(&analysis).await?;
            flow::analysis_requested(&self.name, &self.remediation.spec.target, reason, &options, &evidence_hash);
            self.ctx.metrics.analysis_requests.get_or_create(&ReasonLabel { reason: reason.into() }).inc();
            self.status.analysis = Some(self.name.clone());
            self.transition(Phase::Analyzing, format!("Weighing {} options", options.len()));
            return Ok(());
        }
        let why = match options.iter().filter(|option| option.requires_analyst).count() {
            0 => None,
            1 => Some("1 option needs an analyst and the policy defines none".to_string()),
            count => Some(format!("{count} options need an analyst and the policy defines none")),
        };
        match options.into_iter().find(|option| !option.requires_analyst) {
            Some(option) => self.decide(policy, research, findings, option, Choice::Fallback(why)).await,
            None => {
                self.held(policy, Phase::Waiting, "The options need an analyst and none is configured".into());
                Ok(())
            }
        }
    }

    async fn analyzing(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let analysis = self.ctx.api::<Analysis>().get_opt(&self.name).await?;
        let (Some(research), Some(analysis)) = (research, analysis) else {
            return self.restart("Research or analysis disappeared, starting again".into()).await;
        };
        let Some(status) = analysis.status.clone().filter(|status| current(&analysis, status.observed_generation)) else {
            return Ok(None);
        };
        let options = research.status.clone().map(|status| status.options).unwrap_or_default();
        match (status.phase, status.decision) {
            (StepPhase::Completed, Some(decision)) => match options.iter().find(|option| option.id == decision.option).cloned() {
                Some(option) => self.decide(policy, &research, findings, option, Choice::Analyst(Box::new(decision), status.analyst)).await?,
                None => self.settle(policy, Phase::Failed, format!("The analyst chose an unknown option {}", decision.option)),
            },
            (StepPhase::Completed, None) | (StepPhase::Failed, _) => {
                let fallback = options.into_iter().find(|option| !option.requires_analyst && !self.status.rejected.contains(&option.id));
                let why = format!("The analysis gave no decision: {}", status.message.as_deref().unwrap_or("no reason given"));
                match fallback {
                    Some(option) => self.decide(policy, &research, findings, option, Choice::Fallback(Some(why))).await?,
                    None => self.settle(policy, Phase::Failed, status.message.unwrap_or_else(|| "Analysis failed".into())),
                }
            }
            (StepPhase::Pending, _) => {
                if let Some(reason) = status.message {
                    self.note(&reason);
                }
            }
            _ => {}
        }
        Ok(None)
    }

    async fn decide(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        choice: Choice,
    ) -> Result<()> {
        let (chosen, made) = (option.clone(), choice.clone());
        self.act(policy, research, findings, option, choice).await?;
        let (decision, analyst, why) = match &made {
            Choice::Analyst(decision, analyst) => (Some(decision.as_ref()), analyst.as_deref(), None),
            Choice::Fallback(why) => (None, None, why.as_deref()),
        };
        flow::decided(&self.name, &self.remediation.spec.target, &chosen, decision, analyst, why);
        let labels = DecisionLabels {
            action: format!("{:?}", chosen.action),
            risk: decision.map(|decision| format!("{:?}", decision.risk)).unwrap_or_else(|| "None".into()),
            decided_by: if decision.is_some() { "analyst" } else { "ranking" }.into(),
        };
        self.ctx.metrics.decisions.get_or_create(&labels).inc();
        Ok(())
    }

    async fn act(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        choice: Choice,
    ) -> Result<()> {
        let (decision, analyst, why) = match choice {
            Choice::Analyst(decision, analyst) => (Some(*decision), analyst, None),
            Choice::Fallback(why) => (None, None, why),
        };
        let action = option.action;
        self.status.decision = Some(DecisionSummary {
            action,
            option: option.id.clone(),
            risk: decision.as_ref().map(|decision| decision.risk).unwrap_or_default(),
            target: option.target.as_ref().map(ToString::to_string),
            analyst,
        });
        if matches!(action, ActionKind::Wait | ActionKind::NoAction) {
            let reason = decision.map(|decision| decision.summary).filter(|summary| !summary.is_empty()).or(why);
            self.settle(policy, Phase::Waiting, reason.unwrap_or_else(|| "Waiting for an upstream fix".into()));
            return Ok(());
        }
        let mode = policy.spec.mode(action);
        if mode == Mode::Disabled {
            self.held(policy, Phase::Waiting, format!("{action:?}{DISABLED}"));
            return Ok(());
        }
        if let Some(module) = actions::find(action).filter(|module| module.in_cluster()) {
            if mode == Mode::DryRun {
                let opt_in = if action == ActionKind::Exception && !policy.spec.actions.apply_exceptions { "; set actions.applyExceptions to apply it" } else { "" };
                self.settle(policy, Phase::DryRun, format!("Would apply {action:?} in the cluster{opt_in}"));
                return Ok(());
            }
            let snapshot = self.ctx.snapshot(policy).await?;
            let status = research.status.clone().unwrap_or_default();
            let input = Input {
                ctx: self.ctx,
                policy,
                name: &self.name,
                target: &self.remediation.spec.target,
                findings,
                snapshot: &snapshot,
                locations: &status.locations,
                evidence: &status.evidence,
                rejected: &self.status.rejected,
            };
            match module.apply(&input, &option, decision.as_ref()).await {
                Ok(message) => {
                    let phase = if action == ActionKind::Exception { Phase::Excepted } else { Phase::Verified };
                    self.settle(policy, phase, message);
                }
                Err(error) => self.setback(&option.id, format!("Option {} could not be applied: {error:#}", option.id)),
            }
            return Ok(());
        }
        if action == ActionKind::ImagePatch && mode == Mode::Propose {
            let (Some(base), Some(target)) = (option.base.clone(), option.target.clone()) else {
                self.setback(&option.id, "The patch option has no base or target image".into());
                return Ok(());
            };
            let patch = Patch {
                metadata: child_meta(self.remediation, &self.name),
                spec: PatchSpec { remediation: self.name.clone(), base, target: target.to_string() },
                status: None,
            };
            self.ctx.apply(&patch).await?;
            self.status.patch = Some(self.name.clone());
            self.transition(Phase::Patching, format!("Building {target}"));
            return Ok(());
        }
        self.propose(policy, research, findings, option, decision, mode == Mode::DryRun).await
    }

    async fn propose(
        &mut self,
        policy: &RemediationPolicy,
        research: &Research,
        findings: &[Finding],
        option: RemediationOption,
        decision: Option<Decision>,
        dry_run: bool,
    ) -> Result<()> {
        let Some(module) = actions::find(option.action) else {
            self.settle(policy, Phase::Failed, format!("No module handles {:?}", option.action));
            return Ok(());
        };
        self.ctx.ready_to_publish().await?;
        let mut withdrawn = None;
        if let Some(number) = self.status.pull_request.filter(|_| self.status.refreshing) {
            let state = self.ctx.forge(policy).await?.pull_request(number).await?.state;
            if state != PullState::Open {
                self.ended(number, state);
                return Ok(());
            }
            let planned = self.planned().map(|decision| decision.option);
            if dry_run && planned.as_ref() != Some(&option.id) {
                let offered = |planned: &str| research.status.iter().flat_map(|status| &status.options).any(|other| other.id == planned);
                let dropped = planned.is_some_and(|planned| !offered(&planned) || self.status.rejected.contains(&planned));
                if !dropped {
                    self.keep(&format!("{} is only checked as a dry run", option.id));
                    return Ok(());
                }
                let ended = match self.withdraw(policy, number).await? {
                    Withdrawal::Done => None,
                    Withdrawal::WasMerged => Some(PullState::Merged),
                    Withdrawal::WasClosed => Some(PullState::Closed),
                };
                if let Some(state) = ended {
                    self.ended(number, state);
                    return Ok(());
                }
                self.forget_proposal().await?;
                self.unfollow().await?;
                self.status.pull_request = None;
                self.status.pull_request_url = None;
                withdrawn = Some(format!("PR #{number} was closed"));
            }
        }
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot: &snapshot,
            locations: &status.locations,
            evidence: &status.evidence,
            rejected: &self.status.rejected,
        };
        let rendered = match module.render(&input, &option, decision.as_ref()).await {
            Ok(rendered) => rendered,
            Err(error) => {
                self.setback(&option.id, format!("Option {} could not be rendered: {error:#}", option.id));
                return Ok(());
            }
        };
        let proposal = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec {
                remediation: self.name.clone(),
                action: option.action,
                title: rendered.title,
                body: rendered.body,
                branch: format!("{}{}", policy.spec.repository.branch_prefix, self.name),
                replacements: rendered.replacements,
                changes: rendered.changes,
                files: rendered.files,
                names: actions::names(&option),
                labels: Vec::new(),
                revert_of: None,
                dry_run,
                candidate: rendered.candidate,
                fallbacks: rendered.fallbacks,
                failed_candidates: Vec::new(),
            },
            status: None,
        };
        if let Some(number) = self.status.pull_request.filter(|_| self.status.refreshing)
            && let Some(state) = self.recorded_end(number).await?
        {
            self.ended(number, state);
            return Ok(());
        }
        self.clear_stale_proposal(&self.name).await?;
        self.ctx.apply(&proposal).await?;
        self.status.proposal = Some(self.name.clone());
        self.status.proposed_decision = None;
        self.status.build = self.ctx.settings.build.clone();
        self.status.sources = Some(policy.spec.fingerprint());
        self.transition(Phase::Proposing, if dry_run { "Checking the change (dry run)" } else { "Checking the change before opening a pull request" });
        if let Some(note) = withdrawn {
            self.explain(&note);
        }
        Ok(())
    }

    async fn patching(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let patch = self.ctx.api::<Patch>().get_opt(&self.name).await?;
        let research = self.ctx.api::<Research>().get_opt(&self.name).await?;
        let (Some(patch), Some(research)) = (patch, research) else {
            return self.restart("Patch or research disappeared, starting again".into()).await;
        };
        let Some(status) = patch.status.clone().filter(|status| current(&patch, status.observed_generation)) else {
            return Ok(None);
        };
        match status.phase {
            PatchPhase::Succeeded => {
                let chosen = self.chosen();
                let option = research.status.clone().and_then(|status| status.options.into_iter().find(|option| option.id == chosen));
                let decision = self.ctx.api::<Analysis>().get_opt(&self.name).await?.and_then(|analysis| analysis.status).and_then(|status| status.decision);
                match (option, status.patched) {
                    (Some(mut option), Some(patched)) => {
                        option.target = Some(patched);
                        match policy.spec.mode(ActionKind::ImagePatch) {
                            Mode::Disabled => self.held(policy, Phase::Waiting, format!("{:?}{DISABLED}", ActionKind::ImagePatch)),
                            mode => self.propose(policy, &research, findings, option, decision, mode == Mode::DryRun).await?,
                        }
                    }
                    _ => {
                        self.setback(&chosen, "The patched image is missing, trying another option".into());
                        return Ok(Some(SOON));
                    }
                }
            }
            PatchPhase::NothingToPatch | PatchPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| format!("{:?}", status.phase));
                self.setback(&self.chosen(), format!("Patching did not help: {reason}"));
                return Ok(Some(SOON));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }

    async fn proposing(&mut self, policy: &RemediationPolicy, findings: &[Finding], round: &Round) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&self.name).await? else {
            return self.restart("The proposal disappeared, starting again".into()).await;
        };
        if self.withheld(policy, &proposal).await? {
            return Ok(None);
        }
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(None);
        };
        let number = status.pull_request.as_ref().map(|pull| pull.number);
        if let Some(pull) = &status.pull_request {
            self.status.pull_request = Some(pull.number);
            self.status.pull_request_url = Some(pull.url.clone());
        }
        let outdated = match status.phase {
            ProposalPhase::Outdated if findings.is_empty() && number.is_none() => {
                self.settle(policy, Phase::Clean, UNOBSERVED);
                return Ok(None);
            }
            ProposalPhase::Outdated => self.outdated(policy, findings, round).await?,
            ProposalPhase::Pending | ProposalPhase::Gated | ProposalPhase::Trialing | ProposalPhase::Merged | ProposalPhase::Closed => None,
            _ if self.phase() == Phase::Proposed && number.is_some() => self.stale(policy, findings, round),
            _ => None,
        };
        if let Some(cause) = outdated {
            return self.refresh(policy, findings, round, cause).await;
        }
        let reason = status.message.clone().unwrap_or_default();
        if matches!(status.phase, ProposalPhase::Merged | ProposalPhase::Closed) {
            self.status.refreshing = false;
        }
        if proposal::settled(&status) && status.phase != ProposalPhase::Merged {
            self.drop_pending_verification().await?;
        }
        match status.phase {
            ProposalPhase::Blocked | ProposalPhase::DryRun | ProposalPhase::Failed | ProposalPhase::TrialFailed | ProposalPhase::Inconclusive | ProposalPhase::Repeated
                if number.is_some() =>
            {
                self.transition(Phase::Proposed, reason)
            }
            ProposalPhase::Blocked if status.blocked_by_hostnames => self.held(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Blocked => {
                self.reject(&self.chosen());
                return self.restart(format!("The change did not pass the checks: {reason}")).await;
            }
            ProposalPhase::DryRun => match policy.spec.mode(proposal.spec.action) {
                Mode::Disabled => self.settle(policy, Phase::Waiting, format!("{:?}{DISABLED}", proposal.spec.action)),
                _ => self.settle(policy, Phase::DryRun, format!("Would open: {}", proposal.spec.title)),
            },
            ProposalPhase::TrialFailed => {
                self.reject(&self.chosen());
                self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}"));
            }
            ProposalPhase::Inconclusive | ProposalPhase::Repeated => self.settle(policy, Phase::Waiting, format!("{NO_PULL}{reason}")),
            ProposalPhase::Unneeded => {
                self.status.refreshing = false;
                self.settle(policy, Phase::Clean, reason);
            }
            ProposalPhase::Draft | ProposalPhase::Open => {
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                if let Some(note) = self.switch(policy, findings, &proposal, &status).await? {
                    self.transition(Phase::Proposed, format!("{pull}: {note}"));
                    return Ok(None);
                }
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                if self.phase() != Phase::Proposed && self.before.pull_request != number {
                    self.announce(format!("{pull} opened: {}", proposal.spec.title), vec![format!("Remediation {}", self.name)]);
                }
                if let Some(number) = number
                    && !proposal.spec.dry_run
                {
                    self.prepare_verification(policy, findings, number).await?;
                }
                self.transition(Phase::Proposed, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => {
                if status.earlier_change {
                    self.status.decision = None;
                }
                let chosen = self.chosen();
                let texts: Vec<&str> = match proposal.spec.action {
                    ActionKind::ValuesImageOverride => proposal.spec.changes.iter().map(|change| change.value.as_str()).collect(),
                    _ => proposal.spec.replacements.iter().map(|text| text.replace.as_str()).collect(),
                };
                let contained = |image: &ImageTarget| texts.is_empty() || image.digest.as_ref().is_none_or(|digest| texts.iter().any(|text| text.contains(digest)));
                let planned = self
                    .ctx
                    .api::<Research>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|research| research.status)
                    .and_then(|status| status.options.into_iter().find(|option| option.id == chosen))
                    .and_then(|option| option.target)
                    .map(|target| if contained(&target) { target } else { ImageTarget { digest: None, ..target } });
                let patched = self
                    .ctx
                    .api::<Patch>()
                    .get_opt(&self.name)
                    .await?
                    .and_then(|patch| patch.status)
                    .filter(|status| status.phase == PatchPhase::Succeeded)
                    .and_then(|status| status.patched)
                    .filter(contained);
                let expected = match self.status.decision.as_ref().map(|decision| decision.action) {
                    Some(ActionKind::ImagePatch) => patched.or(planned),
                    _ => planned,
                }
                .into_iter()
                .collect();
                let mut workloads: Vec<WorkloadRef> = findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect();
                let prepared = self.ctx.api::<Verification>().get_opt(&self.name).await?.filter(|existing| existing.spec.pull_request == number);
                workloads.extend(prepared.map(|existing| existing.spec.workloads).unwrap_or_default());
                let verification = Verification {
                    metadata: child_meta(self.remediation, &self.name),
                    spec: VerificationSpec {
                        remediation: self.name.clone(),
                        proposal: self.name.clone(),
                        merged_sha: status.pull_request.as_ref().and_then(|pull| pull.merged_sha.clone()).unwrap_or_default(),
                        pull_request: number,
                        expected_images: expected,
                        workloads: verification::unique(&workloads),
                        deadline_minutes: policy.spec.limits.verification_minutes,
                        soak_minutes: policy.spec.limits.verification_soak_minutes,
                    },
                    status: None,
                };
                self.ctx.apply(&verification).await?;
                self.status.verification = Some(self.name.clone());
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                let merged = if status.earlier_change { "merged with an earlier change" } else { "merged" };
                self.transition(Phase::Verifying, format!("{pull} {merged}, checking the rollout"));
            }
            ProposalPhase::Closed => {
                let closing = self.closing(policy, number).await?;
                let pull = number.map(|number| format!("PR #{number}")).unwrap_or_else(|| "PR".into());
                if status.earlier_change {
                    self.record(closing);
                    return self.restart(format!("{pull} with an earlier change was closed, checking the findings again")).await;
                }
                if closing == Closing::Withdrawn {
                    self.settle(policy, Phase::Waiting, format!("{NO_PULL}{pull} was closed, but not by a person"));
                } else {
                    let chosen = self.chosen();
                    let note = self.declined(&pull, closing, &chosen);
                    self.settle(policy, Phase::Rejected, note);
                }
            }
            ProposalPhase::Failed => self.settle(policy, Phase::Failed, if reason.is_empty() { "The pull request failed".into() } else { reason }),
            _ if !reason.is_empty() => self.transition(self.phase(), reason),
            _ => {}
        }
        Ok(None)
    }

    async fn switch(&mut self, policy: &RemediationPolicy, findings: &[Finding], proposal: &Proposal, status: &ProposalStatus) -> Result<Option<String>> {
        let spec = &proposal.spec;
        if !policy.spec.trial.enabled || spec.dry_run || spec.revert_of.is_some() {
            return Ok(None);
        }
        let current = status.candidate.clone().unwrap_or_else(|| spec.candidate_name().to_string());
        let records: Vec<TrialResult> = status.trials.iter().filter(|record| record.candidate == current).cloned().collect();
        let problem = match trials::combine(&records) {
            Outcome::Failed(_) => "failed its trial in the cluster",
            Outcome::Untested(_) => "could not be tested in the cluster",
            _ => return Ok(None),
        };
        let next = spec.candidates().into_iter().skip_while(|candidate| candidate.name != current).nth(1);
        let switched = match next {
            Some(next) => spec.promoted(&next.name),
            None if spec.candidate.is_empty() && spec.fallbacks.is_empty() => self.laddered(policy, findings, spec).await?,
            None => None,
        };
        let Some(mut switched) = switched else {
            return Ok(None);
        };
        if !switched.failed_candidates.contains(&current) {
            switched.failed_candidates.push(current.clone());
        }
        let note = format!("candidate {current} {problem}, trying {}", switched.candidate_name());
        self.ctx.apply(&Proposal { metadata: child_meta(self.remediation, &self.name), spec: switched, status: None }).await?;
        Ok(Some(note))
    }

    async fn laddered(&self, policy: &RemediationPolicy, findings: &[Finding], spec: &ProposalSpec) -> Result<Option<ProposalSpec>> {
        let Some(decided) = self.status.decision.clone() else {
            return Ok(None);
        };
        let Some((research, option, choice)) = self.stored(&decided).await? else {
            return Ok(None);
        };
        let Some(module) = actions::find(option.action) else {
            return Ok(None);
        };
        let decision = match choice {
            Choice::Analyst(decision, _) => Some(*decision),
            Choice::Fallback(_) => None,
        };
        self.ctx.ready_to_publish().await?;
        let snapshot = self.ctx.snapshot(policy).await?;
        let status = research.status.clone().unwrap_or_default();
        let input = Input {
            ctx: self.ctx,
            policy,
            name: &self.name,
            target: &self.remediation.spec.target,
            findings,
            snapshot: &snapshot,
            locations: &status.locations,
            evidence: &status.evidence,
            rejected: &self.status.rejected,
        };
        let Ok(rendered) = module.render(&input, &option, decision.as_ref()).await else {
            return Ok(None);
        };
        if rendered.fallbacks.is_empty() {
            return Ok(None);
        }
        Ok(Some(ProposalSpec {
            title: rendered.title,
            body: rendered.body,
            replacements: rendered.replacements,
            changes: rendered.changes,
            files: rendered.files,
            names: actions::names(&option),
            candidate: rendered.candidate,
            fallbacks: rendered.fallbacks,
            ..spec.clone()
        }))
    }

    async fn prepare_verification(&self, policy: &RemediationPolicy, findings: &[Finding], number: u64) -> Result<()> {
        let api = self.ctx.api::<Verification>();
        if api.get_opt(&self.name).await?.is_some_and(|existing| existing.spec.pull_request == Some(number) && existing.spec.merged_sha.is_empty()) {
            return Ok(());
        }
        let verification = Verification {
            metadata: child_meta(self.remediation, &self.name),
            spec: VerificationSpec {
                remediation: self.name.clone(),
                proposal: self.name.clone(),
                pull_request: Some(number),
                workloads: findings.iter().flat_map(|finding| finding.spec.workloads.clone()).collect(),
                deadline_minutes: policy.spec.limits.verification_minutes,
                soak_minutes: policy.spec.limits.verification_soak_minutes,
                ..VerificationSpec::default()
            },
            status: None,
        };
        self.ctx.apply(&verification).await?;
        Ok(())
    }

    async fn drop_pending_verification(&self) -> Result<()> {
        let api = self.ctx.api::<Verification>();
        if api.get_opt(&self.name).await?.is_some_and(|existing| existing.spec.merged_sha.is_empty()) {
            api.delete(&self.name, &DeleteParams::default()).await?;
        }
        Ok(())
    }

    async fn forget_proposal(&self) -> Result<()> {
        let api = self.ctx.api::<Proposal>();
        if api.get_opt(&self.name).await?.is_some() {
            api.delete(&self.name, &DeleteParams::default()).await?;
        }
        Ok(())
    }

    async fn clear_stale_proposal(&self, name: &str) -> Result<()> {
        let api = self.ctx.api::<Proposal>();
        if let Some(existing) = api.get_opt(name).await? {
            let status = existing.status.as_ref().filter(|status| current(&existing, status.observed_generation));
            let change = existing.spec.revert_of.is_none();
            let stale = status.is_some_and(|status| match status.phase {
                ProposalPhase::Closed => change,
                ProposalPhase::Merged => change || status.earlier_change,
                _ if status.pull_request.is_some() => false,
                ProposalPhase::Failed | ProposalPhase::Inconclusive | ProposalPhase::Unneeded | ProposalPhase::Repeated => true,
                ProposalPhase::DryRun => !existing.spec.dry_run,
                ProposalPhase::Blocked => status.blocked_by_hostnames,
                _ => false,
            });
            if stale {
                api.delete(name, &DeleteParams::default()).await?;
            }
        }
        Ok(())
    }

    async fn revisit(&mut self, policy: &RemediationPolicy, findings: &[Finding]) -> Result<Option<Duration>> {
        let Some(decided) = self.status.decision.clone() else {
            return Ok(None);
        };
        let settled = match self.phase() {
            Phase::DryRun => Mode::DryRun,
            Phase::Waiting if self.status.message.as_deref().is_some_and(|message| message.ends_with(DISABLED)) => Mode::Disabled,
            _ => return Ok(None),
        };
        let mode = policy.spec.mode(decided.action);
        if mode == settled {
            self.defer(None);
            return Ok(None);
        }
        let Some((research, option, choice)) = self.stored(&decided).await? else {
            let note = deferred_note(decided.action, mode);
            if self.defer(Some(&note)) {
                let later = DEFERRED.trim_end_matches("; ");
                info!(remediation = %self.name, target = %self.remediation.spec.target, action = ?decided.action, mode = ?mode, "{note}{later}");
            }
            return Ok(None);
        };
        let (phase, next) = (self.phase(), self.status.next_evaluation.clone());
        self.act(policy, &research, findings, option, choice).await?;
        if self.phase().settled() {
            self.status.next_evaluation = next;
        }
        let note = policy_note(decided.action, mode);
        flow::replayed(&self.name, &self.remediation.spec.target, &decided, mode, phase, &self.status, note.as_deref());
        if let Some(note) = note.filter(|_| self.phase() != phase) {
            self.explain(&note);
        }
        Ok(None)
    }

    async fn stored(&self, decided: &DecisionSummary) -> Result<Option<(Research, RemediationOption, Choice)>> {
        let Some(research) = self.ctx.api::<Research>().get_opt(&self.name).await? else {
            return Ok(None);
        };
        let completed = research.status.as_ref().filter(|status| status.phase == StepPhase::Completed && current(&research, status.observed_generation));
        let option = completed.and_then(|status| status.options.iter().find(|option| option.id == decided.option)).cloned();
        let Some(option) = option.filter(|_| self.status.seed.as_deref() == Some(research.spec.seed.as_str())) else {
            return Ok(None);
        };
        if decided.analyst.is_none() {
            return Ok(Some((research, option, Choice::Fallback(None))));
        }
        let analysis = self.ctx.api::<Analysis>().get_opt(&self.name).await?;
        let status = analysis.and_then(|analysis| {
            analysis.status.clone().filter(|status| status.phase == StepPhase::Completed && current(&analysis, status.observed_generation))
        });
        Ok(status.and_then(|status| {
            let decision = status.decision.filter(|decision| decision.option == decided.option && decision.action == decided.action)?;
            Some((research, option, Choice::Analyst(Box::new(decision), status.analyst)))
        }))
    }

    fn note(&mut self, reason: &str) {
        self.status.message = Some(self.status.message.take().map_or_else(|| reason.to_string(), |message| format!("{reason}; {message}")));
    }

    fn explain(&mut self, note: &str) {
        let message = format!("{note}; {}", self.status.message.as_deref().unwrap_or_default());
        if let Some(last) = self.status.history.last_mut() {
            last.message = message.clone();
        }
        self.status.message = Some(message);
    }

    fn defer(&mut self, note: Option<&str>) -> bool {
        let compose = |message: &str| {
            let base = message.split_once(DEFERRED).map_or(message, |(_, rest)| rest);
            note.map_or_else(|| base.to_string(), |note| format!("{note}{DEFERRED}{base}"))
        };
        let message = self.status.message.as_deref().map(compose);
        let changed = message != self.status.message;
        self.status.message = message;
        if let Some(last) = self.status.history.last_mut() {
            last.message = compose(&last.message);
        }
        changed
    }

    async fn withheld(&mut self, policy: &RemediationPolicy, proposal: &Proposal) -> Result<bool> {
        let action = proposal.spec.action;
        let mode = policy.spec.mode(action);
        let waiting = match &proposal.status {
            Some(status) if current(proposal, status.observed_generation) => matches!(status.phase, ProposalPhase::Pending | ProposalPhase::Outdated | ProposalPhase::Gated),
            Some(status) => !matches!(status.phase, ProposalPhase::Draft | ProposalPhase::Open),
            None => true,
        };
        if self.phase() != Phase::Proposing || proposal.spec.dry_run || mode == Mode::Propose || !waiting {
            return Ok(false);
        }
        let dry_run = Proposal {
            metadata: child_meta(self.remediation, &self.name),
            spec: ProposalSpec { dry_run: true, ..proposal.spec.clone() },
            status: None,
        };
        self.ctx.apply(&dry_run).await?;
        let message = match mode {
            Mode::Disabled => format!("{action:?}{DISABLED}, withdrawing the change"),
            _ => format!("Policy no longer allows {action:?} pull requests, checking the change as a dry run"),
        };
        self.transition(Phase::Proposing, message);
        Ok(true)
    }

    async fn verifying(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(verification) = self.ctx.api::<Verification>().get_opt(&self.name).await? else {
            return self.restart("The verification disappeared, starting again".into()).await;
        };
        let Some(status) = verification.status.clone().filter(|status| current(&verification, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(120)));
        };
        if status.phase == VerificationPhase::Failed && status.baseline.is_none() && status.message.as_deref().is_some_and(waited_for_origin) {
            let api = self.ctx.api::<Verification>();
            api.delete(&self.name, &DeleteParams::default()).await?;
            self.ctx.apply(&Verification { metadata: child_meta(self.remediation, &self.name), spec: verification.spec.clone(), status: None }).await?;
            self.transition(Phase::Verifying, "Checking the rollout again: the earlier check only waited for a later commit");
            return Ok(Some(Duration::from_secs(120)));
        }
        match status.phase {
            VerificationPhase::Passed => {
                let excepted = self.status.decision.as_ref().is_some_and(|decision| decision.action == ActionKind::Exception);
                let phase = if excepted { Phase::Excepted } else { Phase::Verified };
                let reason = status.message.clone().unwrap_or_else(|| "the rollout is healthy".into());
                self.announce(format!("{} verified", self.name), vec![reason.clone()]);
                self.conclude(policy, phase, format!("Verified: {reason}"));
            }
            VerificationPhase::Inconclusive => {
                let reason = status.message.clone().unwrap_or_else(|| "the rollout could not be judged".into());
                let mut lines = vec![reason.clone(), "No revert: the problem is not attributable to the change".into()];
                lines.extend(status.evidence.iter().take(4).cloned());
                self.announce(format!("{} could not be verified", self.name), lines);
                self.conclude(policy, Phase::Unverified, format!("Not verified, no revert: {reason}"));
            }
            VerificationPhase::Failed => {
                let reason = status.message.unwrap_or_else(|| "rollout check failed".into());
                let proposal = self.ctx.api::<Proposal>().get_opt(&self.name).await?;
                let merged = proposal.filter(|proposal| !proposal.status.as_ref().is_some_and(|status| status.earlier_change));
                let change = match (merged, self.status.pull_request) {
                    (None, Some(number)) => format!("PR #{number}"),
                    (merged, _) => format!("\"{}\"", merged.map(|proposal| proposal.spec.title).unwrap_or_default()),
                };
                let revert = Proposal {
                    metadata: child_meta(self.remediation, &format!("{}-revert", self.name)),
                    spec: ProposalSpec {
                        remediation: self.name.clone(),
                        action: self.status.decision.as_ref().map(|decision| decision.action).unwrap_or_default(),
                        title: format!("Revert {change}"),
                        body: "Issue:\n- The rollout after the change failed its checks\n\nSolution:\n- Revert the change\n".into(),
                        branch: format!("{}{}-revert", policy.spec.repository.branch_prefix, self.name),
                        revert_of: self.status.pull_request,
                        ..ProposalSpec::default()
                    },
                    status: None,
                };
                self.clear_stale_proposal(&format!("{}-revert", self.name)).await?;
                self.ctx.apply(&revert).await?;
                self.reject(&self.chosen());
                self.status.revert_pull_request = None;
                let mut lines = vec![reason.clone(), "A revert pull request is being opened".into()];
                lines.extend(status.evidence.iter().take(4).cloned());
                self.announce(format!("{} rollout failed", self.name), lines);
                self.transition(Phase::Reverting, format!("Rollout failed ({reason}), opening a revert"));
            }
            _ => return Ok(Some(Duration::from_secs(120))),
        }
        Ok(None)
    }

    async fn reverting(&mut self, policy: &RemediationPolicy) -> Result<Option<Duration>> {
        let Some(proposal) = self.ctx.api::<Proposal>().get_opt(&format!("{}-revert", self.name)).await? else {
            self.settle(policy, Phase::Reverted, "The revert proposal disappeared, the change is still in place");
            return Ok(None);
        };
        let Some(status) = proposal.status.clone().filter(|status| current(&proposal, status.observed_generation)) else {
            return Ok(Some(Duration::from_secs(300)));
        };
        let pull = status.pull_request.as_ref().map(|pull| format!("Revert PR #{}", pull.number)).unwrap_or_else(|| "The revert".into());
        let reason = status.message.clone().unwrap_or_default();
        match status.phase {
            ProposalPhase::Draft | ProposalPhase::Open => {
                if let Some(opened) = status.pull_request.as_ref().filter(|opened| self.status.revert_pull_request != Some(opened.number)) {
                    self.status.revert_pull_request = Some(opened.number);
                    let lines = vec![format!("Remediation {}", self.name)];
                    self.notice = Some(Message { title: format!("{pull} opened: {}", proposal.spec.title), lines, url: Some(opened.url.clone()) });
                }
                let state = if status.phase == ProposalPhase::Draft { "waits for checks" } else { "is ready for review" };
                self.transition(Phase::Reverting, format!("{pull} {state}"));
            }
            ProposalPhase::Merged => self.conclude(policy, Phase::Reverted, format!("{pull} merged")),
            ProposalPhase::Closed => {
                let chosen = self.chosen();
                self.forget(&chosen);
                self.conclude(policy, Phase::Unverified, format!("{pull} was closed, the change stays"));
            }
            ProposalPhase::DryRun => self.settle(policy, Phase::Reverted, format!("Would open: {}", proposal.spec.title)),
            ProposalPhase::Failed | ProposalPhase::Blocked => {
                let reason = if reason.is_empty() { "the pull request failed".to_string() } else { reason };
                let lines = vec![reason.clone(), "Revert the change by hand".into()];
                self.notice = Some(Message { title: format!("{} revert failed", self.name), lines, url: self.status.pull_request_url.clone() });
                self.settle(policy, Phase::Failed, format!("The revert failed: {reason}"));
            }
            _ => return Ok(Some(Duration::from_secs(300))),
        }
        Ok(None)
    }

    async fn save(mut self, policy: Option<&RemediationPolicy>, wait: Option<Duration>) -> Result<Action> {
        let phase = self.phase();
        if !self.status.refreshing {
            self.status.proposed_decision = None;
        }
        if self.status != self.before {
            self.status.updated_at = Some(now());
            self.ctx.apply_status::<Remediation, _>(&self.name, &self.status).await?;
            if self.before.phase != Some(phase) {
                let warning = matches!(phase, Phase::Failed | Phase::Reverting | Phase::Reverted | Phase::Rejected | Phase::Unverified);
                let message = self.status.message.clone().unwrap_or_default();
                flow::phase_changed(&self.name, &self.remediation.spec.target, self.before.phase, &self.status);
                self.ctx.event(self.remediation, warning, &format!("{phase:?}"), &message).await;
                let action = self.status.decision.as_ref().map(|decision| format!("{:?}", decision.action)).unwrap_or_default();
                self.ctx.metrics.transitions.get_or_create(&TransitionLabels { phase: format!("{phase:?}"), action }).inc();
            }
            if let (Some(policy), Some(notice)) = (policy, self.notice.as_ref()) {
                notifiers::notify(self.ctx, policy, notice).await;
            }
        }
        if let Some(wait) = wait {
            return Ok(Action::requeue(wait));
        }
        if phase.settled() {
            let until = self
                .status
                .next_evaluation
                .as_deref()
                .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
                .map(|at| (at.with_timezone(&Utc) - Utc::now()).to_std().unwrap_or(Duration::from_secs(60)))
                .unwrap_or(Duration::from_secs(3600));
            return Ok(Action::requeue(until.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600))));
        }
        Ok(Action::requeue(Duration::from_secs(900)))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{Method, StatusCode, Uri, header};
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
    use kube::{Client, Resource};
    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use serde_json::{Value, json};

    use super::*;
    use crate::api::AllowedKey;
    use crate::context::Settings;
    use crate::context::tests::{context, with_forge, with_hosts};
    use crate::controllers::proposal::{self, Gate, tests::submit};
    use crate::flow::tests::{captured, named};
    use crate::modules::forges::{Checks, Closed, Draft, Forge, MergedFile, PullRequestState};
    use crate::tools::repo::Files;

    const NAMESPACE: &str = "remediator";
    const HARDENING: &str = "harden:C-0016+C-0013";
    const IMAGE: &str = "ghcr.io/example/catalog";
    const PATCHED: &str = "ghcr.io/gucio1200/patched";
    const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const NEW: &str = "sha256:736df3c558c88ead5bcb132e7325855c58434ff3254a9dbc514a3501788a7a3c";

    fn finding(name: &str, critical: u32) -> Finding {
        let mut finding = Finding::new(name, FindingSpec { source: "kubescape".into(), severities: Severities { critical, ..Severities::default() }, ..FindingSpec::default() });
        finding.metadata.namespace = Some("remediator".into());
        finding
    }

    #[test]
    fn research_triggers_explain_themselves() {
        let findings = [finding("a", 1), finding("b", 2)];
        let fresh = RemediationStatus::default();
        let new = trigger(Cause::Start, &fresh, None, &findings, &[]);
        assert_eq!((new.reason, new.detail.as_str()), ("new", "2 findings name this target"));
        let restarted = RemediationStatus { phase: Some(Phase::Pending), message: Some("The change did not pass the checks: yaml".into()), seed: Some("s".into()), ..RemediationStatus::default() };
        let retry = trigger(Cause::Start, &restarted, None, &findings, &[]);
        assert_eq!((retry.reason, retry.detail.as_str()), ("retry", "The change did not pass the checks: yaml"));
        let settled = RemediationStatus {
            phase: Some(Phase::Waiting),
            seed: Some("s".into()),
            known: Some(Known::default()),
            next_evaluation: Some("2026-12-12T10:00:00Z".into()),
            ..RemediationStatus::default()
        };
        let moved = ResearchSpec { findings: vec!["a".into(), "c".into()], ..ResearchSpec::default() };
        let mut failing = findings.clone();
        failing[1].spec.controls.push(FailedControl { id: "C-0017".into(), ..FailedControl::default() });
        let changed = trigger(Cause::Changed, &settled, Some(&moved), &failing, &[]);
        assert_eq!((changed.reason, changed.detail.as_str()), ("findings-changed", "new failed controls: C-0017"));
        assert_eq!((changed.added, changed.removed), (vec!["b".to_string()], vec!["c".to_string()]));
        let same = ResearchSpec { findings: vec!["a".into(), "b".into()], ..ResearchSpec::default() };
        let older = RemediationStatus { known: None, ..settled.clone() };
        assert_eq!(trigger(Cause::Changed, &older, Some(&same), &findings, &[]).reason, "operator-updated");
        let rejected = trigger(Cause::Changed, &settled, Some(&same), &findings, &["bump-1.1.0".into()]);
        assert_eq!((rejected.reason, rejected.detail.as_str()), ("option-rejected", "rejected bump-1.1.0"));
        let due = trigger(Cause::Due, &settled, Some(&same), &findings, &[]);
        assert_eq!((due.reason, due.detail.as_str()), ("re-evaluation", "the evaluation planned for 2026-12-12T10:00:00Z is due"));
        assert_eq!(trigger(Cause::Missing, &settled, None, &findings, &[]).reason, "research-missing");
        let unseeded = RemediationStatus { phase: Some(Phase::Failed), ..RemediationStatus::default() };
        assert_eq!(trigger(Cause::Changed, &unseeded, None, &findings, &[]).reason, "new");
    }

    #[test]
    fn analyses_are_reused_only_for_unchanged_evidence() {
        let analysis = |hash: &str, phase: Option<StepPhase>| {
            let mut object = Analysis::new("app", AnalysisSpec { remediation: "app".into(), research: "app".into(), evidence_hash: hash.into() });
            object.metadata.generation = Some(1);
            object.status = phase.map(|phase| AnalysisStatus { observed_generation: Some(1), phase, ..AnalysisStatus::default() });
            object
        };
        assert_eq!(analysis_reason(None, "h1"), "first");
        assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Completed))), "h1"), "evidence-unchanged");
        assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Completed))), "h2"), "evidence-changed");
        assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Failed))), "h1"), "previous-failed");
        assert_eq!(analysis_reason(Some(&analysis("h1", Some(StepPhase::Running))), "h1"), "in-progress");
        assert_eq!(analysis_reason(Some(&analysis("h1", None)), "h1"), "in-progress");
    }

    #[test]
    fn findings_map_to_their_target() {
        let mut item = finding("a", 1);
        item.metadata.labels = Some([(LABEL_TARGET.to_string(), "catalog-0a1b2c3d4e".to_string())].into());
        let reference = by_target(item).expect("target");
        assert_eq!(reference.name, "catalog-0a1b2c3d4e");
        assert_eq!(reference.namespace.as_deref(), Some("remediator"));
    }

    #[test]
    fn target_slugs_are_readable_and_stable() {
        let image = Target::image("ghcr.io/example/catalog");
        let slug = image.slug();
        assert!(slug.starts_with("catalog-"));
        assert_eq!(slug, Target::image("ghcr.io/example/catalog").slug());
        assert_ne!(slug, Target::image("docker.io/example/catalog").slug());
        let workload = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "store".into(), name: "Shop_App".into(), container: Some("app".into()) });
        let slug = workload.slug();
        assert!(slug.starts_with("store-shop-app-"), "{slug}");
        assert!(slug.len() <= 63);
    }

    #[derive(Default)]
    struct Cluster {
        objects: Mutex<BTreeMap<String, Value>>,
        requests: Mutex<Vec<String>>,
    }

    impl Cluster {
        fn put<K: Resource<DynamicType = ()> + Serialize>(&self, object: &K) {
            let path = format!("{}/{}", K::url_path(&(), object.meta().namespace.as_deref()), object.meta().name.clone().unwrap_or_default());
            self.objects.lock().unwrap().insert(path, serde_json::to_value(object).unwrap());
        }

        fn get<K: Resource<DynamicType = ()> + DeserializeOwned>(&self, name: &str) -> K {
            let path = format!("{}/{name}", K::url_path(&(), Some(NAMESPACE)));
            let object = self.objects.lock().unwrap().get(&path).cloned().unwrap_or_else(|| panic!("{path} is missing"));
            serde_json::from_value(object).unwrap()
        }

        fn raw(&self, path: &str) -> Option<Value> {
            self.objects.lock().unwrap().get(path).cloned()
        }

        fn has<K: Resource<DynamicType = ()>>(&self, name: &str) -> bool {
            self.raw(&format!("{}/{name}", K::url_path(&(), Some(NAMESPACE)))).is_some()
        }

        fn remove<K: Resource<DynamicType = ()>>(&self, name: &str) {
            self.objects.lock().unwrap().remove(&format!("{}/{name}", K::url_path(&(), Some(NAMESPACE))));
        }

        fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }

        fn writes(&self) -> Vec<String> {
            self.requests().into_iter().filter(|request| !request.starts_with("GET ")).collect()
        }

        fn answer(&self, method: &Method, path: &str, body: &[u8]) -> (StatusCode, Value) {
            self.requests.lock().unwrap().push(format!("{method} {path}"));
            let sent: Value = serde_json::from_slice(body).unwrap_or_default();
            let mut objects = self.objects.lock().unwrap();
            match *method {
                Method::GET => match objects.get(path) {
                    Some(object) => (StatusCode::OK, object.clone()),
                    None => {
                        let prefix = format!("{path}/");
                        let items: Vec<Value> = objects
                            .iter()
                            .filter(|(key, _)| key.strip_prefix(&prefix).is_some_and(|rest| !rest.contains('/')))
                            .map(|(_, object)| object.clone())
                            .collect();
                        let unknown = items.is_empty() && path != Finding::url_path(&(), Some(NAMESPACE));
                        if unknown { missing() } else { (StatusCode::OK, json!({"apiVersion": "v1", "kind": "List", "metadata": {"resourceVersion": "1"}, "items": items})) }
                    }
                },
                Method::PATCH => match path.strip_suffix("/status") {
                    Some(owner) => match objects.get_mut(owner) {
                        Some(object) => {
                            object["status"] = sent["status"].clone();
                            (StatusCode::OK, object.clone())
                        }
                        None => missing(),
                    },
                    None => {
                        let stored = objects.entry(path.to_string()).or_default();
                        let generation = stored["metadata"]["generation"].as_i64().unwrap_or_default() + i64::from(stored["spec"] != sent["spec"]);
                        let mut object = sent;
                        object["metadata"]["generation"] = json!(generation);
                        object["metadata"]["uid"] = stored["metadata"].get("uid").cloned().unwrap_or_else(|| json!(path));
                        object["status"] = stored["status"].clone();
                        *stored = object.clone();
                        (StatusCode::OK, object)
                    }
                },
                Method::POST => (StatusCode::CREATED, sent),
                Method::DELETE => objects.remove(path).map_or_else(missing, |object| (StatusCode::OK, object)),
                _ => (StatusCode::METHOD_NOT_ALLOWED, Value::Null),
            }
        }
    }

    fn missing() -> (StatusCode, Value) {
        (StatusCode::NOT_FOUND, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "NotFound", "code": 404}))
    }

    async fn handle(State(cluster): State<Arc<Cluster>>, method: Method, uri: Uri, body: Bytes) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
        let (status, value) = cluster.answer(&method, uri.path(), &body);
        (status, [(header::CONTENT_TYPE, "application/json")], serde_json::to_vec(&value).unwrap())
    }

    async fn serve(cluster: Arc<Cluster>) -> Client {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(handle).with_state(cluster);
        tokio::spawn(async move { axum::serve(listener, app).await });
        Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap()
    }

    #[derive(Default)]
    struct Repository {
        files: Files,
        own: Option<PullRequestRef>,
        state: Option<PullState>,
        states: Mutex<Vec<PullState>>,
        proposed: Mutex<Vec<Draft>>,
        closed: Mutex<Vec<(u64, String)>>,
        unmerged: BTreeMap<u64, Closed>,
        changes: Vec<MergedFile>,
        unreadable: Option<fn(Option<u64>) -> Option<anyhow::Error>>,
        unclosable: bool,
        taken_over: bool,
        reads: Mutex<Vec<(String, u64)>>,
    }

    impl Repository {
        fn found(&self) -> PullState {
            self.states.lock().unwrap().pop().or(self.state).unwrap_or(PullState::Open)
        }
    }

    #[async_trait::async_trait]
    impl Forge for Repository {
        async fn head(&self) -> anyhow::Result<String> {
            Ok("c0ffee".into())
        }

        async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
            Ok(self.files.clone())
        }

        async fn open_pull_requests(&self) -> anyhow::Result<u32> {
            Ok(0)
        }

        async fn propose(&self, draft: &Draft) -> anyhow::Result<PullRequestRef> {
            if self.taken_over {
                return Err(Refused("someone else committed to the branch of PR #7, so the operator no longer changes it".into()).into());
            }
            self.proposed.lock().unwrap().push(draft.clone());
            Ok(PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), ..PullRequestRef::default() })
        }

        async fn pull_request(&self, number: u64) -> anyhow::Result<PullRequestState> {
            anyhow::ensure!(number == 7, "pull request {number} is not known");
            let url = "https://github.com/example/gitops/pull/7".into();
            let state = self.found();
            let merged_sha = (state == PullState::Merged).then(|| "c0ffee".into());
            Ok(PullRequestState { number, url, state, draft: true, head_sha: "c0ffee".into(), merged_sha, checks: Checks::Pending })
        }

        async fn ready(&self, _number: u64) -> anyhow::Result<()> {
            Ok(())
        }

        async fn revert(&self, number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
            anyhow::bail!("pull request {number} cannot be reverted")
        }

        async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
            Ok(self.own.clone())
        }

        async fn close(&self, number: u64, comment: &str) -> anyhow::Result<Withdrawal> {
            anyhow::ensure!(!self.unclosable, "the forge answered 502");
            Ok(match self.found() {
                PullState::Open => {
                    self.closed.lock().unwrap().push((number, comment.to_string()));
                    Withdrawal::Done
                }
                PullState::Merged => Withdrawal::WasMerged,
                PullState::Closed => Withdrawal::WasClosed,
            })
        }

        async fn contains(&self, _sha: &str, _ancestor: &str) -> anyhow::Result<bool> {
            anyhow::bail!("not used")
        }

        async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
            anyhow::bail!("not used")
        }

        async fn unmerged(&self, _branch: &str) -> anyhow::Result<Vec<u64>> {
            match self.unreadable.and_then(|error| error(None)) {
                Some(error) => Err(error),
                None => Ok(self.unmerged.keys().copied().collect()),
            }
        }

        async fn closed(&self, branch: &str, number: u64, withdrawals: &[&str]) -> anyhow::Result<Option<Closed>> {
            assert!(withdrawals.contains(&REFRESHED) && withdrawals.contains(&proposal::DROPPED));
            self.reads.lock().unwrap().push((branch.to_string(), number));
            match self.unreadable.and_then(|error| error(Some(number))) {
                Some(error) => Err(error),
                None => Ok(self.unmerged.get(&number).cloned()),
            }
        }

        async fn changes(&self, number: u64) -> anyhow::Result<Vec<MergedFile>> {
            match self.unreadable.and_then(|error| error(Some(number))) {
                Some(error) => Err(error),
                None => Ok(self.changes.clone()),
            }
        }
    }

    fn policy(dry_run: bool, adjust: impl FnOnce(&mut ActionsSpec)) -> RemediationPolicy {
        let mut actions = ActionsSpec {
            image_bump: Mode::DryRun,
            image_patch: Mode::DryRun,
            chart_bump: Mode::DryRun,
            values_image_override: Mode::DryRun,
            hardening: Mode::Propose,
            network_policy: Mode::DryRun,
            exception: Mode::DryRun,
            apply_exceptions: false,
        };
        adjust(&mut actions);
        let repository = RepositorySpec {
            owner: "example".into(),
            name: "gitops".into(),
            base_branch: "main".into(),
            path_prefix: "k8s/".into(),
            branch_prefix: "remediation/".into(),
            ..RepositorySpec::default()
        };
        let mut policy = RemediationPolicy::new("default", RemediationPolicySpec { dry_run, repository, actions, ..RemediationPolicySpec::default() });
        policy.metadata.namespace = Some(NAMESPACE.into());
        policy.metadata.uid = Some("policy-uid".into());
        policy.metadata.generation = Some(3);
        policy
    }

    fn meta(name: &str, generation: i64) -> ObjectMeta {
        ObjectMeta { name: Some(name.into()), namespace: Some(NAMESPACE.into()), generation: Some(generation), ..ObjectMeta::default() }
    }

    fn change(field: &str, value: &str) -> ValueChange {
        ValueChange {
            file: "k8s/apps/store/shop/app/helmrelease.yaml".into(),
            document: Some("HelmRelease/shop".into()),
            key: format!("spec.values.controllers.shop.containers.app.securityContext.{field}"),
            value: value.into(),
            reason: String::new(),
        }
    }

    struct Case {
        cluster: Arc<Cluster>,
        name: String,
        decision: Decision,
        files: Files,
        build: Option<String>,
        kustomize: PathBuf,
    }

    impl Case {
        fn new(target: Target, option: RemediationOption, decision: Decision, evidence: Evidence) -> Case {
            Case::found(target, FindingSpec { source: "kubescape".into(), ..FindingSpec::default() }, option, decision, evidence)
        }

        fn found(target: Target, spec: FindingSpec, option: RemediationOption, decision: Decision, evidence: Evidence) -> Case {
            let cluster = Arc::new(Cluster::default());
            let name = target.slug();
            let mut found = Finding::new(&format!("{name}-kubescape"), spec);
            found.metadata.namespace = Some(NAMESPACE.into());
            found.metadata.labels = Some([(LABEL_TARGET.to_string(), name.clone())].into());
            let round = Round::next(None, std::slice::from_ref(&found), &[]);
            let research = Research {
                metadata: meta(&name, 1),
                spec: ResearchSpec { remediation: name.clone(), target: target.clone(), findings: vec![found.name_any()], seed: round.seed.clone(), rejected: Vec::new() },
                status: Some(ResearchStatus { observed_generation: Some(1), phase: StepPhase::Completed, options: vec![option.clone()], option_count: 1, evidence, ..ResearchStatus::default() }),
            };
            let analysis = Analysis {
                metadata: meta(&name, 1),
                spec: AnalysisSpec { remediation: name.clone(), research: name.clone(), evidence_hash: "0123456789abcdef".into() },
                status: Some(AnalysisStatus {
                    observed_generation: Some(1),
                    phase: StepPhase::Completed,
                    analyst: Some("proxy".into()),
                    decision: Some(decision.clone()),
                    attempts: 1,
                    ..AnalysisStatus::default()
                }),
            };
            let status = RemediationStatus {
                known: Some(round.known),
                seed: Some(round.seed),
                research: Some(name.clone()),
                analysis: Some(name.clone()),
                decision: Some(DecisionSummary { action: option.action, option: option.id.clone(), risk: decision.risk, target: None, analyst: Some("proxy".into()) }),
                next_evaluation: Some((Utc::now() + chrono::Duration::hours(20)).to_rfc3339_opts(SecondsFormat::Secs, true)),
                ..RemediationStatus::default()
            };
            let mut remediation = Remediation::new(&name, RemediationSpec { target, suspend: false });
            remediation.metadata = ObjectMeta { uid: Some(format!("{name}-uid")), ..meta(&name, 1) };
            remediation.status = Some(status);
            cluster.put(&found);
            cluster.put(&research);
            cluster.put(&analysis);
            cluster.put(&remediation);
            Case { cluster, name, decision, files: Files::new(), build: None, kustomize: "kustomize".into() }
        }

        fn hardening() -> Case {
            let target = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "store".into(), name: "shop".into(), container: None });
            let allowed = AllowedKey {
                file: SHOP.into(),
                document: Some("HelmRelease/shop".into()),
                key: "spec.values.controllers.shop.containers.app.securityContext".into(),
                ..AllowedKey::default()
            };
            let option = RemediationOption { id: HARDENING.into(), action: ActionKind::Hardening, requires_analyst: true, rank: 40, allowed_keys: vec![allowed], ..RemediationOption::default() };
            let decision = Decision {
                option: HARDENING.into(),
                action: ActionKind::Hardening,
                risk: Risk::Medium,
                changes: vec![change("allowPrivilegeEscalation", "false"), change("readOnlyRootFilesystem", "true")],
                rationale: "The container runs as a fixed user and never escalates".into(),
                summary: "Tighten the security context".into(),
                ..Decision::default()
            };
            Case::new(target, option, decision, Evidence::default())
        }

        fn exception() -> Case {
            let option = RemediationOption { id: format!("exception:{IMAGE}"), action: ActionKind::Exception, requires_analyst: true, rank: 90, ..RemediationOption::default() };
            let decision = Decision {
                option: option.id.clone(),
                action: ActionKind::Exception,
                exception_days: Some(14),
                justification: Some("vulnerable_code_not_in_execute_path".into()),
                rationale: "The vulnerable package is never loaded".into(),
                ..Decision::default()
            };
            let advisory = Advisory { id: "VULN-1".into(), severity: "High".into(), package: "busybox".into(), package_type: "apk".into(), ..Advisory::default() };
            Case::new(Target::image(IMAGE), option, decision, Evidence { advisories: vec![advisory], ..Evidence::default() })
        }

        fn patched() -> Case {
            let running = ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: Some(OLD.into()) };
            let option = RemediationOption {
                id: "patch:1.0.0".into(),
                action: ActionKind::ImagePatch,
                base: Some(running.clone()),
                target: Some(ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: None }),
                rank: 30,
                ..RemediationOption::default()
            };
            let decision = Decision { option: option.id.clone(), action: ActionKind::ImagePatch, ..Decision::default() };
            let spec = FindingSpec { source: "kubescape".into(), image: Some(running.clone()), ..FindingSpec::default() };
            let mut case = Case::found(Target::image(IMAGE), spec, option, decision, Evidence::default());
            case.files = [("k8s/apps/default/catalog/app/helmrelease.yaml".to_string(), format!("image: {IMAGE}:1.0.0@{OLD}\n"))].into();
            let built = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: Some(NEW.into()) };
            let status = PatchStatus { observed_generation: Some(1), phase: PatchPhase::Succeeded, patched: Some(built), ..PatchStatus::default() };
            let spec = PatchSpec { remediation: case.name.clone(), base: running, target: format!("{PATCHED}/{IMAGE}:1.0.0-patched") };
            case.cluster.put(&Patch { metadata: meta(&case.name, 1), spec, status: Some(status) });
            case
        }

        fn settle(&self, phase: Phase, message: &str) {
            let mut remediation = self.remediation();
            let status = remediation.status.get_or_insert_default();
            status.phase = Some(phase);
            status.message = Some(message.into());
            status.history = vec![Transition { at: now(), phase: format!("{phase:?}"), message: message.into() }];
            self.cluster.put(&remediation);
        }

        fn propose(&self, dry_run: bool, generation: i64, status: ProposalStatus) {
            let spec = ProposalSpec {
                remediation: self.name.clone(),
                action: self.decision.action,
                title: "Set the security context of shop".into(),
                body: "Issue:\n- shop has security context settings to update\n".into(),
                branch: format!("remediation/{}", self.name),
                changes: self.decision.changes.clone(),
                dry_run,
                ..ProposalSpec::default()
            };
            let observed = status.observed_generation.or(Some(generation));
            self.cluster.put(&Proposal { metadata: meta(&self.name, generation), spec, status: Some(ProposalStatus { observed_generation: observed, ..status }) });
        }

        fn report(&self, status: ProposalStatus) {
            let mut proposal = self.proposal();
            proposal.status = Some(status);
            self.cluster.put(&proposal);
        }

        fn remediation(&self) -> Remediation {
            self.cluster.get(&self.name)
        }

        async fn connect(&self, policy: &RemediationPolicy, forge: Arc<Repository>) -> (Context, tempfile::TempDir) {
            self.cluster.put(policy);
            let root = tempfile::tempdir().unwrap();
            let base = context(root.path(), "exit 0");
            let settings = Settings { build: self.build.clone(), kustomize: self.kustomize.clone(), ..base.settings.clone() };
            let ctx = Context::new(serve(self.cluster.clone()).await, settings, base.metrics.clone());
            with_forge(&ctx, policy, forge).await;
            with_hosts(&ctx, Some(Default::default())).await;
            (ctx, root)
        }

        async fn step(&self, ctx: &Context) {
            let remediation = self.remediation();
            Orchestrator::new(ctx, &remediation).step().await.unwrap();
        }

        async fn evaluate(&self, policy: &RemediationPolicy, forge: Arc<Repository>) {
            let (ctx, _root) = self.connect(policy, forge).await;
            proposal::step(&ctx, &self.proposal()).await.unwrap();
        }

        fn proposal(&self) -> Proposal {
            self.cluster.get(&self.name)
        }

        async fn reconcile(&self, policy: &RemediationPolicy) -> (RemediationStatus, Arc<Repository>) {
            let forge = Arc::new(Repository { files: self.files.clone(), ..Repository::default() });
            (self.reconcile_on(policy, forge.clone()).await, forge)
        }

        async fn reconcile_on(&self, policy: &RemediationPolicy, forge: Arc<Repository>) -> RemediationStatus {
            let (ctx, _root) = self.connect(policy, forge).await;
            self.step(&ctx).await;
            self.remediation().status.unwrap_or_default()
        }

        fn touched(&self, plural: &str) -> Vec<String> {
            self.cluster.requests().into_iter().filter(|request| request.contains(&format!("/{plural}/"))).collect()
        }

        fn open_pull(&self, build: Option<&str>) {
            self.settle(Phase::Proposed, "PR #7 waits for checks");
            let mut remediation = self.remediation();
            let status = remediation.status.get_or_insert_default();
            status.pull_request = Some(7);
            status.pull_request_url = Some(opened().url);
            status.proposal = Some(self.name.clone());
            status.build = build.map(String::from);
            self.cluster.put(&remediation);
            let message = Some("PR #7 waits for checks".into());
            self.propose(false, 1, ProposalStatus { phase: ProposalPhase::Draft, message, pull_request: Some(opened()), ..ProposalStatus::default() });
            let pending = VerificationSpec { remediation: self.name.clone(), proposal: self.name.clone(), pull_request: Some(7), ..VerificationSpec::default() };
            self.cluster.put(&Verification { metadata: meta(&self.name, 1), spec: pending, status: None });
        }

        fn option(&self) -> RemediationOption {
            let research: Research = self.cluster.get(&self.name);
            research.status.unwrap_or_default().options.remove(0)
        }

        fn change_status(&self, change: impl FnOnce(&mut RemediationStatus)) -> RemediationStatus {
            let mut remediation = self.remediation();
            let status = remediation.status.get_or_insert_default();
            change(status);
            self.cluster.put(&remediation);
            remediation.status.unwrap_or_default()
        }

        fn rejected_before(&self, option: &str) -> RemediationStatus {
            let finding: Finding = self.cluster.get(&format!("{}-kubescape", self.name));
            self.change_status(|status| {
                status.rejected = vec![option.into()];
                status.seed = Some(Round::next(status.known.as_ref(), &[finding], &status.rejected).seed);
            })
        }

        fn fail(&self, control: &str) {
            let mut finding: Finding = self.cluster.get(&format!("{}-kubescape", self.name));
            finding.spec.controls.push(FailedControl { id: control.into(), ..FailedControl::default() });
            self.cluster.put(&finding);
        }

        fn pass(&self, control: &str) {
            let mut finding: Finding = self.cluster.get(&format!("{}-kubescape", self.name));
            finding.spec.controls.retain(|failed| failed.id != control);
            self.cluster.put(&finding);
        }

        fn know_the_findings(&self) {
            let finding: Finding = self.cluster.get(&format!("{}-kubescape", self.name));
            let round = Round::next(None, &[finding], &[]);
            self.change_status(|status| (status.known, status.seed) = (Some(round.known), Some(round.seed)));
        }

        async fn plan(&self, policy: &RemediationPolicy, forge: &Arc<Repository>, options: Vec<RemediationOption>, decision: Decision) -> RemediationStatus {
            let researching = self.reconcile_on(policy, forge.clone()).await;
            assert_eq!(researching.phase, Some(Phase::Researching), "{:?}", researching.message);
            self.researched(completed(false, options, EVIDENCE));
            assert_eq!(self.reconcile_on(policy, forge.clone()).await.phase, Some(Phase::Analyzing));
            self.analysed(decision);
            self.reconcile_on(policy, forge.clone()).await
        }

        fn researched(&self, status: ResearchStatus) {
            let mut research: Research = self.cluster.get(&self.name);
            research.status = Some(ResearchStatus { observed_generation: research.metadata.generation, ..status });
            self.cluster.put(&research);
        }

        fn analysed(&self, decision: Decision) {
            let mut analysis: Analysis = self.cluster.get(&self.name);
            let status = AnalysisStatus { observed_generation: analysis.metadata.generation, phase: StepPhase::Completed, decision: Some(decision), attempts: 1, ..AnalysisStatus::default() };
            analysis.status = Some(AnalysisStatus { analyst: Some("proxy".into()), ..status });
            self.cluster.put(&analysis);
        }

        async fn check_again(&self, policy: &RemediationPolicy, research: ResearchStatus) -> (Vec<Value>, RemediationStatus, Arc<Repository>) {
            let ((researching, _), logs) = captured(self.reconcile(policy)).await;
            assert_eq!(researching.message.as_deref(), Some("Checking PR #7 again: collecting evidence and remediation options"));
            assert_eq!((researching.phase, researching.pull_request, researching.refreshing), (Some(Phase::Researching), Some(7), true));
            self.researched(research);
            let (status, forge) = self.reconcile(policy).await;
            (named(&logs, "research.requested").into_iter().cloned().collect(), status, forge)
        }
    }

    const EVIDENCE: &str = "0123456789abcdef";

    fn analysed() -> RemediationPolicy {
        let mut allowed = policy(false, |_| {});
        allowed.spec.analysts = vec![AnalystSpec { name: "proxy".into(), endpoint: "http://proxy.ai.svc:4000".into(), ..AnalystSpec::default() }];
        allowed
    }

    fn completed(clean: bool, options: Vec<RemediationOption>, evidence_hash: &str) -> ResearchStatus {
        let location = Location { platform: "flux".into(), path: SHOP.into(), ..Location::default() };
        let option_count = u32::try_from(options.len()).unwrap_or_default();
        ResearchStatus { phase: StepPhase::Completed, clean, evidence_hash: Some(evidence_hash.into()), locations: vec![location], options, option_count, ..ResearchStatus::default() }
    }

    #[tokio::test]
    async fn a_dry_run_opens_its_pull_request_once_the_policy_allows_it() {
        let case = Case::hardening();
        case.settle(Phase::DryRun, "Would open: Set the security context of shop");
        case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        let before = case.remediation().status.unwrap_or_default();
        let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
        let proposal = case.proposal();
        assert!(!proposal.spec.dry_run);
        assert_eq!(proposal.spec.changes, case.decision.changes);
        assert_eq!(proposal.spec.title, "Set the security context of shop");
        assert_eq!(proposal.spec.branch, format!("remediation/{}", case.name));
        assert_eq!(proposal.metadata.generation, Some(2));
        let message = "Policy now allows Hardening pull requests; Checking the change before opening a pull request";
        assert_eq!(status.phase, Some(Phase::Proposing));
        assert_eq!(status.message.as_deref(), Some(message));
        assert_eq!(status.history.last().map(|last| (last.phase.as_str(), last.message.as_str())), Some(("Proposing", message)));
        assert_eq!(status.decision, before.decision);
        assert_eq!(status.next_evaluation, before.next_evaluation);
        let writes = case.cluster.writes();
        let researches = format!("{}/{}", Research::url_path(&(), Some(NAMESPACE)), case.name);
        let analyses = format!("{}/{}", Analysis::url_path(&(), Some(NAMESPACE)), case.name);
        assert_eq!(case.cluster.requests().iter().filter(|request| request.ends_with(&researches) || request.ends_with(&analyses)).count(), 2);
        assert!(writes.iter().all(|write| !write.contains("/researches") && !write.contains("/analyses") && !write.contains("/patches")), "{writes:?}");
        assert_eq!(writes.iter().filter(|write| write.starts_with("PATCH ") && write.contains("/proposals/")).count(), 1, "{writes:?}");
        assert!(forge.proposed.lock().unwrap().is_empty());

        let (again, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(again, status);
        assert_eq!(case.cluster.writes(), writes);
    }

    #[tokio::test]
    async fn an_unchanged_mode_makes_no_writes() {
        let dry_runs = [policy(true, |_| {}), policy(false, |actions| actions.hardening = Mode::DryRun)];
        for policy in &dry_runs {
            let case = Case::hardening();
            case.settle(Phase::DryRun, "Would open: Set the security context of shop");
            case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
            let before = case.remediation().status;
            case.reconcile(policy).await;
            assert!(case.cluster.writes().is_empty(), "{:?}", case.cluster.writes());
            assert!(case.touched("researches").is_empty() && case.touched("analyses").is_empty(), "{:?}", case.cluster.requests());
            assert_eq!(case.remediation().status, before);
        }

        let disabled = Case::hardening();
        disabled.settle(Phase::Waiting, "Hardening is disabled in the policy");
        disabled.reconcile(&policy(false, |actions| actions.hardening = Mode::Disabled)).await;
        assert!(disabled.cluster.writes().is_empty(), "{:?}", disabled.cluster.writes());

        let exception = Case::exception();
        exception.settle(Phase::DryRun, "Would apply Exception in the cluster; set actions.applyExceptions to apply it");
        exception.reconcile(&policy(false, |actions| actions.exception = Mode::Propose)).await;
        assert!(exception.cluster.writes().is_empty(), "{:?}", exception.cluster.writes());
    }

    #[tokio::test]
    async fn a_waiting_proposal_turns_into_a_dry_run_when_the_policy_no_longer_allows_it() {
        let cases = [
            (
                policy(true, |_| {}),
                "Policy no longer allows Hardening pull requests, checking the change as a dry run",
                Phase::DryRun,
                "Would open: Set the security context of shop",
            ),
            (
                policy(false, |actions| actions.hardening = Mode::Disabled),
                "Hardening is disabled in the policy, withdrawing the change",
                Phase::Waiting,
                "Hardening is disabled in the policy",
            ),
        ];
        for (policy, withdrawing, phase, message) in cases {
            let case = Case::hardening();
            case.settle(Phase::Proposing, "Waiting for a free pull request slot");
            case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Gated, message: Some("Waiting for a free pull request slot".into()), ..ProposalStatus::default() });
            let waiting = case.proposal();
            let (status, forge) = case.reconcile(&policy).await;
            assert_eq!(status.phase, Some(Phase::Proposing));
            assert_eq!(status.message.as_deref(), Some(withdrawing));
            let proposal = case.proposal();
            assert!(proposal.spec.dry_run);
            assert_eq!(proposal.metadata.generation, Some(3));
            assert_eq!(serde_json::to_value(ProposalSpec { dry_run: false, ..proposal.spec.clone() }).unwrap(), serde_json::to_value(&waiting.spec).unwrap());
            let gate = Gate { checks: Vec::new(), changed: Files::new(), diff: None, notes: Vec::new(), hostnames: false };
            let mut evaluated = ProposalStatus { observed_generation: Some(3), ..ProposalStatus::default() };
            submit(&proposal.spec, &gate, "c0ffee", 5, forge.as_ref(), &mut evaluated).await.unwrap();
            assert_eq!(evaluated.phase, ProposalPhase::DryRun);
            assert!(forge.proposed.lock().unwrap().is_empty());
            let (again, _) = case.reconcile(&policy).await;
            assert_eq!(again, status);
            assert_eq!(case.touched("proposals").iter().filter(|request| request.starts_with("PATCH ")).count(), 1);
            case.report(evaluated);
            let (settled, _) = case.reconcile(&policy).await;
            assert_eq!(settled.phase, Some(phase));
            assert_eq!(settled.message.as_deref(), Some(message));
        }

        let open = Case::hardening();
        open.settle(Phase::Proposing, "Checking the change before opening a pull request");
        let pull = PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), checks: "pending".into(), ..PullRequestRef::default() };
        open.propose(false, 2, ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(pull.clone()), ..ProposalStatus::default() });
        let (status, _) = open.reconcile(&policy(true, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Proposed));
        assert_eq!(status.pull_request, Some(7));
        assert!(!open.proposal().spec.dry_run);
        assert!(open.touched("proposals").iter().all(|request| request.starts_with("GET ")), "{:?}", open.cluster.requests());

        let opening = Case::hardening();
        opening.settle(Phase::Proposing, "Checking the change before opening a pull request");
        opening.propose(false, 3, ProposalStatus { observed_generation: Some(2), phase: ProposalPhase::Draft, pull_request: Some(pull), ..ProposalStatus::default() });
        let (status, _) = opening.reconcile(&policy(true, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Proposing));
        assert!(!opening.proposal().spec.dry_run);
        assert!(opening.cluster.writes().is_empty(), "{:?}", opening.cluster.writes());
    }

    #[tokio::test]
    async fn an_exception_in_dry_run_is_applied_once_the_policy_allows_it() {
        let case = Case::exception();
        case.settle(Phase::DryRun, "Would apply Exception in the cluster; set actions.applyExceptions to apply it");
        let before = case.remediation().status.unwrap_or_default();
        let (status, _) = case
            .reconcile(&policy(false, |actions| {
                actions.exception = Mode::Propose;
                actions.apply_exceptions = true;
            }))
            .await;
        let path = format!("/apis/kubescape.io/v1beta1/clustersecurityexceptions/remediator-{}", case.name);
        let exception = case.cluster.raw(&path).unwrap_or_else(|| panic!("{path} was not applied: {:?}", case.cluster.requests()));
        assert_eq!(exception["spec"]["vulnerabilities"][0]["vulnerability"]["id"], "VULN-1");
        assert_eq!(exception["spec"]["vulnerabilities"][0]["justification"], "vulnerable_code_not_in_execute_path");
        assert_eq!(exception["metadata"]["labels"][LABEL_REMEDIATION], case.name.as_str());
        assert_eq!(status.phase, Some(Phase::Excepted));
        let message = status.message.clone().unwrap_or_default();
        assert!(message.starts_with("Policy now allows Exception in the cluster; Exception until "), "{message}");
        assert!(message.ends_with(" for catalog"), "{message}");
        assert_eq!(status.history.last().map(|last| last.phase.as_str()), Some("Excepted"));
        assert_eq!(status.next_evaluation, before.next_evaluation);
        let writes = case.cluster.writes();
        assert!(writes.iter().all(|write| !write.contains("/researches") && !write.contains("/analyses") && !write.contains("/proposals")), "{writes:?}");
    }

    #[tokio::test]
    async fn a_built_patch_opens_its_pull_request_only_when_the_policy_allows_it() {
        for (mode, dry_run) in [(Mode::Propose, Some(false)), (Mode::DryRun, Some(true)), (Mode::Disabled, None)] {
            let case = Case::patched();
            case.settle(Phase::Patching, "Building the patched image");
            let mut policy = policy(false, |actions| actions.image_patch = mode);
            policy.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
            let (status, forge) = case.reconcile(&policy).await;
            let proposal = case.cluster.raw(&format!("{}/{}", Proposal::url_path(&(), Some(NAMESPACE)), case.name));
            assert_eq!(proposal.and_then(|proposal| proposal["spec"]["dryRun"].as_bool()), dry_run, "{mode:?}: {:?}", status.message);
            assert!(forge.proposed.lock().unwrap().is_empty());
            if dry_run.is_some() {
                assert_eq!(status.phase, Some(Phase::Proposing));
                assert_eq!(case.proposal().spec.title, "Update catalog 1.0.0 OS packages");
            } else {
                assert_eq!(status.phase, Some(Phase::Waiting));
                assert_eq!(status.message.as_deref(), Some("ImagePatch is disabled in the policy"));
            }
        }
    }

    #[tokio::test]
    async fn a_patch_in_a_registry_that_the_cluster_serves_opens_its_pull_request() {
        let case = Case::patched();
        let target = format!("registry.example/patched/{IMAGE}");
        let mut patch: Patch = case.cluster.get(&case.name);
        patch.status = Some(PatchStatus { observed_generation: Some(1), patched: Some(ImageTarget { name: target.clone(), ..built().patched.unwrap_or_default() }), ..built() });
        case.cluster.put(&patch);
        case.settle(Phase::Patching, "Building the patched image");
        let mut allowed = policy(false, |actions| actions.image_patch = Mode::Propose);
        allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": "registry.example/patched"})).unwrap());
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
        with_hosts(&ctx, Some(["registry.example", "ghcr.io", "web.shop"].into_iter().collect())).await;
        case.step(&ctx).await;
        assert_eq!(case.proposal().spec.names, [IMAGE, target.as_str()]);
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!(status.phase, ProposalPhase::Draft, "{:?}", status.message);
        let drafts = forge.proposed.lock().unwrap().clone();
        assert!(drafts.len() == 1 && drafts[0].body.contains(&target), "{drafts:?}");
    }

    #[tokio::test]
    async fn a_pull_request_opened_while_the_policy_withdrew_it_is_followed() {
        let case = Case::hardening();
        case.settle(Phase::Proposing, "Waiting for a free pull request slot");
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Gated, message: Some("Waiting for a free pull request slot".into()), ..ProposalStatus::default() });
        let in_flight = case.proposal();
        let dry_run = policy(true, |_| {});
        let (status, forge) = case.reconcile(&dry_run).await;
        assert_eq!(status.phase, Some(Phase::Proposing));
        assert!(case.proposal().spec.dry_run);
        let gate = Gate { checks: Vec::new(), changed: Files::new(), diff: None, notes: Vec::new(), hostnames: false };
        let mut opened = ProposalStatus { observed_generation: in_flight.metadata.generation, ..ProposalStatus::default() };
        submit(&in_flight.spec, &gate, "c0ffee", 5, forge.as_ref(), &mut opened).await.unwrap();
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
        case.report(opened);
        let (waiting, _) = case.reconcile(&dry_run).await;
        assert_eq!(waiting.phase, Some(Phase::Proposing));
        assert_eq!(waiting.pull_request, None);

        case.evaluate(&dry_run, forge.clone()).await;
        let followed = case.proposal().status.unwrap_or_default();
        assert_eq!((followed.observed_generation, followed.phase), (Some(3), ProposalPhase::Draft));
        assert_eq!(followed.pull_request.as_ref().map(|pull| pull.number), Some(7));
        let (status, _) = case.reconcile(&dry_run).await;
        assert_eq!(status.phase, Some(Phase::Proposed));
        assert_eq!(status.pull_request, Some(7));
        assert_eq!(status.message.as_deref(), Some("PR #7 waits for checks"));

        let mut changed = case.proposal();
        assert!(changed.spec.dry_run);
        changed.spec.title = "Set the security context of shop again".into();
        changed.metadata.generation = Some(4);
        case.cluster.put(&changed);
        case.evaluate(&dry_run, forge.clone()).await;
        let kept = case.proposal().status.unwrap_or_default();
        assert_eq!((kept.observed_generation, kept.phase), (Some(4), ProposalPhase::Draft));
        assert_eq!(kept.pull_request.as_ref().map(|pull| pull.number), Some(7));
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    }

    const SHOP: &str = "k8s/apps/store/shop/app/helmrelease.yaml";
    const SHOP_RELEASE: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            securityContext:\n              readOnlyRootFilesystem: true\n";

    fn opened() -> PullRequestRef {
        PullRequestRef { number: 7, url: "https://github.com/example/gitops/pull/7".into(), checks: "pending".into(), ..PullRequestRef::default() }
    }

    fn followed(phase: ProposalPhase, earlier_change: bool) -> ProposalStatus {
        let message = Some("PR #7 waits for checks".into());
        ProposalStatus { observed_generation: Some(2), phase, message, pull_request: Some(opened()), earlier_change, ..ProposalStatus::default() }
    }

    fn superseded(case: &Case, status: ProposalStatus) -> Arc<Repository> {
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        case.propose(false, 3, status);
        Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() })
    }

    #[tokio::test]
    async fn an_open_pull_request_gets_the_new_change_of_its_proposal() {
        for before in [followed(ProposalPhase::Draft, false), followed(ProposalPhase::Blocked, true)] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            let forge = superseded(&case, before);
            let allowed = policy(false, |_| {});
            case.evaluate(&allowed, forge.clone()).await;
            let proposal = case.proposal();
            let status = proposal.status.clone().unwrap_or_default();
            assert_eq!((status.observed_generation, status.phase), (Some(3), ProposalPhase::Draft));
            assert_eq!(status.pull_request.as_ref().map(|pull| pull.number), Some(7));
            assert!(!status.earlier_change);
            assert!(status.gate.iter().all(|check| check.passed), "{:?}", status.gate);
            let drafts = forge.proposed.lock().unwrap().clone();
            assert_eq!(drafts.len(), 1);
            assert_eq!((drafts[0].branch.as_str(), drafts[0].title.as_str()), (proposal.spec.branch.as_str(), proposal.spec.title.as_str()));
            let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
            assert!(release.contains("readOnlyRootFilesystem: true") && release.contains("allowPrivilegeEscalation: false"), "{release}");

            let (remediation, _) = case.reconcile(&allowed).await;
            assert_eq!(remediation.phase, Some(Phase::Proposed));
            assert_eq!(remediation.pull_request, Some(7));
            assert_eq!(remediation.message.as_deref(), Some("PR #7 waits for checks"));
        }
    }

    #[tokio::test]
    async fn an_open_pull_request_stays_tracked_when_its_new_change_cannot_go_out() {
        let cases = [
            (Files::new(), policy(false, |_| {}), ProposalPhase::Blocked, "PR #7 keeps the previous change: values: "),
            (
                [(SHOP.to_string(), SHOP_RELEASE.to_string())].into(),
                policy(true, |_| {}),
                ProposalPhase::DryRun,
                "PR #7 keeps the previous change: Dry run: the policy does not allow Hardening pull requests",
            ),
            (
                [(SHOP.to_string(), SHOP_RELEASE.to_string())].into(),
                policy(false, |_| {}),
                ProposalPhase::Failed,
                "PR #7 keeps the previous change: someone else committed to the branch of PR #7",
            ),
        ];
        for (files, policy, phase, kept) in cases {
            let mut case = Case::hardening();
            case.files = files;
            let forge = superseded(&case, followed(ProposalPhase::Draft, false));
            let forge = Arc::new(Repository { files: forge.files.clone(), own: forge.own.clone(), taken_over: phase == ProposalPhase::Failed, ..Repository::default() });
            case.evaluate(&policy, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.observed_generation, status.phase), (Some(3), phase));
            assert_eq!(status.pull_request.as_ref().map(|pull| pull.number), Some(7));
            assert!(status.earlier_change);
            let message = status.message.clone().unwrap_or_default();
            assert!(message.starts_with(kept), "{message}");

            let (remediation, _) = case.reconcile(&policy).await;
            assert_eq!(remediation.phase, Some(Phase::Proposed), "{:?}", remediation.message);
            assert_eq!(remediation.pull_request, Some(7));
            assert_eq!(remediation.message.as_deref(), Some(message.as_str()));
            assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
            assert!(case.cluster.writes().iter().all(|write| !write.contains("/proposals/") || write.ends_with("/status")), "{:?}", case.cluster.writes());

            case.evaluate(&policy, forge.clone()).await;
            let watched = case.proposal().status.unwrap_or_default();
            assert_eq!((watched.phase, watched.message.as_deref(), watched.earlier_change), (phase, Some(message.as_str()), true));
            assert_eq!(watched.pull_request.as_ref().map(|pull| (pull.number, pull.head_sha.as_str())), Some((7, "c0ffee")));
            let (ctx, _root) = case.connect(&policy, forge.clone()).await;
            Orchestrator::new(&ctx, &case.remediation()).clear_stale_proposal(&case.name).await.unwrap();
            assert_eq!(case.proposal().status.and_then(|status| status.pull_request).map(|pull| pull.number), Some(7));
            assert!(forge.proposed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn an_earlier_change_the_repository_already_has_closes_its_pull_request() {
        let allowed = policy(false, |_| {});
        let bare = SHOP_RELEASE.replace("              readOnlyRootFilesystem: true\n", "              privileged: false\n");
        let changes = vec![MergedFile { path: SHOP.into(), before: Some(bare.clone()), after: Some(SHOP_RELEASE.into()) }];
        let failing: fn(Option<u64>) -> Option<anyhow::Error> = |_| Some(anyhow::anyhow!("the forge answered 502"));
        let cases = [
            (SHOP_RELEASE, true, PullState::Open, None, true),
            (bare.as_str(), true, PullState::Open, None, false),
            (SHOP_RELEASE, false, PullState::Open, None, false),
            (SHOP_RELEASE, true, PullState::Open, Some(failing), false),
            (SHOP_RELEASE, true, PullState::Closed, None, false),
        ];
        for (base, earlier, state, unreadable, closes) in cases {
            let case = Case::hardening();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            let message = "PR #7 keeps the previous change: Candidate strict could not be tried in the cluster: the pod uses the host network";
            let kept = ProposalStatus { observed_generation: Some(3), message: Some(message.into()), ..followed(ProposalPhase::Inconclusive, earlier) };
            case.propose(false, 3, kept);
            let files = [(SHOP.to_string(), base.to_string())].into();
            let forge = Arc::new(Repository { files, own: Some(opened()), changes: changes.clone(), unreadable, state: Some(state), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            let closed = forge.closed.lock().unwrap().clone();
            if state == PullState::Closed {
                assert_eq!((status.phase, closed.len()), (ProposalPhase::Closed, 0));
                continue;
            }
            assert_eq!((status.phase, status.pull_request.is_none()), (ProposalPhase::Inconclusive, closes), "{base} {earlier}");
            if !closes {
                assert_eq!((status.message.as_deref(), status.earlier_change, closed.len()), (Some(message), earlier, 0));
                continue;
            }
            assert!(!status.earlier_change);
            let reason = "Candidate strict could not be tried in the cluster: the pod uses the host network; PR #7 was closed, the repository already has its change";
            assert_eq!(status.message.as_deref(), Some(reason));
            assert_eq!(closed, [(7, format!("{}.", proposal::APPLIED))]);
            let (remediation, _) = case.reconcile(&allowed).await;
            assert_eq!((remediation.phase, remediation.pull_request), (Some(Phase::Waiting), None), "{:?}", remediation.message);
            assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
        }
    }

    async fn ended_with_an_earlier_change(allowed: &RemediationPolicy, state: PullState) -> Case {
        let case = Case::hardening();
        let image = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some(NEW.into()) };
        case.researched(completed(false, vec![RemediationOption { target: Some(image), ..case.option() }], EVIDENCE));
        case.open_pull(None);
        let forge = superseded(&case, followed(ProposalPhase::Draft, false));
        case.evaluate(allowed, forge).await;
        let (kept, _) = case.reconcile(allowed).await;
        assert_eq!(kept.phase, Some(Phase::Proposed));
        case.evaluate(allowed, Arc::new(Repository { state: Some(state), ..Repository::default() })).await;
        let phase = if state == PullState::Merged { ProposalPhase::Merged } else { ProposalPhase::Closed };
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.earlier_change), (phase, true));
        case
    }

    #[tokio::test]
    async fn a_merged_earlier_change_is_verified_and_rejects_no_option() {
        let allowed = policy(false, |_| {});
        for (verdict, phase) in [(VerificationPhase::Passed, Phase::Verified), (VerificationPhase::Inconclusive, Phase::Unverified), (VerificationPhase::Failed, Phase::Reverting)] {
            let case = ended_with_an_earlier_change(&allowed, PullState::Merged).await;
            let (verifying, _) = case.reconcile(&allowed).await;
            assert_eq!((verifying.phase, verifying.message.as_deref()), (Some(Phase::Verifying), Some("PR #7 merged with an earlier change, checking the rollout")));
            let verification: Verification = case.cluster.get(&case.name);
            assert_eq!((verification.spec.pull_request, verification.spec.merged_sha.as_str()), (Some(7), "c0ffee"));
            assert!(verification.spec.expected_images.is_empty(), "{:?}", verification.spec.expected_images);

            case.cluster.put(&verified(&case, verdict, "the outcome"));
            let (judged, _) = case.reconcile(&allowed).await;
            assert_eq!(judged.phase, Some(phase));
            if phase == Phase::Reverting {
                let mut revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
                assert_eq!((revert.spec.revert_of, revert.spec.title.as_str()), (Some(7), "Revert PR #7"));
                revert.status = Some(ProposalStatus { observed_generation: revert.metadata.generation, phase: ProposalPhase::Merged, ..ProposalStatus::default() });
                case.cluster.put(&revert);
                assert_eq!(case.reconcile(&allowed).await.0.phase, Some(Phase::Reverted));
            }
            let ((again, _), logs) = captured(case.reconcile(&allowed)).await;
            assert_eq!(again.phase, Some(Phase::Researching));
            assert_eq!(named(&logs, "research.requested")[0]["fields"]["reason"], "re-evaluation");
            assert!(again.rejected.is_empty(), "{:?}", again.rejected);
        }
    }

    #[tokio::test]
    async fn a_pull_request_closed_with_an_earlier_change_checks_the_findings_again() {
        let allowed = policy(false, |_| {});
        let case = ended_with_an_earlier_change(&allowed, PullState::Closed).await;
        let forge = Arc::new(Repository { unmerged: unmerged(7), ..Repository::default() });
        let restarted = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((restarted.phase, restarted.message.as_deref()), (Some(Phase::Pending), Some("PR #7 with an earlier change was closed, checking the findings again")));
        assert!(restarted.rejected.is_empty(), "{:?}", restarted.rejected);
        assert_eq!(restarted.rejections, Some(vec![closed_with(7, &HARDENED)]));
        assert_eq!(restarted.verification, None);
        assert!(!case.cluster.has::<Verification>(&case.name));
        let (ctx, _root) = case.connect(&allowed, forge).await;
        Orchestrator::new(&ctx, &case.remediation()).clear_stale_proposal(&case.name).await.unwrap();
        assert!(!case.cluster.has::<Proposal>(&case.name));

        let case = Case::hardening();
        case.settle(Phase::Proposed, "PR #7 waits for checks");
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(opened()), ..ProposalStatus::default() });
        case.evaluate(&allowed, Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() })).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Closed, false));
        let (rejected, _) = case.reconcile(&allowed).await;
        assert_eq!(rejected.phase, Some(Phase::Rejected));
        assert_eq!(rejected.message, Some(format!("PR #7 was closed, option {HARDENING} will not be proposed again")));
        assert_eq!(rejected.rejected, vec![HARDENING.to_string()]);
        assert_eq!(rejected.verification, None);
    }

    fn rechecked(phase: ProposalPhase, earlier_change: bool) -> Case {
        let case = Case::hardening();
        case.open_pull(None);
        let mut remediation = case.remediation();
        let status = remediation.status.get_or_insert_default();
        (status.phase, status.refreshing) = (Some(Phase::Proposing), true);
        case.cluster.put(&remediation);
        case.propose(false, 2, followed(phase, earlier_change));
        case
    }

    #[tokio::test]
    async fn a_change_merged_while_its_plan_was_checked_again_is_verified_and_reverted_once() {
        let allowed = policy(false, |_| {});
        let forge = Arc::new(Repository { state: Some(PullState::Merged), ..Repository::default() });
        let verdicts = [(VerificationPhase::Passed, Phase::Verified), (VerificationPhase::Inconclusive, Phase::Unverified), (VerificationPhase::Failed, Phase::Reverted)];
        for earlier in [false, true] {
            for (verdict, phase) in verdicts {
                let case = rechecked(ProposalPhase::Merged, earlier);
                assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Verifying));
                case.cluster.put(&verified(&case, verdict, "the outcome"));
                let mut settled = case.reconcile_on(&allowed, forge.clone()).await;
                if verdict == VerificationPhase::Failed {
                    let mut revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
                    revert.status = Some(ProposalStatus { observed_generation: revert.metadata.generation, phase: ProposalPhase::Merged, ..ProposalStatus::default() });
                    case.cluster.put(&revert);
                    settled = case.reconcile_on(&allowed, forge.clone()).await;
                }
                assert_eq!(settled.phase, Some(phase), "{:?}", settled.message);
                assert_eq!(settled.rejected.is_empty(), earlier || verdict != VerificationPhase::Failed, "{:?}", settled.rejected);
            }
        }
        assert!(forge.closed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_pull_request_closed_while_its_plan_was_checked_again_is_closed_once() {
        let allowed = policy(false, |_| {});
        for (earlier, phase, next) in [(false, Phase::Rejected, Phase::Rejected), (true, Phase::Pending, Phase::Researching)] {
            let forge = Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() });
            let case = rechecked(ProposalPhase::Closed, earlier);
            let ended = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!(ended.phase, Some(phase), "{:?}", ended.message);
            let after = if earlier { case.reconcile_on(&allowed, forge.clone()).await } else { ended };
            assert_eq!((after.phase, after.pull_request.is_none()), (Some(next), earlier), "{:?}", after.message);
            assert!(forge.closed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_pull_request_closed_before_its_new_change_went_out_rejects_only_what_it_contained() {
        let allowed = policy(false, |_| {});
        let closings = [(unmerged(7), Some(vec![closed_with(7, &HARDENED)])), ([(7, Closed::default())].into(), None)];
        for (unmerged, rejections) in closings {
            for phase in [ProposalPhase::Trialing, ProposalPhase::Gated, ProposalPhase::Pending] {
                let case = rechecked(phase, true);
                let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: unmerged.clone(), ..Repository::default() });
                case.evaluate(&allowed, forge.clone()).await;
                let status = case.proposal().status.unwrap_or_default();
                assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Closed, true), "{phase:?}: {:?}", status.message);
                let restarted = case.reconcile_on(&allowed, forge.clone()).await;
                assert_eq!((restarted.phase, &restarted.rejections), (Some(Phase::Pending), &rejections), "{phase:?}: {:?}", restarted.message);
                assert!(restarted.rejected.is_empty(), "{:?}", restarted.rejected);
                assert_eq!(*forge.reads.lock().unwrap(), [(format!("remediation/{}", case.name), 7)]);
                assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_pull_request_the_operator_closed_leaves_no_pending_verification() {
        let allowed = policy(false, |_| {});
        let ended = [
            ProposalPhase::Blocked,
            ProposalPhase::DryRun,
            ProposalPhase::Failed,
            ProposalPhase::TrialFailed,
            ProposalPhase::Inconclusive,
            ProposalPhase::Unneeded,
            ProposalPhase::Repeated,
        ];
        for phase in ended {
            for merged in [false, true] {
                let case = Case::hardening();
                case.open_pull(None);
                if merged {
                    case.cluster.put(&verified(&case, VerificationPhase::Passed, "an earlier change"));
                }
                case.report(ProposalStatus { observed_generation: Some(1), phase, message: Some("PR #7 was closed".into()), ..ProposalStatus::default() });
                case.reconcile(&allowed).await;
                assert_eq!(case.cluster.has::<Verification>(&case.name), merged, "{phase:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_merged_pull_request_does_not_verify_a_later_plan() {
        for dry_run in [false, true] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            let (option, decision) = (case.option(), case.decision.clone());
            let mut allowed = analysed();
            allowed.spec.dry_run = dry_run;
            let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
            let planned = case.plan(&allowed, &forge, vec![option.clone()], decision.clone()).await;
            assert_eq!(planned.phase, Some(Phase::Proposing), "{:?}", planned.message);
            let merged = case.proposal();
            case.report(ProposalStatus { observed_generation: merged.metadata.generation, phase: ProposalPhase::Merged, pull_request: Some(opened()), ..ProposalStatus::default() });
            case.settle(Phase::Verified, "PR #7 is live");
            case.change_status(|status| status.next_evaluation = Some("2026-12-11T10:00:00Z".into()));

            let again = case.plan(&allowed, &forge, vec![option], decision).await;
            assert_eq!(again.phase, Some(Phase::Proposing), "{:?}", again.message);
            let (proposed, spec) = (case.proposal(), |proposal: &Proposal| serde_json::to_value(&proposal.spec).unwrap());
            assert_eq!((spec(&proposed), proposed.status.is_none()), (spec(&merged), true));
            assert_eq!(case.reconcile_on(&allowed, forge).await.phase, Some(Phase::Proposing));
        }
    }

    #[tokio::test]
    async fn an_open_pull_request_is_checked_again_when_its_findings_change() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(None);
        let option = case.option();
        case.fail("C-0017");
        let allowed = analysed();

        let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option], "fedcba9876543210")).await;
        assert_eq!(requested.len(), 1);
        assert_eq!((&requested[0]["fields"]["reason"], &requested[0]["fields"]["detail"]), (&json!("findings-changed"), &json!("new failed controls: C-0017")));
        assert_eq!((analyzing.phase, analyzing.pull_request, analyzing.refreshing), (Some(Phase::Analyzing), Some(7), true));
        let decision = Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..case.decision.clone() };
        case.analysed(decision.clone());
        let (proposing, _) = case.reconcile(&allowed).await;
        assert_eq!(proposing.phase, Some(Phase::Proposing), "{:?}", proposing.message);
        let proposal = case.proposal();
        assert_eq!((proposal.metadata.generation, proposal.spec.changes), (Some(2), decision.changes));

        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let drafts = forge.proposed.lock().unwrap().clone();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].branch, format!("remediation/{}", case.name));
        let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
        assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("runAsUser"), "{release}");

        let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
        let remediation = case.remediation();
        let mut orchestrator = Orchestrator::new(&ctx, &remediation);
        let findings = orchestrator.findings().await.unwrap();
        orchestrator.proposing(&allowed, &findings, &orchestrator.round(&findings)).await.unwrap();
        assert_eq!(orchestrator.phase(), Phase::Proposed);
        assert!(orchestrator.notice.is_none());
        let (proposed, forge) = case.reconcile(&allowed).await;
        assert_eq!(proposed.phase, Some(Phase::Proposed));
        assert_eq!(proposed.message.as_deref(), Some("PR #7 waits for checks"));
        assert_eq!((proposed.pull_request, proposed.refreshing), (Some(7), false));
        assert!(proposed.rejected.is_empty(), "{:?}", proposed.rejected);
        assert!(forge.closed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_open_pull_request_is_checked_again_when_some_of_its_findings_are_gone() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.fail("C-0017");
        case.know_the_findings();
        case.open_pull(Some("b1"));
        case.build = Some("b1".into());
        let (option, allowed) = (case.option(), analysed());
        assert_eq!(case.reconcile(&allowed).await.0.phase, Some(Phase::Proposed));

        case.pass("C-0017");
        let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option], EVIDENCE)).await;
        assert_eq!(requested.len(), 1);
        assert_eq!((&requested[0]["fields"]["reason"], &requested[0]["fields"]["detail"]), (&json!("findings-changed"), &json!("controls that no longer fail: C-0017")));
        assert_eq!((analyzing.phase, analyzing.pull_request, analyzing.refreshing), (Some(Phase::Analyzing), Some(7), true));
    }

    #[tokio::test]
    async fn a_plan_opens_nothing_once_some_of_its_findings_are_gone() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.fail("C-0017");
        case.know_the_findings();
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        case.build = Some("b1".into());
        case.change_status(|status| status.build = Some("b1".into()));
        case.propose(false, 1, ProposalStatus { phase: ProposalPhase::Gated, ..ProposalStatus::default() });
        let allowed = analysed();
        let (ctx, _root) = case.connect(&allowed, Arc::new(Repository { files: case.files.clone(), ..Repository::default() })).await;
        assert!(!matches!(plan(&ctx, &allowed, &case.proposal()).await.unwrap(), Plan::Outdated));
        case.pass("C-0017");
        assert!(matches!(plan(&ctx, &allowed, &case.proposal()).await.unwrap(), Plan::Outdated));
    }

    #[tokio::test]
    async fn a_pull_request_that_ends_while_its_new_change_is_built_is_followed_to_its_end() {
        let allowed = analysed();
        for (ended, phase) in [(ProposalPhase::Merged, Phase::Verifying), (ProposalPhase::Closed, Phase::Rejected)] {
            for changed in [false, true] {
                let mut case = Case::hardening();
                case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
                let (option, decision) = (case.option(), case.decision.clone());
                let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), unmerged: unmerged(7), ..Repository::default() });
                case.build = Some("b1".into());
                case.plan(&allowed, &forge, vec![option.clone()], decision.clone()).await;
                let reported = |phase| ProposalStatus { observed_generation: Some(1), phase, pull_request: Some(opened()), ..ProposalStatus::default() };
                assert_eq!(case.proposal().metadata.generation, Some(1));
                case.report(reported(ProposalPhase::Open));
                assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Proposed));

                case.build = Some("b2".into());
                assert!(case.reconcile_on(&allowed, forge.clone()).await.refreshing);
                case.researched(completed(false, vec![option], EVIDENCE));
                assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Analyzing));
                case.analysed(if changed { Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..decision } } else { decision });
                case.report(reported(ended));
                let resumed = case.reconcile_on(&allowed, forge.clone()).await;
                assert_eq!((resumed.phase, resumed.pull_request, resumed.refreshing), (Some(Phase::Proposed), Some(7), false), "{:?}", resumed.message);
                assert_eq!(case.proposal().metadata.generation, Some(1));
                let next = case.reconcile_on(&allowed, forge).await;
                assert_eq!(next.phase, Some(phase), "{:?}", next.message);
            }
        }
    }

    #[tokio::test]
    async fn an_open_pull_request_is_checked_again_after_an_operator_update() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(Some("b0"));
        let option = case.option();
        let allowed = analysed();

        case.build = Some("b0".into());
        case.reconcile(&allowed).await;
        assert!(case.cluster.writes().is_empty(), "{:?}", case.cluster.writes());

        let mut upserts = Vec::new();
        for build in ["b1", "b2"] {
            case.build = Some(build.into());
            let (requested, analyzing, _) = case.check_again(&allowed, completed(false, vec![option.clone()], EVIDENCE)).await;
            assert_eq!(requested[0]["fields"]["reason"], "operator-updated");
            assert_eq!(analyzing.phase, Some(Phase::Analyzing));
            let (proposing, _) = case.reconcile(&allowed).await;
            assert_eq!((proposing.phase, proposing.build.as_deref()), (Some(Phase::Proposing), Some(build)));
            let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            upserts.push((case.proposal().metadata.generation, forge.proposed.lock().unwrap().len()));
            let (proposed, _) = case.reconcile(&allowed).await;
            assert_eq!((proposed.phase, proposed.pull_request, proposed.refreshing), (Some(Phase::Proposed), Some(7), false));
            assert_eq!(proposed.message.as_deref(), Some("PR #7 waits for checks"));
            assert!(proposed.rejected.is_empty(), "{:?}", proposed.rejected);
        }
        assert_eq!(upserts, vec![(Some(2), 1), (Some(2), 0)]);

        let writes = case.cluster.writes();
        let (unchanged, _) = case.reconcile(&allowed).await;
        assert_eq!(unchanged.phase, Some(Phase::Proposed));
        assert_eq!(case.cluster.writes(), writes);

        case.build = Some("b3".into());
        let (ctx, _root) = case.connect(&allowed, Arc::new(Repository::default())).await;
        let remediation = case.remediation();
        let orchestrator = Orchestrator::new(&ctx, &remediation);
        let findings = orchestrator.findings().await.unwrap();
        assert_eq!(orchestrator.stale(&allowed, &findings, &orchestrator.round(&findings)), Some(Cause::Rebuilt));
        assert_eq!(orchestrator.stale(&allowed, &[], &orchestrator.round(&[])), None);
    }

    fn nodes_apply_seccomp(mut policy: RemediationPolicy) -> RemediationPolicy {
        policy.spec.sources.seccomp_default = true;
        policy
    }

    fn seccomp_only() -> Case {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.decision.changes = vec![change("seccompProfile.type", "RuntimeDefault")];
        case.analysed(case.decision.clone());
        case
    }

    #[tokio::test]
    async fn a_change_that_only_sets_a_seccomp_profile_opens_no_pull_request_once_the_nodes_apply_one() {
        let queued = TrialResult { candidate: "change".into(), workload: "Deployment store/shop".into(), trial: "store-shop-0123456789".into(), phase: TrialPhase::Pending, reason: None, untested: None, start_only: None };
        let trialing = ProposalStatus { phase: ProposalPhase::Trialing, trials: vec![queued.clone()], ..ProposalStatus::default() };
        for (before, seccomp_default) in [(ProposalStatus::default(), true), (trialing, true), (ProposalStatus::default(), false)] {
            let case = seccomp_only();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            case.propose(false, 1, before.clone());
            let trial = format!("{}/{}", Trial::url_path(&(), Some(NAMESPACE)), queued.trial);
            for record in &before.trials {
                let mut queued = Trial::new(&record.trial, TrialSpec::default());
                queued.metadata.namespace = Some(NAMESPACE.into());
                case.cluster.put(&queued);
            }
            let mut allowed = policy(false, |_| {});
            allowed.spec.sources.seccomp_default = seccomp_default;
            let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            let drafts = forge.proposed.lock().unwrap().clone();
            let (remediation, _) = case.reconcile(&allowed).await;
            assert!(case.cluster.raw(&trial).is_none());
            assert!(forge.closed.lock().unwrap().is_empty());
            if !seccomp_default {
                assert_eq!((status.phase, drafts.len()), (ProposalPhase::Draft, 1));
                let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
                assert!(release.contains("seccompProfile:"), "{release}");
                assert_eq!((remediation.phase, remediation.pull_request), (Some(Phase::Proposed), Some(7)));
                continue;
            }
            assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(proposal::UNNEEDED), None));
            assert!(status.trials.is_empty() && drafts.is_empty(), "{drafts:?}");
            assert_eq!((remediation.phase, remediation.message.as_deref()), (Some(Phase::Clean), Some(proposal::UNNEEDED)));
            assert_eq!((remediation.pull_request, remediation.refreshing), (None, false));
            assert!(remediation.rejected.is_empty(), "{:?}", remediation.rejected);
        }
    }

    #[tokio::test]
    async fn a_mixed_change_opens_its_pull_request_without_the_seccomp_profile() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.decision.changes = vec![change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")];
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        case.propose(false, 1, ProposalStatus::default());
        let nodes = nodes_apply_seccomp(policy(false, |_| {}));
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.evaluate(&nodes, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.pull_request.as_ref().map(|pull| pull.number)), (ProposalPhase::Draft, Some(7)));
        assert!(status.diff.as_deref().is_some_and(|diff| diff.contains("allowPrivilegeEscalation") && !diff.contains("seccomp")), "{:?}", status.diff);
        let drafts = forge.proposed.lock().unwrap().clone();
        assert_eq!(drafts.len(), 1);
        let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
        assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("seccomp"), "{release}");
        assert_eq!(drafts[0].body, "Issue:\n- shop has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false`");
        let (remediation, _) = case.reconcile(&nodes).await;
        assert_eq!((remediation.phase, remediation.pull_request), (Some(Phase::Proposed), Some(7)));
    }

    #[tokio::test]
    async fn nothing_is_published_before_the_hostnames_of_the_cluster_are_known() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.settle(Phase::DryRun, "Would open: Set the security context of web");
        case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        let allowed = policy(false, |_| {});
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
        with_hosts(&ctx, None).await;
        let before = case.remediation();
        let reason = unpublishable(&advance(&ctx, &before).await.unwrap_err()).unwrap_or_default();
        assert!(reason.starts_with(HOSTS_UNKNOWN), "{reason}");
        assert!(case.proposal().spec.dry_run);
        let (noted, known) = (case.remediation().status.unwrap_or_default(), before.status.unwrap_or_default());
        assert_eq!(noted.message, Some(format!("{reason}; Would open: Set the security context of web")));
        assert_eq!(RemediationStatus { message: known.message.clone(), updated_at: known.updated_at.clone(), ..noted }, known);
        let writes = case.cluster.writes();
        assert!(advance(&ctx, &case.remediation()).await.is_err());
        assert_eq!(case.cluster.writes(), writes);

        with_hosts(&ctx, Some(Default::default())).await;
        case.step(&ctx).await;
        assert!(!case.proposal().spec.dry_run);
        let message = "Policy now allows Hardening pull requests; Checking the change before opening a pull request";
        assert_eq!(case.remediation().status.unwrap_or_default().message.as_deref(), Some(message));
        with_hosts(&ctx, None).await;
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        let held = case.proposal().status.unwrap_or_default();
        assert_eq!(held.phase, ProposalPhase::Pending);
        assert!(held.message.as_deref().is_some_and(|message| message.starts_with(&format!("Retrying in 5 minutes: {reason}"))), "{held:?}");
        assert!(forge.proposed.lock().unwrap().is_empty());

        with_hosts(&ctx, Some(["web.shop"].into_iter().collect())).await;
        case.report(ProposalStatus { retry_at: None, ..held });
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn no_milder_change_is_written_before_the_hostnames_of_the_cluster_are_known() {
        use crate::api::{DEFAULT_CANDIDATE, TrialPhase, TrialResult};
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.analysed(Decision { changes: vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false")], ..case.decision.clone() });
        let mut research: Research = case.cluster.get(&case.name);
        research.status.get_or_insert_default().options[0].base = Some(ImageTarget { name: "registry.example/team/web".into(), ..ImageTarget::default() });
        case.cluster.put(&research);
        case.settle(Phase::Proposed, "PR #7 waits for checks");
        let failed = TrialResult { candidate: DEFAULT_CANDIDATE.into(), phase: TrialPhase::Failed, reason: Some("the candidate never became ready".into()), ..TrialResult::default() };
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Open, pull_request: Some(opened()), trials: vec![failed], ..ProposalStatus::default() });
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&policy(false, |_| {}), forge).await;
        with_hosts(&ctx, None).await;
        let reason = unpublishable(&advance(&ctx, &case.remediation()).await.unwrap_err()).unwrap_or_default();
        assert_eq!(case.remediation().status.unwrap_or_default().message, Some(format!("{reason}; PR #7 waits for checks")));
        let kept = case.proposal();
        assert!(kept.metadata.generation == Some(2) && kept.spec.candidate.is_empty() && kept.spec.failed_candidates.is_empty(), "{kept:?}");

        with_hosts(&ctx, Some(Default::default())).await;
        case.step(&ctx).await;
        let milder = case.proposal().spec;
        assert!(!milder.candidate.is_empty() && !milder.fallbacks.is_empty(), "{milder:?}");
        assert_eq!(milder.failed_candidates, [DEFAULT_CANDIDATE]);
        assert_eq!(milder.names, ["registry.example/team/web"]);
    }

    #[test]
    fn a_note_about_unknown_hostnames_is_taken_off_the_message() {
        let plain = |message: &str| super::plain(message.into());
        assert_eq!(plain("Weighing 3 options; one is left").as_deref(), Some("Weighing 3 options; one is left"));
        assert_eq!(plain(&format!("{HOSTS_UNKNOWN}: services could not be listed; Weighing 3 options; one is left")).as_deref(), Some("Weighing 3 options; one is left"));
        assert_eq!(plain(&format!("{HOSTS_UNKNOWN}: services could not be listed")), None);
    }

    #[tokio::test]
    async fn a_right_the_analysis_waits_for_shows_in_the_remediation_until_the_analyst_is_asked() {
        let case = Case::hardening();
        case.settle(Phase::Analyzing, "Weighing 1 options");
        let before = case.remediation().status.unwrap_or_default();
        let report = |observed_generation: Option<i64>, phase: StepPhase, message: &str| {
            let mut analysis: Analysis = case.cluster.get(&case.name);
            analysis.status = Some(AnalysisStatus { observed_generation, phase, message: Some(message.into()), ..AnalysisStatus::default() });
            case.cluster.put(&analysis);
        };
        let reason = format!("{HOSTS_UNKNOWN}: the operator has no right to list services in all namespaces");
        report(Some(1), StepPhase::Pending, &reason);
        let (waiting, _) = case.reconcile(&analysed()).await;
        assert_eq!(waiting.message, Some(format!("{reason}; Weighing 1 options")));
        assert_eq!(RemediationStatus { message: before.message.clone(), updated_at: before.updated_at.clone(), ..waiting }, before);
        let writes = case.cluster.writes();
        case.reconcile(&analysed()).await;
        assert_eq!(case.cluster.writes(), writes);

        report(None, StepPhase::Running, "Asking proxy");
        let (asking, _) = case.reconcile(&analysed()).await;
        assert_eq!(RemediationStatus { updated_at: before.updated_at.clone(), ..asking }, before);
    }

    #[tokio::test]
    async fn an_open_pull_request_that_only_sets_a_seccomp_profile_is_closed_once_the_nodes_apply_one() {
        let mut case = seccomp_only();
        case.build = Some("b1".into());
        case.open_pull(Some("b1"));
        let planned = analysed().spec.sources.fingerprint();
        let mut remediation = case.remediation();
        remediation.status.get_or_insert_default().sources = Some(planned.clone());
        case.cluster.put(&remediation);
        case.report(ProposalStatus { sources: Some(planned), ..case.proposal().status.unwrap_or_default() });
        let nodes = nodes_apply_seccomp(analysed());

        let (requested, analyzing, _) = case.check_again(&nodes, completed(false, vec![case.option()], EVIDENCE)).await;
        assert_eq!(requested[0]["fields"]["reason"], "sources-changed");
        assert_eq!(analyzing.phase, Some(Phase::Analyzing));
        let (proposing, _) = case.reconcile(&nodes).await;
        assert_eq!((proposing.phase, proposing.refreshing), (Some(Phase::Proposing), true));
        assert_eq!(proposing.sources, Some(nodes.spec.sources.fingerprint()));

        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&nodes, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        let closed = format!("{}; PR #7 was closed", proposal::UNNEEDED);
        assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(closed.as_str()), None));
        assert_eq!(*forge.closed.lock().unwrap(), vec![(7, format!("{}.", proposal::UNNEEDED))]);
        assert!(forge.proposed.lock().unwrap().is_empty());

        let (settled, again) = case.reconcile(&nodes).await;
        assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Clean), Some(closed.as_str())));
        assert_eq!((settled.pull_request, settled.refreshing), (Some(7), false));
        assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
        assert!(again.closed.lock().unwrap().is_empty());
        let writes = case.cluster.writes();
        case.reconcile(&nodes).await;
        assert_eq!(case.cluster.writes(), writes);
    }

    #[tokio::test]
    async fn an_open_pull_request_planned_before_the_nodes_applied_seccomp_drops_its_profile_on_its_own() {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.decision.changes = vec![change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")];
        case.open_pull(Some("b1"));
        let nodes = nodes_apply_seccomp(policy(false, |_| {}));
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&nodes, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.pull_request.as_ref().map(|pull| pull.number)), (ProposalPhase::Draft, Some(7)));
        assert_eq!(status.sources, Some(nodes.spec.sources.fingerprint()));
        let drafts = forge.proposed.lock().unwrap().clone();
        let release = drafts.first().and_then(|draft| draft.files.get(SHOP).cloned().flatten()).unwrap_or_default();
        assert!(release.contains("allowPrivilegeEscalation: false") && !release.contains("seccomp"), "{release}");

        let followed = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
        case.evaluate(&nodes, followed.clone()).await;
        assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
        assert!(followed.proposed.lock().unwrap().is_empty() && followed.closed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_change_the_repository_already_has_opens_no_pull_request() {
        let applied = SHOP_RELEASE.replace("readOnlyRootFilesystem: true\n", "readOnlyRootFilesystem: true\n              allowPrivilegeEscalation: false\n");
        let allowed = policy(false, |_| {});
        for own in [None, Some(opened())] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), applied.clone())].into();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            let phase = if own.is_some() { ProposalPhase::Draft } else { ProposalPhase::Gated };
            case.propose(false, 2, ProposalStatus { observed_generation: own.as_ref().map(|_| 1), phase, pull_request: own.clone(), ..ProposalStatus::default() });
            let forge = Arc::new(Repository { files: case.files.clone(), own: own.clone(), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            let message = if own.is_some() { format!("{}; PR #7 was closed", proposal::APPLIED) } else { proposal::APPLIED.to_string() };
            assert_eq!((status.phase, status.message.as_deref(), status.pull_request), (ProposalPhase::Unneeded, Some(message.as_str()), None));
            assert!(forge.proposed.lock().unwrap().is_empty());
            let closed: Vec<(u64, String)> = own.iter().map(|pull| (pull.number, format!("{}.", proposal::APPLIED))).collect();
            assert_eq!(*forge.closed.lock().unwrap(), closed);

            let (settled, _) = case.reconcile(&allowed).await;
            assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Clean), Some(message.as_str())));
            assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);

            let Some(own) = own else {
                continue;
            };
            case.settle(Phase::Proposed, "PR #7 waits for checks");
            case.propose(false, 2, ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Draft, pull_request: Some(own.clone()), ..ProposalStatus::default() });
            let merged = Arc::new(Repository { files: case.files.clone(), own: None, state: Some(PullState::Merged), ..Repository::default() });
            case.evaluate(&allowed, merged.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.phase, status.message.as_deref()), (ProposalPhase::Merged, Some("PR #7 was merged")));
            assert!(merged.closed.lock().unwrap().is_empty() && merged.proposed.lock().unwrap().is_empty());
            assert_eq!(case.reconcile(&allowed).await.0.phase, Some(Phase::Verifying));
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_ended_before_its_new_change_went_out_gets_no_successor() {
        let allowed = policy(false, |_| {});
        for (state, ended) in [(PullState::Merged, ProposalPhase::Merged), (PullState::Closed, ProposalPhase::Closed)] {
            for (phase, planned_again) in [(ProposalPhase::Draft, true), (ProposalPhase::Pending, false), (ProposalPhase::Gated, false), (ProposalPhase::Trialing, false)] {
                let mut case = Case::hardening();
                case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
                case.settle(Phase::Proposing, "Checking the change before opening a pull request");
                let generation = if planned_again { 3 } else { 2 };
                case.propose(false, generation, followed(phase, !planned_again));
                let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), ..Repository::default() });
                case.evaluate(&allowed, forge.clone()).await;
                let status = case.proposal().status.unwrap_or_default();
                assert_eq!((status.phase, status.earlier_change, status.observed_generation), (ended, true, Some(generation)), "{phase:?}: {:?}", status.message);
                assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_ended_with_the_current_plan_has_no_earlier_change() {
        let allowed = policy(false, |_| {});
        for (state, ended) in [(PullState::Merged, ProposalPhase::Merged), (PullState::Closed, ProposalPhase::Closed)] {
            for (generation, earlier) in [(2, false), (3, true)] {
                let case = seccomp_only();
                case.settle(Phase::Proposed, "PR #7 waits for checks");
                let carried = ["relaxed", "the settings of the policy"].map(|text| Some(text.to_string()));
                let [candidate, sources] = carried.clone();
                case.propose(false, generation, ProposalStatus { candidate, sources, ..followed(ProposalPhase::Draft, false) });
                let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), ..Repository::default() });
                case.evaluate(&allowed, forge.clone()).await;
                let status = case.proposal().status.unwrap_or_default();
                assert_eq!((status.phase, status.earlier_change), (ended, earlier), "{:?}", status.message);
                assert_eq!([status.candidate, status.sources], if earlier { [None, None] } else { carried });
                assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
            }
        }
    }

    fn waiting_case(phase: ProposalPhase, own: Option<PullRequestRef>) -> (Case, RemediationPolicy) {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.build = Some("b1".into());
        let allowed = analysed();
        let planned = completed(false, vec![case.option()], EVIDENCE);
        case.researched(ResearchStatus { files_hash: files_hash(&case.files, &planned.locations), ..planned });
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        let mut remediation = case.remediation();
        let status = remediation.status.get_or_insert_default();
        status.build = case.build.clone();
        status.sources = Some(allowed.spec.sources.fingerprint());
        case.cluster.put(&remediation);
        case.propose(false, 1, ProposalStatus { phase, pull_request: own, ..ProposalStatus::default() });
        (case, allowed)
    }

    #[tokio::test]
    async fn an_outdated_plan_is_made_again_before_its_pull_request_opens() {
        let moved = format!("{SHOP_RELEASE}    defaultPodOptions:\n      hostIPC: false\n");
        for reason in ["findings-changed", "sources-changed", "operator-updated", "files-changed"] {
            for still_needed in [false, true] {
                let (mut case, mut allowed) = waiting_case(ProposalPhase::Gated, None);
                let option = case.option();
                match reason {
                    "findings-changed" => case.fail("C-0017"),
                    "sources-changed" => allowed = nodes_apply_seccomp(allowed),
                    "operator-updated" => case.build = Some("b2".into()),
                    _ => case.files = [(SHOP.to_string(), moved.clone())].into(),
                }
                let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
                case.evaluate(&allowed, forge.clone()).await;
                let waiting = case.proposal().status.unwrap_or_default();
                assert_eq!((waiting.phase, waiting.message.as_deref()), (ProposalPhase::Outdated, Some(proposal::OUTDATED)), "{reason}");

                let ((researching, _), logs) = captured(case.reconcile(&allowed)).await;
                assert_eq!(named(&logs, "research.requested")[0]["fields"]["reason"], reason);
                assert_eq!((researching.phase, researching.pull_request, researching.refreshing), (Some(Phase::Researching), None, false));
                case.evaluate(&allowed, forge.clone()).await;
                assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Outdated);
                assert!(forge.proposed.lock().unwrap().is_empty());

                if still_needed {
                    let planned = completed(false, vec![option], EVIDENCE);
                    case.researched(ResearchStatus { files_hash: files_hash(&case.files, &planned.locations), ..planned });
                    case.reconcile(&allowed).await;
                    let (proposing, _) = case.reconcile(&allowed).await;
                    assert_eq!(proposing.phase, Some(Phase::Proposing), "{:?}", proposing.message);
                    case.evaluate(&allowed, forge.clone()).await;
                    assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
                    assert_eq!(forge.proposed.lock().unwrap().len(), 1);
                    continue;
                }
                case.researched(completed(true, Vec::new(), EVIDENCE));
                let (settled, _) = case.reconcile(&allowed).await;
                assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Clean), Some("No serious findings remain")));
                assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
                case.evaluate(&allowed, forge.clone()).await;
                let dropped = case.proposal().status.unwrap_or_default();
                assert_eq!((dropped.phase, dropped.message.as_deref()), (ProposalPhase::Unneeded, Some(proposal::DROPPED)));
                assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn an_outdated_update_leaves_the_open_pull_request_alone_until_it_is_planned_again() {
        for state in [PullState::Open, PullState::Merged] {
            let (mut case, allowed) = waiting_case(ProposalPhase::Trialing, Some(opened()));
            let mut remediation = case.remediation();
            remediation.status.get_or_insert_default().pull_request = Some(7);
            case.cluster.put(&remediation);
            case.build = Some("b2".into());
            let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let waiting = case.proposal().status.unwrap_or_default();
            assert_eq!((waiting.phase, waiting.earlier_change), (ProposalPhase::Outdated, true));
            assert_eq!(waiting.message, Some(format!("PR #7 keeps the previous change: {}", proposal::OUTDATED)));
            assert_eq!(waiting.pull_request.map(|pull| pull.number), Some(7));
            let (researching, _) = case.reconcile(&allowed).await;
            assert_eq!(researching.message.as_deref(), Some("Checking PR #7 again: collecting evidence and remediation options"));
            assert_eq!((researching.phase, researching.refreshing), (Some(Phase::Researching), true));

            let later = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), state: Some(state), ..Repository::default() });
            case.evaluate(&allowed, later.clone()).await;
            let phase = if state == PullState::Merged { ProposalPhase::Merged } else { ProposalPhase::Outdated };
            assert_eq!(case.proposal().status.unwrap_or_default().phase, phase);
            for forge in [forge, later] {
                assert!(forge.proposed.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn a_current_plan_opens_and_one_without_findings_does_not() {
        let (case, allowed) = waiting_case(ProposalPhase::Gated, None);
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);

        for own in [None, Some(opened())] {
            let (case, allowed) = waiting_case(ProposalPhase::Gated, own.clone());
            case.cluster.remove::<Finding>(&format!("{}-kubescape", case.name));
            let forge = Arc::new(Repository { files: case.files.clone(), own: own.clone(), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            if own.is_some() {
                assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Draft);
                assert_eq!(forge.proposed.lock().unwrap().len(), 1);
                continue;
            }
            assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Outdated);
            let (settled, _) = case.reconcile(&allowed).await;
            assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Clean), Some(UNOBSERVED)));
            case.evaluate(&allowed, forge.clone()).await;
            assert_eq!(case.proposal().status.unwrap_or_default().phase, ProposalPhase::Unneeded);
            assert!(forge.proposed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_check_that_finds_nothing_left_closes_the_pull_request_without_rejecting_it() {
        let ends = [(true, Phase::Clean, "PR #7 was closed; No serious findings remain"), (false, Phase::Waiting, "PR #7 was closed; No remediation option is available yet")];
        for (clean, phase, message) in ends {
            let mut case = Case::hardening();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            let (_, status, forge) = case.check_again(&analysed(), completed(clean, Vec::new(), EVIDENCE)).await;
            assert_eq!((status.phase, status.message.as_deref()), (Some(phase), Some(message)));
            assert_eq!(*forge.closed.lock().unwrap(), vec![(7, REFRESHED.to_string())]);
            assert_eq!((status.pull_request, status.refreshing, status.decision), (Some(7), false, None));
            assert!(status.rejected.is_empty(), "{:?}", status.rejected);
            assert!(!case.cluster.has::<Verification>(&case.name));
        }
    }

    #[tokio::test]
    async fn a_pull_request_the_operator_closed_before_it_stopped_is_not_a_rejection() {
        let allowed = analysed();
        let mut case = Case::hardening();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        assert_eq!(case.reconcile(&allowed).await.0.phase, Some(Phase::Researching));
        case.researched(completed(true, Vec::new(), EVIDENCE));
        let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: [(7, Closed::default())].into(), ..Repository::default() });
        let settled = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Clean), Some("PR #7 was closed; No serious findings remain")));
        assert_eq!((settled.refreshing, settled.rejected, settled.rejections), (false, Vec::new(), None));
        assert!(forge.closed.lock().unwrap().is_empty() && !case.cluster.has::<Verification>(&case.name));
    }

    #[tokio::test]
    async fn a_pull_request_merged_while_its_check_finds_nothing_left_is_still_verified() {
        let wait = RemediationOption { id: "wait".into(), action: ActionKind::Wait, rank: u32::MAX, ..RemediationOption::default() };
        let allowed = analysed();
        for (clean, options) in [(true, Vec::new()), (false, Vec::new()), (false, vec![wait])] {
            let mut case = Case::hardening();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            let (researching, _) = case.reconcile(&allowed).await;
            assert_eq!((researching.phase, researching.refreshing), (Some(Phase::Researching), true));
            case.researched(completed(clean, options, EVIDENCE));
            let merged = Arc::new(Repository { state: Some(PullState::Merged), ..Repository::default() });
            let (ctx, _root) = case.connect(&allowed, merged.clone()).await;
            case.step(&ctx).await;
            let status = case.remediation().status.unwrap_or_default();
            assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Proposed), Some("PR #7 was merged while it was checked again")));
            assert_eq!(status.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));
            assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
            assert!(merged.closed.lock().unwrap().is_empty());

            case.evaluate(&allowed, merged).await;
            let (verifying, _) = case.reconcile(&allowed).await;
            assert_eq!((verifying.phase, verifying.message.as_deref()), (Some(Phase::Verifying), Some("PR #7 merged, checking the rollout")));
            let verification: Verification = case.cluster.get(&case.name);
            assert_eq!((verification.spec.pull_request, verification.spec.merged_sha.as_str()), (Some(7), "c0ffee"));
        }
    }

    async fn patching(stored: bool) -> (Case, RemediationPolicy) {
        let image = |tag: &str, digest: Option<&str>| ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: digest.map(String::from) };
        let target = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), ..image("1.0.0-patched", None) };
        let patch = RemediationOption { id: "patch:1.0.0".into(), action: ActionKind::ImagePatch, base: Some(image("1.0.0", Some(OLD))), target: Some(target), rank: 30, ..RemediationOption::default() };
        let mut allowed = analysed();
        allowed.spec.actions.image_patch = Mode::Propose;
        allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        case.check_again(&allowed, completed(false, vec![case.option(), patch.clone()], EVIDENCE)).await;
        case.analysed(Decision { option: patch.id.clone(), action: ActionKind::ImagePatch, ..Decision::default() });
        let (patching, _) = case.reconcile(&allowed).await;
        let options = [patching.decision, patching.proposed_decision].map(|decision| decision.map(|decision| decision.option));
        assert_eq!((patching.phase, options), (Some(Phase::Patching), [Some(patch.id), Some(HARDENING.to_string())]), "{:?}", patching.message);
        if stored {
            case.change_status(|status| status.proposed_decision = None);
        }
        (case, allowed)
    }

    fn built() -> PatchStatus {
        let patched = ImageTarget { name: format!("{PATCHED}/{IMAGE}"), tag: Some("1.0.0-patched".into()), digest: Some(NEW.into()) };
        PatchStatus { observed_generation: Some(1), phase: PatchPhase::Succeeded, patched: Some(patched), ..PatchStatus::default() }
    }

    fn finish_patch(case: &Case, status: PatchStatus) {
        let mut patch: Patch = case.cluster.get(&case.name);
        patch.status = Some(PatchStatus { observed_generation: patch.metadata.generation, ..status });
        case.cluster.put(&patch);
    }

    #[tokio::test]
    async fn a_pull_request_that_ends_while_a_patch_is_built_keeps_its_own_option() {
        for stored in [false, true] {
            let own = (!stored).then(|| HARDENING.to_string());
            for (state, works) in [(PullState::Merged, false), (PullState::Merged, true), (PullState::Closed, false), (PullState::Closed, true)] {
                let (case, allowed) = patching(stored).await;
                finish_patch(&case, if works { built() } else { PatchStatus { phase: PatchPhase::Failed, ..PatchStatus::default() } });
                let forge = Arc::new(Repository { files: case.files.clone(), state: Some(state), unmerged: unmerged(7), ..Repository::default() });
                let kept = case.reconcile_on(&allowed, forge.clone()).await;
                assert_eq!((kept.phase, kept.decision.map(|decision| decision.option), kept.proposed_decision), (Some(Phase::Proposed), own.clone(), None), "{:?}", kept.message);

                case.evaluate(&allowed, forge.clone()).await;
                let mut ended = case.reconcile_on(&allowed, forge.clone()).await;
                if state == PullState::Merged {
                    assert_eq!((ended.phase, ended.message.as_deref()), (Some(Phase::Verifying), Some("PR #7 merged, checking the rollout")));
                    let verification: Verification = case.cluster.get(&case.name);
                    assert!(verification.spec.expected_images.is_empty(), "{:?}", verification.spec.expected_images);
                    case.cluster.put(&verified(&case, VerificationPhase::Failed, "the outcome"));
                    ended = case.reconcile_on(&allowed, forge).await;
                } else {
                    assert_eq!((ended.phase, &ended.rejections), (Some(Phase::Rejected), &Some(vec![closed_with(7, &HARDENED)])), "{:?}", ended.message);
                }
                assert_eq!(ended.rejected, own.iter().cloned().collect::<Vec<_>>(), "{:?}", ended.message);
            }
        }
    }

    #[tokio::test]
    async fn a_check_that_starts_again_keeps_the_option_of_the_open_pull_request() {
        for stored in [false, true] {
            let (case, allowed) = patching(stored).await;
            case.cluster.remove::<Patch>(&case.name);
            let (again, _) = case.reconcile(&allowed).await;
            let own = (!stored).then_some(HARDENING);
            assert_eq!((again.phase, again.refreshing, again.pull_request), (Some(Phase::Pending), true, Some(7)), "{:?}", again.message);
            assert_eq!(again.decision.as_ref().map(|decision| decision.option.as_str()), own);
            case.cluster.remove::<Finding>(&format!("{}-kubescape", case.name));
            let (kept, _) = case.reconcile(&allowed).await;
            assert_eq!((kept.phase, kept.refreshing, kept.proposed_decision), (Some(Phase::Proposed), false, None), "{:?}", kept.message);
            assert_eq!(kept.decision.map(|decision| decision.option).as_deref(), own);
        }
    }

    #[tokio::test]
    async fn a_dry_run_keeps_a_pull_request_whose_option_is_offered_or_not_known() {
        for stored in [false, true] {
            let (case, mut allowed) = patching(stored).await;
            allowed.spec.actions.image_patch = Mode::DryRun;
            finish_patch(&case, built());
            let (kept, forge) = case.reconcile(&allowed).await;
            assert_eq!((kept.phase, kept.message.as_deref()), (Some(Phase::Proposed), Some("PR #7 keeps its change: patch:1.0.0 is only checked as a dry run")));
            assert_eq!(kept.decision.map(|decision| decision.option).as_deref(), (!stored).then_some(HARDENING));
            assert!(forge.closed.lock().unwrap().is_empty() && !case.proposal().spec.dry_run);
        }
    }

    #[tokio::test]
    async fn the_option_of_a_pull_request_is_kept_only_until_its_proposal_changes() {
        let allowed = analysed();
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(Some("b1"));
        case.change_status(|status| status.decision = Some(DecisionSummary { action: ActionKind::NetworkPolicy, option: NETPOL.into(), ..DecisionSummary::default() }));
        case.build = Some("b2".into());
        let (_, analyzing, _) = case.check_again(&allowed, completed(false, vec![case.option()], EVIDENCE)).await;
        assert_eq!((analyzing.phase, analyzing.proposed_decision.map(|decision| decision.option).as_deref()), (Some(Phase::Analyzing), Some(NETPOL)));
        case.analysed(case.decision.clone());
        let (proposing, _) = case.reconcile(&allowed).await;
        assert_eq!((proposing.phase, proposing.refreshing, proposing.proposed_decision), (Some(Phase::Proposing), true, None), "{:?}", proposing.message);
        assert_eq!(proposing.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));

        let observed_generation = case.proposal().metadata.generation;
        case.report(ProposalStatus { observed_generation, phase: ProposalPhase::Blocked, message: Some("the outcome".into()), ..ProposalStatus::default() });
        let (blocked, _) = case.reconcile(&allowed).await;
        assert_eq!((blocked.phase, blocked.rejected), (Some(Phase::Pending), vec![HARDENING.to_string()]), "{:?}", blocked.message);
        case.cluster.remove::<Finding>(&format!("{}-kubescape", case.name));
        let (again, _) = case.reconcile(&allowed).await;
        assert_eq!(again.rejected, [HARDENING], "{:?}", again.history);
    }

    #[tokio::test]
    async fn a_merged_pull_request_is_expected_to_bring_only_the_image_it_contains() {
        let bumped = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some(NEW.into()) };
        let patched = built().patched.unwrap_or_default();
        let plans = [
            (ActionKind::ImageBump, "bump:1.1.0", bumped.clone(), bumped.clone()),
            (ActionKind::ValuesImageOverride, "override:1.1.0", bumped.clone(), bumped),
            (ActionKind::ImagePatch, "patch:1.0.0", ImageTarget { digest: None, ..patched.clone() }, patched),
        ];
        for (action, id, offered, newest) in plans {
            for (contained, digest) in [(NEW, Some(NEW)), (OLD, None)] {
                let (case, allowed) = patching(false).await;
                let mut research: Research = case.cluster.get(&case.name);
                let option = RemediationOption { id: id.into(), action, target: Some(offered.clone()), ..RemediationOption::default() };
                research.status.get_or_insert_default().options.insert(0, option);
                case.cluster.put(&research);
                case.change_status(|status| status.proposed_decision = Some(DecisionSummary { action, option: id.into(), ..DecisionSummary::default() }));
                let replace = ImageTarget { digest: Some(contained.into()), ..newest.clone() }.to_string();
                let mut replacements = vec![Replacement { file: SHOP.into(), find: format!("{IMAGE}:1.0.0@{OLD}"), replace, count: 1 }];
                let mut changes = vec![ValueChange { key: "spec.values.image.tag".into(), value: format!("1.1.0@{contained}"), ..change("tag", "") }];
                if action == ActionKind::ValuesImageOverride { replacements.clear() } else { changes.clear() }
                let mut proposal = case.proposal();
                proposal.spec = ProposalSpec { action, changes, replacements, ..proposal.spec };
                case.cluster.put(&proposal);

                finish_patch(&case, built());
                let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
                assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Proposed));
                case.evaluate(&allowed, forge.clone()).await;
                let verifying = case.reconcile_on(&allowed, forge).await;
                assert_eq!(verifying.phase, Some(Phase::Verifying), "{:?}", verifying.message);
                let expected = ImageTarget { digest: digest.map(String::from), ..newest.clone() };
                assert_eq!(case.cluster.get::<Verification>(&case.name).spec.expected_images, [expected], "{id}");
            }
        }
    }

    #[tokio::test]
    async fn a_check_that_turns_to_a_dry_run_keeps_or_closes_the_open_pull_request() {
        let image = |tag: &str, digest: &str| Some(ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: Some(digest.into()) });
        let bump = RemediationOption { id: "bump:1.1.0".into(), action: ActionKind::ImageBump, base: image("1.0.0", OLD), target: image("1.1.0", NEW), rank: 10, ..RemediationOption::default() };
        let release = SHOP_RELEASE.replace("          app:\n", &format!("          app:\n            image: {IMAGE}:1.0.0@{OLD}\n"));
        let allowed = analysed();
        for offered in [true, false] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), release.clone())].into();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            let options = std::iter::once(bump.clone()).chain(offered.then(|| case.option())).collect();
            let (_, analyzing, _) = case.check_again(&allowed, completed(false, options, EVIDENCE)).await;
            assert_eq!(analyzing.phase, Some(Phase::Analyzing));
            case.analysed(Decision { option: bump.id.clone(), action: ActionKind::ImageBump, ..Decision::default() });
            let (status, forge) = case.reconcile(&allowed).await;
            assert!(status.rejected.is_empty(), "{:?}", status.rejected);
            assert!(!status.refreshing);
            if offered {
                assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Proposed), Some("PR #7 keeps its change: bump:1.1.0 is only checked as a dry run")));
                assert_eq!(status.decision.map(|decision| decision.option).as_deref(), Some(HARDENING));
                assert_eq!(status.pull_request, Some(7));
                assert!(forge.closed.lock().unwrap().is_empty());
                assert!(!case.proposal().spec.dry_run && case.cluster.has::<Verification>(&case.name));
                case.evaluate(&allowed, Arc::new(Repository { state: Some(PullState::Closed), ..Repository::default() })).await;
                let (rejected, _) = case.reconcile(&allowed).await;
                assert_eq!((rejected.phase, rejected.rejected), (Some(Phase::Rejected), vec![HARDENING.to_string()]));
                continue;
            }
            assert_eq!(*forge.closed.lock().unwrap(), vec![(7, REFRESHED.to_string())]);
            assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Proposing), Some("PR #7 was closed; Checking the change (dry run)")));
            assert_eq!((status.pull_request, status.pull_request_url), (None, None));
            assert!(!case.cluster.has::<Verification>(&case.name));

            let closed = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), ..Repository::default() });
            case.evaluate(&allowed, closed).await;
            let planned = case.proposal().status.unwrap_or_default();
            assert_eq!((planned.phase, planned.pull_request), (ProposalPhase::DryRun, None), "{:?}", planned.message);
            let (settled, _) = case.reconcile(&allowed).await;
            assert_eq!((settled.phase, settled.pull_request), (Some(Phase::DryRun), None));
            assert!(settled.rejected.is_empty(), "{:?}", settled.rejected);
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_ends_just_before_a_dry_run_replaces_it_is_still_followed() {
        let image = |tag: &str, digest: &str| Some(ImageTarget { name: IMAGE.into(), tag: Some(tag.into()), digest: Some(digest.into()) });
        let bump = RemediationOption { id: "bump:1.1.0".into(), action: ActionKind::ImageBump, base: image("1.0.0", OLD), target: image("1.1.0", NEW), rank: 10, ..RemediationOption::default() };
        let allowed = analysed();
        for (state, ended, phase, rejected) in [(PullState::Merged, "merged", Phase::Verifying, Vec::new()), (PullState::Closed, "closed", Phase::Rejected, vec![HARDENING.to_string()])] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            case.check_again(&allowed, completed(false, vec![bump.clone()], EVIDENCE)).await;
            case.analysed(Decision { option: bump.id.clone(), action: ActionKind::ImageBump, ..Decision::default() });
            let states = Mutex::new(vec![PullState::Open]);
            let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged: unmerged(7), ..Repository::default() });
            let kept = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((kept.phase, kept.message), (Some(Phase::Proposed), Some(format!("PR #7 was {ended} while it was checked again"))));
            assert_eq!((kept.pull_request, kept.refreshing, kept.decision.map(|decision| decision.option).as_deref()), (Some(7), false, Some(HARDENING)));
            assert!(!case.proposal().spec.dry_run && case.cluster.has::<Verification>(&case.name));
            case.evaluate(&allowed, forge.clone()).await;
            let after = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((after.phase, after.rejected), (Some(phase), rejected), "{:?}", after.message);
            assert!(forge.closed.lock().unwrap().is_empty() && forge.proposed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_check_that_fails_or_meets_a_merged_pull_request_keeps_following_it() {
        let failed = ResearchStatus { phase: StepPhase::Failed, message: Some("The repository could not be read".into()), ..ResearchStatus::default() };
        let mut disabled = analysed();
        disabled.spec.actions.hardening = Mode::Disabled;
        let unmanaged = ResearchStatus { locations: Vec::new(), ..completed(false, vec![Case::hardening().option()], EVIDENCE) };
        let held = [
            (analysed(), failed, "PR #7 keeps its change: The repository could not be read"),
            (analysed(), unmanaged, "PR #7 keeps its change: The target was not found in the repository"),
            (policy(false, |_| {}), completed(false, vec![Case::hardening().option()], EVIDENCE), "PR #7 keeps its change: The options need an analyst and none is configured"),
            (disabled, completed(false, vec![Case::hardening().option()], EVIDENCE), "PR #7 keeps its change: Hardening is disabled in the policy"),
        ];
        for (policy, research, message) in held {
            let mut case = Case::hardening();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            let (_, status, forge) = case.check_again(&policy, research).await;
            let status = if status.phase == Some(Phase::Analyzing) { case.reconcile(&policy).await.0 } else { status };
            assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Proposed), Some(message)));
            assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
            assert!(forge.closed.lock().unwrap().is_empty());
            assert!(status.rejected.is_empty(), "{:?}", status.rejected);
        }

        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.open_pull(Some("b1"));
        case.build = Some("b2".into());
        let option = case.option();
        let (_, analyzing, _) = case.check_again(&analysed(), completed(false, vec![option], EVIDENCE)).await;
        assert_eq!(analyzing.phase, Some(Phase::Analyzing));
        let merged = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
        let (ctx, _root) = case.connect(&analysed(), merged.clone()).await;
        case.step(&ctx).await;
        let status = case.remediation().status.unwrap_or_default();
        assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Proposed), Some("PR #7 was merged while it was checked again")));
        assert_eq!((status.pull_request, status.refreshing, status.build.as_deref()), (Some(7), false, Some("b2")));
        assert_eq!(case.proposal().metadata.generation, Some(1));
        assert!(merged.closed.lock().unwrap().is_empty() && merged.proposed.lock().unwrap().is_empty());

        let case = Case::hardening();
        case.settle(Phase::Researching, "Collecting evidence and remediation options");
        let (status, forge) = case.reconcile(&analysed()).await;
        assert_eq!((status.phase, status.message.as_deref()), (Some(Phase::Unmanaged), Some("The target was not found in the repository")));
        assert!(forge.closed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_dry_run_the_policy_forced_is_proposed_again_once_the_policy_allows_it() {
        let case = Case::hardening();
        case.settle(Phase::DryRun, "Would open: Set the security context of shop");
        case.propose(false, 2, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        let allowed = policy(false, |_| {});
        let (status, forge) = case.reconcile(&allowed).await;
        assert_eq!(status.phase, Some(Phase::Proposing));
        assert!(case.touched("proposals").iter().any(|request| request.starts_with("DELETE ")), "{:?}", case.cluster.requests());
        let proposal = case.proposal();
        assert!(!proposal.spec.dry_run);
        assert_eq!(proposal.metadata.generation, Some(1));
        assert!(proposal.status.is_none());
        assert!(forge.proposed.lock().unwrap().is_empty());
        let writes = case.cluster.writes();
        let (again, _) = case.reconcile(&allowed).await;
        assert_eq!(again, status);
        assert_eq!(case.cluster.writes(), writes);
    }

    #[tokio::test]
    async fn replays_after_a_policy_change_are_logged_apart_from_decisions() {
        let case = Case::hardening();
        case.settle(Phase::Analyzing, "Weighing 1 options");
        let dry_run = policy(true, |_| {});
        let (ctx, _root) = case.connect(&dry_run, Arc::new(Repository::default())).await;
        let counted = || ctx.metrics.decisions.get_or_create(&DecisionLabels { action: "Hardening".into(), risk: "Medium".into(), decided_by: "analyst".into() }).get();

        let ((), decided) = captured(case.step(&ctx)).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::Proposing));
        assert_eq!(named(&decided, "remediation.decision").len(), 1);
        assert!(named(&decided, "remediation.replayed").is_empty());
        assert_eq!(counted(), 1);

        case.report(ProposalStatus { observed_generation: case.proposal().metadata.generation, phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        case.step(&ctx).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::DryRun));

        case.cluster.put(&policy(false, |_| {}));
        let ((), replayed) = captured(case.step(&ctx)).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::Proposing));
        assert!(named(&replayed, "remediation.decision").is_empty());
        let replays = named(&replayed, "remediation.replayed");
        assert_eq!(replays.len(), 1);
        let fields = &replays[0]["fields"];
        assert_eq!((fields["from"].as_str(), fields["to"].as_str(), fields["mode"].as_str()), (Some("DryRun"), Some("Proposing"), Some("Propose")));
        assert_eq!((fields["decided_by"].as_str(), fields["option"].as_str()), (Some("analyst"), Some(HARDENING)));
        assert_eq!(fields["note"], "Policy now allows Hardening pull requests");
        assert_eq!(counted(), 1);
        assert!(case.touched("analyses").iter().all(|request| request.starts_with("GET ")), "{:?}", case.cluster.requests());
    }

    #[tokio::test]
    async fn a_policy_change_without_its_stored_decision_waits_for_the_next_evaluation() {
        let case = Case::hardening();
        let dry_run = "Would open: Set the security context of shop";
        case.settle(Phase::DryRun, dry_run);
        case.propose(true, 1, ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() });
        case.cluster.remove::<Analysis>(&case.name);
        let allowed = policy(false, |_| {});

        let ((status, _), logs) = captured(case.reconcile(&allowed)).await;
        let noted = format!("Hardening is now allowed in the policy, which applies at the next evaluation because the stored research or analysis is gone; {dry_run}");
        assert_eq!(status.phase, Some(Phase::DryRun));
        assert_eq!(status.message.as_deref(), Some(noted.as_str()));
        assert_eq!(status.history.last().map(|last| last.message.as_str()), Some(noted.as_str()));
        let deferred = |logs: &[Value]| {
            logs.iter()
                .filter(|line| line["level"] == "INFO" && line["fields"]["message"].as_str().is_some_and(|message| message.starts_with("Hardening is now allowed in the policy")))
                .count()
        };
        assert_eq!(deferred(&logs), 1);
        assert!(case.touched("proposals").iter().all(|request| request.starts_with("GET ")), "{:?}", case.cluster.requests());

        let writes = case.cluster.writes();
        let ((again, _), quiet) = captured(case.reconcile(&allowed)).await;
        assert_eq!(again, status);
        assert_eq!(case.cluster.writes(), writes);
        assert_eq!(deferred(&quiet), 0);

        let (back, _) = case.reconcile(&policy(true, |_| {})).await;
        assert_eq!(back.phase, Some(Phase::DryRun));
        assert_eq!(back.message.as_deref(), Some(dry_run));
        assert_eq!(back.history.last().map(|last| last.message.as_str()), Some(dry_run));
    }

    #[tokio::test]
    async fn a_failed_or_untested_trial_moves_the_open_pull_request_to_the_next_candidate() {
        use crate::api::{Candidate, TrialPhase, TrialResult};
        for (phase, problem) in [(TrialPhase::Failed, "failed its trial in the cluster"), (TrialPhase::Untested, "could not be tested in the cluster")] {
            let case = Case::hardening();
            case.settle(Phase::Proposed, "PR #7 waits for checks");
            let failed = TrialResult {
                candidate: "strict".into(),
                workload: "Deployment store/shop".into(),
                trial: "shop-0123456789".into(),
                phase,
                reason: Some("the candidate never became ready while the current version became ready after 9 s".into()),
                untested: None,
                start_only: None,
            };
            case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Open, pull_request: Some(opened()), candidate: Some("strict".into()), trials: vec![failed], ..ProposalStatus::default() });
            let mut proposal = case.proposal();
            proposal.spec.candidate = "strict".into();
            proposal.spec.fallbacks = ["keep-startup-caps", "minimal"].map(|name| Candidate { name: name.into(), changes: proposal.spec.changes.clone(), ..Candidate::default() }).to_vec();
            case.cluster.put(&proposal);

            let (status, _) = case.reconcile(&policy(false, |_| {})).await;
            assert_eq!(status.phase, Some(Phase::Proposed));
            assert_eq!(status.message.as_deref(), Some(format!("PR #7: candidate strict {problem}, trying keep-startup-caps").as_str()));
            assert!(status.rejected.is_empty(), "{:?}", status.rejected);
            let switched = case.proposal();
            assert_eq!(switched.metadata.generation, Some(3));
            assert_eq!(switched.spec.candidate, "keep-startup-caps");
            assert_eq!(switched.spec.fallbacks.iter().map(|candidate| candidate.name.as_str()).collect::<Vec<_>>(), ["minimal"]);
            assert_eq!(switched.spec.failed_candidates, ["strict"]);
            assert_eq!(switched.spec.branch, proposal.spec.branch);
        }
    }

    #[tokio::test]
    async fn a_proposal_whose_candidates_fail_or_prove_nothing_opens_no_pull_request() {
        let failed = "No candidate passed its trial in the cluster (strict: Deployment store/shop: the candidate never became ready)";
        let unproven = "Candidate strict could not be tried in the cluster: Deployment store/shop: the current version never became ready in a trial pod";
        let kept = format!("PR #7 keeps the previous change: {failed}");
        let cases = [
            (ProposalPhase::TrialFailed, None, failed.to_string(), Phase::Waiting, format!("No pull request: {failed}"), vec![HARDENING.to_string()]),
            (ProposalPhase::Inconclusive, None, unproven.to_string(), Phase::Waiting, format!("No pull request: {unproven}"), Vec::new()),
            (ProposalPhase::Repeated, None, REPEATED.to_string(), Phase::Waiting, format!("No pull request: {REPEATED}"), Vec::new()),
            (ProposalPhase::TrialFailed, Some(opened()), kept.clone(), Phase::Proposed, kept.clone(), Vec::new()),
        ];
        for (phase, pull, reason, settled, message, rejected) in cases {
            let case = Case::hardening();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            let earlier_change = pull.is_some();
            case.propose(false, 2, ProposalStatus { phase, message: Some(reason), pull_request: pull, earlier_change, ..ProposalStatus::default() });
            let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
            assert_eq!(status.phase, Some(settled));
            assert_eq!(status.message.as_deref(), Some(message.as_str()));
            assert_eq!(status.rejections, (!rejected.is_empty()).then(Vec::new));
            assert_eq!(status.rejected, rejected);
            assert!(forge.proposed.lock().unwrap().is_empty());
            assert!(forge.closed.lock().unwrap().is_empty());
            if rejected.is_empty() {
                let (again, _) = case.reconcile(&policy(false, |_| {})).await;
                assert_eq!(again, status);
            }
        }
    }

    const REPEATED: &str = "The change repeats all of PR #5, which was closed without merging";
    const UNHARDENED: &str = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            securityContext:\n              capabilities:\n                add:\n                  - NET_BIND_SERVICE\n";
    const HARDENED: [(&str, &str); 2] = [("allowPrivilegeEscalation", "false"), ("capabilities.drop", "ALL")];

    const NETPOL: &str = "netpol:store/shop";

    fn unmerged(number: u64) -> BTreeMap<u64, Closed> {
        let after = format!("{UNHARDENED}                drop:\n                - ALL\n              allowPrivilegeEscalation: false\n");
        let file = MergedFile { path: SHOP.into(), before: Some(UNHARDENED.into()), after: Some(after) };
        [(number, Closed { declined: true, files: vec![file] })].into()
    }

    fn closed_with(number: u64, settings: &[(&str, &str)]) -> Rejection {
        let set = |(field, value): &(&str, &str)| {
            let ValueChange { file, document, key, .. } = change(field, value);
            RejectedChange { file, document, key, values: vec![value.to_string()], removed: Vec::new() }
        };
        Rejection { pull_request: number, changes: settings.iter().map(set).collect() }
    }

    fn hardening(changes: Vec<ValueChange>) -> Case {
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.decision.changes = changes;
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        case.propose(false, 2, ProposalStatus { observed_generation: Some(1), ..ProposalStatus::default() });
        case
    }

    fn closed_elsewhere(case: &Case, rejections: Option<Vec<Rejection>>) -> String {
        let release = crate::api::ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("store".into()), name: "shop".into() };
        let target = Target::release(release);
        let name = target.slug();
        let mut other = Remediation::new(&name, RemediationSpec { target, suspend: false });
        other.metadata = meta(&name, 1);
        other.status = Some(RemediationStatus { phase: Some(Phase::Waiting), rejected: vec![HARDENING.into()], rejections, ..RemediationStatus::default() });
        case.cluster.put(&other);
        name
    }

    #[tokio::test]
    async fn a_closed_change_does_not_return_under_another_option() {
        let allowed = analysed();
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.open_pull(None);
        let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let closed = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((closed.phase, closed.message.clone()), (Some(Phase::Rejected), Some(format!("PR #7 was closed, option {HARDENING} will not be proposed again"))));
        assert_eq!(closed.rejected, [HARDENING]);
        assert_eq!(closed.rejections, Some(vec![closed_with(7, &HARDENED)]));

        let review = RemediationOption { id: "harden-review:C-0016+C-0013+C-0017".into(), ..case.option() };
        let changes = vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false"), change("privileged", "false"), change("seccompProfile.type", "RuntimeDefault")];
        let decision = Decision { option: review.id.clone(), changes, ..case.decision.clone() };
        assert_eq!(case.plan(&allowed, &forge, vec![review], decision).await.phase, Some(Phase::Proposing));
        assert!(!case.proposal().spec.fallbacks.is_empty());

        case.evaluate(&allowed, forge.clone()).await;
        let refused = case.proposal().status.unwrap_or_default();
        let reason = REPEATED.replace("#5", "#7");
        assert_eq!((refused.phase, refused.message.as_deref()), (ProposalPhase::Repeated, Some(reason.as_str())));
        assert!(!refused.gate.is_empty() && refused.gate.iter().all(|check| check.passed), "{:?}", refused.gate);
        let settled = case.reconcile_on(&allowed, forge.clone()).await;
        let last = settled.history.last().cloned().unwrap_or_default();
        assert_eq!((last.phase, last.message), ("Waiting".to_string(), format!("No pull request: {reason}")));
        assert_eq!((settled.phase, &settled.rejected, &settled.rejections), (Some(Phase::Waiting), &closed.rejected, &closed.rejections));
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await, settled);
        assert!(forge.proposed.lock().unwrap().is_empty());
        assert_eq!(*forge.reads.lock().unwrap(), [(format!("remediation/{}", case.name), 7)]);
        assert!(case.touched("trials").is_empty(), "{:?}", case.cluster.requests());
    }

    #[tokio::test]
    async fn closing_a_pull_request_rejects_its_change_and_not_the_dry_run_planned_since() {
        let allowed = analysed();
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.open_pull(None);
        case.change_status(|status| status.decision = Some(DecisionSummary { action: ActionKind::NetworkPolicy, option: NETPOL.into(), ..DecisionSummary::default() }));
        let mut turned = case.proposal();
        turned.metadata.generation = Some(2);
        turned.spec = ProposalSpec { action: ActionKind::NetworkPolicy, title: "Add a network policy for shop".into(), changes: Vec::new(), dry_run: true, ..turned.spec };
        case.cluster.put(&turned);
        let open = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.evaluate(&allowed, open.clone()).await;
        let stuck = case.reconcile_on(&allowed, open).await;
        assert_eq!((stuck.phase, stuck.message.as_deref()), (Some(Phase::Proposed), Some("PR #7 waits for checks")));

        let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let closed = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!((closed.phase, closed.message.as_deref()), (Some(Phase::Rejected), Some("PR #7 was closed, its change will not be proposed again")));
        assert!(closed.rejected.is_empty(), "{:?}", closed.rejected);
        assert_eq!(closed.rejections, Some(vec![closed_with(7, &HARDENED)]));
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await, closed);

        case.change_status(|status| status.next_evaluation = None);
        let decision = Decision { changes: vec![change("capabilities.drop", "[ALL]"), change("allowPrivilegeEscalation", "false")], ..case.decision.clone() };
        assert_eq!(case.plan(&allowed, &forge, vec![case.option()], decision).await.phase, Some(Phase::Proposing));
        case.evaluate(&allowed, forge.clone()).await;
        let refused = case.proposal().status.unwrap_or_default();
        assert_eq!((refused.phase, refused.message), (ProposalPhase::Repeated, Some(REPEATED.replace("#5", "#7"))));
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_pull_request_the_operator_closed_is_not_a_rejection() {
        let allowed = analysed();
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.settle(Phase::Waiting, "No remediation option is available yet");
        case.change_status(|status| status.next_evaluation = None);
        let (option, decision) = (case.option(), Decision { changes: vec![change("allowPrivilegeEscalation", "false")], ..case.decision.clone() });
        let open = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        case.plan(&allowed, &open, vec![option.clone()], decision.clone()).await;
        case.evaluate(&allowed, open.clone()).await;
        assert_eq!(case.reconcile_on(&allowed, open.clone()).await.phase, Some(Phase::Proposed));

        let withdrawn = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Closed), unmerged: [(7, Closed::default())].into(), ..Repository::default() });
        case.evaluate(&allowed, withdrawn.clone()).await;
        let settled = case.reconcile_on(&allowed, withdrawn.clone()).await;
        assert_eq!((settled.phase, settled.message.as_deref()), (Some(Phase::Waiting), Some("No pull request: PR #7 was closed, but not by a person")));
        assert_eq!((&settled.rejected, &settled.rejections), (&Vec::new(), &None));
        assert_eq!(case.reconcile_on(&allowed, withdrawn.clone()).await, settled);

        case.change_status(|status| status.next_evaluation = None);
        assert_eq!(case.plan(&allowed, &withdrawn, vec![option], decision).await.phase, Some(Phase::Proposing));
        assert!(case.proposal().status.is_none());
        case.evaluate(&allowed, open.clone()).await;
        assert_eq!(case.reconcile_on(&allowed, open.clone()).await.phase, Some(Phase::Proposed));
        assert_eq!(open.proposed.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_change_closed_in_one_remediation_is_not_proposed_by_another() {
        let allowed = policy(false, |_| {});
        let passed = TrialResult { candidate: "change".into(), workload: "Deployment store/shop".into(), trial: "store-shop-0123456789".into(), phase: TrialPhase::Passed, reason: None, untested: None, start_only: None };
        for (recorded, tried) in [(true, false), (false, false), (true, true)] {
            let case = hardening(vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false"), change("seccompProfile.type", "RuntimeDefault")]);
            if tried {
                let sources = Some(allowed.spec.sources.fingerprint());
                case.propose(false, 2, ProposalStatus { phase: ProposalPhase::Trialing, trials: vec![passed.clone()], sources, ..ProposalStatus::default() });
            }
            let other = closed_elsewhere(&case, recorded.then(|| vec![closed_with(5, &HARDENED)]));
            let forge = Arc::new(Repository { files: case.files.clone(), unmerged: unmerged(5), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let refused = case.proposal().status.unwrap_or_default();
            assert_eq!((refused.phase, refused.message.as_deref()), (ProposalPhase::Repeated, Some(REPEATED)));
            assert_eq!(*forge.reads.lock().unwrap(), if recorded { Vec::new() } else { vec![(format!("remediation/{other}"), 5)] });
            let status = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((status.phase, status.message), (Some(Phase::Waiting), Some(format!("No pull request: {REPEATED}"))));
            assert_eq!((status.rejected, status.rejections), (Vec::new(), None));
            assert!(forge.proposed.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_part_of_a_closed_change_or_another_value_may_be_proposed() {
        let proposals = [
            (vec![change("allowPrivilegeEscalation", "false")], vec!["allowPrivilegeEscalation: false"]),
            (vec![change("allowPrivilegeEscalation", "false"), change("capabilities.drop[+]", "NET_RAW")], vec!["allowPrivilegeEscalation: false", "NET_RAW"]),
            (vec![change("capabilities.drop", "[ALL]"), change("privileged", "false")], vec!["- ALL", "privileged: false"]),
        ];
        for (changes, expected) in proposals {
            let case = hardening(changes);
            closed_elsewhere(&case, Some(vec![closed_with(5, &HARDENED)]));
            let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
            case.evaluate(&policy(false, |_| {}), forge.clone()).await;
            let opened = case.proposal().status.unwrap_or_default();
            assert_eq!(opened.phase, ProposalPhase::Draft, "{:?}", opened.message);
            let drafts = forge.proposed.lock().unwrap().clone();
            let release = drafts[0].files.get(SHOP).cloned().flatten().unwrap_or_default();
            assert!(drafts.len() == 1 && expected.iter().all(|text| release.contains(text)), "{release}");
        }
    }

    #[tokio::test]
    async fn rejections_from_before_the_upgrade_are_looked_up_by_branch() {
        let allowed = policy(false, |_| {});
        let case = Case::hardening();
        case.settle(Phase::Waiting, "No remediation option is available yet");
        let before = case.rejected_before(HARDENING);
        for (error, again) in [(offline as fn(Option<u64>) -> Option<anyhow::Error>, true), (gone as fn(Option<u64>) -> Option<anyhow::Error>, false)] {
            let (ctx, _root) = case.connect(&allowed, Arc::new(Repository { unreadable: Some(error), ..Repository::default() })).await;
            let action = Orchestrator::new(&ctx, &case.remediation()).step().await.unwrap();
            assert_eq!(action == Action::requeue(REREAD), again, "{action:?}");
            assert_eq!(case.remediation().status.as_ref(), Some(&before));
        }

        let closings = || unmerged(4).into_iter().chain([(5, Closed::default())]).chain(unmerged(6)).chain(unmerged(7)).collect();
        let forge = Arc::new(Repository { unmerged: closings(), unreadable: Some(|number| gone(number).filter(|_| number == Some(6))), ..Repository::default() });
        let recorded = case.reconcile_on(&allowed, forge.clone()).await;
        assert_eq!(recorded.rejections, Some(vec![closed_with(4, &HARDENED), closed_with(7, &HARDENED)]));
        assert_eq!((recorded.phase, &recorded.message, &recorded.rejected, &recorded.history), (before.phase, &before.message, &before.rejected, &before.history));
        assert_eq!(case.reconcile_on(&allowed, forge.clone()).await, recorded);
        let branch = format!("remediation/{}", case.name);
        assert_eq!(*forge.reads.lock().unwrap(), [4, 5, 6, 7].map(|number| (branch.clone(), number)));

        case.change_status(|status| status.rejections = None);
        let nothing = case.reconcile_on(&allowed, Arc::new(Repository::default())).await;
        assert_eq!((nothing.rejections, nothing.rejected, nothing.phase), (Some(Vec::new()), before.rejected, before.phase));

        case.change_status(|status| (status.rejections, status.unobserved_since) = (None, Some(now())));
        case.cluster.remove::<Finding>(&format!("{}-kubescape", case.name));
        let unobserved = case.reconcile_on(&allowed, Arc::new(Repository { unmerged: unmerged(7), ..Repository::default() })).await;
        assert_eq!(unobserved.rejections, Some(vec![closed_with(7, &HARDENED)]));
    }

    #[tokio::test]
    async fn a_rejection_its_closed_pull_request_never_contained_is_lifted() {
        let allowed = policy(false, |_| {});
        let closing = format!("PR #7 was closed, option {NETPOL} will not be proposed again");
        let policy = MergedFile { path: "k8s/apps/store/shop/app/networkpolicy.yaml".into(), before: None, after: Some("kind: NetworkPolicy\nmetadata:\n  name: shop\n".into()) };
        let cases = [
            (closing.clone(), unmerged(7), true),
            (format!("PR #7 was closed; {closing}"), unmerged(7), true),
            (closing.clone(), [(7, Closed::default())].into(), true),
            (closing.clone(), [(7, Closed { declined: true, files: vec![policy] })].into(), false),
            (closing.clone(), unmerged(8), false),
            ("No remediation option is available yet".to_string(), unmerged(7), false),
        ];
        for (message, unmerged, lifted) in cases {
            let case = Case::hardening();
            case.settle(Phase::Rejected, &message);
            let before = case.rejected_before(NETPOL);
            let status = case.reconcile_on(&allowed, Arc::new(Repository { unmerged, ..Repository::default() })).await;
            assert!(status.rejections.is_some());
            let note = format!("Lifted the rejection of {NETPOL}: it does not follow from closed PR #7");
            assert_eq!(status.history.iter().any(|entry| entry.message == note), lifted, "{:?}", status.history);
            assert_eq!(status.rejected, if lifted { Vec::new() } else { before.rejected });
            assert_eq!(status.phase, Some(if lifted { Phase::Researching } else { Phase::Rejected }));
        }
    }

    fn offline(_number: Option<u64>) -> Option<anyhow::Error> {
        Some(anyhow::anyhow!("the forge answered 502"))
    }

    fn gone(_number: Option<u64>) -> Option<anyhow::Error> {
        Some(Refused("the forge answered 404".into()).into())
    }

    #[tokio::test]
    async fn a_proposal_waits_until_closed_pull_requests_can_be_read() {
        let cases = [(offline as fn(Option<u64>) -> Option<anyhow::Error>, ProposalPhase::Pending, 0), (gone as fn(Option<u64>) -> Option<anyhow::Error>, ProposalPhase::Draft, 1)];
        for (error, phase, proposed) in cases {
            let case = hardening(vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")]);
            let other = closed_elsewhere(&case, None);
            let forge = Arc::new(Repository { files: case.files.clone(), unreadable: Some(error), ..Repository::default() });
            case.evaluate(&policy(false, |_| {}), forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            let message = match phase {
                ProposalPhase::Pending => format!("Retrying in 5 minutes: compare the change with the closed pull requests of {other}: the forge answered 502"),
                _ => "PR #7 waits for checks".into(),
            };
            assert_eq!((status.phase, status.message), (phase, Some(message)));
            assert_eq!(forge.proposed.lock().unwrap().len(), proposed);
        }
    }

    #[tokio::test]
    async fn a_pull_request_a_person_closes_while_its_check_finds_nothing_left_is_rejected() {
        let allowed = analysed();
        let cases = [
            (true, false, Phase::Clean, "No serious findings remain"),
            (false, false, Phase::Waiting, "No remediation option is available yet"),
            (true, true, Phase::Clean, "No serious findings remain"),
        ];
        for (clean, earlier_change, phase, left) in cases {
            let mut case = Case::hardening();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            case.report(ProposalStatus { earlier_change, ..case.proposal().status.unwrap_or_default() });
            let planned = case.remediation().status.and_then(|status| status.decision);
            assert_eq!(case.reconcile(&allowed).await.0.phase, Some(Phase::Researching));
            case.change_status(|status| status.decision = planned);
            case.researched(completed(clean, Vec::new(), EVIDENCE));
            let forge = Arc::new(Repository { state: Some(PullState::Closed), unmerged: unmerged(7), ..Repository::default() });
            let status = case.reconcile_on(&allowed, forge.clone()).await;
            let (what, rejected) = if earlier_change { ("its change".to_string(), Vec::new()) } else { (format!("option {HARDENING}"), vec![HARDENING.to_string()]) };
            assert_eq!((status.phase, status.message), (Some(phase), Some(format!("PR #7 was closed, {what} will not be proposed again; {left}"))));
            assert_eq!((status.rejected, status.rejections), (rejected, Some(vec![closed_with(7, &HARDENED)])));
            assert!(!status.refreshing && forge.closed.lock().unwrap().is_empty());
            assert!(case.touched("verifications").iter().any(|request| request.starts_with("DELETE ")), "{:?}", case.cluster.requests());
        }
    }

    #[tokio::test]
    async fn an_open_pull_request_does_not_take_over_a_closed_change() {
        let allowed = policy(false, |_| {});
        let kept = format!("PR #7 keeps the previous change: {REPEATED}");
        let retired = format!("{REPEATED}; PR #7 with a candidate that failed its trial was closed");
        let cases = [(Vec::new(), kept.clone(), Phase::Proposed, kept, 0), (vec!["strict".to_string()], retired.clone(), Phase::Waiting, format!("No pull request: {retired}"), 1)];
        for (failed, message, phase, note, closed) in cases {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
            case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
            let forge = superseded(&case, followed(ProposalPhase::Draft, false));
            let mut proposal = case.proposal();
            proposal.spec.failed_candidates = failed;
            case.cluster.put(&proposal);
            closed_elsewhere(&case, Some(vec![closed_with(5, &HARDENED)]));
            case.evaluate(&allowed, forge.clone()).await;
            let status = case.proposal().status.unwrap_or_default();
            assert_eq!((status.phase, status.message), (ProposalPhase::Repeated, Some(message)));
            assert_eq!(status.pull_request.is_some(), closed == 0);
            let settled = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((settled.phase, settled.message), (Some(phase), Some(note)));
            assert!(forge.proposed.lock().unwrap().is_empty());
            assert_eq!(forge.closed.lock().unwrap().len(), closed);
        }
    }

    #[tokio::test]
    async fn a_pull_request_merged_just_before_the_operator_closes_it_is_verified() {
        let allowed = policy(false, |_| {});
        let mut case = Case::hardening();
        case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
        case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
        superseded(&case, followed(ProposalPhase::Draft, false));
        let mut proposal = case.proposal();
        proposal.spec.failed_candidates = vec!["strict".into()];
        case.cluster.put(&proposal);
        closed_elsewhere(&case, Some(vec![closed_with(5, &HARDENED)]));
        let states = Mutex::new(vec![PullState::Open]);
        let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), states, state: Some(PullState::Merged), ..Repository::default() });
        case.evaluate(&allowed, forge.clone()).await;
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!((status.phase, status.earlier_change), (ProposalPhase::Merged, true), "{:?}", status.message);
        assert!(forge.states.lock().unwrap().is_empty() && forge.closed.lock().unwrap().is_empty());
        assert_eq!(case.reconcile_on(&allowed, forge).await.phase, Some(Phase::Verifying));
    }

    #[tokio::test]
    async fn a_merge_just_before_closing_is_not_taken_for_a_plan_the_pull_request_never_had() {
        let allowed = policy(false, |_| {});
        let applied = SHOP_RELEASE.replace("readOnlyRootFilesystem: true\n", "readOnlyRootFilesystem: true\n              allowPrivilegeEscalation: false\n");
        let cases = [(3, followed(ProposalPhase::Draft, false), true), (2, followed(ProposalPhase::Pending, true), true), (2, followed(ProposalPhase::Pending, false), false)];
        for (generation, status, earlier) in cases {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), applied.clone())].into();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            case.propose(false, generation, status);
            let forge = Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let ended = case.proposal().status.unwrap_or_default();
            assert_eq!((ended.phase, ended.earlier_change), (ProposalPhase::Merged, earlier), "{:?}", ended.message);
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Verifying));
            case.cluster.put(&verified(&case, VerificationPhase::Failed, "the outcome"));
            let judged = case.reconcile_on(&allowed, forge).await;
            assert_eq!((judged.phase, judged.rejected.is_empty()), (Some(Phase::Reverting), earlier), "{:?}", judged.rejected);
        }
    }

    #[tokio::test]
    async fn a_pull_request_a_person_closes_just_before_the_operator_is_remembered() {
        let allowed = policy(false, |_| {});
        let retired = format!("{REPEATED}; PR #7 with a candidate that failed its trial was closed");
        let cases = [
            (unmerged(7), ProposalPhase::Closed, "PR #7 was closed without merging".to_string(), Phase::Pending, Some(vec![closed_with(7, &HARDENED)])),
            ([(7, Closed::default())].into(), ProposalPhase::Repeated, retired, Phase::Waiting, None),
        ];
        for (unmerged, phase, message, settled, rejections) in cases {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), UNHARDENED.to_string())].into();
            case.decision.changes = vec![change("capabilities.drop", "ALL"), change("allowPrivilegeEscalation", "false")];
            superseded(&case, followed(ProposalPhase::Draft, false));
            let mut proposal = case.proposal();
            proposal.spec.failed_candidates = vec!["strict".into()];
            case.cluster.put(&proposal);
            closed_elsewhere(&case, Some(vec![closed_with(5, &HARDENED)]));
            let states = Mutex::new(vec![PullState::Open]);
            let forge = Arc::new(Repository { files: case.files.clone(), own: Some(opened()), states, state: Some(PullState::Closed), unmerged, ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let ended = case.proposal().status.unwrap_or_default();
            assert_eq!((ended.phase, ended.message), (phase, Some(message)));
            let after = case.reconcile_on(&allowed, forge.clone()).await;
            assert_eq!((after.phase, after.rejections), (Some(settled), rejections), "{:?}", after.message);
            assert!(after.rejected.is_empty() && forge.closed.lock().unwrap().is_empty(), "{:?}", after.rejected);
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_could_not_be_closed_keeps_the_plan_it_carries() {
        for (generation, earlier) in [(2, false), (3, true)] {
            let case = seccomp_only();
            case.settle(Phase::Proposed, "PR #7 waits for checks");
            case.propose(false, generation, ProposalStatus { candidate: Some("change".into()), ..followed(ProposalPhase::Draft, false) });
            let nodes = nodes_apply_seccomp(policy(false, |_| {}));
            let offline = Arc::new(Repository { files: case.files.clone(), unclosable: true, ..Repository::default() });
            case.evaluate(&nodes, offline).await;
            let waiting = case.proposal().status.unwrap_or_default();
            let message = format!("Retrying in 5 minutes: PR #7 could not be closed: the forge answered 502; {}", proposal::UNNEEDED);
            assert_eq!((waiting.phase, waiting.message), (ProposalPhase::Pending, Some(message)));
            assert_eq!((waiting.earlier_change, waiting.pull_request.map(|pull| pull.number)), (earlier, Some(7)));

            case.evaluate(&nodes, Arc::new(Repository { files: case.files.clone(), state: Some(PullState::Merged), ..Repository::default() })).await;
            let ended = case.proposal().status.unwrap_or_default();
            let carried = (!earlier).then(|| "change".to_string());
            assert_eq!((ended.phase, ended.earlier_change, ended.candidate), (ProposalPhase::Merged, earlier, carried), "{:?}", ended.message);
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_ends_while_its_change_is_rendered_is_closed_only_when_it_is_still_open() {
        use std::os::unix::fs::PermissionsExt;
        let app = SHOP.trim_end_matches("/helmrelease.yaml");
        let deployment = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: shop, namespace: store}\nspec:\n  selector: {matchLabels: {app: shop}}\n  template:\n    metadata: {labels: {app: shop}}\n    spec:\n      containers:\n        - name: app\n          image: shop:1\n          securityContext:\n            readOnlyRootFilesystem: true\n";
        let scratch = tempfile::tempdir().unwrap();
        let kustomize = scratch.path().join("kustomize");
        std::fs::write(&kustomize, "#!/bin/sh\ncat \"$3/deployment.yaml\"\n").unwrap();
        std::fs::set_permissions(&kustomize, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut allowed = policy(false, |_| {});
        allowed.spec.trial.enabled = true;
        let cases = [
            (PullState::Open, unmerged(7), ProposalPhase::Blocked, Phase::Pending),
            (PullState::Merged, BTreeMap::new(), ProposalPhase::Merged, Phase::Verifying),
            (PullState::Closed, unmerged(7), ProposalPhase::Closed, Phase::Rejected),
            (PullState::Closed, [(7, Closed::default())].into(), ProposalPhase::Blocked, Phase::Pending),
        ];
        for (state, unmerged, phase, settled) in cases {
            let mut case = Case::hardening();
            case.kustomize = kustomize.clone();
            case.files = [(format!("{app}/deployment.yaml"), deployment.to_string()), (format!("{app}/kustomization.yaml"), "resources:\n  - deployment.yaml\n".to_string())].into();
            case.settle(Phase::Proposed, "PR #7 waits for checks");
            case.propose(false, 2, followed(ProposalPhase::Draft, false));
            let mut proposal = case.proposal();
            let find = "            readOnlyRootFilesystem: true".to_string();
            let replace = format!("{find}\n            allowPrivilegeEscalated: false");
            proposal.spec.changes = Vec::new();
            proposal.spec.replacements = vec![Replacement { file: format!("{app}/deployment.yaml"), find, replace, count: 1 }];
            case.cluster.put(&proposal);
            let states = Mutex::new(vec![PullState::Open]);
            let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged, ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let ended = case.proposal().status.unwrap_or_default();
            let blocked = phase == ProposalPhase::Blocked;
            assert_eq!((ended.phase, ended.earlier_change, ended.pull_request.is_none()), (phase, false, blocked), "{:?}", ended.message);
            assert_eq!(ended.gate.iter().any(|check| check.name == "schema" && !check.passed), blocked, "{:?}", ended.gate);
            let closed: Vec<(u64, String)> = (state == PullState::Open).then(|| (7, proposal::INVALID.to_string())).into_iter().collect();
            assert_eq!(*forge.closed.lock().unwrap(), closed);
            let after = case.reconcile_on(&allowed, forge).await;
            assert_eq!(after.phase, Some(settled), "{:?}", after.message);
        }
    }

    #[tokio::test]
    async fn a_pull_request_that_ends_while_its_new_change_is_checked_gets_no_successor() {
        let allowed = policy(false, |_| {});
        for (state, phase, settled, rejections) in [
            (PullState::Merged, ProposalPhase::Merged, Phase::Verifying, None),
            (PullState::Closed, ProposalPhase::Closed, Phase::Pending, Some(vec![closed_with(7, &HARDENED)])),
        ] {
            let mut case = Case::hardening();
            case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
            superseded(&case, followed(ProposalPhase::Draft, false));
            let states = Mutex::new(vec![PullState::Open]);
            let forge = Arc::new(Repository { files: case.files.clone(), states, state: Some(state), unmerged: unmerged(7), ..Repository::default() });
            case.evaluate(&allowed, forge.clone()).await;
            let ended = case.proposal().status.unwrap_or_default();
            assert!(forge.proposed.lock().unwrap().is_empty(), "{:?}", ended.message);
            assert_eq!((ended.phase, ended.earlier_change), (phase, true), "{:?}", ended.message);
            let after = case.reconcile_on(&allowed, forge).await;
            assert_eq!((after.phase, after.rejections), (Some(settled), rejections), "{:?}", after.message);
        }
    }

    #[tokio::test]
    async fn a_change_that_cannot_be_tried_waits_for_the_next_evaluation() {
        for dry_run in [false, true] {
            let case = Case::hardening();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            let reason = "Candidate strict could not be tried in the cluster: DaemonSet store/shop: the pod cannot be tried safely";
            case.propose(dry_run, 2, ProposalStatus { phase: ProposalPhase::Inconclusive, message: Some(reason.into()), ..ProposalStatus::default() });
            let allowed = policy(dry_run, |_| {});
            let (waiting, _) = case.reconcile(&allowed).await;
            assert_eq!((waiting.phase, waiting.message), (Some(Phase::Waiting), Some(format!("No pull request: {reason}"))));
            assert!(waiting.next_evaluation.is_some());
            let (before, writes) = (case.remediation().status, case.cluster.writes());
            case.reconcile(&allowed).await;
            assert_eq!(case.remediation().status, before);
            assert_eq!(case.cluster.writes(), writes);
        }
    }

    #[tokio::test]
    async fn only_a_change_refused_for_hostnames_of_the_cluster_is_not_rejected() {
        let reason = "public-text: the title has the internal hostname web.shop";
        for (dry_run, blocked_by_hostnames) in [(false, true), (true, true), (false, false), (true, false)] {
            let case = Case::hardening();
            case.settle(Phase::Proposing, "Checking the change before opening a pull request");
            case.propose(dry_run, 2, ProposalStatus { phase: ProposalPhase::Blocked, message: Some(reason.into()), blocked_by_hostnames, ..ProposalStatus::default() });
            let allowed = policy(dry_run, |_| {});
            let (status, _) = case.reconcile(&allowed).await;
            if blocked_by_hostnames {
                assert_eq!((status.phase, status.message), (Some(Phase::Waiting), Some(format!("No pull request: {reason}"))));
                assert!(status.rejected.is_empty() && status.next_evaluation.is_some(), "{:?}", status.rejected);
                let writes = case.cluster.writes();
                case.reconcile(&allowed).await;
                assert_eq!(case.cluster.writes(), writes);
            } else {
                assert_eq!((status.phase, status.rejected), (Some(Phase::Pending), vec![HARDENING.to_string()]));
            }
            let (ctx, _root) = case.connect(&allowed, Arc::new(Repository::default())).await;
            Orchestrator::new(&ctx, &case.remediation()).clear_stale_proposal(&case.name).await.unwrap();
            assert_eq!(case.cluster.has::<Proposal>(&case.name), !blocked_by_hostnames, "dry run {dry_run}");
        }
    }

    async fn evaluate_again(case: &Case, ctx: &Context, options: Vec<RemediationOption>) {
        case.change_status(|status| status.next_evaluation = Some("2026-12-01T10:00:00Z".into()));
        case.step(ctx).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::Researching));
        case.researched(completed(false, options, EVIDENCE));
        case.step(ctx).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::Analyzing));
        case.step(ctx).await;
    }

    #[tokio::test]
    async fn a_change_refused_for_a_hostname_is_proposed_once_the_cluster_no_longer_has_it() {
        let template = Case::hardening();
        let target = Target::workload(WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "shop".into(), name: "web.shop".into(), container: None });
        let mut case = Case::new(target, template.option(), template.decision.clone(), Evidence::default());
        case.files = [(SHOP.to_string(), SHOP_RELEASE.to_string())].into();
        case.settle(Phase::Analyzing, "Weighing 1 options");
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&analysed(), forge.clone()).await;
        let asked: Analysis = case.cluster.get(&case.name);
        with_hosts(&ctx, Some(["web.shop"].into_iter().collect())).await;
        case.step(&ctx).await;
        for round in 0..2 {
            proposal::step(&ctx, &case.proposal()).await.unwrap();
            case.step(&ctx).await;
            let status = case.remediation().status.unwrap_or_default();
            assert_eq!(status.phase, Some(Phase::Waiting), "{round}: {:?}", status.message);
            assert!(status.message.as_deref().is_some_and(|message| message.starts_with(NO_PULL) && message.contains("the internal hostname web.shop")), "{:?}", status.message);
            assert!(status.rejected.is_empty() && forge.proposed.lock().unwrap().is_empty());
            if round == 1 {
                with_hosts(&ctx, Some(["web.other"].into_iter().collect())).await;
            }
            evaluate_again(&case, &ctx, vec![template.option()]).await;
            assert!(case.proposal().status.is_none(), "{:?}", case.proposal().status);
        }
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        case.step(&ctx).await;
        let status = case.remediation().status.unwrap_or_default();
        assert_eq!((status.phase, status.pull_request), (Some(Phase::Proposed), Some(7)), "{:?}", status.message);
        assert_eq!(forge.proposed.lock().unwrap().len(), 1);
        let kept: Analysis = case.cluster.get(&case.name);
        assert_eq!((kept.metadata.generation, kept.status), (asked.metadata.generation, asked.status));
    }

    #[tokio::test]
    async fn a_patch_refused_for_a_hostname_is_not_built_again() {
        let case = Case::patched();
        let mut allowed = analysed();
        allowed.spec.actions.image_patch = Mode::Propose;
        allowed.spec.patching = Some(serde_json::from_value(json!({"registryPrefix": PATCHED})).unwrap());
        case.settle(Phase::Proposing, "Checking the change before opening a pull request");
        let reason = "public-files: the added lines have the internal hostname web.shop".to_string();
        case.propose(false, 1, ProposalStatus { phase: ProposalPhase::Blocked, message: Some(reason), blocked_by_hostnames: true, ..ProposalStatus::default() });
        let built: Patch = case.cluster.get(&case.name);
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&allowed, forge.clone()).await;
        case.step(&ctx).await;
        evaluate_again(&case, &ctx, vec![case.option()]).await;
        assert_eq!(case.remediation().status.unwrap_or_default().phase, Some(Phase::Patching));
        let kept: Patch = case.cluster.get(&case.name);
        assert_eq!((kept.metadata.generation, kept.status), (built.metadata.generation, built.status));
        case.step(&ctx).await;
        proposal::step(&ctx, &case.proposal()).await.unwrap();
        let status = case.proposal().status.unwrap_or_default();
        assert_eq!(status.phase, ProposalPhase::Draft, "{:?}", status.message);
    }

    fn verified(case: &Case, phase: VerificationPhase, message: &str) -> Verification {
        let spec = VerificationSpec { remediation: case.name.clone(), proposal: case.name.clone(), merged_sha: "0748786".into(), pull_request: Some(7), ..VerificationSpec::default() };
        let status = crate::api::VerificationStatus {
            observed_generation: Some(1),
            phase,
            message: Some(message.into()),
            evidence: vec!["baseline at 2026-12-13T22:45:00Z (before the change): owners and pods healthy".into(), "the change never reached the workloads".into()],
            ..crate::api::VerificationStatus::default()
        };
        Verification { metadata: meta(&case.name, 1), spec, status: Some(status) }
    }

    fn merged_case() -> Case {
        let case = Case::hardening();
        case.settle(Phase::Verifying, "PR #7 merged, checking the rollout");
        case.propose(false, 2, followed(ProposalPhase::Merged, false));
        let mut remediation = case.remediation();
        remediation.status.get_or_insert_default().pull_request = Some(7);
        case.cluster.put(&remediation);
        case
    }

    #[tokio::test]
    async fn an_inconclusive_verification_settles_unverified_without_a_revert() {
        let case = merged_case();
        let reason = "the change never became live within 30 minutes: flux rollout: Kustomization flux-system/shop is applying 0748786";
        case.cluster.put(&verified(&case, VerificationPhase::Inconclusive, reason));
        let (status, forge) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Unverified));
        assert_eq!(status.message.as_deref(), Some(format!("Not verified, no revert: {reason}").as_str()));
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
        assert!(case.cluster.writes().iter().all(|write| !write.contains("-revert")), "{:?}", case.cluster.writes());
        assert!(forge.proposed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_failed_verification_opens_a_revert_and_rejects_the_option() {
        let case = merged_case();
        let reason = "after the change: permission errors: 1 new permission error line: mkdir /config/cache: permission denied";
        case.cluster.put(&verified(&case, VerificationPhase::Failed, reason));
        let (status, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Reverting));
        assert_eq!(status.rejected, [HARDENING]);
        let revert: Proposal = case.cluster.get(&format!("{}-revert", case.name));
        assert_eq!((revert.spec.revert_of, revert.spec.title.as_str()), (Some(7), "Revert \"Set the security context of shop\""));
        assert_eq!(status.message.as_deref(), Some(format!("Rollout failed ({reason}), opening a revert").as_str()));
    }

    #[tokio::test]
    async fn an_open_pull_request_records_a_baseline_until_it_closes() {
        let case = Case::hardening();
        case.settle(Phase::Proposed, "PR #7 waits for checks");
        case.propose(false, 2, followed(ProposalPhase::Open, false));
        let (status, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Proposed));
        let pending: Verification = case.cluster.get(&case.name);
        assert_eq!((pending.spec.pull_request, pending.spec.merged_sha.as_str(), pending.spec.soak_minutes), (Some(7), "", 10));
        assert_eq!(pending.spec.proposal, case.name);
        let applies = |case: &Case| case.cluster.writes().iter().filter(|write| write.starts_with("PATCH ") && write.contains("/verifications/")).count();
        assert_eq!(applies(&case), 1);
        case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(applies(&case), 1);
        case.report(followed(ProposalPhase::Closed, false));
        let (closed, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(closed.phase, Some(Phase::Rejected));
        assert!(case.cluster.writes().iter().any(|write| write.starts_with("DELETE ") && write.contains("/verifications/")), "{:?}", case.cluster.writes());
    }

    #[tokio::test]
    async fn a_merged_change_is_checked_on_the_workloads_of_its_pull_request_once_the_findings_are_gone() {
        let workload = Case::hardening().remediation().spec.target.workload.unwrap();
        for (number, workloads) in [(7, vec![workload.clone()]), (6, Vec::new())] {
            let case = Case::hardening();
            case.open_pull(None);
            let mut pending: Verification = case.cluster.get(&case.name);
            (pending.spec.pull_request, pending.spec.workloads) = (Some(number), vec![workload.clone(), workload.clone()]);
            case.cluster.put(&pending);
            case.cluster.remove::<Finding>(&format!("{}-kubescape", case.name));
            case.report(ProposalStatus { observed_generation: Some(1), ..followed(ProposalPhase::Merged, false) });
            let (verifying, _) = case.reconcile(&policy(false, |_| {})).await;
            assert_eq!(verifying.phase, Some(Phase::Verifying));
            let verification: Verification = case.cluster.get(&case.name);
            assert_eq!((verification.spec.pull_request, verification.spec.workloads), (Some(7), workloads));
        }
    }

    #[tokio::test]
    async fn a_check_whose_findings_disappear_leaves_the_pull_request_followed() {
        let allowed = analysed();
        for (state, analyzing) in [(PullState::Open, false), (PullState::Open, true), (PullState::Merged, false), (PullState::Merged, true)] {
            let mut case = Case::hardening();
            case.open_pull(Some("b1"));
            case.build = Some("b2".into());
            let option = case.option();
            let workload = case.remediation().spec.target.workload.unwrap();
            let mut pending: Verification = case.cluster.get(&case.name);
            pending.spec.workloads = vec![workload.clone()];
            case.cluster.put(&pending);
            let forge = Arc::new(Repository { state: Some(state), ..Repository::default() });
            assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Researching));
            if analyzing {
                case.researched(completed(false, vec![option], EVIDENCE));
                assert_eq!(case.reconcile_on(&allowed, forge.clone()).await.phase, Some(Phase::Analyzing));
            }
            let finding: Finding = case.cluster.get(&format!("{}-kubescape", case.name));
            case.cluster.remove::<Finding>(&finding.name_any());
            for _ in 0..2 {
                let kept = case.reconcile_on(&allowed, forge.clone()).await;
                assert_eq!((kept.phase, kept.refreshing, kept.pull_request), (Some(Phase::Proposed), false, Some(7)), "{:?}", kept.message);
                assert_eq!((kept.unobserved_since, kept.decision.map(|decision| decision.option).as_deref()), (None, Some(HARDENING)));
            }
            assert!(forge.closed.lock().unwrap().is_empty());
            if state == PullState::Open {
                case.cluster.put(&finding);
                let again = case.reconcile_on(&allowed, forge).await;
                assert_eq!((again.phase, again.refreshing, again.pull_request), (Some(Phase::Researching), true, Some(7)));
                continue;
            }
            case.evaluate(&allowed, forge.clone()).await;
            assert_eq!(case.reconcile_on(&allowed, forge).await.phase, Some(Phase::Verifying));
            let verification: Verification = case.cluster.get(&case.name);
            assert_eq!((verification.spec.merged_sha.as_str(), verification.spec.workloads), ("c0ffee", vec![workload]));
        }
    }

    const STALE: &str = "flux rollout still failing after 30 minutes: Kustomization flux-system/shop is applying 86c7cec";

    fn reverted_earlier(case: &Case, phase: Phase, decision: &str) {
        let mut remediation = case.remediation();
        let status = remediation.status.get_or_insert_default();
        let entry = |phase: &str, message: &str| Transition { at: "2026-12-15T01:36:16Z".into(), phase: phase.into(), message: message.into() };
        status.history = vec![
            entry("Verifying", "PR #7 merged, checking the rollout"),
            entry("Reverting", &format!("Rollout failed ({STALE}), opening a revert")),
            entry("Reverted", "Revert PR #8 merged"),
            entry("Researching", "Collecting evidence and remediation options"),
            entry("Analyzing", "Weighing 2 options"),
            entry(&format!("{phase:?}"), "Keeping the current configuration"),
        ];
        status.phase = Some(phase);
        status.message = Some("Keeping the current configuration".into());
        status.rejected = vec!["harden:seccomp".into(), HARDENING.into()];
        if let Some(summary) = status.decision.as_mut() {
            summary.option = decision.into();
        }
        case.cluster.put(&remediation);
    }

    const DIGEST: &str = "latest@sha256:095ead0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

    fn on_flux() -> RemediationPolicy {
        let mut policy = policy(false, |_| {});
        policy.spec.platform = Platform::Flux;
        policy
    }

    fn deploy(case: &Case, applied: &str, crashing: bool) {
        let mut finding: Finding = case.cluster.get(&format!("{}-kubescape", case.name));
        finding.spec.workloads = case.remediation().spec.target.workload.into_iter().collect();
        case.cluster.put(&finding);
        let (ready, state) = if crashing { ("False", json!({"waiting": {"reason": "CrashLoopBackOff"}})) } else { ("True", json!({"running": {}})) };
        let owner = json!({"kustomize.toolkit.fluxcd.io/name": "shop", "kustomize.toolkit.fluxcd.io/namespace": "flux-system"});
        let objects = [
            (
                "/apis/apps/v1/namespaces/store/deployments/shop",
                json!({
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "shop", "namespace": "store", "generation": 1, "labels": owner},
                    "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "shop"}}, "template": {"metadata": {"labels": {"app": "shop"}}, "spec": {"containers": [{"name": "app", "image": "shop:4"}]}}},
                    "status": {"observedGeneration": 1, "replicas": 1, "updatedReplicas": 1, "readyReplicas": 1, "availableReplicas": 1}
                }),
            ),
            (
                "/api/v1/namespaces/store/pods/shop-6d9f7c9b8-x2k4p",
                json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "shop-6d9f7c9b8-x2k4p", "namespace": "store"},
                    "spec": {"containers": [{"name": "app", "image": "shop:4"}]},
                    "status": {
                        "conditions": [{"type": "Ready", "status": ready}],
                        "containerStatuses": [{"name": "app", "image": "shop", "imageID": "", "ready": !crashing, "restartCount": 0, "state": state}]
                    }
                }),
            ),
            (
                "/apis/kustomize.toolkit.fluxcd.io/v1/namespaces/flux-system/kustomizations/shop",
                json!({
                    "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
                    "kind": "Kustomization",
                    "metadata": {"name": "shop", "namespace": "flux-system"},
                    "spec": {"sourceRef": {"kind": "ExternalArtifact", "name": "store-shop"}},
                    "status": {"lastAppliedRevision": applied, "lastAttemptedRevision": applied, "conditions": [{"type": "Ready", "status": "True"}]}
                }),
            ),
            (
                "/apis/source.toolkit.fluxcd.io/v1/namespaces/flux-system/externalartifacts/store-shop",
                json!({"apiVersion": "source.toolkit.fluxcd.io/v1", "kind": "ExternalArtifact", "metadata": {"name": "store-shop", "namespace": "flux-system"}, "status": {"artifact": {"revision": DIGEST}}}),
            ),
        ];
        let mut stored = case.cluster.objects.lock().unwrap();
        stored.extend(objects.map(|(path, object)| (path.to_string(), object)));
    }

    #[tokio::test]
    async fn a_rejection_from_the_stale_origin_wait_stays_while_the_workloads_are_not_well() {
        for (applied, crashing) in [(DIGEST, true), ("latest@sha256:77aa00", false)] {
            let case = Case::hardening();
            reverted_earlier(&case, Phase::Waiting, "wait");
            deploy(&case, applied, crashing);
            let (status, _) = case.reconcile(&on_flux()).await;
            assert_eq!(status.rejected, ["harden:seccomp", HARDENING], "{applied} {crashing}");
            assert!(status.history.iter().all(|entry| !entry.message.starts_with(FORGOTTEN)), "{:?}", status.history);
        }
        let unknown = Case::hardening();
        reverted_earlier(&unknown, Phase::Waiting, "wait");
        let (status, _) = unknown.reconcile(&on_flux()).await;
        assert_eq!(status.rejected, ["harden:seccomp", HARDENING]);
    }

    #[tokio::test]
    async fn a_rejection_from_the_stale_origin_wait_is_forgotten_once() {
        let case = Case::hardening();
        reverted_earlier(&case, Phase::Waiting, "wait");
        deploy(&case, DIGEST, false);
        let (status, _) = case.reconcile(&on_flux()).await;
        assert_eq!(status.rejected, ["harden:seccomp"]);
        let note = format!("Forgot the rejection of {HARDENING}: its rollout check only waited for a later commit, and the workloads run well on the current state");
        assert!(status.history.iter().any(|entry| entry.message == note), "{:?}", status.history);
        assert_eq!(status.phase, Some(Phase::Researching));
        assert!(case.touched("verifications").is_empty(), "{:?}", case.cluster.requests());
        let mut remediation = case.remediation();
        remediation.status.get_or_insert_default().rejected.push(HARDENING.into());
        case.cluster.put(&remediation);
        let (again, _) = case.reconcile(&on_flux()).await;
        assert_eq!(again.rejected, ["harden:seccomp", HARDENING]);
    }

    #[tokio::test]
    async fn a_later_rejection_keeps_the_stale_one_to_avoid_forgetting_the_wrong_option() {
        let case = Case::hardening();
        reverted_earlier(&case, Phase::Waiting, "wait");
        let mut remediation = case.remediation();
        let status = remediation.status.get_or_insert_default();
        let trial = "No pull request: Candidate app failed its trial in the cluster (exit 1); PR #9 was closed";
        status.history.push(Transition { at: "2026-12-15T02:10:00Z".into(), phase: "Waiting".into(), message: trial.into() });
        status.rejected.push("harden:C-0017".into());
        case.cluster.put(&remediation);
        deploy(&case, DIGEST, false);
        let (status, _) = case.reconcile(&on_flux()).await;
        assert_eq!(status.rejected, ["harden:seccomp", HARDENING, "harden:C-0017"]);
        assert!(status.history.iter().all(|entry| !entry.message.starts_with("Forgot the rejection")), "{:?}", status.history);
    }

    #[tokio::test]
    async fn a_revert_still_open_after_the_stale_origin_wait_forgets_the_chosen_option() {
        let case = Case::hardening();
        reverted_earlier(&case, Phase::Reverting, HARDENING);
        let mut remediation = case.remediation();
        let status = remediation.status.get_or_insert_default();
        status.history.truncate(2);
        status.rejected = vec![HARDENING.into(), "harden:seccomp".into()];
        case.cluster.put(&remediation);
        let revert = ProposalSpec { remediation: case.name.clone(), title: "Revert \"Set the security context of shop\"".into(), revert_of: Some(7), ..ProposalSpec::default() };
        let open = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Open, message: Some("PR #8 reverts PR #7".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
        case.cluster.put(&Proposal { metadata: meta(&format!("{}-revert", case.name), 1), spec: revert, status: Some(open) });
        deploy(&case, DIGEST, false);
        let (status, _) = case.reconcile(&on_flux()).await;
        assert_eq!(status.rejected, ["harden:seccomp"]);
        assert_eq!(status.phase, Some(Phase::Reverting));
    }

    #[tokio::test]
    async fn a_stale_failure_while_verifying_checks_the_rollout_again_without_a_revert() {
        let case = merged_case();
        case.cluster.put(&verified(&case, VerificationPhase::Failed, STALE));
        let (status, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Verifying));
        assert_eq!(status.message.as_deref(), Some("Checking the rollout again: the earlier check only waited for a later commit"));
        assert!(status.rejected.is_empty());
        let again: Verification = case.cluster.get(&case.name);
        assert!(again.status.is_none());
        assert_eq!(again.spec.merged_sha, "0748786");
        assert!(case.cluster.writes().iter().all(|write| !write.contains("-revert")), "{:?}", case.cluster.writes());
    }

    #[tokio::test]
    async fn a_closed_revert_keeps_the_change_and_forgets_its_rejection() {
        let case = merged_case();
        case.settle(Phase::Reverting, "Revert PR #7 is ready for review");
        let mut remediation = case.remediation();
        remediation.status.get_or_insert_default().rejected = vec![HARDENING.into()];
        case.cluster.put(&remediation);
        let revert = ProposalSpec { remediation: case.name.clone(), title: "Revert \"Set the security context of shop\"".into(), revert_of: Some(7), ..ProposalSpec::default() };
        let closed = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Closed, message: Some("PR #7 was closed without merging".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
        case.cluster.put(&Proposal { metadata: meta(&format!("{}-revert", case.name), 1), spec: revert, status: Some(closed) });
        let (status, _) = case.reconcile(&policy(false, |_| {})).await;
        assert_eq!(status.phase, Some(Phase::Unverified));
        assert_eq!(status.message.as_deref(), Some("Revert PR #7 was closed, the change stays"));
        assert!(status.rejected.is_empty(), "{:?}", status.rejected);
    }

    #[tokio::test]
    async fn open_reverts_are_followed_every_minute() {
        let case = merged_case();
        let revert = ProposalSpec { remediation: case.name.clone(), title: "Revert \"Set the security context of shop\"".into(), branch: format!("remediation/{}-revert", case.name), revert_of: Some(7), ..ProposalSpec::default() };
        let open = ProposalStatus { observed_generation: Some(1), phase: ProposalPhase::Open, message: Some("PR #7 reverts PR #7".into()), pull_request: Some(opened()), ..ProposalStatus::default() };
        let revert = Proposal { metadata: meta(&format!("{}-revert", case.name), 1), spec: revert, status: Some(open) };
        case.cluster.put(&revert);
        let forge = Arc::new(Repository { files: case.files.clone(), ..Repository::default() });
        let (ctx, _root) = case.connect(&policy(false, |_| {}), forge).await;
        assert_eq!(proposal::step(&ctx, &revert).await.unwrap(), Action::requeue(Duration::from_secs(60)));
        let followed: Proposal = case.cluster.get(&format!("{}-revert", case.name));
        assert_eq!(followed.status.unwrap_or_default().phase, ProposalPhase::Open);
    }
}
