mod checking;
mod deciding;
pub mod log;
pub mod policy;
mod pull_request;
mod status;
mod trying;

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use chrono::{DateTime, Utc};
use futures::{Stream, StreamExt};
use kube::ResourceExt;
use kube::api::DeleteParams;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::{PredicateConfig, WatchStreamExt, predicates, watcher};
use tracing::{info, warn};

use crate::api::*;
use crate::base::hosts::unpublishable;
use crate::base::metrics::TransitionLabels;
use crate::base::{Error, now, retry};
use crate::context::Context;
use crate::decide::actions;
use crate::decide::plan::{self, Cause};
use crate::find::known::Round;
use crate::modules::notifiers::{self, Message};

const SOON: Duration = Duration::from_secs(5);
const UNREADY: Duration = Duration::from_secs(60);
const UNRULED: Duration = Duration::from_secs(600);
const CLEAN_HOURS: i64 = 24;
const FORGET_DAYS: i64 = 7;
const GONE: &str = "No finding names this target any more";

pub async fn run(ctx: Arc<Context>) {
    let config = watcher::Config::default();
    Controller::new(ctx.api::<Remediation>(), config.clone())
        .owns(ctx.api::<Research>(), config.clone())
        .owns(ctx.api::<Analysis>(), config.clone())
        .owns(ctx.api::<Patch>(), config.clone())
        .owns(ctx.api::<Proposal>(), config.clone())
        .owns(ctx.api::<Verification>(), config)
        .reconcile_all_on(policy_changes(&ctx))
        .run(reconcile, retry::error_policy::<Remediation, _>, ctx)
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

async fn reconcile(remediation: Arc<Remediation>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = advance(&ctx, &remediation).await;
    ctx.metrics.reconciled("remediation", result.is_ok());
    Ok(result?)
}

async fn advance(ctx: &Context, remediation: &Remediation) -> Result<Action> {
    if remediation.spec.suspend {
        return Ok(Action::await_change());
    }
    let phase = remediation.status.as_ref().map(|status| status.state().phase());
    let findings = match remediation.spec.findings.as_deref() {
        Some(findings) => findings,
        None if matches!(phase, Some(Phase::PullRequest | Phase::Checking)) => &[],
        None => return Ok(Action::requeue(UNREADY)),
    };
    let Some(policy) = ctx.find_policy().await? else {
        held_up(ctx, remediation, format!("RemediationPolicy {} is missing", ctx.settings.policy)).await?;
        return Ok(Action::requeue(UNRULED));
    };
    let result = Orchestrator::new(ctx, &policy, remediation, findings).step().await;
    if let Some(problem) = result.as_ref().err().and_then(unpublishable) {
        held_up(ctx, remediation, problem).await?;
    }
    result
}

async fn held_up(ctx: &Context, remediation: &Remediation, problem: String) -> Result<()> {
    let before = remediation.status.clone().unwrap_or_default();
    let status = RemediationStatus { problem: Some(problem), ..before.clone() };
    if status != before {
        ctx.apply_status::<Remediation, _>(&remediation.name_any(), &RemediationStatus { updated_at: Some(now()), ..status }).await?;
    }
    Ok(())
}

fn serious(findings: &[Finding]) -> Serious {
    let total = |pick: fn(&Severities) -> u32| findings.iter().map(|finding| pick(&finding.severities)).sum();
    Serious { critical: total(|found| found.critical), high: total(|found| found.high) }
}

struct Orchestrator<'a> {
    ctx: &'a Context,
    policy: &'a RemediationPolicy,
    remediation: &'a Remediation,
    findings: &'a [Finding],
    name: String,
    before: RemediationStatus,
    status: RemediationStatus,
    notice: Option<Message>,
}

impl<'a> Orchestrator<'a> {
    fn new(ctx: &'a Context, policy: &'a RemediationPolicy, remediation: &'a Remediation, findings: &'a [Finding]) -> Orchestrator<'a> {
        let before = remediation.status.clone().unwrap_or_default();
        let counted = if remediation.spec.findings.is_some() { Some(serious(findings)) } else { before.serious };
        let status = RemediationStatus { problem: None, serious: counted, ..before.clone() };
        Orchestrator { ctx, policy, remediation, findings, name: remediation.name_any(), before, status, notice: None }
    }

    fn phase(&self) -> Phase {
        self.status.state().phase()
    }

    async fn step(mut self) -> Result<Action> {
        if self.failed_late().await? {
            return self.save(None).await;
        }
        if self.findings.is_empty() && !self.phase().active() {
            if !self.status.refreshing {
                return self.unobserved().await;
            }
            self.keep(GONE);
            self.status.seed = None;
        }
        self.status.unobserved_since = None;
        let round = plan::round(&self.status, self.findings);
        let wait = match self.phase() {
            Phase::Deciding => self.deciding(&round).await?,
            Phase::Trying => self.trying(&round).await?,
            Phase::PullRequest => self.following(&round).await?,
            Phase::Checking => self.checking().await?,
            Phase::Done | Phase::Waiting | Phase::Failed => self.resting(&round).await?,
        };
        if self.status.refreshing {
            self.refreshed().await?;
        }
        self.save(wait).await
    }

    async fn resting(&mut self, round: &Round) -> Result<Option<Duration>> {
        if self.status.seed.as_ref() != Some(&round.seed) {
            return self.research(round, Cause::Changed).await;
        }
        if self.due() {
            return self.research(&Round::new(Known::of(self.findings), &self.status.rejected), Cause::Due).await;
        }
        self.revisit(round).await
    }

    async fn unobserved(mut self) -> Result<Action> {
        let since = self.status.unobserved_since.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.with_timezone(&Utc));
        let for_good = since.is_some_and(|since| Utc::now() - since >= chrono::Duration::hours(CLEAN_HOURS));
        if !self.phase().settled() || for_good && !self.status.state().outlasts_the_target() {
            self.settle(Reason::Clean, GONE);
            self.status.seed = None;
        }
        let Some(since) = since else {
            self.status.unobserved_since = Some(now());
            let note = format!("The target is no longer observed, the remediation is removed after {FORGET_DAYS} days unless it returns");
            self.ctx.event(self.remediation, false, "Unobserved", &note).await;
            return self.save(Some(Duration::from_secs(6 * 3600))).await;
        };
        let left = since + chrono::Duration::days(FORGET_DAYS) - Utc::now();
        if let Ok(left) = left.to_std()
            && !left.is_zero()
        {
            return self.save(Some(left.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600)))).await;
        }
        if self.watched().await? {
            return self.save(Some(Duration::from_secs(6 * 3600))).await;
        }
        info!(remediation = %self.name, "target is no longer observed");
        if self.policy.spec.mode(ActionKind::Exception) != Mode::Disabled
            && let Err(error) = actions::withdraw_exception(self.ctx, &self.name).await
        {
            warn!(remediation = %self.name, "{error:#}");
        }
        self.ctx.api::<Remediation>().delete(&self.name, &DeleteParams::default()).await?;
        Ok(Action::await_change())
    }

    async fn save(mut self, wait: Option<Duration>) -> Result<Action> {
        self.cancel_build().await?;
        if !self.status.refreshing {
            self.status.proposed_decision = None;
        }
        let news = self.remember();
        self.status.since = status::since(&self.before, &self.status, now());
        if self.status != self.before {
            self.status.updated_at = Some(now());
            self.ctx.apply_status::<Remediation, _>(&self.name, &self.status).await?;
            if self.before.reason != self.status.reason {
                self.report(news).await;
            }
            if let Some(notice) = &self.notice {
                notifiers::notify(self.ctx, self.policy, notice).await;
            }
        }
        Ok(Action::requeue(wait.unwrap_or_else(|| self.rest())))
    }

    async fn report(&self, news: bool) {
        let state = self.status.state();
        log::state_changed(&self.name, &self.remediation.spec.target, self.before.reason, &self.status, news);
        self.ctx.event(self.remediation, state.warns(), &format!("{state:?}"), self.status.message.as_deref().unwrap_or_default()).await;
        let action = self.status.decision.as_ref().map(|decision| format!("{:?}", decision.action)).unwrap_or_default();
        let labels = TransitionLabels { phase: format!("{:?}", state.phase()), reason: format!("{state:?}"), action };
        self.ctx.metrics.transitions.get_or_create(&labels).inc();
    }

    fn rest(&self) -> Duration {
        if !self.phase().settled() {
            return Duration::from_secs(900);
        }
        let next = self.status.next_evaluation.as_deref().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        let until = next.map_or(Duration::from_secs(3600), |at| (at.with_timezone(&Utc) - Utc::now()).to_std().unwrap_or_default());
        until.clamp(Duration::from_secs(60), Duration::from_secs(6 * 3600))
    }
}

#[cfg(test)]
mod tests;
