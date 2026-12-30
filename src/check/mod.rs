mod baseline;
mod blame;
mod expected;
mod facts;
mod inspect;
mod late;
pub mod live;
pub mod log;
mod logs;
mod observe;
mod pages;
mod pull_request;
mod signals;
mod verdict;
mod webhooks;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{GateCheck, Verification, VerificationPhase, VerificationSpec, VerificationStatus, WorkloadRef};
use crate::base::metrics::ResultLabel;
use crate::base::{Error, current, retry};
use crate::context::Context;

use baseline::record;
use expected::{content, delivered, matching};
use observe::observe;
use pull_request::{Step, fate, forget, resume, step_for, take};
use signals::parse_time;
use verdict::judge;

const POLL: Duration = Duration::from_secs(60);
const BASELINE_POLL: Duration = Duration::from_secs(300);
const CONCURRENCY: u16 = 4;
const LAG: TimeDelta = TimeDelta::seconds(60);
const DEFAULT_DEADLINE_MINUTES: u32 = 30;
const DEFAULT_SOAK_MINUTES: u32 = 10;
const UNCHECKED: &str = "so its rollout was not checked";

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Verification>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(CONCURRENCY))
        .run(reconcile, retry::error_policy::<Verification, _>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(verification: Arc<Verification>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = verify(&ctx, &verification).await;
    ctx.metrics.reconciled("verification", result.is_ok());
    if result.is_ok() {
        retry::recovered(verification.as_ref());
    }
    Ok(result?)
}

async fn verify(ctx: &Context, verification: &Verification) -> anyhow::Result<Action> {
    let now = Utc::now();
    let Some(previous) = resume(verification, now) else {
        return Ok(Action::await_change());
    };
    if let Some(wait) = retry::remaining(previous.retry_at.as_deref(), now) {
        return Ok(Action::requeue(wait));
    }
    let policy = ctx.policy().await?;
    let spec = &verification.spec;
    let days = policy.spec.limits.verification_watch_days;
    let (status, wait) = if previous.phase == VerificationPhase::Passed {
        late::look(ctx, spec, previous, days, now).await
    } else if spec.merged_sha.is_empty() {
        match step_for(fate(ctx, spec).await, spec, now) {
            Step::Record => {
                let baseline = record(ctx, &policy, verification, previous.baseline.as_ref(), now).await;
                let message = format!("waiting for the merge, baseline recorded at {}", baseline.at);
                (VerificationStatus { phase: VerificationPhase::Pending, message: Some(message), baseline: Some(baseline), ..previous }, Some(BASELINE_POLL))
            }
            Step::Forget(reason) => {
                forget(ctx, verification, reason).await?;
                return Ok(Action::await_change());
            }
            Step::Wait(wait) => return Ok(Action::requeue(wait)),
            Step::Take(sha) => {
                take(ctx, verification, &sha).await?;
                return Ok(Action::await_change());
            }
            Step::Settle(reason) => (VerificationStatus { phase: VerificationPhase::Inconclusive, message: Some(reason), completed_at: Some(stamp(now)), ..previous }, None),
        }
    } else {
        let delivered = delivered(ctx, &policy, &spec.proposal).await;
        let baseline = match previous.baseline.clone() {
            Some(baseline) => matching(baseline, delivered.as_ref().map(content).as_deref()),
            None => record(ctx, &policy, verification, None, now).await,
        };
        let previous = VerificationStatus { baseline: Some(baseline), ..previous };
        let facts = observe(ctx, &policy, verification, delivered.as_ref(), &previous, now).await;
        let judged = late::begin(judge(&previous, facts, spec, now), delivered.as_ref(), days, now);
        let wait = if judged.phase == VerificationPhase::Running { Some(POLL) } else { judged.watch.as_ref().map(|_| late::PAUSE) };
        (judged, wait)
    };
    let status = VerificationStatus { observed_generation: verification.metadata.generation, ..status };
    if let Some(status) = scheduled(verification.status.as_ref(), status, wait, now) {
        ctx.apply_status::<Verification, _>(&verification.name_any(), &status).await?;
        report(ctx, verification, &status).await;
    }
    Ok(wait.map_or_else(Action::await_change, Action::requeue))
}

fn scheduled(previous: Option<&VerificationStatus>, status: VerificationStatus, wait: Option<Duration>, now: DateTime<Utc>) -> Option<VerificationStatus> {
    if previous == Some(&status) {
        return None;
    }
    Some(VerificationStatus { retry_at: wait.and_then(|wait| retry::after(now, wait)), ..status })
}

async fn report(ctx: &Context, verification: &Verification, status: &VerificationStatus) {
    let earlier = verification.status.as_ref().filter(|earlier| current(verification, earlier.observed_generation));
    let checks: Vec<&GateCheck> =
        status.checks.iter().filter(|check| earlier.and_then(|earlier| earlier.checks.iter().find(|old| old.name == check.name)).map(|old| old.passed) != Some(check.passed)).collect();
    let from = earlier.map(|earlier| earlier.phase);
    if checks.is_empty() && from == Some(status.phase) {
        return;
    }
    let target = ctx.target_of(&verification.spec.remediation).await;
    for check in checks {
        log::verification_check(&target, verification, check);
    }
    if from == Some(status.phase) {
        return;
    }
    let name = verification.name_any();
    let message = status.message.clone().unwrap_or_default();
    info!(verification = %name, phase = ?status.phase, %message, "verification changed phase");
    log::verification_phase(&target, verification, from, status);
    let warning = matches!(status.phase, VerificationPhase::Failed | VerificationPhase::Inconclusive);
    ctx.event(verification, warning, &format!("{:?}", status.phase), &message).await;
    if status.phase.finished() {
        log::verification_verdict(&target, verification, status);
        ctx.metrics.verifications.get_or_create(&ResultLabel { result: format!("{:?}", status.phase) }).inc();
    }
}

fn deadline(minutes: u32) -> u32 {
    if minutes == 0 { DEFAULT_DEADLINE_MINUTES } else { minutes }
}

fn deadline_of(status: &VerificationStatus, spec: &VerificationSpec, watched_since: DateTime<Utc>, now: DateTime<Utc>) -> DateTime<Utc> {
    let from = status.applied_at.as_deref().or(status.started_at.as_deref()).and_then(parse_time).unwrap_or(now);
    from.max(watched_since) + TimeDelta::minutes(i64::from(deadline(spec.deadline_minutes)))
}

fn soak_of(spec: &VerificationSpec) -> TimeDelta {
    TimeDelta::minutes(i64::from(if spec.soak_minutes == 0 { DEFAULT_SOAK_MINUTES } else { spec.soak_minutes }))
}

fn plural(count: usize, one: &str, many: &str) -> String {
    if count == 1 { format!("1 {one}") } else { format!("{count} {many}") }
}

fn label(workload: &WorkloadRef) -> String {
    format!("{} {}/{}", workload.kind, workload.namespace, workload.name)
}

pub fn unique(workloads: &[WorkloadRef]) -> Vec<WorkloadRef> {
    let distinct: BTreeSet<WorkloadRef> = workloads.iter().map(|workload| WorkloadRef { container: None, ..workload.clone() }).collect();
    distinct.into_iter().collect()
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests;
