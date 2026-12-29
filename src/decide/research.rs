use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{self, Action, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{Research, ResearchStatus, StepPhase};
use crate::base::{Error, current, now, retry};
use crate::context::Context;
use crate::decide::{investigate, log};
use crate::tools::unavailable::{Unavailable, WAITING, unavailable};

const STARTED: &str = "Collecting evidence";
const ATTEMPTS: u32 = 5;
const PAUSE: Duration = Duration::from_secs(60);
const RETRY_DELAY: Duration = Duration::from_secs(60);
const RETRY_LIMIT: Duration = Duration::from_secs(15 * 60);

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Research>(), watcher::Config::default())
        .with_config(controller::Config::default().concurrency(2))
        .run(reconcile, retry::error_policy::<Research, _>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(object: Arc<Research>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = refresh(&ctx, &object).await;
    ctx.metrics.reconciled("research", result.is_ok());
    match &result {
        Ok(_) => retry::recovered(object.as_ref()),
        Err(error) => ctx.event(object.as_ref(), true, "Retrying", &format!("Research will be retried: {error:#}")).await,
    }
    Ok(result?)
}

fn outdated(research: &Research) -> bool {
    if research.metadata.deletion_timestamp.is_some() {
        return false;
    }
    match &research.status {
        None => true,
        Some(status) => !current(research, status.observed_generation) || matches!(status.phase, StepPhase::Pending | StepPhase::Running),
    }
}

fn started(generation: Option<i64>) -> ResearchStatus {
    ResearchStatus { observed_generation: generation, phase: StepPhase::Running, message: Some(STARTED.into()), ..ResearchStatus::default() }
}

async fn refresh(ctx: &Context, cached: &Research) -> anyhow::Result<Action> {
    if !outdated(cached) {
        return Ok(Action::await_change());
    }
    let name = cached.name_any();
    let latest = ctx.api::<Research>().get_opt(&name).await.with_context(|| format!("read research {name}"))?;
    let Some(object) = latest.filter(outdated) else {
        return Ok(Action::await_change());
    };
    if let Some(wait) = remaining(&object, Utc::now()) {
        return Ok(Action::requeue(wait));
    }
    let previous = resumed(&object);
    let attempts = match previous {
        Some(status) => status.attempts,
        None => {
            ctx.apply_status::<Research, _>(&name, &started(object.metadata.generation)).await?;
            0
        }
    };
    let quiet = previous.is_some_and(paused);
    if !quiet {
        log::research_started(&object, attempts + 1);
    }
    let started_at = Instant::now();
    let investigated = {
        let _active = Active::new(ctx);
        investigate::investigate(ctx, &object).await
    };
    let attempt = Attempt { ctx, object: &object, name: &name, attempts, quiet, elapsed: started_at.elapsed() };
    match investigated {
        Ok(status) => attempt.finish(status).await,
        Err(error) => match unavailable(&error) {
            Some(cause) => attempt.wait(cause).await,
            None => attempt.retry(error).await,
        },
    }
}

struct Attempt<'a> {
    ctx: &'a Context,
    object: &'a Research,
    name: &'a str,
    attempts: u32,
    quiet: bool,
    elapsed: Duration,
}

impl Attempt<'_> {
    async fn finish(&self, mut status: ResearchStatus) -> anyhow::Result<Action> {
        status.observed_generation = self.object.metadata.generation;
        status.completed_at = Some(now());
        self.save(&status).await?;
        let outcome = if status.phase == StepPhase::Failed { "failed" } else { "completed" };
        self.ctx.metrics.researched(outcome, self.elapsed);
        self.log(outcome, &status);
        info!(research = %self.name, phase = ?status.phase, options = status.option_count, "research finished");
        Ok(Action::await_change())
    }

    async fn wait(&self, cause: &Unavailable) -> anyhow::Result<Action> {
        let status = waiting(self.object.metadata.generation, self.attempts, cause, Utc::now());
        self.save(&status).await?;
        if !self.quiet {
            self.log("waiting", &status);
        }
        Ok(Action::requeue(pause(cause)))
    }

    async fn retry(&self, error: anyhow::Error) -> anyhow::Result<Action> {
        let status = retried(self.object.metadata.generation, self.attempts + 1, &error, Utc::now());
        self.save(&status).await?;
        let outcome = if status.phase == StepPhase::Failed { "gave-up" } else { "retry" };
        self.ctx.metrics.researched(outcome, self.elapsed);
        self.log(outcome, &status);
        if status.phase == StepPhase::Failed {
            info!(research = %self.name, attempts = status.attempts, "research gave up");
            return Ok(Action::await_change());
        }
        Err(error)
    }

    async fn save(&self, status: &ResearchStatus) -> anyhow::Result<()> {
        self.ctx.apply_status::<Research, _>(self.name, status).await
    }

    fn log(&self, outcome: &str, status: &ResearchStatus) {
        log::research_finished(self.object, outcome, self.attempts + 1, status, self.elapsed);
    }
}

struct Active<'a>(&'a Context);

impl<'a> Active<'a> {
    fn new(ctx: &'a Context) -> Active<'a> {
        ctx.metrics.research_active.inc();
        Active(ctx)
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.metrics.research_active.dec();
    }
}

fn paused(status: &ResearchStatus) -> bool {
    status.message.as_deref().is_some_and(|message| message.starts_with(WAITING))
}

fn pause(cause: &Unavailable) -> Duration {
    cause.wait.unwrap_or(PAUSE)
}

fn resumed(research: &Research) -> Option<&ResearchStatus> {
    research.status.as_ref().filter(|status| status.phase == StepPhase::Running && status.observed_generation == research.metadata.generation)
}

fn remaining(research: &Research, now: DateTime<Utc>) -> Option<Duration> {
    retry::remaining(resumed(research)?.retry_at.as_deref(), now)
}

fn backoff(attempts: u32) -> Duration {
    RETRY_DELAY.saturating_mul(2u32.saturating_pow(attempts.saturating_sub(1))).min(RETRY_LIMIT)
}

fn waiting(generation: Option<i64>, attempts: u32, cause: &Unavailable, now: DateTime<Utc>) -> ResearchStatus {
    ResearchStatus {
        observed_generation: generation,
        phase: StepPhase::Running,
        message: Some(cause.to_string()),
        attempts,
        retry_at: retry::after(now, pause(cause)),
        ..ResearchStatus::default()
    }
}

fn retried(generation: Option<i64>, attempts: u32, error: &anyhow::Error, now: DateTime<Utc>) -> ResearchStatus {
    let failed = attempts >= ATTEMPTS;
    ResearchStatus {
        observed_generation: generation,
        phase: if failed { StepPhase::Failed } else { StepPhase::Running },
        message: Some(format!("Attempt {attempts} of {ATTEMPTS} failed: {error:#}")),
        attempts,
        completed_at: failed.then(|| retry::stamp(now)),
        retry_at: if failed { None } else { retry::after(now, backoff(attempts)) },
        ..ResearchStatus::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ResearchSpec, Target};
    use chrono::TimeDelta;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;

    fn research(generation: Option<i64>, status: Option<ResearchStatus>) -> Research {
        let mut object = Research::new("catalog-0a1b2c3d4e", ResearchSpec { remediation: "catalog-0a1b2c3d4e".into(), target: Target::image("ghcr.io/example/catalog"), seed: "abc".into(), ..ResearchSpec::default() });
        object.metadata.generation = generation;
        object.status = status;
        object
    }

    fn status(generation: i64, phase: StepPhase) -> Option<ResearchStatus> {
        Some(ResearchStatus { observed_generation: Some(generation), phase, ..ResearchStatus::default() })
    }

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc) + TimeDelta::seconds(seconds)
    }

    #[test]
    fn works_on_new_changed_and_interrupted_research() {
        assert!(outdated(&research(Some(1), None)));
        assert!(outdated(&research(Some(2), status(1, StepPhase::Completed))));
        assert!(outdated(&research(Some(2), status(2, StepPhase::Running))));
        assert!(outdated(&research(Some(2), status(2, StepPhase::Pending))));
        assert!(!outdated(&research(Some(2), status(2, StepPhase::Completed))));
        assert!(!outdated(&research(Some(2), status(2, StepPhase::Failed))));
        let mut deleted = research(Some(1), None);
        deleted.metadata.deletion_timestamp = Some(serde_json::from_value::<Time>(serde_json::json!("2026-12-10T10:00:00Z")).unwrap());
        assert!(!outdated(&deleted));
    }

    #[test]
    fn running_status_resets_results() {
        let running = started(Some(3));
        assert_eq!(running.phase, StepPhase::Running);
        assert_eq!(running.observed_generation, Some(3));
        assert_eq!(running.message.as_deref(), Some(STARTED));
        assert!(running.options.is_empty() && running.locations.is_empty() && running.evidence_hash.is_none());
        assert!(running.retry_at.is_none());
    }

    #[test]
    fn failures_retry_and_then_settle() {
        let error = anyhow::anyhow!("GitHub is unreachable");
        let first = retried(Some(4), 1, &error, at(0));
        assert_eq!(first.phase, StepPhase::Running);
        assert_eq!(first.attempts, 1);
        assert!(first.completed_at.is_none());
        assert_eq!(first.retry_at, Some(retry::stamp(at(60))));
        assert!(outdated(&research(Some(4), Some(first))));
        let last = retried(Some(4), ATTEMPTS, &error, at(0));
        assert_eq!(last.phase, StepPhase::Failed);
        assert_eq!(last.message.as_deref(), Some("Attempt 5 of 5 failed: GitHub is unreachable"));
        assert_eq!(last.completed_at, Some(retry::stamp(at(0))));
        assert!(last.retry_at.is_none());
        assert!(!outdated(&research(Some(4), Some(last))));
    }

    #[test]
    fn retries_back_off_up_to_a_limit() {
        let error = anyhow::anyhow!("GitHub is unreachable");
        let schedule: Vec<Option<String>> = (1..=ATTEMPTS).map(|attempts| retried(Some(4), attempts, &error, at(0)).retry_at).collect();
        assert_eq!(schedule, vec![Some(retry::stamp(at(60))), Some(retry::stamp(at(120))), Some(retry::stamp(at(240))), Some(retry::stamp(at(480))), None]);
        assert_eq!(backoff(0), RETRY_DELAY);
        assert_eq!(backoff(4), Duration::from_secs(480));
        assert_eq!(backoff(5), RETRY_LIMIT);
        assert_eq!(backoff(u32::MAX), RETRY_LIMIT);
    }

    #[test]
    fn a_scheduled_retry_waits_until_it_is_due() {
        let error = anyhow::anyhow!("GitHub is unreachable");
        let retry = retried(Some(4), 2, &error, at(0));
        assert_eq!(remaining(&research(Some(4), Some(retry.clone())), at(1)), Some(Duration::from_secs(119)));
        assert_eq!(remaining(&research(Some(4), Some(retry.clone())), at(120)), None);
        assert_eq!(remaining(&research(Some(4), Some(retry.clone())), at(600)), None);
        assert_eq!(remaining(&research(Some(5), Some(retry.clone())), at(1)), None);
        let failed = ResearchStatus { phase: StepPhase::Failed, ..retry.clone() };
        assert_eq!(remaining(&research(Some(4), Some(failed)), at(1)), None);
        let unreadable = ResearchStatus { retry_at: Some("soon".into()), ..retry };
        assert_eq!(remaining(&research(Some(4), Some(unreadable)), at(1)), None);
        assert_eq!(remaining(&research(Some(4), Some(started(Some(4)))), at(1)), None);
        assert_eq!(remaining(&research(Some(4), None), at(1)), None);
    }

    #[test]
    fn a_missing_database_waits_without_using_an_attempt() {
        let error = anyhow::Error::new(Unavailable::database("unable to download db: connection reset by peer")).context("scanning ghcr.io/example/app:1");
        let cause = unavailable(&error).expect("the database error is found");
        let status = waiting(Some(4), 2, cause, at(0));
        assert_eq!(status.phase, StepPhase::Running);
        assert_eq!(status.attempts, 2);
        assert_eq!(status.message.as_deref(), Some("Waiting for the vulnerability database: unable to download db: connection reset by peer"));
        assert!(paused(&status));
        assert!(!paused(&retried(Some(4), 1, &anyhow::anyhow!("GitHub is unreachable"), at(0))));
        assert!(!paused(&started(Some(4))));
        assert!(status.completed_at.is_none());
        assert_eq!(status.retry_at, Some(retry::stamp(at(60))));
        assert_eq!(remaining(&research(Some(4), Some(status.clone())), at(45)), Some(Duration::from_secs(15)));
        assert!(outdated(&research(Some(4), Some(status))));
        assert!(unavailable(&anyhow::anyhow!("GitHub is unreachable")).is_none());
    }

    #[test]
    fn a_used_up_request_limit_waits_for_its_reset() {
        let cause = Unavailable::new("the code host", "the request limit is used up", Some(Duration::from_secs(2700)));
        let status = waiting(Some(4), 2, &cause, at(0));
        assert_eq!((status.phase, status.attempts), (StepPhase::Running, 2));
        assert!(paused(&status));
        assert_eq!(status.retry_at, Some(retry::stamp(at(2700))));
        assert_eq!(pause(&cause), Duration::from_secs(2700));
    }
}
