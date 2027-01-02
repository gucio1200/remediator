mod queue;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{Action, Config as ControllerConfig, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{Patch, PatchPhase, PatchStatus, PatchWait, RemediationPolicy};
use crate::base::metrics::ResultLabel;
use crate::base::{Error, current, retry};
use crate::context::Context;
use crate::modules::patchers::{self, Patcher};
use crate::r#try::log;
use crate::tools::unavailable::unavailable;

const POLL: Duration = Duration::from_secs(60);
const PAUSES: [Duration; 2] = [Duration::from_secs(3600), Duration::from_secs(6 * 3600)];

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Patch>(), watcher::Config::default())
        .with_config(ControllerConfig::default().concurrency(1))
        .run(reconcile, retry::error_policy::<Patch, _>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(patch: Arc<Patch>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = advance(&ctx, &patch).await;
    ctx.metrics.reconciled("patch", result.is_ok());
    if result.is_ok() {
        retry::recovered(patch.as_ref());
    }
    Ok(result?)
}

fn resume(patch: &Patch) -> Option<PatchStatus> {
    match patch.status.clone().filter(|status| current(patch, status.observed_generation)) {
        Some(status) if status.phase.finished() => None,
        Some(status) => Some(status),
        None => Some(PatchStatus::default()),
    }
}

fn held(status: &PatchStatus, waiting_for: PatchWait, message: String, now: DateTime<Utc>, wait: Duration) -> PatchStatus {
    PatchStatus { phase: PatchPhase::Pending, waiting_for: Some(waiting_for), message: Some(message), retry_at: retry::after(now, wait), ..status.clone() }
}

fn postponed(status: &PatchStatus, error: &anyhow::Error, now: DateTime<Utc>) -> PatchStatus {
    let wait = unavailable(error).and_then(|cause| cause.wait).unwrap_or_default().max(5 * POLL);
    PatchStatus { message: Some(format!("{error:#}")), retry_at: retry::after(now, wait), ..status.clone() }
}

fn tried(failed: PatchStatus, now: DateTime<Utc>) -> PatchStatus {
    let Some(pause) = PAUSES.get(failed.failures as usize) else {
        return failed;
    };
    let retry_at = retry::after(now, *pause);
    let (failures, attempts) = (failed.failures + 1, PAUSES.len() + 1);
    let next = retry_at.as_deref().unwrap_or_default();
    let message = format!("Attempt {failures} of {attempts} failed, the next one starts at {next}: {}", failed.message.unwrap_or_default());
    PatchStatus { phase: PatchPhase::Pending, waiting_for: Some(PatchWait::Retry), message: Some(message), failures, retry_at, job: None, completed_at: None, ..failed }
}

fn ended(next: &PatchStatus) -> Option<PatchPhase> {
    let result = if next.waiting_for == Some(PatchWait::Retry) { PatchPhase::Failed } else { next.phase };
    result.finished().then_some(result)
}

fn changed(previous: Option<&PatchStatus>, next: &PatchStatus) -> bool {
    previous != Some(&PatchStatus { retry_at: previous.and_then(|status| status.retry_at.clone()), ..next.clone() })
}

async fn step(ctx: &Context, policy: &RemediationPolicy, patcher: &dyn Patcher, patch: &Patch, status: PatchStatus) -> anyhow::Result<PatchStatus> {
    if status.phase == PatchPhase::Pending
        && let Some(waiting) = queue::wait(ctx, policy, patch, &status).await?
    {
        return Ok(waiting);
    }
    let publishes = policy.spec.patching.as_ref().is_some_and(|patching| !patching.package_workflow.is_empty());
    let forge = if publishes { Some(ctx.forge(policy).await?) } else { None };
    let resumed = Patch { status: Some(PatchStatus { waiting_for: None, ..status }), ..patch.clone() };
    let next = patcher.advance(ctx, &ctx.scans, forge.as_deref(), policy, &resumed).await?;
    let built = next.phase == PatchPhase::Failed && next.job.is_some();
    Ok(if built { tried(next, Utc::now()) } else { next })
}

async fn advance(ctx: &Context, patch: &Patch) -> anyhow::Result<Action> {
    let Some(status) = resume(patch) else {
        return Ok(Action::await_change());
    };
    if let Some(wait) = retry::remaining(status.retry_at.as_deref(), Utc::now()) {
        return Ok(Action::requeue(wait));
    }
    let status = PatchStatus { retry_at: None, ..status };
    let policy = ctx.policy().await?;
    let (next, patcher) = match patchers::select(&policy) {
        Some(patcher) => match step(ctx, &policy, patcher.as_ref(), patch, status.clone()).await {
            Ok(next) => (next, patcher.name()),
            Err(error) => {
                let postponed = PatchStatus { observed_generation: patch.metadata.generation, ..postponed(&status, &error, Utc::now()) };
                ctx.apply_status::<Patch, _>(&patch.name_any(), &postponed).await?;
                return Err(error);
            }
        },
        None => (held(&status, PatchWait::Settings, "Waiting for spec.patching in the policy".into(), Utc::now(), POLL), "none"),
    };
    let retry_at = if next.phase.finished() { None } else { next.retry_at.or_else(|| retry::after(Utc::now(), POLL)) };
    let next = PatchStatus { observed_generation: patch.metadata.generation, retry_at, ..next };
    if changed(patch.status.as_ref(), &next) {
        let name = patch.name_any();
        ctx.apply_status::<Patch, _>(&name, &next).await?;
        let from = patch.status.as_ref().map(|status| status.phase);
        let trouble = next.phase == PatchPhase::Failed || matches!(next.waiting_for, Some(PatchWait::Retry | PatchWait::Settings));
        if from != Some(next.phase) || trouble && patch.status.as_ref().is_some_and(|status| status.waiting_for != next.waiting_for) {
            let message = next.message.clone().unwrap_or_default();
            info!(patch = %name, patcher, phase = ?next.phase, %message, "patch changed phase");
            let target = ctx.target_of(&patch.spec.remediation).await;
            log::patch_phase(&target, patch, patcher, from, &next);
            ctx.event(patch, trouble, &format!("{:?}", next.phase), &message).await;
            if let Some(result) = ended(&next) {
                ctx.metrics.patches.get_or_create(&ResultLabel { result: format!("{result:?}") }).inc();
            }
        }
    }
    Ok(match retry::remaining(next.retry_at.as_deref(), Utc::now()) {
        Some(wait) => Action::requeue(wait),
        None => Action::await_change(),
    })
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::api::{ImageTarget, PatchSpec};
    use crate::tools::unavailable::Unavailable;

    fn patch(generation: i64, status: Option<PatchStatus>) -> Patch {
        let base = ImageTarget { name: "ghcr.io/example/catalog".into(), tag: Some("3.2.0".into()), digest: None };
        let mut patch = Patch::new("catalog-0a1b2c3d4e", PatchSpec { remediation: "catalog-0a1b2c3d4e".into(), base, target: "ghcr.io/x/catalog:3.2.0-patched".into(), ..PatchSpec::default() });
        patch.metadata.generation = Some(generation);
        patch.status = status;
        patch
    }

    fn status(phase: PatchPhase, observed: i64) -> Option<PatchStatus> {
        Some(PatchStatus { phase, observed_generation: Some(observed), started_at: Some("2026-12-10T10:00:00Z".into()), ..PatchStatus::default() })
    }

    #[test]
    fn new_patches_start_pending() {
        assert_eq!(resume(&patch(1, None)), Some(PatchStatus::default()));
    }

    #[test]
    fn running_patches_continue_from_their_status() {
        let resumed = resume(&patch(2, status(PatchPhase::Building, 2))).unwrap();
        assert_eq!(resumed.phase, PatchPhase::Building);
        assert_eq!(resumed.started_at.as_deref(), Some("2026-12-10T10:00:00Z"));
    }

    #[test]
    fn finished_patches_wait_for_a_spec_change() {
        for phase in [PatchPhase::Succeeded, PatchPhase::NothingToPatch, PatchPhase::Unsupported, PatchPhase::Failed] {
            assert_eq!(resume(&patch(2, status(phase, 2))), None);
            assert_eq!(resume(&patch(3, status(phase, 2))), Some(PatchStatus::default()));
        }
    }

    #[test]
    fn changed_spec_restarts_a_running_patch() {
        assert_eq!(resume(&patch(3, status(PatchPhase::Scanning, 2))), Some(PatchStatus::default()));
    }

    fn now() -> DateTime<Utc> {
        retry::parsed("2026-12-10T10:01:00Z").unwrap()
    }

    #[test]
    fn only_a_new_poll_time_is_not_a_change() {
        let building = status(PatchPhase::Building, 2).unwrap();
        assert!(changed(None, &building));
        assert!(!changed(Some(&building), &building));
        let later = PatchStatus { retry_at: retry::after(now(), POLL), ..building.clone() };
        assert!(!changed(Some(&building), &later));
        assert!(!changed(Some(&later), &building));
        assert!(changed(Some(&later), &PatchStatus { message: Some("runs".into()), ..later.clone() }));
    }

    #[test]
    fn a_failed_build_is_tried_three_times() {
        let failed = PatchStatus { phase: PatchPhase::Failed, message: Some("the Job builds/a failed: timeout".into()), job: Some("builds/a".into()), ..status(PatchPhase::Failed, 2).unwrap() };
        let first = tried(failed.clone(), now());
        assert_eq!((first.phase, first.waiting_for, first.failures, first.job.as_deref()), (PatchPhase::Pending, Some(PatchWait::Retry), 1, None));
        assert_eq!(first.message.as_deref(), Some("Attempt 1 of 3 failed, the next one starts at 2026-12-10T11:01:00Z: the Job builds/a failed: timeout"));
        assert_eq!(first.retry_at.as_deref(), Some("2026-12-10T11:01:00Z"));
        assert_eq!((first.started_at.as_ref(), ended(&first)), (failed.started_at.as_ref(), Some(PatchPhase::Failed)));
        let second = tried(PatchStatus { failures: 1, ..failed.clone() }, now());
        assert_eq!((second.failures, second.retry_at.as_deref()), (2, Some("2026-12-10T16:01:00Z")));
        let last = PatchStatus { failures: 2, ..failed };
        assert_eq!((tried(last.clone(), now()), ended(&last)), (last.clone(), Some(PatchPhase::Failed)));
    }

    #[test]
    fn an_error_is_shown_and_tried_again_later() {
        let waiting = PatchStatus { waiting_for: Some(PatchWait::PullRequest), failures: 1, ..status(PatchPhase::Pending, 2).unwrap() };
        let next = postponed(&waiting, &anyhow::anyhow!("connection refused").context("list the patches"), now());
        let expected = PatchStatus { message: Some("list the patches: connection refused".into()), retry_at: Some("2026-12-10T10:06:00Z".into()), ..waiting.clone() };
        assert_eq!(next, expected);
        let limited = Unavailable::new("the code host", "too many requests", Some(Duration::from_secs(1800)));
        assert_eq!(postponed(&waiting, &limited.into(), now()).retry_at.as_deref(), Some("2026-12-10T10:31:00Z"));
    }

    #[test]
    fn a_waiting_patch_names_what_it_waits_for() {
        let waiting = held(&PatchStatus { failures: 1, ..PatchStatus::default() }, PatchWait::Build, "Waiting for another build to finish".into(), now(), POLL);
        assert_eq!((waiting.phase, waiting.waiting_for, waiting.failures, ended(&waiting)), (PatchPhase::Pending, Some(PatchWait::Build), 1, None));
        assert_eq!([PatchPhase::Building, PatchPhase::Scanning].map(|phase| ended(&status(phase, 1).unwrap())), [None, None]);
        assert_eq!(ended(&status(PatchPhase::NothingToPatch, 1).unwrap()), Some(PatchPhase::NothingToPatch));
        assert_eq!(retry::remaining(waiting.retry_at.as_deref(), now()), Some(POLL));
        assert_eq!(retry::remaining(waiting.retry_at.as_deref(), now() + TimeDelta::minutes(1)), None);
    }
}
