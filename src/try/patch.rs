use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use tracing::info;

use crate::api::{Patch, PatchPhase, PatchStatus};
use crate::base::{Error, current, now};
use crate::context::Context;

use crate::modules::patchers;
use crate::base::retry;
use crate::r#try::log;

const POLL: Duration = Duration::from_secs(60);

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Patch>(), watcher::Config::default())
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

fn finished(phase: PatchPhase) -> bool {
    matches!(phase, PatchPhase::Succeeded | PatchPhase::NothingToPatch | PatchPhase::Failed)
}

fn resume(patch: &Patch) -> Option<PatchStatus> {
    match patch.status.clone().filter(|status| current(patch, status.observed_generation)) {
        Some(status) if finished(status.phase) => None,
        Some(status) => Some(status),
        None => Some(PatchStatus::default()),
    }
}

fn scheduled(previous: Option<&PatchStatus>, next: PatchStatus, now: DateTime<Utc>) -> Option<PatchStatus> {
    if previous == Some(&next) {
        return None;
    }
    let retry_at = if finished(next.phase) { None } else { retry::after(now, POLL) };
    Some(PatchStatus { retry_at, ..next })
}

async fn advance(ctx: &Context, patch: &Patch) -> anyhow::Result<Action> {
    let Some(status) = resume(patch) else {
        return Ok(Action::await_change());
    };
    if let Some(wait) = retry::remaining(status.retry_at.as_deref(), Utc::now()) {
        return Ok(Action::requeue(wait));
    }
    let policy = ctx.policy().await?;
    let (next, patcher) = match patchers::select(&policy) {
        Some(patcher) => {
            let resumed = Patch { status: Some(status), ..patch.clone() };
            (patcher.advance(ctx, &ctx.scans, &policy, &resumed).await?, patcher.name())
        }
        None => {
            let failed = PatchStatus { phase: PatchPhase::Failed, message: Some("patching is not configured".into()), completed_at: Some(now()), ..status };
            (failed, "none")
        }
    };
    let next = PatchStatus { observed_generation: patch.metadata.generation, ..next };
    if let Some(next) = scheduled(patch.status.as_ref(), next.clone(), Utc::now()) {
        let name = patch.name_any();
        ctx.apply_status::<Patch, _>(&name, &next).await?;
        let from = patch.status.as_ref().map(|status| status.phase);
        if from != Some(next.phase) {
            let message = next.message.clone().unwrap_or_default();
            info!(patch = %name, patcher, phase = ?next.phase, %message, "patch changed phase");
            let target = ctx.target_of(&patch.spec.remediation).await;
            log::patch_phase(&target, patch, patcher, from, &next);
            ctx.event(patch, next.phase == PatchPhase::Failed, &format!("{:?}", next.phase), &message).await;
        }
    }
    Ok(if finished(next.phase) { Action::await_change() } else { Action::requeue(POLL) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ImageTarget, PatchSpec};

    fn patch(generation: i64, status: Option<PatchStatus>) -> Patch {
        let base = ImageTarget { name: "ghcr.io/example/catalog".into(), tag: Some("3.2.0".into()), digest: None };
        let mut patch = Patch::new("catalog-0a1b2c3d4e", PatchSpec { remediation: "catalog-0a1b2c3d4e".into(), base, target: "ghcr.io/x/catalog:3.2.0-patched".into() });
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
        for phase in [PatchPhase::Succeeded, PatchPhase::NothingToPatch, PatchPhase::Failed] {
            assert_eq!(resume(&patch(2, status(phase, 2))), None);
            assert_eq!(resume(&patch(3, status(phase, 2))), Some(PatchStatus::default()));
        }
    }

    #[test]
    fn changed_spec_restarts_a_running_patch() {
        assert_eq!(resume(&patch(3, status(PatchPhase::Scanning, 2))), Some(PatchStatus::default()));
    }

    #[test]
    fn a_changed_status_carries_its_next_poll() {
        let now = DateTime::parse_from_rfc3339("2026-12-10T10:01:00Z").unwrap().with_timezone(&Utc);
        let building = status(PatchPhase::Building, 2).unwrap();
        let written = scheduled(None, building, now).unwrap();
        assert_eq!(written.retry_at.as_deref(), Some("2026-12-10T10:02:00Z"));
        assert_eq!(retry::remaining(written.retry_at.as_deref(), now), Some(POLL));
        assert_eq!(scheduled(Some(&written), written.clone(), now), None);
        let done = PatchStatus { phase: PatchPhase::Succeeded, ..written.clone() };
        assert_eq!(scheduled(Some(&written), done, now).unwrap().retry_at, None);
    }
}
