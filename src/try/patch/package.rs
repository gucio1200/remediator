use anyhow::Result;
use chrono::{DateTime, TimeDelta, Utc};

use super::{POLL, held, tried};
use crate::api::{Patch, PatchPhase, PatchStatus, PatchWait, PatchingSpec, RemediationPolicy};
use crate::base::retry;
use crate::context::Context;
use crate::modules::forges::{Forge, Refused};
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;

const PATIENCE: TimeDelta = TimeDelta::hours(1);

pub async fn create(ctx: &Context, policy: &RemediationPolicy, patch: &Patch, status: &PatchStatus) -> Result<Option<PatchStatus>> {
    let Some(patching) = policy.spec.patching.as_ref().filter(|patching| !patching.package_workflow.is_empty()) else {
        return Ok(None);
    };
    let Some(target) = ImageRef::parse(&patch.spec.target) else {
        return Ok(None);
    };
    if Registry::new().readable(&target).await? {
        return Ok(None);
    }
    let forge = ctx.forge(policy).await?;
    request(forge.as_ref(), patching, &target.name(), status, Utc::now()).await.map(Some)
}

async fn request(forge: &dyn Forge, patching: &PatchingSpec, name: &str, status: &PatchStatus, now: DateTime<Utc>) -> Result<PatchStatus> {
    let workflow = &patching.package_workflow;
    let waiting = format!("Waiting for the workflow {workflow} to create the package {name}");
    if let Some(asked) = status.package_requested_at.as_deref().and_then(retry::parsed) {
        if now - asked < PATIENCE {
            return Ok(held(status, PatchWait::Package, waiting, now, POLL));
        }
        let message = format!("the workflow {workflow} made no public package {name} within an hour");
        return Ok(tried(PatchStatus { phase: PatchPhase::Failed, message: Some(message), package_requested_at: None, ..status.clone() }, now));
    }
    match forge.run_workflow(&patching.package_repository, workflow, &[("package", name)]).await {
        Ok(()) => Ok(PatchStatus { package_requested_at: Some(retry::stamp(now)), ..held(status, PatchWait::Package, waiting, now, POLL) }),
        Err(error) if error.is::<Refused>() => Ok(held(status, PatchWait::Settings, format!("{error:#}"), now, 5 * POLL)),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r#try::proposal::tests::FakeForge;

    const NAME: &str = "ghcr.io/example/patched/docker.io/library/alpine";

    fn at(minute: i64) -> DateTime<Utc> {
        retry::parsed("2026-12-10T10:00:00Z").unwrap() + TimeDelta::minutes(minute)
    }

    fn patching() -> PatchingSpec {
        PatchingSpec { package_repository: "https://github.com/example/patched".into(), package_workflow: "create.yaml".into(), ..PatchingSpec::default() }
    }

    #[tokio::test]
    async fn a_new_package_is_asked_for_once() {
        let forge = FakeForge::default();
        let asked = request(&forge, &patching(), NAME, &PatchStatus::default(), at(0)).await.unwrap();
        assert_eq!((asked.phase, asked.waiting_for), (PatchPhase::Pending, Some(PatchWait::Package)));
        assert_eq!(asked.package_requested_at.as_deref(), Some("2026-12-10T10:00:00Z"));
        assert_eq!(asked.message.as_deref(), Some("Waiting for the workflow create.yaml to create the package ghcr.io/example/patched/docker.io/library/alpine"));
        let waiting = request(&forge, &patching(), NAME, &asked, at(59)).await.unwrap();
        assert_eq!((waiting.package_requested_at.clone(), waiting.message.clone()), (asked.package_requested_at, asked.message));
        assert_eq!(*forge.ran.lock().unwrap(), [format!(r#"https://github.com/example/patched create.yaml [("package", "{NAME}")]"#)]);

        let missing = request(&forge, &patching(), NAME, &waiting, at(60)).await.unwrap();
        assert_eq!((missing.waiting_for, missing.failures, missing.package_requested_at), (Some(PatchWait::Retry), 1, None));
        assert!(missing.message.unwrap().ends_with("the workflow create.yaml made no public package ghcr.io/example/patched/docker.io/library/alpine within an hour"));
    }

    #[tokio::test]
    async fn a_workflow_that_may_not_run_needs_a_person() {
        let forge = FakeForge::unwilling();
        let status = request(&forge, &patching(), NAME, &PatchStatus::default(), at(0)).await.unwrap();
        assert_eq!((status.waiting_for, status.failures, status.package_requested_at), (Some(PatchWait::Settings), 0, None));
        assert_eq!(status.message.as_deref(), Some("the workflow create.yaml may not be started"));
    }
}
