use anyhow::{Context as _, Result};
use chrono::Utc;
use kube::ResourceExt;
use kube::api::ListParams;

use super::{POLL, held};
use crate::api::{ActionKind, Mode, Patch, PatchPhase, PatchStatus, PatchWait, Proposal, RemediationPolicy};
use crate::base::current;
use crate::context::Context;
use crate::r#try::proposal::{self, opening};

pub async fn wait(ctx: &Context, policy: &RemediationPolicy, patch: &Patch, status: &PatchStatus) -> Result<Option<PatchStatus>> {
    let allowed = policy.spec.mode(ActionKind::ImagePatch) == Mode::Propose;
    if !allowed && patch.metadata.owner_references.as_ref().is_some_and(|owners| !owners.is_empty()) {
        return Ok(Some(held(status, PatchWait::Build, "Waiting for the policy to allow patched images".into(), Utc::now(), POLL)));
    }
    let name = patch.name_any();
    let mut others = ctx.api::<Patch>().list(&ListParams::default()).await.context("list the patches")?.items;
    others.retain(|other| other.name_any() != name);
    if let Some(reason) = busy(&others, slots(policy)) {
        return Ok(Some(held(status, PatchWait::Build, reason.into(), Utc::now(), POLL)));
    }
    if !allowed {
        return Ok(None);
    }
    let forge = ctx.forge(policy).await?;
    let remediation = &patch.spec.remediation;
    if forge.open_pull_request(&format!("{}{remediation}", policy.spec.repository.branch_prefix)).await?.is_some() {
        return Ok(None);
    }
    let proposals = ctx.api::<Proposal>().list(&ListParams::default()).await.context("list the proposals")?.items;
    let taken = forge.open_pull_requests().await? as usize + coming(&others, &proposals, remediation);
    if taken < policy.spec.limits.max_open_pull_requests as usize {
        return Ok(None);
    }
    Ok(Some(held(status, PatchWait::PullRequest, opening::NO_SLOT.into(), Utc::now(), opening::SLOT_WAIT)))
}

fn slots(policy: &RemediationPolicy) -> usize {
    policy.spec.patching.as_ref().map_or(1, |patching| patching.max_concurrent.max(1)) as usize
}

fn busy(others: &[Patch], slots: usize) -> Option<&'static str> {
    if others.iter().filter_map(running).any(|status| status.waiting_for == Some(PatchWait::Settings)) {
        return Some("Waiting for a setting that another build needs too");
    }
    let builds = others.iter().filter_map(running).filter(|status| builds(status)).count();
    (builds >= slots).then_some("Waiting for another build to finish")
}

fn coming(others: &[Patch], proposals: &[Proposal], own: &str) -> usize {
    let built = others.iter().filter_map(running).filter(|status| builds(status) || status.waiting_for == Some(PatchWait::Package)).count();
    let tried = proposals.iter().filter(|proposal| {
        let open = proposal.status.as_ref().is_none_or(|status| status.pull_request.is_none() && !proposal::settled(status));
        proposal.spec.remediation != own && !proposal.spec.dry_run && open
    });
    built + tried.count()
}

fn running(patch: &Patch) -> Option<&PatchStatus> {
    patch.status.as_ref().filter(|status| current(patch, status.observed_generation))
}

fn builds(status: &PatchStatus) -> bool {
    matches!(status.phase, PatchPhase::Building | PatchPhase::Scanning)
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::OwnerReference;
    use kube::Resource;
    use serde_json::json;

    use super::*;
    use crate::api::{PatchSpec, PatchingSpec, ProposalPhase, ProposalSpec, ProposalStatus, PullRequestRef, RemediationPolicySpec};
    use crate::context::tests::context;
    use crate::modules::sources::kubescape::tests::storage;

    fn patch(name: &str, phase: PatchPhase, waiting_for: Option<PatchWait>) -> Patch {
        let mut patch = Patch::new(name, PatchSpec { remediation: name.into(), ..PatchSpec::default() });
        patch.metadata.generation = Some(1);
        patch.status = Some(PatchStatus { observed_generation: Some(1), phase, waiting_for, ..PatchStatus::default() });
        patch
    }

    fn proposal(name: &str, dry_run: bool, status: Option<ProposalStatus>) -> Proposal {
        let mut proposal = Proposal::new(name, ProposalSpec { remediation: name.into(), dry_run, ..ProposalSpec::default() });
        proposal.status = status;
        proposal
    }

    #[test]
    fn builds_run_one_after_another_unless_the_policy_allows_more() {
        let waiting = [patch("a", PatchPhase::Pending, Some(PatchWait::PullRequest)), patch("b", PatchPhase::Succeeded, None)];
        assert_eq!(busy(&waiting, 1), None);
        for phase in [PatchPhase::Building, PatchPhase::Scanning] {
            let others = [patch("a", phase, None)];
            assert_eq!(busy(&others, 1), Some("Waiting for another build to finish"));
            assert_eq!(busy(&others, 2), None);
        }
        let mut changed = patch("a", PatchPhase::Building, None);
        changed.metadata.generation = Some(2);
        assert_eq!(busy(&[changed], 1), None);
    }

    #[tokio::test]
    async fn only_patches_made_by_hand_start_without_the_policy() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        let none = json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": []});
        ctx.client = storage(vec![(&Patch::url_path(&(), Some("remediator")), StatusCode::OK, none)]).await.0;
        let mut policy = RemediationPolicy::new("default", RemediationPolicySpec { patching: Some(PatchingSpec::default()), ..RemediationPolicySpec::default() });
        policy.spec.actions.image_patch = Mode::DryRun;
        let by_hand = patch("a", PatchPhase::Pending, None);
        let mut planned = by_hand.clone();
        planned.metadata.owner_references = Some(vec![OwnerReference::default()]);
        let status = PatchStatus::default();
        assert_eq!(wait(&ctx, &policy, &by_hand, &status).await.unwrap(), None);
        let held = wait(&ctx, &policy, &planned, &status).await.unwrap().unwrap();
        assert_eq!((held.waiting_for, held.message.as_deref()), (Some(PatchWait::Build), Some("Waiting for the policy to allow patched images")));
    }

    #[test]
    fn a_missing_setting_stops_the_builds_of_the_others() {
        let others = [patch("a", PatchPhase::Pending, Some(PatchWait::Settings))];
        assert_eq!(busy(&others, 5), Some("Waiting for a setting that another build needs too"));
    }

    #[test]
    fn builds_and_untested_changes_take_a_pull_request_slot() {
        let others = [
            patch("a", PatchPhase::Building, None),
            patch("b", PatchPhase::Pending, Some(PatchWait::Package)),
            patch("c", PatchPhase::Pending, Some(PatchWait::PullRequest)),
            patch("d", PatchPhase::Pending, Some(PatchWait::Retry)),
            patch("e", PatchPhase::Failed, None),
        ];
        assert_eq!(coming(&others, &[], "own"), 2);
        let phase = |phase| Some(ProposalStatus { phase, ..ProposalStatus::default() });
        let opened = Some(ProposalStatus { phase: ProposalPhase::Draft, pull_request: Some(PullRequestRef::default()), ..ProposalStatus::default() });
        let proposals = [
            proposal("own", false, phase(ProposalPhase::Trialing)),
            proposal("f", false, None),
            proposal("g", false, phase(ProposalPhase::Trialing)),
            proposal("h", true, phase(ProposalPhase::Trialing)),
            proposal("i", false, opened),
            proposal("j", false, phase(ProposalPhase::TrialFailed)),
        ];
        assert_eq!(coming(&[], &proposals, "own"), 2);
    }
}
