use tracing::info;

use crate::api::{Decision, DecisionSummary, Finding, Mode, Reason, RemediationOption, RemediationStatus, Severities, Target};
use crate::base::log::{image_label, phase_name};
use crate::decide::log::offered;
use crate::tools::text::{TEXT_LIMIT, clean, list};

pub struct Trigger {
    pub reason: &'static str,
    pub detail: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

pub fn research_requested(remediation: &str, target: &Target, trigger: &Trigger, previous: Option<Reason>, findings: &[Finding], rejected: &[String], seed: &str) {
    let total = |pick: fn(&Severities) -> u32| findings.iter().map(|finding| pick(&finding.severities)).sum::<u32>();
    let detail = clean(&trigger.detail, TEXT_LIMIT);
    info!(
        event = "research.requested",
        remediation,
        target = %target,
        reason = trigger.reason,
        detail = %detail,
        previous_phase = %phase_name(previous),
        findings = findings.len(),
        added = %list(&trigger.added),
        removed = %list(&trigger.removed),
        critical = total(|found| found.critical),
        high = total(|found| found.high),
        medium = total(|found| found.medium),
        low = total(|found| found.low),
        failed_controls = findings.iter().map(|finding| finding.controls.len()).sum::<usize>(),
        rejected = %list(rejected),
        seed,
        "research of {target} requested, {}: {detail}",
        trigger.reason
    );
}

pub fn analysis_requested(remediation: &str, target: &Target, reason: &str, options: &[RemediationOption], evidence_hash: &str) {
    let asks = !matches!(reason, "evidence-unchanged" | "in-progress");
    info!(
        event = "analysis.requested",
        remediation,
        target = %target,
        reason,
        new_question = asks,
        options = options.len(),
        option_list = %offered(options),
        evidence_hash,
        "analysis of {target} {}: {reason}",
        if asks { "requested" } else { "reused" }
    );
}

pub fn state_changed(remediation: &str, target: &Target, from: Option<Reason>, status: &RemediationStatus, news: bool) {
    let to = status.state();
    let decision = status.decision.as_ref();
    let detail = clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT);
    info!(
        event = "remediation.phase",
        remediation,
        target = %target,
        phase = ?to.phase(),
        from = %phase_name(from),
        to = ?to,
        news,
        detail = %detail,
        action = decision.map(|decision| format!("{:?}", decision.action)),
        option = decision.map(|decision| decision.option.as_str()),
        risk = decision.map(|decision| format!("{:?}", decision.risk)),
        analyst = decision.and_then(|decision| decision.analyst.as_deref()),
        planned = decision.and_then(|decision| decision.target.as_deref()),
        pull_request = status.pull_request_url.as_deref(),
        next_evaluation = status.next_evaluation.as_deref(),
        "{target}: {} to {to:?}: {detail}",
        phase_name(from)
    );
}

pub fn decided(remediation: &str, target: &Target, option: &RemediationOption, decision: Option<&Decision>, analyst: Option<&str>, why: Option<&str>) {
    let decided_by = if decision.is_some() { "analyst" } else { "ranking" };
    info!(
        event = "remediation.decision",
        remediation,
        target = %target,
        decided_by,
        option = %option.id,
        action = ?option.action,
        risk = decision.map(|decision| format!("{:?}", decision.risk)),
        analyst,
        planned = option.target.as_ref().map(image_label),
        summary = decision.map(|decision| clean(&decision.summary, TEXT_LIMIT)),
        detail = why.map(|why| clean(why, TEXT_LIMIT)),
        "{target}: the {decided_by} chose {} ({:?})",
        option.id,
        option.action
    );
}

pub fn replayed(remediation: &str, target: &Target, decided: &DecisionSummary, mode: Mode, from: Reason, status: &RemediationStatus, note: Option<&str>) {
    let decided_by = if decided.analyst.is_some() { "analyst" } else { "ranking" };
    let to = status.state();
    info!(
        event = "remediation.replayed",
        remediation,
        target = %target,
        decided_by,
        option = %decided.option,
        action = ?decided.action,
        mode = ?mode,
        analyst = decided.analyst.as_deref(),
        from = ?from,
        to = ?to,
        note = note.map(|note| clean(note, TEXT_LIMIT)),
        "{target}: the policy set {:?} to {mode:?}, the stored choice {} of the {decided_by} applies again",
        decided.action,
        decided.option
    );
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::api::*;
    use crate::base::log::tests::capture;
    use crate::check::log::{verification_check, verification_phase, verification_verdict};
    use crate::decide::log::{research_finished, research_started};
    use crate::find::log::{finding_observed, finding_resolved};
    use crate::r#try::log::{patch_phase, proposal_phase, trial_finished, trial_started};

    const NAME: &str = "app-0a1b2c3d4e";
    const IMAGE: &str = "ghcr.io/example/app";

    fn target() -> Target {
        Target::image(IMAGE)
    }

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "store".into(), name: "app".into(), container: None }
    }

    fn bump() -> RemediationOption {
        let target = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some("sha256:0f95".into()) };
        RemediationOption { id: "bump-1.1.0".into(), action: ActionKind::ImageBump, target: Some(target), notes: vec!["Minor update".into()], ..RemediationOption::default() }
    }

    #[test]
    fn every_event_names_its_remediation_and_target() {
        let finding = Finding {
            name: "app-finding".into(),
            source: "kubescape".into(),
            image: Some(ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: None }),
            workloads: vec![workload()],
            severities: Severities { critical: 1, high: 2, ..Severities::default() },
            ..Finding::default()
        };
        let research = Research::new(NAME, ResearchSpec { remediation: NAME.into(), target: target(), findings: vec!["app-finding".into()], seed: "abc".into(), rejected: Vec::new() });
        let finished = ResearchStatus { phase: StepPhase::Completed, options: vec![bump()], ..ResearchStatus::default() };
        let trigger = Trigger { reason: "re-evaluation", detail: "the evaluation planned for 2026-12-12T10:00:00Z is due".into(), added: Vec::new(), removed: Vec::new() };
        let remediation = RemediationStatus { phase: Some(Phase::Waiting), reason: Some(Reason::DryRun), message: Some("Would open: Update app to 1.1.0".into()), ..RemediationStatus::default() };
        let proposal = Proposal::new(NAME, ProposalSpec { remediation: NAME.into(), title: "Update app to 1.1.0".into(), dry_run: true, ..ProposalSpec::default() });
        let gated = ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() };
        let base = ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: None };
        let patch = Patch::new(NAME, PatchSpec { remediation: NAME.into(), base, target: "ghcr.io/example/patched/app:1.0.0-patched".into(), ..PatchSpec::default() });
        let patched = PatchStatus { phase: PatchPhase::Succeeded, ..PatchStatus::default() };
        let spec = VerificationSpec { remediation: NAME.into(), proposal: NAME.into(), merged_sha: "abc".into(), workloads: vec![workload()], deadline_minutes: 30, ..VerificationSpec::default() };
        let verification = Verification::new(NAME, spec);
        let verified = VerificationStatus {
            phase: VerificationPhase::Inconclusive,
            message: Some("the change never became live within 30 minutes: flux rollout: Kustomization flux-system/app is applying abc".into()),
            checks: vec![GateCheck { name: "flux rollout".into(), passed: false, message: "Kustomization flux-system/app is applying abc".into(), since: None }],
            evidence: vec!["baseline at 2026-12-13T22:40:00Z (before the change): owners and pods healthy".into(), "the change never reached the workloads".into()],
            baseline: Some(Baseline { at: "2026-12-13T22:40:00Z".into(), before: true, ..Baseline::default() }),
            ..VerificationStatus::default()
        };
        let trial = Trial::new(
            "app-0a1b2c3d4e",
            TrialSpec { remediation: NAME.into(), proposal: NAME.into(), candidate: "strict".into(), workload: workload(), timeout_seconds: 300, ready_seconds: 30, ..TrialSpec::default() },
        );
        let failing = TrialPod { outcome: PodOutcome::Crashed, permission_errors: 2, ..TrialPod::default() };
        let tried = TrialStatus {
            phase: TrialPhase::Failed,
            reason: Some("the candidate crashed with exit code 1 while the current version became ready; token=abcdefghijklmnopqrstuvwxyz0123456789".into()),
            control: Some(TrialPod { outcome: PodOutcome::Healthy, ..TrialPod::default() }),
            candidate: Some(failing),
            ..TrialStatus::default()
        };
        let events = capture(|| {
            finding_observed(NAME, &target(), &finding, None);
            finding_resolved(NAME, &target(), &finding);
            research_requested(NAME, &target(), &trigger, Some(Reason::NoFix), &[], &[], "abc");
            research_started(&research, 1);
            research_finished(&research, "completed", 1, &finished, Duration::from_secs(3));
            analysis_requested(NAME, &target(), "first", &finished.options, "hash");
            decided(NAME, &target(), &bump(), None, None, Some("no analyst is configured"));
            state_changed(NAME, &target(), Some(Reason::Testing), &remediation, true);
            proposal_phase(IMAGE, &proposal, ProposalPhase::Pending, &gated);
            patch_phase(IMAGE, &patch, "copa", None, &patched);
            trial_started(IMAGE, &trial);
            trial_finished(IMAGE, &trial, &tried, 95);
            verification_phase(IMAGE, &verification, Some(VerificationPhase::Running), &verified);
            verification_check(IMAGE, &verification, &verified.checks[0]);
            verification_verdict(IMAGE, &verification, &verified);
        });
        let names: Vec<&str> = events.iter().map(|event| event["fields"]["event"].as_str().unwrap()).collect();
        assert_eq!(
            names,
            [
                "finding.observed",
                "finding.resolved",
                "research.requested",
                "research.started",
                "research.finished",
                "analysis.requested",
                "remediation.decision",
                "remediation.phase",
                "proposal.phase",
                "patch.phase",
                "trial.started",
                "trial.finished",
                "verification.phase",
                "verification.check",
                "verification.verdict"
            ]
        );
        for event in &events {
            assert_eq!(event["level"], "INFO", "{event}");
            assert_eq!(event["fields"]["remediation"], NAME, "{event}");
            assert_eq!(event["fields"]["target"], IMAGE, "{event}");
            assert!(event["fields"]["message"].as_str().is_some_and(|message| !message.is_empty()), "{event}");
        }
        let observed = &events[0]["fields"];
        assert_eq!((observed["change"].as_str(), observed["kind"].as_str(), observed["critical"].as_u64()), (Some("new"), Some("Vulnerability"), Some(1)));
        assert_eq!(observed["workloads"], "Deployment store/app");
        assert_eq!(events[2]["fields"]["reason"], "re-evaluation");
        assert_eq!(events[2]["fields"]["previous_phase"], "NoFix");
        assert_eq!(events[4]["fields"]["option_list"], "bump-1.1.0 ImageBump to ghcr.io/example/app:1.1.0, Minor update");
        assert_eq!(events[4]["fields"]["duration_ms"], 3000);
        assert_eq!(events[5]["fields"]["new_question"], true);
        assert_eq!((events[6]["fields"]["decided_by"].as_str(), events[6]["fields"]["planned"].as_str()), (Some("ranking"), Some("ghcr.io/example/app:1.1.0")));
        let changed = &events[7]["fields"];
        assert_eq!((changed["phase"].as_str(), changed["from"].as_str(), changed["to"].as_str(), changed["news"].as_bool()), (Some("Waiting"), Some("Testing"), Some("DryRun"), Some(true)));
        assert_eq!((events[8]["fields"]["to"].as_str(), events[8]["fields"]["dry_run"].as_bool()), (Some("DryRun"), Some(true)));
        assert_eq!(events[9]["fields"]["from"], "New");
        assert_eq!((events[10]["fields"]["candidate"].as_str(), events[10]["fields"]["workload"].as_str()), (Some("strict"), Some("Deployment store/app")));
        let finished = &events[11]["fields"];
        assert_eq!((finished["verdict"].as_str(), finished["seconds"].as_u64()), (Some("Failed"), Some(95)));
        assert_eq!((finished["control"].as_str(), finished["tried"].as_str(), finished["candidate_permission_errors"].as_u64()), (Some("Healthy"), Some("Crashed"), Some(2)));
        assert!(!finished["detail"].as_str().unwrap().contains("abcdefghijklmnopqrstuvwxyz"), "{finished}");
        let checked = &events[13]["fields"];
        assert_eq!((checked["check"].as_str(), checked["result"].as_str()), (Some("flux rollout"), Some("failed")));
        let verdict = &events[14]["fields"];
        assert_eq!((verdict["verdict"].as_str(), verdict["baseline_before_change"].as_bool()), (Some("Inconclusive"), Some(true)));
        assert_eq!(verdict["failed_checks"], "flux rollout failed: Kustomization flux-system/app is applying abc");
        assert!(verdict["evidence"].as_str().unwrap().starts_with("baseline at 2026-12-13T22:40:00Z (before the change)"), "{verdict}");
    }

    #[test]
    fn replays_name_the_mode_and_the_stored_choice() {
        let decided = DecisionSummary { action: ActionKind::ImageBump, option: "bump-1.1.0".into(), risk: Risk::Low, target: None, analyst: Some("proxy".into()) };
        let status = RemediationStatus { phase: Some(Phase::Trying), reason: Some(Reason::Testing), ..RemediationStatus::default() };
        let events = capture(|| replayed(NAME, &target(), &decided, Mode::Propose, Reason::DryRun, &status, Some("Policy now allows ImageBump pull requests")));
        assert_eq!(events.len(), 1);
        let fields = &events[0]["fields"];
        assert_eq!(events[0]["level"], "INFO");
        assert_eq!((fields["event"].as_str(), fields["remediation"].as_str(), fields["target"].as_str()), (Some("remediation.replayed"), Some(NAME), Some(IMAGE)));
        assert_eq!((fields["decided_by"].as_str(), fields["option"].as_str(), fields["action"].as_str()), (Some("analyst"), Some("bump-1.1.0"), Some("ImageBump")));
        assert_eq!((fields["mode"].as_str(), fields["from"].as_str(), fields["to"].as_str()), (Some("Propose"), Some("DryRun"), Some("Testing")));
        assert_eq!(fields["note"], "Policy now allows ImageBump pull requests");
        assert_eq!(fields["message"], format!("{IMAGE}: the policy set ImageBump to Propose, the stored choice bump-1.1.0 of the analyst applies again"));
    }
}
