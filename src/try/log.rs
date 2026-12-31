use std::collections::BTreeSet;

use kube::ResourceExt;
use tracing::info;

use crate::api::{Patch, PatchPhase, PatchStatus, Proposal, ProposalPhase, ProposalStatus, Trial, TrialPod, TrialStatus};
use crate::base::log::{check_line, phase_name};
use crate::tools::text::{TEXT_LIMIT, clean, list};

pub fn proposal_phase(target: &str, proposal: &Proposal, from: ProposalPhase, status: &ProposalStatus) {
    let spec = &proposal.spec;
    let files: BTreeSet<&str> = spec
        .replacements
        .iter()
        .map(|replacement| replacement.file.as_str())
        .chain(spec.changes.iter().map(|change| change.file.as_str()))
        .collect();
    let failed: Vec<String> = status.gate.iter().filter(|check| !check.passed).map(|check| format!("{}: {}", check.name, check.message)).collect();
    let pull = status.pull_request.as_ref();
    info!(
        event = "proposal.phase",
        remediation = %spec.remediation,
        target,
        proposal = %proposal.name_any(),
        from = ?from,
        to = ?status.phase,
        action = ?spec.action,
        title = %clean(&spec.title, TEXT_LIMIT),
        branch = %spec.branch,
        dry_run = spec.dry_run,
        revert_of = spec.revert_of,
        files = %list(files),
        keys = %list(spec.changes.iter().map(|change| format!("{} {}", change.file, change.key))),
        replacements = spec.replacements.len(),
        gate = %list(status.gate.iter().map(check_line)),
        blocked = (!failed.is_empty()).then(|| list(&failed)),
        pull_request = pull.map(|pull| pull.url.as_str()),
        checks = pull.map(|pull| pull.checks.as_str()),
        detail = %clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "proposal for {target}: {from:?} to {:?}",
        status.phase
    );
}

pub fn patch_phase(target: &str, patch: &Patch, patcher: &str, from: Option<PatchPhase>, status: &PatchStatus) {
    let scan = status.scan.as_ref();
    info!(
        event = "patch.phase",
        remediation = %patch.spec.remediation,
        target,
        patcher,
        from = %phase_name(from),
        to = ?status.phase,
        waiting_for = status.waiting_for.map(|wait| format!("{wait:?}")),
        failures = (status.failures > 0).then_some(status.failures),
        base = %patch.spec.base,
        image = %patch.spec.target,
        job = status.job.as_deref(),
        pushed = status.pushed.as_ref().map(ToString::to_string),
        signed = status.signed,
        patched = status.patched.as_ref().map(ToString::to_string),
        serious_before = status.scan_before.as_ref().map(|summary| summary.serious),
        serious = scan.map(|summary| summary.serious),
        fixable = scan.map(|summary| summary.fixable),
        packages = status.packages.as_ref().map(|packages| list(packages.updates.iter().map(ToString::to_string))),
        detail = %clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "patch for {target}: {} to {:?}",
        phase_name(from),
        status.phase
    );
}

pub fn trial_started(target: &str, trial: &Trial) {
    let spec = &trial.spec;
    info!(
        event = "trial.started",
        remediation = %spec.remediation,
        target,
        trial = %trial.name_any(),
        candidate = %spec.candidate,
        workload = %format!("{} {}/{}", spec.workload.kind, spec.workload.namespace, spec.workload.name),
        timeout_seconds = spec.timeout_seconds,
        "trial of {target}: candidate {} started",
        spec.candidate
    );
}

pub fn trial_finished(target: &str, trial: &Trial, status: &TrialStatus, seconds: u64) {
    let spec = &trial.spec;
    let outcome = |pod: Option<&TrialPod>| pod.map(|pod| format!("{:?}", pod.outcome)).unwrap_or_default();
    let errors = |pod: Option<&TrialPod>| pod.map(|pod| pod.permission_errors);
    info!(
        event = "trial.finished",
        remediation = %spec.remediation,
        target,
        trial = %trial.name_any(),
        candidate = %spec.candidate,
        workload = %format!("{} {}/{}", spec.workload.kind, spec.workload.namespace, spec.workload.name),
        verdict = ?status.phase,
        seconds,
        control = %outcome(status.control.as_ref()),
        tried = %outcome(status.candidate.as_ref()),
        control_permission_errors = errors(status.control.as_ref()),
        candidate_permission_errors = errors(status.candidate.as_ref()),
        detail = %clean(status.reason.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "trial of {target}: candidate {} {:?}",
        spec.candidate,
        status.phase
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ActionKind, GateCheck, PackageUpdate, PackageUpdates, PatchSpec, ProposalSpec, PullRequestRef, ScanSummary, ValueChange};
    use crate::base::log::tests::capture;

    const NAME: &str = "app-0a1b2c3d4e";
    const IMAGE: &str = "ghcr.io/example/app";

    #[test]
    fn proposal_events_list_files_keys_and_blocked_checks() {
        let change = ValueChange { file: "k8s/apps/store/app/helmrelease.yaml".into(), key: "spec.values.securityContext.runAsNonRoot".into(), value: "true".into(), ..ValueChange::default() };
        let spec = ProposalSpec { remediation: NAME.into(), action: ActionKind::Hardening, title: "Harden app".into(), branch: "remediation/app".into(), changes: vec![change], ..ProposalSpec::default() };
        let proposal = Proposal::new(NAME, spec);
        let gate = vec![
            GateCheck { name: "paths".into(), passed: true, message: "every path is under k8s/".into(), since: None },
            GateCheck { name: "yaml".into(), passed: false, message: "k8s/apps/store/app/helmrelease.yaml does not parse".into(), since: None },
        ];
        let blocked = ProposalStatus { phase: ProposalPhase::Blocked, gate, message: Some("yaml: k8s/apps/store/app/helmrelease.yaml does not parse".into()), ..ProposalStatus::default() };
        let opened = ProposalStatus {
            phase: ProposalPhase::Draft,
            pull_request: Some(PullRequestRef { number: 7, url: "https://github.com/example/infra/pull/7".into(), checks: "pending".into(), ..PullRequestRef::default() }),
            ..ProposalStatus::default()
        };
        let events = capture(|| {
            proposal_phase(IMAGE, &proposal, ProposalPhase::Pending, &blocked);
            proposal_phase(IMAGE, &proposal, ProposalPhase::Gated, &opened);
        });
        let first = &events[0]["fields"];
        assert_eq!((first["files"].as_str(), first["keys"].as_str()), (Some("k8s/apps/store/app/helmrelease.yaml"), Some("k8s/apps/store/app/helmrelease.yaml spec.values.securityContext.runAsNonRoot")));
        assert_eq!(first["gate"], "paths passed; yaml failed: k8s/apps/store/app/helmrelease.yaml does not parse");
        assert_eq!(first["blocked"], "yaml: k8s/apps/store/app/helmrelease.yaml does not parse");
        assert_eq!((first["action"].as_str(), first["to"].as_str()), (Some("Hardening"), Some("Blocked")));
        let second = &events[1]["fields"];
        assert!(second.get("blocked").is_none());
        assert_eq!((second["pull_request"].as_str(), second["checks"].as_str()), (Some("https://github.com/example/infra/pull/7"), Some("pending")));
    }

    #[test]
    fn a_finished_patch_lists_its_packages_and_both_counts() {
        let patch = Patch::new(NAME, PatchSpec { remediation: NAME.into(), ..PatchSpec::default() });
        let summary = |serious: u32| Some(ScanSummary { serious, ..ScanSummary::default() });
        let version = |text: &str| Some(text.to_string());
        let updates = vec![
            PackageUpdate { name: "openssl".into(), before: version("3.5.9-r0"), after: version("3.5.10-r0"), needed: true, closes: None },
            PackageUpdate { name: "libnew".into(), after: version("1.0-r0"), ..PackageUpdate::default() },
        ];
        let packages = Some(PackageUpdates { updates, ..PackageUpdates::default() });
        let finished = PatchStatus { phase: PatchPhase::Succeeded, scan_before: summary(42), scan: summary(8), packages, ..PatchStatus::default() };
        let events = capture(|| {
            patch_phase(IMAGE, &patch, "copa", Some(PatchPhase::Scanning), &finished);
            patch_phase(IMAGE, &patch, "copa", None, &PatchStatus::default());
        });
        let fields = &events[0]["fields"];
        assert_eq!((fields["serious_before"].as_u64(), fields["serious"].as_u64()), (Some(42), Some(8)));
        assert_eq!(fields["packages"], "openssl 3.5.9-r0 → 3.5.10-r0; libnew 1.0-r0 (new)");
        assert!(events[1]["fields"].get("packages").is_none() && events[1]["fields"].get("serious_before").is_none());
    }
}
