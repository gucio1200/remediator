use tracing::info;

use crate::api::{GateCheck, Verification, VerificationPhase, VerificationStatus};
use crate::base::log::{check_line, phase_name};
use crate::tools::text::{TEXT_LIMIT, clean, list};

pub fn verification_phase(target: &str, verification: &Verification, from: Option<VerificationPhase>, status: &VerificationStatus) {
    let spec = &verification.spec;
    info!(
        event = "verification.phase",
        remediation = %spec.remediation,
        target,
        from = %phase_name(from),
        to = ?status.phase,
        merged_sha = %spec.merged_sha,
        expected_images = %list(spec.expected_images.iter().map(ToString::to_string)),
        workloads = %list(spec.workloads.iter().map(ToString::to_string)),
        checks = %list(status.checks.iter().map(check_line)),
        detail = %clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "verification of {target}: {} to {:?}",
        phase_name(from),
        status.phase
    );
}

pub fn verification_check(target: &str, verification: &Verification, check: &GateCheck) {
    let result = if check.passed { "passed" } else { "failed" };
    info!(
        event = "verification.check",
        remediation = %verification.spec.remediation,
        target,
        check = %check.name,
        result,
        detail = %clean(&check.message, TEXT_LIMIT),
        "verification of {target}: {} {result}",
        check.name
    );
}

pub fn verification_verdict(target: &str, verification: &Verification, status: &VerificationStatus) {
    let spec = &verification.spec;
    let baseline = status.baseline.as_ref();
    info!(
        event = "verification.verdict",
        remediation = %spec.remediation,
        target,
        verdict = ?status.phase,
        pull_request = spec.pull_request.unwrap_or_default(),
        merged_sha = %spec.merged_sha,
        baseline_before_change = baseline.is_some_and(|baseline| baseline.before),
        baseline_at = %baseline.map(|baseline| baseline.at.as_str()).unwrap_or_default(),
        applied_at = %status.applied_at.as_deref().unwrap_or_default(),
        live_since = %status.live_since.as_deref().unwrap_or_default(),
        failed_checks = %list(status.checks.iter().filter(|check| !check.passed).map(check_line)),
        evidence = %list(status.evidence.iter()),
        detail = %clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "verification of {target}: {:?}",
        status.phase
    );
}
