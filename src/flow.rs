use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kube::ResourceExt;
use sha2::{Digest, Sha256};
use tracing::info;

use crate::api::{
    Advisory, AnalystSpec, Decision, DecisionSummary, FailedControl, Finding, FindingSpec, GateCheck, ImageTarget, Mode, Patch, PatchPhase, PatchStatus, Phase,
    Proposal, ProposalPhase, ProposalStatus, RemediationOption, RemediationPolicy, RemediationStatus, Research, ResearchStatus, ScanSummary, Severities,
    Target, Trial, TrialPod, TrialStatus, Verification, VerificationPhase, VerificationStatus,
};
use crate::context::Context;
use crate::modules::analysts::{Request, Response, prompt};
use crate::tools::process;
use crate::tools::scan::Report;
use crate::tools::unavailable::unavailable;

pub const TEXT_LIMIT: usize = 4_000;
pub const PROMPT_LIMIT: usize = 32_000;
pub const ANSWER_LIMIT: usize = 16_000;
const LIST_LIMIT: usize = 25;
const HASH_LENGTH: usize = 12;

pub struct Trigger {
    pub reason: &'static str,
    pub detail: String,
    pub added: Vec<String>,
    pub removed: Vec<String>,
}

pub struct Asked<'a> {
    pub remediation: &'a str,
    pub target: &'a Target,
    pub analyst: &'a AnalystSpec,
    pub route: &'a str,
    pub why: &'a str,
    pub attempt: u32,
    pub options: &'a [&'a RemediationOption],
    pub evidence_hash: &'a str,
}

pub fn text(value: &str, limit: usize) -> String {
    prompt::clip(&process::redact(value.trim()), limit)
}

pub fn list<S: AsRef<str>>(items: impl IntoIterator<Item = S>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.as_ref().trim().to_string()).filter(|item| !item.is_empty()).collect();
    let mut shown: Vec<String> = items.iter().take(LIST_LIMIT).cloned().collect();
    if items.len() > LIST_LIMIT {
        shown.push(format!("and {} more", items.len() - LIST_LIMIT));
    }
    text(&shown.join("; "), TEXT_LIMIT)
}

pub fn fingerprint(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes())).chars().take(HASH_LENGTH).collect()
}

fn millis(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

fn phase_name<P: std::fmt::Debug>(phase: Option<P>) -> String {
    phase.map(|phase| format!("{phase:?}")).unwrap_or_else(|| "New".into())
}

fn image_label(image: &ImageTarget) -> String {
    match &image.tag {
        Some(tag) => format!("{}:{tag}", image.name),
        None => image.to_string(),
    }
}

fn severities(severities: &Severities) -> String {
    let mut parts = vec![format!("critical {}, high {}, medium {}, low {}", severities.critical, severities.high, severities.medium, severities.low)];
    if let Some(critical) = severities.relevant_critical {
        parts.push(format!("relevant critical {critical}"));
    }
    if let Some(high) = severities.relevant_high {
        parts.push(format!("relevant high {high}"));
    }
    parts.join(", ")
}

fn control(control: &FailedControl) -> String {
    match &control.container {
        Some(container) => format!("{} {} ({}, {container})", control.id, control.name, control.severity),
        None => format!("{} {} ({})", control.id, control.name, control.severity),
    }
}

fn describe(spec: &FindingSpec) -> String {
    if spec.controls.is_empty() {
        return severities(&spec.severities);
    }
    format!("{} failed controls: {}", spec.controls.len(), spec.controls.iter().map(|item| item.id.as_str()).collect::<Vec<_>>().join(", "))
}

fn subject(spec: &FindingSpec) -> String {
    match (&spec.image, spec.workloads.first()) {
        (Some(image), _) => image.name.clone(),
        (None, Some(workload)) => workload.to_string(),
        (None, None) => "unknown target".into(),
    }
}

fn offered<'a>(options: impl IntoIterator<Item = &'a RemediationOption>) -> String {
    list(options.into_iter().map(|option| format!("{} ({:?})", option.id, option.action)))
}

fn option_line(option: &RemediationOption) -> String {
    let mut line = format!("{} {:?}", option.id, option.action);
    if let Some(target) = &option.target {
        line.push_str(&format!(" to {}", image_label(target)));
    }
    if let Some(version) = &option.chart_version {
        line.push_str(&format!(" chart {version}"));
    }
    if let Some(scan) = &option.scan {
        line.push_str(&format!(", serious {} fixable {}", scan.serious, scan.fixable));
    }
    if !option.notes.is_empty() {
        line.push_str(&format!(", {}", option.notes.join(", ")));
    }
    line
}

fn advisory_line(advisory: &Advisory) -> String {
    let mut line = format!("{} {} {}", advisory.id, advisory.package, advisory.severity);
    if !advisory.fixed_in.is_empty() {
        line.push_str(&format!(" fixed in {}", advisory.fixed_in.join(", ")));
    }
    if advisory.kev {
        line.push_str(" known exploited");
    }
    line
}

fn check_line(check: &GateCheck) -> String {
    let result = if check.passed { "passed" } else { "failed" };
    if check.passed || check.message.is_empty() { format!("{} {result}", check.name) } else { format!("{} {result}: {}", check.name, check.message) }
}

pub fn finding_observed(remediation: &str, target: &Target, finding: &str, spec: &FindingSpec, previous: Option<&FindingSpec>) {
    let change = if previous.is_some() { "changed" } else { "new" };
    let found = &spec.severities;
    info!(
        event = "finding.observed",
        remediation,
        target = %target,
        finding,
        source = %spec.source,
        kind = ?spec.kind,
        change,
        image = spec.image.as_ref().map(ToString::to_string),
        workloads = %list(spec.workloads.iter().map(ToString::to_string)),
        critical = found.critical,
        high = found.high,
        medium = found.medium,
        low = found.low,
        relevant_critical = found.relevant_critical,
        relevant_high = found.relevant_high,
        failed_controls = spec.controls.len(),
        controls = %list(spec.controls.iter().map(control)),
        before = previous.map(describe),
        "{change} finding {finding} for {target}: {}",
        describe(spec)
    );
}

pub fn finding_resolved(remediation: &str, finding: &str, spec: &FindingSpec, last_seen: Option<&str>) {
    let target = subject(spec);
    info!(
        event = "finding.resolved",
        remediation,
        target = %target,
        finding,
        source = %spec.source,
        kind = ?spec.kind,
        last_seen,
        before = %describe(spec),
        "finding {finding} for {target} is no longer observed"
    );
}

pub fn research_requested(remediation: &str, target: &Target, trigger: &Trigger, previous: Option<Phase>, findings: &[Finding], rejected: &[String], seed: &str) {
    let total = |pick: fn(&Severities) -> u32| findings.iter().map(|finding| pick(&finding.spec.severities)).sum::<u32>();
    let detail = text(&trigger.detail, TEXT_LIMIT);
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
        failed_controls = findings.iter().map(|finding| finding.spec.controls.len()).sum::<usize>(),
        rejected = %list(rejected),
        seed,
        "research of {target} requested, {}: {detail}",
        trigger.reason
    );
}

pub fn research_started(research: &Research, attempt: u32) {
    let spec = &research.spec;
    info!(
        event = "research.started",
        remediation = %spec.remediation,
        target = %spec.target,
        attempt,
        findings = spec.findings.len(),
        finding_names = %list(&spec.findings),
        rejected = %list(&spec.rejected),
        seed = %spec.seed,
        "research of {} started, attempt {attempt}",
        spec.target
    );
}

pub fn research_finished(research: &Research, outcome: &str, attempt: u32, status: &ResearchStatus, elapsed: Duration) {
    let spec = &research.spec;
    let baseline: Option<&ScanSummary> = status.evidence.baseline.as_ref();
    let packages: BTreeSet<&str> = status.evidence.advisories.iter().map(|advisory| advisory.package.as_str()).collect();
    info!(
        event = "research.finished",
        remediation = %spec.remediation,
        target = %spec.target,
        outcome,
        phase = ?status.phase,
        clean = status.clean,
        attempt,
        duration_ms = millis(elapsed),
        options = status.options.len(),
        option_list = %list(status.options.iter().map(option_line)),
        locations = status.locations.len(),
        serious = baseline.map(|summary| summary.serious),
        fixable = baseline.map(|summary| summary.fixable),
        os_fixable = baseline.map(|summary| summary.os_fixable),
        kev = baseline.map(|summary| summary.kev),
        max_epss = baseline.and_then(|summary| summary.max_epss),
        advisories = %list(status.evidence.advisories.iter().map(advisory_line)),
        packages = %list(packages),
        evidence_hash = status.evidence_hash.as_deref(),
        detail = %text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "research of {} finished: {outcome}, {} options",
        spec.target,
        status.options.len()
    );
}

pub fn scanned(remediation: &str, target: &Target, role: &str, image: &str, tag: Option<&str>, result: &anyhow::Result<(Arc<Report>, bool)>, elapsed: Duration) {
    let summary = result.as_ref().ok().map(|(report, _)| report.summary());
    let outcome = match result {
        Ok((_, true)) => "cached",
        Ok(_) => "scanned",
        Err(_) => "failed",
    };
    info!(
        event = "research.scan",
        remediation,
        target = %target,
        role,
        image,
        tag,
        outcome,
        duration_ms = millis(elapsed),
        serious = summary.as_ref().map(|summary| summary.serious),
        fixable = summary.as_ref().map(|summary| summary.fixable),
        os_fixable = summary.as_ref().map(|summary| summary.os_fixable),
        kev = summary.as_ref().map(|summary| summary.kev),
        max_epss = summary.as_ref().and_then(|summary| summary.max_epss),
        error = result.as_ref().err().map(|error| text(&format!("{error:#}"), TEXT_LIMIT)),
        "{role} image {image} {outcome}"
    );
}

pub async fn scan(ctx: &Context, policy: &RemediationPolicy, remediation: &str, target: &Target, role: &str, reference: &str, tag: Option<&str>) -> anyhow::Result<Arc<Report>> {
    let started = Instant::now();
    let result = ctx.lookup(policy, reference).await;
    if !result.as_ref().is_err_and(|error| unavailable(error).is_some()) {
        scanned(remediation, target, role, reference, tag, &result, started.elapsed());
    }
    result.map(|(report, _)| report)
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

pub fn question(asked: &Asked<'_>, model: &str, request: &Request) {
    info!(
        event = "analysis.question",
        remediation = asked.remediation,
        target = %asked.target,
        analyst = %asked.analyst.name,
        analyst_type = ?asked.analyst.kind,
        model,
        route = asked.route,
        route_reason = %text(asked.why, TEXT_LIMIT),
        attempt = asked.attempt,
        options = asked.options.len(),
        option_list = %offered(asked.options.iter().copied()),
        evidence_hash = asked.evidence_hash,
        system_sha256 = %fingerprint(&request.system),
        prompt_chars = request.prompt.chars().count(),
        prompt = %text(&request.prompt, PROMPT_LIMIT),
        "asking {} about {}, {} route",
        asked.analyst.name,
        asked.target,
        asked.route
    );
}

pub fn answer(asked: &Asked<'_>, model: &str, reply: Option<&Response>, result: &anyhow::Result<Decision>, elapsed: Option<Duration>) -> &'static str {
    let decision = result.as_ref().ok();
    let outcome = match (decision, reply) {
        (Some(_), _) => "accepted",
        (None, Some(_)) => "rejected",
        (None, None) => "failed",
    };
    let usage = reply.map(|reply| reply.usage).unwrap_or_default();
    let model = reply.map(|reply| reply.model.as_str()).filter(|model| !model.is_empty()).unwrap_or(model);
    let chosen = decision.map(|decision| format!("{} ({:?}, {:?} risk)", decision.option, decision.action, decision.risk));
    info!(
        event = "analysis.answer",
        remediation = asked.remediation,
        target = %asked.target,
        analyst = %asked.analyst.name,
        model,
        route = asked.route,
        attempt = asked.attempt,
        outcome,
        duration_ms = elapsed.map(millis),
        options = asked.options.len(),
        option_list = %offered(asked.options.iter().copied()),
        option = decision.map(|decision| decision.option.as_str()),
        action = decision.map(|decision| format!("{:?}", decision.action)),
        risk = decision.map(|decision| format!("{:?}", decision.risk)),
        summary = decision.map(|decision| text(&decision.summary, TEXT_LIMIT)),
        rationale = decision.map(|decision| text(&decision.rationale, TEXT_LIMIT)),
        breaking_changes = decision.map(|decision| list(&decision.breaking_changes)),
        upgrade_notes = decision.map(|decision| list(&decision.upgrade_notes)),
        evidence = decision.map(|decision| list(&decision.evidence)),
        changes = decision.map(|decision| list(decision.changes.iter().map(|change| format!("{} {} = {}", change.file, change.key, change.value)))),
        exception_days = decision.and_then(|decision| decision.exception_days),
        justification = decision.and_then(|decision| decision.justification.as_deref()).map(|justification| text(justification, TEXT_LIMIT)),
        input_tokens = usage.input,
        output_tokens = usage.output,
        error = result.as_ref().err().map(|error| text(&format!("{error:#}"), TEXT_LIMIT)),
        answer = reply.filter(|_| decision.is_none()).map(|reply| text(&reply.text, ANSWER_LIMIT)),
        "{} answered about {}: {outcome}{}",
        asked.analyst.name,
        asked.target,
        chosen.map(|chosen| format!(", chose {chosen}")).unwrap_or_default()
    );
    outcome
}

pub fn phase_changed(remediation: &str, target: &Target, from: Option<Phase>, status: &RemediationStatus) {
    let to = status.phase.unwrap_or_default();
    let decision = status.decision.as_ref();
    let detail = text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT);
    info!(
        event = "remediation.phase",
        remediation,
        target = %target,
        from = %phase_name(from),
        to = ?to,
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
        summary = decision.map(|decision| text(&decision.summary, TEXT_LIMIT)),
        detail = why.map(|why| text(why, TEXT_LIMIT)),
        "{target}: the {decided_by} chose {} ({:?})",
        option.id,
        option.action
    );
}

pub fn replayed(remediation: &str, target: &Target, decided: &DecisionSummary, mode: Mode, from: Phase, status: &RemediationStatus, note: Option<&str>) {
    let decided_by = if decided.analyst.is_some() { "analyst" } else { "ranking" };
    let to = status.phase.unwrap_or_default();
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
        note = note.map(|note| text(note, TEXT_LIMIT)),
        "{target}: the policy set {:?} to {mode:?}, the stored choice {} of the {decided_by} applies again",
        decided.action,
        decided.option
    );
}

pub fn proposal_phase(target: &str, proposal: &Proposal, from: ProposalPhase, status: &ProposalStatus) {
    let spec = &proposal.spec;
    let files: BTreeSet<&str> = spec
        .replacements
        .iter()
        .map(|replacement| replacement.file.as_str())
        .chain(spec.changes.iter().map(|change| change.file.as_str()))
        .chain(spec.files.iter().map(|file| file.path.as_str()))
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
        title = %text(&spec.title, TEXT_LIMIT),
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
        detail = %text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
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
        base = %patch.spec.base,
        image = %patch.spec.target,
        job = status.job.as_deref(),
        pushed = status.pushed.as_ref().map(ToString::to_string),
        signed = status.signed,
        patched = status.patched.as_ref().map(ToString::to_string),
        serious = scan.map(|summary| summary.serious),
        fixable = scan.map(|summary| summary.fixable),
        detail = %text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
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
        detail = %text(status.reason.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "trial of {target}: candidate {} {:?}",
        spec.candidate,
        status.phase
    );
}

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
        detail = %text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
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
        detail = %text(&check.message, TEXT_LIMIT),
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
        detail = %text(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
        "verification of {target}: {:?}",
        status.phase
    );
}

#[cfg(test)]
pub mod tests {
    use std::future::Future;
    use std::io;
    use std::sync::{Mutex, Once};

    use serde_json::{Value, json};
    use tracing::instrument::WithSubscriber;

    use super::*;
    use crate::api::{
        ActionKind, AnalystType, Baseline, GateCheck, PatchSpec, PodOutcome, ProposalSpec, PullRequestRef, ResearchSpec, Risk, StepPhase, TrialPhase, TrialSpec, ValueChange,
        VerificationSpec, WorkloadRef,
    };
    use crate::modules::analysts::Usage;

    const NAME: &str = "app-0a1b2c3d4e";
    const IMAGE: &str = "ghcr.io/example/app";

    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Sink {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn recorder() -> (Arc<Mutex<Vec<u8>>>, impl tracing::Subscriber + Send + Sync + 'static) {
        static GLOBAL: Once = Once::new();
        GLOBAL.call_once(|| {
            let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry());
        });
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = buffer.clone();
        (buffer, tracing_subscriber::fmt().json().with_writer(move || Sink(sink.clone())).finish())
    }

    fn recorded(buffer: &Mutex<Vec<u8>>) -> Vec<Value> {
        let output = String::from_utf8(buffer.lock().unwrap().clone()).unwrap();
        output.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    fn capture(emit: impl FnOnce()) -> Vec<Value> {
        let (buffer, subscriber) = recorder();
        tracing::subscriber::with_default(subscriber, emit);
        recorded(&buffer)
    }

    pub async fn captured<F: Future>(future: F) -> (F::Output, Vec<Value>) {
        let (buffer, subscriber) = recorder();
        let output = future.with_subscriber(subscriber).await;
        (output, recorded(&buffer))
    }

    pub fn named<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
        events.iter().filter(|event| event["fields"]["event"] == name).collect()
    }

    fn target() -> Target {
        Target::image(IMAGE)
    }

    fn workload() -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "media".into(), name: "app".into(), container: None }
    }

    fn bump() -> RemediationOption {
        let target = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some("sha256:0f95".into()) };
        RemediationOption { id: "bump-1.1.0".into(), action: ActionKind::ImageBump, target: Some(target), notes: vec!["Minor update".into()], ..RemediationOption::default() }
    }

    fn analyst() -> AnalystSpec {
        AnalystSpec { name: "litellm".into(), kind: AnalystType::OpenAI, endpoint: "https://llm.example/v1".into(), model: Some("chat".into()), credentials: None, timeout_seconds: 60 }
    }

    #[test]
    fn every_event_names_its_remediation_and_target() {
        let finding = FindingSpec {
            source: "kubescape".into(),
            image: Some(ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: None }),
            workloads: vec![workload()],
            severities: Severities { critical: 1, high: 2, ..Severities::default() },
            ..FindingSpec::default()
        };
        let research = Research::new(NAME, ResearchSpec { remediation: NAME.into(), target: target(), findings: vec!["app-finding".into()], seed: "abc".into(), rejected: Vec::new() });
        let finished = ResearchStatus { phase: StepPhase::Completed, options: vec![bump()], ..ResearchStatus::default() };
        let trigger = Trigger { reason: "re-evaluation", detail: "the evaluation planned for 2026-12-12T10:00:00Z is due".into(), added: Vec::new(), removed: Vec::new() };
        let remediation = RemediationStatus { phase: Some(Phase::DryRun), message: Some("Would open: Update app to 1.1.0".into()), ..RemediationStatus::default() };
        let proposal = Proposal::new(NAME, ProposalSpec { remediation: NAME.into(), title: "Update app to 1.1.0".into(), dry_run: true, ..ProposalSpec::default() });
        let gated = ProposalStatus { phase: ProposalPhase::DryRun, ..ProposalStatus::default() };
        let base = ImageTarget { name: IMAGE.into(), tag: Some("1.0.0".into()), digest: None };
        let patch = Patch::new(NAME, PatchSpec { remediation: NAME.into(), base, target: "ghcr.io/example/patched/app:1.0.0-patched".into() });
        let patched = PatchStatus { phase: PatchPhase::Succeeded, ..PatchStatus::default() };
        let spec = VerificationSpec { remediation: NAME.into(), proposal: NAME.into(), merged_sha: "abc".into(), workloads: vec![workload()], deadline_minutes: 30, ..VerificationSpec::default() };
        let verification = Verification::new(NAME, spec);
        let verified = VerificationStatus {
            phase: VerificationPhase::Inconclusive,
            message: Some("the change never became live within 30 minutes: flux rollout: Kustomization flux-system/app is applying abc".into()),
            checks: vec![GateCheck { name: "flux rollout".into(), passed: false, message: "Kustomization flux-system/app is applying abc".into() }],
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
            finding_observed(NAME, &target(), "app-finding", &finding, None);
            finding_resolved(NAME, "app-finding", &finding, Some("2026-12-01T10:00:00Z"));
            research_requested(NAME, &target(), &trigger, Some(Phase::Waiting), &[], &[], "abc");
            research_started(&research, 1);
            research_finished(&research, "completed", 1, &finished, Duration::from_secs(3));
            analysis_requested(NAME, &target(), "first", &finished.options, "hash");
            decided(NAME, &target(), &bump(), None, None, Some("no analyst is configured"));
            phase_changed(NAME, &target(), Some(Phase::Proposing), &remediation);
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
        assert_eq!(observed["workloads"], "Deployment media/app");
        assert_eq!(events[2]["fields"]["reason"], "re-evaluation");
        assert_eq!(events[2]["fields"]["previous_phase"], "Waiting");
        assert_eq!(events[4]["fields"]["option_list"], "bump-1.1.0 ImageBump to ghcr.io/example/app:1.1.0, Minor update");
        assert_eq!(events[4]["fields"]["duration_ms"], 3000);
        assert_eq!(events[5]["fields"]["new_question"], true);
        assert_eq!((events[6]["fields"]["decided_by"].as_str(), events[6]["fields"]["planned"].as_str()), (Some("ranking"), Some("ghcr.io/example/app:1.1.0")));
        assert_eq!((events[7]["fields"]["from"].as_str(), events[7]["fields"]["to"].as_str()), (Some("Proposing"), Some("DryRun")));
        assert_eq!((events[8]["fields"]["to"].as_str(), events[8]["fields"]["dry_run"].as_bool()), (Some("DryRun"), Some(true)));
        assert_eq!(events[9]["fields"]["from"], "New");
        assert_eq!((events[10]["fields"]["candidate"].as_str(), events[10]["fields"]["workload"].as_str()), (Some("strict"), Some("Deployment media/app")));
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
        let decided = DecisionSummary { action: ActionKind::ImageBump, option: "bump-1.1.0".into(), risk: Risk::Low, target: None, analyst: Some("litellm".into()) };
        let status = RemediationStatus { phase: Some(Phase::Proposing), ..RemediationStatus::default() };
        let events = capture(|| replayed(NAME, &target(), &decided, Mode::Propose, Phase::DryRun, &status, Some("Policy now allows ImageBump pull requests")));
        assert_eq!(events.len(), 1);
        let fields = &events[0]["fields"];
        assert_eq!(events[0]["level"], "INFO");
        assert_eq!((fields["event"].as_str(), fields["remediation"].as_str(), fields["target"].as_str()), (Some("remediation.replayed"), Some(NAME), Some(IMAGE)));
        assert_eq!((fields["decided_by"].as_str(), fields["option"].as_str(), fields["action"].as_str()), (Some("analyst"), Some("bump-1.1.0"), Some("ImageBump")));
        assert_eq!((fields["mode"].as_str(), fields["from"].as_str(), fields["to"].as_str()), (Some("Propose"), Some("DryRun"), Some("Proposing")));
        assert_eq!(fields["note"], "Policy now allows ImageBump pull requests");
        assert_eq!(fields["message"], format!("{IMAGE}: the policy set ImageBump to Propose, the stored choice bump-1.1.0 of the analyst applies again"));
    }

    #[test]
    fn questions_and_answers_are_logged_in_full_without_secrets() {
        let option = bump();
        let options = [&option];
        let spec = analyst();
        let target = target();
        let asked = Asked { remediation: NAME, target: &target, analyst: &spec, route: "default", why: "every option is routine", attempt: 1, options: &options, evidence_hash: "hash" };
        let prompt = format!("{{\"notes\":\"Authorization: Bearer abcdefghijklmnop1234\"}} {}", "x".repeat(PROMPT_LIMIT));
        let request = Request { system: "rules".into(), prompt, schema: json!({}) };
        let decision = Decision {
            option: "bump-1.1.0".into(),
            action: ActionKind::ImageBump,
            risk: Risk::Medium,
            summary: "Update app to 1.1.0".into(),
            rationale: "The minor release keeps the configuration.".into(),
            upgrade_notes: vec!["No config changes".into()],
            evidence: vec!["1.1.0 scans clean".into(), "release notes list no breaking change".into()],
            ..Decision::default()
        };
        let reply = Response { text: r#"{"option":"bump-9"}"#.into(), model: "chat-2026".into(), usage: Usage { input: Some(900), output: Some(120) } };
        let events = capture(|| {
            question(&asked, "chat", &request);
            assert_eq!(answer(&asked, "chat", Some(&reply), &Ok(decision.clone()), Some(Duration::from_millis(1500))), "accepted");
            let invalid = Err(anyhow::anyhow!("the answer chose bump-9, which is not one of the options"));
            assert_eq!(answer(&asked, "chat", Some(&reply), &invalid, Some(Duration::from_secs(2))), "rejected");
            assert_eq!(answer(&asked, "chat", None, &Err(anyhow::anyhow!("no answer within 60 seconds")), Some(Duration::from_secs(60))), "failed");
        });
        let asked = &events[0]["fields"];
        assert_eq!((asked["event"].as_str(), asked["analyst"].as_str(), asked["analyst_type"].as_str()), (Some("analysis.question"), Some("litellm"), Some("OpenAI")));
        assert_eq!((asked["route"].as_str(), asked["route_reason"].as_str()), (Some("default"), Some("every option is routine")));
        assert_eq!(asked["option_list"], "bump-1.1.0 (ImageBump)");
        assert_eq!(asked["system_sha256"], fingerprint("rules"));
        assert_eq!(fingerprint("rules").len(), HASH_LENGTH);
        let logged = asked["prompt"].as_str().unwrap();
        assert!(logged.contains("[redacted]") && !logged.contains("abcdefghijklmnop1234"), "{logged}");
        assert_eq!(logged.chars().count(), PROMPT_LIMIT);
        assert_eq!(asked["prompt_chars"], request.prompt.chars().count());
        let accepted = &events[1]["fields"];
        assert_eq!(accepted["event"], "analysis.answer");
        assert_eq!((accepted["outcome"].as_str(), accepted["option"].as_str(), accepted["action"].as_str()), (Some("accepted"), Some("bump-1.1.0"), Some("ImageBump")));
        assert_eq!((accepted["risk"].as_str(), accepted["model"].as_str(), accepted["duration_ms"].as_u64()), (Some("Medium"), Some("chat-2026"), Some(1500)));
        assert_eq!(accepted["rationale"], "The minor release keeps the configuration.");
        assert_eq!(accepted["evidence"], "1.1.0 scans clean; release notes list no breaking change");
        assert_eq!((accepted["input_tokens"].as_u64(), accepted["output_tokens"].as_u64()), (Some(900), Some(120)));
        assert!(accepted.get("answer").is_none() && accepted.get("error").is_none());
        let rejected = &events[2]["fields"];
        assert_eq!((rejected["outcome"].as_str(), rejected["answer"].as_str()), (Some("rejected"), Some(r#"{"option":"bump-9"}"#)));
        assert_eq!(rejected["error"], "the answer chose bump-9, which is not one of the options");
        assert!(rejected.get("option").is_none());
        let failed = &events[3]["fields"];
        assert_eq!((failed["outcome"].as_str(), failed["model"].as_str(), failed["error"].as_str()), (Some("failed"), Some("chat"), Some("no answer within 60 seconds")));
        assert!(failed.get("answer").is_none());
    }

    #[test]
    fn scan_events_name_their_outcome() {
        let grype = json!({"matches": [{"vulnerability": {"id": "A-1", "severity": "Critical", "fix": {"state": "fixed", "versions": ["1.2"]}}, "artifact": {"name": "zlib", "type": "apk"}}]});
        let report = Arc::new(Report::from_json(&grype.to_string()).unwrap());
        let reference = format!("{IMAGE}@sha256:0f95");
        let events = capture(|| {
            scanned(NAME, &target(), "candidate", &reference, Some("1.1.0"), &Ok((report.clone(), false)), Duration::from_secs(12));
            scanned(NAME, &target(), "current", &reference, None, &Ok((report.clone(), true)), Duration::ZERO);
            scanned(NAME, &target(), "chart", &reference, None, &Err(anyhow::anyhow!("grype failed: manifest unknown")), Duration::from_secs(1));
        });
        let outcomes: Vec<&str> = events.iter().map(|event| event["fields"]["outcome"].as_str().unwrap()).collect();
        assert_eq!(outcomes, ["scanned", "cached", "failed"]);
        let first = &events[0]["fields"];
        assert_eq!((first["event"].as_str(), first["role"].as_str(), first["tag"].as_str()), (Some("research.scan"), Some("candidate"), Some("1.1.0")));
        assert_eq!((first["serious"].as_u64(), first["fixable"].as_u64(), first["os_fixable"].as_u64()), (Some(1), Some(1), Some(1)));
        assert_eq!(first["duration_ms"], 12000);
        assert!(events[1]["fields"].get("tag").is_none());
        assert_eq!(events[2]["fields"]["error"], "grype failed: manifest unknown");
        assert!(events[2]["fields"].get("serious").is_none());
    }

    #[test]
    fn proposal_events_list_files_keys_and_blocked_checks() {
        let change = ValueChange { file: "k8s/apps/media/app/helmrelease.yaml".into(), key: "spec.values.securityContext.runAsNonRoot".into(), value: "true".into(), ..ValueChange::default() };
        let spec = ProposalSpec { remediation: NAME.into(), action: ActionKind::Hardening, title: "Harden app".into(), branch: "remediation/app".into(), changes: vec![change], ..ProposalSpec::default() };
        let proposal = Proposal::new(NAME, spec);
        let gate = vec![
            GateCheck { name: "paths".into(), passed: true, message: "every path is under k8s/".into() },
            GateCheck { name: "yaml".into(), passed: false, message: "k8s/apps/media/app/helmrelease.yaml does not parse".into() },
        ];
        let blocked = ProposalStatus { phase: ProposalPhase::Blocked, gate, message: Some("yaml: k8s/apps/media/app/helmrelease.yaml does not parse".into()), ..ProposalStatus::default() };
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
        assert_eq!((first["files"].as_str(), first["keys"].as_str()), (Some("k8s/apps/media/app/helmrelease.yaml"), Some("k8s/apps/media/app/helmrelease.yaml spec.values.securityContext.runAsNonRoot")));
        assert_eq!(first["gate"], "paths passed; yaml failed: k8s/apps/media/app/helmrelease.yaml does not parse");
        assert_eq!(first["blocked"], "yaml: k8s/apps/media/app/helmrelease.yaml does not parse");
        assert_eq!((first["action"].as_str(), first["to"].as_str()), (Some("Hardening"), Some("Blocked")));
        let second = &events[1]["fields"];
        assert!(second.get("blocked").is_none());
        assert_eq!((second["pull_request"].as_str(), second["checks"].as_str()), (Some("https://github.com/example/infra/pull/7"), Some("pending")));
    }

    #[test]
    fn long_lists_and_texts_are_capped() {
        let items: Vec<String> = (0..40).map(|index| format!("item-{index}")).collect();
        let joined = list(&items);
        assert!(joined.starts_with("item-0; item-1;") && joined.ends_with("item-24; and 15 more"), "{joined}");
        assert_eq!(list(["", " ", "kept"]), "kept");
        assert_eq!(text(&"y".repeat(TEXT_LIMIT * 2), TEXT_LIMIT).chars().count(), TEXT_LIMIT);
        assert_eq!(text("password=hunter2hunter2", TEXT_LIMIT), "password=[redacted]");
    }
}
