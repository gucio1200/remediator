use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::info;

use crate::api::{Advisory, AnalystSpec, Decision, RemediationOption, RemediationPolicy, Research, ResearchStatus, ScanSummary, Target};
use crate::base::log::{image_label, millis};
use crate::context::Context;
use crate::modules::analysts::{Request, Response};
use crate::tools::scan::Report;
use crate::tools::text::{TEXT_LIMIT, clean, fingerprint, list};
use crate::tools::unavailable::unavailable;

pub const PROMPT_LIMIT: usize = 32_000;

pub const ANSWER_LIMIT: usize = 16_000;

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

pub fn offered<'a>(options: impl IntoIterator<Item = &'a RemediationOption>) -> String {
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
        detail = %clean(status.message.as_deref().unwrap_or_default(), TEXT_LIMIT),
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
        error = result.as_ref().err().map(|error| clean(&format!("{error:#}"), TEXT_LIMIT)),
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

pub fn question(asked: &Asked<'_>, model: &str, request: &Request) {
    info!(
        event = "analysis.question",
        remediation = asked.remediation,
        target = %asked.target,
        analyst = %asked.analyst.name,
        analyst_type = ?asked.analyst.kind,
        model,
        route = asked.route,
        route_reason = %clean(asked.why, TEXT_LIMIT),
        attempt = asked.attempt,
        options = asked.options.len(),
        option_list = %offered(asked.options.iter().copied()),
        evidence_hash = asked.evidence_hash,
        system_sha256 = %fingerprint(&request.system),
        prompt_chars = request.prompt.chars().count(),
        prompt = %clean(&request.prompt, PROMPT_LIMIT),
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
        summary = decision.map(|decision| clean(&decision.summary, TEXT_LIMIT)),
        rationale = decision.map(|decision| clean(&decision.rationale, TEXT_LIMIT)),
        breaking_changes = decision.map(|decision| list(&decision.breaking_changes)),
        upgrade_notes = decision.map(|decision| list(&decision.upgrade_notes)),
        evidence = decision.map(|decision| list(&decision.evidence)),
        changes = decision.map(|decision| list(decision.changes.iter().map(|change| format!("{} {} = {}", change.file, change.key, change.value)))),
        exception_days = decision.and_then(|decision| decision.exception_days),
        justification = decision.and_then(|decision| decision.justification.as_deref()).map(|justification| clean(justification, TEXT_LIMIT)),
        input_tokens = usage.input,
        output_tokens = usage.output,
        error = result.as_ref().err().map(|error| clean(&format!("{error:#}"), TEXT_LIMIT)),
        answer = reply.filter(|_| decision.is_none()).map(|reply| clean(&reply.text, ANSWER_LIMIT)),
        "{} answered about {}: {outcome}{}",
        asked.analyst.name,
        asked.target,
        chosen.map(|chosen| format!(", chose {chosen}")).unwrap_or_default()
    );
    outcome
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{ActionKind, AnalystType, ImageTarget, Risk};
    use crate::base::log::tests::capture;
    use crate::modules::analysts::Usage;
    use crate::tools::scan::tests::{found, report};

    const NAME: &str = "app-0a1b2c3d4e";
    const IMAGE: &str = "ghcr.io/example/app";

    fn target() -> Target {
        Target::image(IMAGE)
    }

    fn bump() -> RemediationOption {
        let target = ImageTarget { name: IMAGE.into(), tag: Some("1.1.0".into()), digest: Some("sha256:0f95".into()) };
        RemediationOption { id: "bump-1.1.0".into(), action: ActionKind::ImageBump, target: Some(target), notes: vec!["Minor update".into()], ..RemediationOption::default() }
    }

    fn analyst() -> AnalystSpec {
        AnalystSpec { name: "proxy".into(), kind: AnalystType::OpenAI, endpoint: "https://llm.example/v1".into(), model: Some("chat".into()), credentials: None, timeout_seconds: 60 }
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
        assert_eq!((asked["event"].as_str(), asked["analyst"].as_str(), asked["analyst_type"].as_str()), (Some("analysis.question"), Some("proxy"), Some("OpenAI")));
        assert_eq!((asked["route"].as_str(), asked["route_reason"].as_str()), (Some("default"), Some("every option is routine")));
        assert_eq!(asked["option_list"], "bump-1.1.0 (ImageBump)");
        assert_eq!(asked["system_sha256"], fingerprint("rules"));
        assert_eq!(fingerprint("rules").len(), 12);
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
        let report = Arc::new(report([found("A-1", "zlib", "apk", "Critical", &["1.2"])]));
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
}
