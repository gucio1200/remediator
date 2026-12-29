use tracing::info;

use crate::api::{FailedControl, FindingSpec, Severities, Target};
use crate::tools::text::list;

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

pub fn finding_resolved(remediation: &str, finding: &str, spec: &FindingSpec) {
    let target = subject(spec);
    info!(
        event = "finding.resolved",
        remediation,
        target = %target,
        finding,
        source = %spec.source,
        kind = ?spec.kind,
        before = %describe(spec),
        "finding {finding} for {target} is no longer observed"
    );
}
