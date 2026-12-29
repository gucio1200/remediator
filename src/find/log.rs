use tracing::info;

use crate::api::{FailedControl, Finding, Severities, Target};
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

fn describe(finding: &Finding) -> String {
    if finding.controls.is_empty() {
        return severities(&finding.severities);
    }
    format!("{} failed controls: {}", finding.controls.len(), finding.controls.iter().map(|item| item.id.as_str()).collect::<Vec<_>>().join(", "))
}

pub fn finding_observed(remediation: &str, target: &Target, finding: &Finding, previous: Option<&Finding>) {
    let change = if previous.is_some() { "changed" } else { "new" };
    let found = &finding.severities;
    info!(
        event = "finding.observed",
        remediation,
        target = %target,
        finding = %finding.name,
        source = %finding.source,
        kind = ?finding.kind,
        change,
        image = finding.image.as_ref().map(ToString::to_string),
        workloads = %list(finding.workloads.iter().map(ToString::to_string)),
        critical = found.critical,
        high = found.high,
        medium = found.medium,
        low = found.low,
        relevant_critical = found.relevant_critical,
        relevant_high = found.relevant_high,
        failed_controls = finding.controls.len(),
        controls = %list(finding.controls.iter().map(control)),
        before = previous.map(describe),
        "{change} finding {} for {target}: {}",
        finding.name,
        describe(finding)
    );
}

pub fn finding_resolved(remediation: &str, target: &Target, finding: &Finding) {
    info!(
        event = "finding.resolved",
        remediation,
        target = %target,
        finding = %finding.name,
        source = %finding.source,
        kind = ?finding.kind,
        before = %describe(finding),
        "finding {} for {target} is no longer observed",
        finding.name
    );
}
