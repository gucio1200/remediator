use serde_json::{Value, json};

use super::PROMPT_LIMIT;
use crate::api::{Advisory, Evidence, KeyScope, Location, RemediationOption, Research, RuntimeFacts};
use crate::tools::text::clip;

struct Budget {
    advisories: usize,
    releases: usize,
    excerpt: usize,
    items: usize,
    text: usize,
}

const BUDGETS: [Budget; 4] = [
    Budget { advisories: 25, releases: 6, excerpt: 3000, items: 40, text: 500 },
    Budget { advisories: 15, releases: 4, excerpt: 1500, items: 20, text: 300 },
    Budget { advisories: 8, releases: 3, excerpt: 600, items: 10, text: 200 },
    Budget { advisories: 4, releases: 1, excerpt: 250, items: 5, text: 120 },
];

pub fn prompt(research: &Research, options: &[&RemediationOption]) -> String {
    let mut text = String::new();
    for budget in &BUDGETS {
        text = facts(research, options, budget).to_string();
        if text.chars().count() <= PROMPT_LIMIT {
            break;
        }
    }
    text
}

fn facts(research: &Research, options: &[&RemediationOption], budget: &Budget) -> Value {
    let status = research.status.as_ref();
    let locations = status.map(|status| status.locations.as_slice()).unwrap_or_default();
    compact(json!({
        "target": research.spec.target,
        "options": options.iter().map(|option| option_facts(option, budget)).collect::<Vec<_>>(),
        "locations": locations.iter().take(budget.items).map(location_facts).collect::<Vec<_>>(),
        "evidence": status.map(|status| evidence_facts(&status.evidence, budget)),
    }))
}

fn option_facts(option: &RemediationOption, budget: &Budget) -> Value {
    json!({
        "id": option.id,
        "action": option.action,
        "requiresAnalyst": option.requires_analyst,
        "target": option.target.as_ref().map(ToString::to_string),
        "base": option.base.as_ref().map(ToString::to_string),
        "chartVersion": option.chart_version,
        "scan": option.scan,
        "notes": texts(&option.notes, budget),
        "changes": option.changes.iter().take(budget.items).map(|change| json!({
            "file": change.file,
            "document": change.document,
            "key": change.key,
            "value": clip(&change.value, budget.text),
            "reason": clip(&change.reason, budget.text),
        })).collect::<Vec<_>>(),
        "allowedKeys": option.allowed_keys.iter().filter(|allowed| allowed.scope != KeyScope::Unknown).take(budget.items).map(|allowed| json!({
            "file": allowed.file,
            "document": allowed.document,
            "key": allowed.key,
            "scope": allowed.scope,
            "runAsId": allowed.run_as_id,
        })).collect::<Vec<_>>(),
    })
}

fn location_facts(location: &Location) -> Value {
    json!({
        "path": location.path,
        "form": location.form,
        "platform": location.platform,
        "owner": location.owner.as_ref().map(|owner| format!("{}/{}", owner.kind, owner.name)),
        "valuesPath": location.values_path,
        "chart": location.chart.as_ref().map(|chart| format!("{} {}", chart.name, chart.version)),
    })
}

fn evidence_facts(evidence: &Evidence, budget: &Budget) -> Value {
    let advisories = top(&evidence.advisories, budget.advisories);
    let omitted = evidence.advisories.len() - advisories.len();
    json!({
        "baseline": evidence.baseline,
        "advisories": advisories.iter().map(|advisory| advisory_facts(advisory, budget)).collect::<Vec<_>>(),
        "omittedAdvisories": (omitted > 0).then_some(omitted),
        "releases": evidence.releases.iter().take(budget.releases).map(|release| json!({
            "tag": release.tag,
            "publishedAt": release.published_at,
            "excerpt": clip(&release.excerpt, budget.excerpt),
        })).collect::<Vec<_>>(),
        "upstreamIssues": evidence.upstream_issues.iter().take(budget.items).map(|issue| json!({
            "title": clip(&issue.title, budget.text),
            "state": issue.state,
            "url": issue.url,
        })).collect::<Vec<_>>(),
        "runtime": evidence.runtime.as_ref().map(|runtime| runtime_facts(runtime, &evidence.advisories, budget)),
        "exposure": texts(&evidence.exposure, budget),
        "workload": evidence.workload,
        "sourceRepository": evidence.source_repository,
    })
}

fn advisory_facts(advisory: &Advisory, budget: &Budget) -> Value {
    json!({
        "id": advisory.id,
        "severity": advisory.severity,
        "package": advisory.package,
        "packageType": advisory.package_type,
        "fixedIn": texts(&advisory.fixed_in, budget),
        "kev": advisory.kev.then_some(true),
        "epss": advisory.epss,
        "summary": clip(&advisory.summary, budget.text),
        "workaround": advisory.workaround.as_deref().map(|workaround| clip(workaround, budget.text)),
    })
}

fn runtime_facts(runtime: &RuntimeFacts, advisories: &[Advisory], budget: &Budget) -> Value {
    json!({
        "profileComplete": runtime.profile_complete,
        "loadedPackages": texts(&vulnerable_first(&runtime.loaded_packages, advisories), budget),
        "capabilities": texts(&runtime.capabilities, budget),
        "execs": texts(&runtime.execs, budget),
        "writes": texts(&runtime.writes, budget),
        "ingress": texts(&runtime.ingress, budget),
        "egress": texts(&runtime.egress, budget),
    })
}

fn top(advisories: &[Advisory], count: usize) -> Vec<&Advisory> {
    let mut sorted: Vec<&Advisory> = advisories.iter().collect();
    sorted.sort_by(|left, right| {
        right
            .kev
            .cmp(&left.kev)
            .then_with(|| severity(&right.severity).cmp(&severity(&left.severity)))
            .then_with(|| right.epss.unwrap_or(0.0).total_cmp(&left.epss.unwrap_or(0.0)))
    });
    sorted.truncate(count);
    sorted
}

fn severity(text: &str) -> u8 {
    match text.to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn vulnerable_first<'a>(packages: &'a [String], advisories: &[Advisory]) -> Vec<&'a String> {
    let names: Vec<String> = advisories.iter().map(|advisory| advisory.package.to_ascii_lowercase()).filter(|name| !name.is_empty()).collect();
    let (mut vulnerable, others): (Vec<&String>, Vec<&String>) = packages.iter().partition(|package| {
        let package = package.to_ascii_lowercase();
        names.iter().any(|name| package.contains(name.as_str()))
    });
    vulnerable.extend(others);
    vulnerable
}

fn texts<S: AsRef<str>>(items: &[S], budget: &Budget) -> Vec<String> {
    let mut texts: Vec<String> = items.iter().take(budget.items).map(|item| clip(item.as_ref(), budget.text)).collect();
    if items.len() > budget.items {
        texts.push(format!("and {} more", items.len() - budget.items));
    }
    texts
}

fn compact(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.into_iter().map(|(key, value)| (key, compact(value))).filter(|(_, value)| !blank(value)).collect()),
        Value::Array(items) => Value::Array(items.into_iter().map(compact).collect()),
        other => other,
    }
}

fn blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}
