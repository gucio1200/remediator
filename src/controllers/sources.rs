use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use kube::api::{DeleteParams, ListParams, Patch, PatchParams};
use kube::{Resource, ResourceExt};
use serde_json::json;
use tracing::{info, warn};

use crate::api::{Finding, FindingSpec, FindingStatus, LABEL_SOURCE, LABEL_TARGET, MANAGER, Remediation, RemediationPolicy, Target};
use crate::context::{Context, now};
use crate::flow;
use crate::metrics::{ChangeLabels, FindingLabels};
use crate::modules::sources::{self, Observed, Source};

pub async fn run(ctx: Arc<Context>) {
    let modules = sources::all();
    loop {
        match ctx.policy().await {
            Ok(policy) => {
                for source in modules.iter().filter(|source| source.enabled(&policy)) {
                    let result = sync(&ctx, &policy, source.as_ref()).await;
                    ctx.metrics.reconciled(&format!("source-{}", source.name()), result.is_ok());
                    if let Err(error) = result {
                        warn!(source = source.name(), error = %format!("{error:#}"), "source sync failed");
                    }
                }
            }
            Err(error) => warn!(error = %format!("{error:#}"), "sources are idle"),
        }
        tokio::time::sleep(ctx.settings.resync).await;
    }
}

pub fn scope(observed: Vec<Observed>, excluded: &[String]) -> Vec<Observed> {
    observed
        .into_iter()
        .filter_map(|mut item| {
            item.spec.workloads.retain(|workload| !excluded.contains(&workload.namespace));
            (!item.spec.workloads.is_empty()).then_some(item)
        })
        .collect()
}

async fn sync(ctx: &Context, policy: &RemediationPolicy, source: &dyn Source) -> anyhow::Result<()> {
    let observed = scope(source.collect(ctx, policy).await?, &policy.spec.sources.exclude_namespaces);
    let stamp = now();
    let findings = ctx.api::<Finding>();
    let remediations = ctx.api::<Remediation>();
    let selector = format!("{LABEL_SOURCE}={}", source.name());
    let known: BTreeMap<String, Finding> = findings.list(&ListParams::default().labels(&selector)).await?.items.into_iter().map(|finding| (finding.name_any(), finding)).collect();
    let mut targets: BTreeMap<String, Target> = BTreeMap::new();
    for item in &observed {
        let target = item.target.slug();
        let labels: BTreeMap<&str, &str> = [(LABEL_SOURCE, source.name()), (LABEL_TARGET, target.as_str())].into();
        let body = json!({
            "apiVersion": Finding::api_version(&()),
            "kind": Finding::kind(&()),
            "metadata": {"name": item.name, "labels": labels},
            "spec": item.spec,
        });
        findings.patch(&item.name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
        let status = FindingStatus { failed_controls: item.spec.controls.len() as u32, observed_at: Some(stamp.clone()) };
        ctx.apply_status::<Finding, _>(&item.name, &status).await?;
        let previous = known.get(&item.name).map(|finding| &finding.spec);
        if let Some(change) = change(previous, &item.spec) {
            flow::finding_observed(&target, &item.target, &item.name, &item.spec, previous);
            counted(ctx, source.name(), &item.spec, change);
        }
        targets.insert(target, item.target.clone());
    }
    for (name, target) in &targets {
        let body = json!({
            "apiVersion": Remediation::api_version(&()),
            "kind": Remediation::kind(&()),
            "metadata": {"name": name},
            "spec": {"target": target},
        });
        remediations.patch(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
    }
    let horizon = Utc::now() - chrono::Duration::from_std(ctx.settings.resync * 3)?;
    let current: BTreeSet<&str> = observed.iter().map(|item| item.name.as_str()).collect();
    for (name, finding) in known.iter().filter(|(name, _)| !current.contains(name.as_str())) {
        let last_seen = finding.status.as_ref().and_then(|status| status.observed_at.as_deref());
        let seen = last_seen.and_then(|at| DateTime::parse_from_rfc3339(at).ok()).map(|at| at.with_timezone(&Utc));
        if seen.is_none_or(|at| at < horizon) {
            info!(finding = %name, "finding no longer observed");
            let remediation = finding.labels().get(LABEL_TARGET).cloned().unwrap_or_default();
            flow::finding_resolved(&remediation, name, &finding.spec, last_seen);
            counted(ctx, source.name(), &finding.spec, "resolved");
            findings.delete(name, &DeleteParams::default()).await?;
        }
    }
    record(ctx, source.name(), &observed);
    Ok(())
}

fn change(previous: Option<&FindingSpec>, current: &FindingSpec) -> Option<&'static str> {
    match previous {
        None => Some("new"),
        Some(previous) if previous != current => Some("changed"),
        Some(_) => None,
    }
}

fn counted(ctx: &Context, source: &str, spec: &FindingSpec, change: &str) {
    let labels = ChangeLabels { source: source.into(), kind: format!("{:?}", spec.kind), change: change.into() };
    ctx.metrics.finding_changes.get_or_create(&labels).inc();
}

fn record(ctx: &Context, source: &str, observed: &[Observed]) {
    let mut counts: BTreeMap<(String, String), i64> = BTreeMap::new();
    for item in observed {
        let kind = format!("{:?}", item.spec.kind);
        let severities = &item.spec.severities;
        for (severity, count) in [("critical", severities.critical), ("high", severities.high), ("medium", severities.medium), ("low", severities.low)] {
            *counts.entry((kind.clone(), severity.into())).or_default() += i64::from(count);
        }
        for control in &item.spec.controls {
            *counts.entry((kind.clone(), control.severity.to_ascii_lowercase())).or_default() += 1;
        }
    }
    for ((kind, severity), count) in counts {
        ctx.metrics.findings.get_or_create(&FindingLabels { source: source.into(), kind, severity }).set(count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{FindingSpec, WorkloadRef};

    fn workload(namespace: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: namespace.into(), name: "app".into(), container: None }
    }

    #[test]
    fn only_new_or_changed_findings_are_reported() {
        let spec = FindingSpec { source: "kubescape".into(), workloads: vec![workload("store")], ..FindingSpec::default() };
        assert_eq!(change(None, &spec), Some("new"));
        assert_eq!(change(Some(&spec.clone()), &spec), None);
        let moved = FindingSpec { workloads: vec![workload("store"), workload("tools")], ..spec.clone() };
        assert_eq!(change(Some(&spec), &moved), Some("changed"));
    }

    #[test]
    fn excluded_namespaces_drop_workloads_and_empty_findings() {
        let observed = vec![
            Observed { name: "a".into(), target: Target::image("ghcr.io/x/a"), spec: FindingSpec { workloads: vec![workload("kube-system"), workload("store")], ..FindingSpec::default() } },
            Observed { name: "b".into(), target: Target::image("ghcr.io/x/b"), spec: FindingSpec { workloads: vec![workload("kube-system")], ..FindingSpec::default() } },
        ];
        let kept = scope(observed, &["kube-system".to_string()]);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].spec.workloads, vec![workload("store")]);
    }
}
