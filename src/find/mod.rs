pub mod known;
pub mod log;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use kube::api::{DeleteParams, ListParams, Patch, PatchParams};
use kube::{Resource, ResourceExt};
use serde_json::json;
use tracing::{info, warn};

use crate::api::{Finding, FindingSpec, FindingStatus, LABEL_SOURCE, LABEL_TARGET, MANAGER, Remediation, RemediationPolicy, Target};
use crate::context::Context;

use crate::base::metrics::{ChangeLabels, FindingLabels};
use crate::modules::sources::{self, Observed, Source};

const MISSES: u32 = 3;

type Missed = BTreeMap<String, u32>;

pub async fn run(ctx: Arc<Context>) {
    let mut modules: Vec<(Box<dyn Source>, Missed)> = sources::all().into_iter().map(|source| (source, Missed::new())).collect();
    loop {
        match ctx.policy().await {
            Ok(policy) => {
                for (source, missed) in modules.iter_mut().filter(|(source, _)| source.enabled(&policy)) {
                    let result = sync(&ctx, &policy, source.as_ref(), missed).await;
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

async fn sync(ctx: &Context, policy: &RemediationPolicy, source: &dyn Source, missed: &mut Missed) -> anyhow::Result<()> {
    let observed = scope(source.collect(ctx, policy).await?, &policy.spec.sources.exclude_namespaces);
    let findings = ctx.api::<Finding>();
    let selector = format!("{LABEL_SOURCE}={}", source.name());
    let known: BTreeMap<String, Finding> = findings.list(&ListParams::default().labels(&selector)).await?.items.into_iter().map(|finding| (finding.name_any(), finding)).collect();
    let mut targets: BTreeMap<String, Target> = BTreeMap::new();
    for item in &observed {
        let target = item.target.slug();
        let previous = known.get(&item.name);
        let change = change(previous.map(|finding| &finding.spec), &item.spec);
        let status = FindingStatus { failed_controls: item.spec.controls.len() as u32 };
        let stored = previous.is_some_and(|finding| finding.labels().get(LABEL_TARGET) == Some(&target) && finding.status.as_ref() == Some(&status));
        if change.is_some() || !stored {
            let labels: BTreeMap<&str, &str> = [(LABEL_SOURCE, source.name()), (LABEL_TARGET, target.as_str())].into();
            let body = json!({
                "apiVersion": Finding::api_version(&()),
                "kind": Finding::kind(&()),
                "metadata": {"name": item.name, "labels": labels},
                "spec": item.spec,
            });
            findings.patch(&item.name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
            ctx.apply_status::<Finding, _>(&item.name, &status).await?;
        }
        if let Some(change) = change {
            log::finding_observed(&target, &item.target, &item.name, &item.spec, previous.map(|finding| &finding.spec));
            counted(ctx, source.name(), &item.spec, change);
        }
        targets.insert(target, item.target.clone());
    }
    follow(ctx, targets).await?;
    let current: BTreeSet<&str> = observed.iter().map(|item| item.name.as_str()).collect();
    for name in gone(missed, known.keys().map(String::as_str), &current) {
        info!(finding = %name, "finding no longer observed");
        let finding = &known[&name];
        let remediation = finding.labels().get(LABEL_TARGET).cloned().unwrap_or_default();
        log::finding_resolved(&remediation, &name, &finding.spec);
        counted(ctx, source.name(), &finding.spec, "resolved");
        findings.delete(&name, &DeleteParams::default()).await?;
    }
    record(ctx, source.name(), &observed);
    Ok(())
}

async fn follow(ctx: &Context, targets: BTreeMap<String, Target>) -> anyhow::Result<()> {
    let remediations = ctx.api::<Remediation>();
    let followed: BTreeSet<String> = remediations.list_metadata(&ListParams::default()).await?.items.iter().map(ResourceExt::name_any).collect();
    for (name, target) in targets.iter().filter(|(name, _)| !followed.contains(*name)) {
        let body = json!({
            "apiVersion": Remediation::api_version(&()),
            "kind": Remediation::kind(&()),
            "metadata": {"name": name},
            "spec": {"target": target},
        });
        remediations.patch(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await?;
    }
    Ok(())
}

fn gone<'a>(missed: &mut Missed, known: impl Iterator<Item = &'a str>, current: &BTreeSet<&str>) -> Vec<String> {
    let misses = known.filter(|name| !current.contains(name)).map(|name| (name.to_string(), missed.get(name).copied().unwrap_or_default() + 1)).collect();
    *missed = misses;
    missed.iter().filter(|(_, count)| **count >= MISSES).map(|(name, _)| name.clone()).collect()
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
    use crate::api::{FindingSpec, RemediationPolicySpec, WorkloadRef};
    use crate::upgrade::tests::cluster;

    struct Scans(Vec<(&'static str, u32)>);

    #[async_trait::async_trait]
    impl Source for Scans {
        fn name(&self) -> &'static str {
            "scans"
        }

        fn title(&self) -> &'static str {
            "Scans"
        }

        fn enabled(&self, _policy: &RemediationPolicy) -> bool {
            true
        }

        async fn collect(&self, _cluster: &crate::base::Cluster, _policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>> {
            let observed = |(name, high): &(&str, u32)| {
                let severities = crate::api::Severities { high: *high, ..Default::default() };
                Observed { name: name.to_string(), target: Target::image("ghcr.io/example/shop"), spec: FindingSpec { source: "scans".into(), workloads: vec![workload("store")], severities, ..FindingSpec::default() } }
            };
            Ok(self.0.iter().map(observed).collect())
        }
    }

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

    #[tokio::test]
    async fn a_scan_writes_only_what_changed() {
        let (ctx, _root, cluster) = cluster(Vec::new()).await;
        let policy = RemediationPolicy::new("default", RemediationPolicySpec::default());
        let target = Target::image("ghcr.io/example/shop").slug();
        let mut missed = Missed::new();
        let mut scans = Vec::new();
        for found in [vec![("a", 1), ("b", 1)], vec![("a", 1), ("b", 1)], vec![("a", 1), ("b", 2)], vec![("a", 1)], vec![("a", 1)], vec![("a", 1)], vec![("a", 1)]] {
            sync(&ctx, &policy, &Scans(found), &mut missed).await.unwrap();
            scans.push(std::mem::take(&mut *cluster.writes.lock().unwrap()));
        }
        let written = |name: &str| [format!("PATCH /findings/{name}"), format!("PATCH /findings/{name}/status")];
        let first = [written("a").to_vec(), written("b").to_vec(), vec![format!("PATCH /remediations/{target}")]].concat();
        assert_eq!(scans, [first, Vec::new(), written("b").to_vec(), Vec::new(), Vec::new(), vec!["DELETE /findings/b".to_string()], Vec::new()]);
    }

    #[test]
    fn a_finding_goes_after_three_scans_in_a_row_without_it() {
        let mut missed = Missed::new();
        let mut scan = |current: &[&str]| gone(&mut missed, ["a", "b"].into_iter(), &current.iter().copied().collect());
        assert_eq!(scan(&["a"]), Vec::<String>::new());
        assert_eq!(scan(&["a"]), Vec::<String>::new());
        assert_eq!(scan(&["a", "b"]), Vec::<String>::new());
        assert_eq!(scan(&["a"]), Vec::<String>::new());
        assert_eq!(scan(&[]), Vec::<String>::new());
        assert_eq!(scan(&["a"]), ["b"]);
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
