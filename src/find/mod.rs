pub mod known;
pub mod log;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::{Context as _, Result};
use kube::api::{ListParams, Patch, PatchParams};
use kube::{Resource, ResourceExt};
use serde_json::json;
use tracing::warn;

use crate::api::{Finding, MANAGER, Remediation, RemediationPolicy, RemediationSpec, Target, WorkloadRef};
use crate::base::metrics::{ChangeLabels, FindingLabels, ReportLabels};
use crate::context::Context;
use crate::modules::patchers::{self, Patcher};
use crate::modules::sources::{self, Observed, Reports, Source};
use crate::tools::trial::is_trial_pod;

const MISSES: u32 = 3;

type Stored = BTreeMap<String, RemediationSpec>;
type Missed = BTreeMap<String, u32>;

#[derive(Default)]
struct Scan {
    observed: Vec<Observed>,
    reports: Vec<(&'static str, Reports)>,
    silent: BTreeSet<&'static str>,
}

struct Wanted {
    target: Target,
    findings: BTreeMap<String, Finding>,
}

pub async fn run(ctx: Arc<Context>) {
    let mut missed = Missed::new();
    loop {
        match ctx.policy().await {
            Ok(policy) => {
                let scan = scan(&ctx, &policy, &sources::all()).await;
                let updated = update(&ctx, scan, &mut missed).await;
                ctx.metrics.reconciled("sources", updated.is_ok());
                if let Err(error) = updated {
                    warn!(error = %format!("{error:#}"), "the findings could not be stored, the next scan tries again");
                }
            }
            Err(error) => warn!(error = %format!("{error:#}"), "sources are idle"),
        }
        tokio::time::sleep(ctx.settings.resync).await;
    }
}

fn scope(observed: Vec<Observed>, excluded: &[String], patcher: Option<&dyn Patcher>) -> Vec<Observed> {
    observed
        .into_iter()
        .filter_map(|mut item| {
            item.finding.workloads.retain(|workload| !excluded.contains(&workload.namespace) && !own(workload, patcher));
            (!item.finding.workloads.is_empty()).then_some(item)
        })
        .collect()
}

fn own(workload: &WorkloadRef, patcher: Option<&dyn Patcher>) -> bool {
    workload.kind == "Pod" && is_trial_pod(&workload.name) || patcher.is_some_and(|patcher| patcher.runs(workload))
}

async fn scan(ctx: &Context, policy: &RemediationPolicy, sources: &[Box<dyn Source>]) -> Scan {
    let patcher = patchers::select(policy);
    let mut scan = Scan::default();
    for source in sources.iter().filter(|source| source.enabled(policy)) {
        let found = source.collect(ctx, policy).await;
        ctx.metrics.reconciled(&format!("source-{}", source.name()), found.is_ok());
        match found {
            Ok(found) => {
                scan.observed.extend(scope(found.observed, &policy.spec.sources.exclude_namespaces, patcher.as_deref()));
                scan.reports.extend(found.reports.into_iter().map(|reports| (source.name(), reports)));
            }
            Err(error) => {
                warn!(source = source.name(), error = %format!("{error:#}"), "the source gave no answer, its findings stay as they are");
                scan.silent.insert(source.name());
            }
        }
    }
    aged(ctx, &scan);
    scan
}

fn aged(ctx: &Context, scan: &Scan) {
    if scan.silent.is_empty() {
        ctx.metrics.report_times.clear();
    }
    for (source, reports) in &scan.reports {
        let labels = ReportLabels { source: source.to_string(), kind: format!("{:?}", reports.kind) };
        ctx.metrics.report_times.get_or_create(&labels).set(reports.middle().map_or(0, |at| at.timestamp()));
    }
}

async fn update(ctx: &Context, scan: Scan, missed: &mut Missed) -> Result<()> {
    let api = ctx.api::<Remediation>();
    let remediations = api.list(&ListParams::default()).await.context("list the remediations")?.items;
    let stored: Stored = remediations.into_iter().map(|remediation| (remediation.name_any(), remediation.spec)).collect();
    let gone = gone(missed, &stored, &scan);
    let wanted = wanted(&stored, scan, &gone);
    record(ctx, wanted.values().flat_map(|wanted| wanted.findings.values()));
    for (name, wanted) in &wanted {
        let known = stored.get(name);
        let before = known.and_then(|spec| spec.findings.as_ref());
        if before.is_some_and(|before| before.iter().eq(wanted.findings.values())) {
            continue;
        }
        let body = json!({
            "apiVersion": Remediation::api_version(&()),
            "kind": Remediation::kind(&()),
            "metadata": {"name": name},
            "spec": {"target": wanted.target, "findings": wanted.findings.values().collect::<Vec<_>>()},
        });
        api.patch(name, &PatchParams::apply(MANAGER).force(), &Patch::Apply(&body)).await.with_context(|| format!("store the findings of {name}"))?;
        if known.is_none() || before.is_some() {
            report(ctx, name, before.map(Vec::as_slice).unwrap_or_default(), wanted);
        }
    }
    Ok(())
}

fn gone(missed: &mut Missed, stored: &Stored, scan: &Scan) -> BTreeSet<String> {
    let seen: BTreeSet<&str> = scan.observed.iter().map(|observed| observed.finding.name.as_str()).collect();
    let running: BTreeSet<(&str, &WorkloadRef)> = scan.observed.iter().flat_map(|observed| containers(&observed.finding)).collect();
    let replaced = |finding: &Finding| {
        finding.image.is_some() && !finding.workloads.is_empty() && finding.workloads.iter().all(|workload| running.contains(&(finding.source.as_str(), workload)))
    };
    let absent = stored.values().flat_map(|spec| spec.findings.iter().flatten()).filter(|finding| !seen.contains(finding.name.as_str()));
    let counts = absent.map(|finding| {
        let before = missed.get(&finding.name).copied().unwrap_or_default();
        let count = match finding.source.as_str() {
            _ if replaced(finding) => MISSES,
            source if scan.silent.contains(source) => before,
            _ => before + 1,
        };
        (finding.name.clone(), count)
    });
    *missed = counts.collect();
    missed.iter().filter(|(_, count)| **count >= MISSES).map(|(name, _)| name.clone()).collect()
}

fn containers(finding: &Finding) -> impl Iterator<Item = (&str, &WorkloadRef)> {
    let named = finding.workloads.iter().filter(|workload| finding.image.is_some() && workload.container.is_some());
    named.map(|workload| (finding.source.as_str(), workload))
}

fn wanted(stored: &Stored, scan: Scan, gone: &BTreeSet<String>) -> BTreeMap<String, Wanted> {
    let seen: BTreeSet<String> = scan.observed.iter().map(|observed| observed.finding.name.clone()).collect();
    let mut wanted: BTreeMap<String, Wanted> = BTreeMap::new();
    for (name, spec) in stored.iter().filter(|(_, spec)| spec.findings.is_some() || scan.silent.is_empty()) {
        let kept = spec.findings.iter().flatten().filter(|finding| !seen.contains(&finding.name) && !gone.contains(&finding.name));
        let findings = kept.map(|finding| (finding.name.clone(), finding.clone())).collect();
        wanted.insert(name.clone(), Wanted { target: spec.target.clone(), findings });
    }
    for Observed { target, finding } in scan.observed {
        let entry = wanted.entry(target.slug()).or_insert_with(|| Wanted { target, findings: BTreeMap::new() });
        entry.findings.insert(finding.name.clone(), finding);
    }
    wanted
}

fn report(ctx: &Context, remediation: &str, before: &[Finding], wanted: &Wanted) {
    let counted = |finding: &Finding, change: &str| {
        let labels = ChangeLabels { source: finding.source.clone(), kind: format!("{:?}", finding.kind), change: change.into() };
        ctx.metrics.finding_changes.get_or_create(&labels).inc();
    };
    for finding in wanted.findings.values() {
        let previous = before.iter().find(|before| before.name == finding.name);
        if previous.is_none_or(|previous| !alike(previous, finding)) {
            log::finding_observed(remediation, &wanted.target, finding, previous);
            counted(finding, if previous.is_some() { "changed" } else { "new" });
        }
    }
    for finding in before.iter().filter(|finding| !wanted.findings.contains_key(&finding.name)) {
        log::finding_resolved(remediation, &wanted.target, finding);
        counted(finding, "resolved");
    }
}

fn alike(left: &Finding, right: &Finding) -> bool {
    let bare = |finding: &Finding| Finding { source_refs: Vec::new(), ..finding.clone() };
    bare(left) == bare(right)
}

fn record<'a>(ctx: &Context, findings: impl Iterator<Item = &'a Finding>) {
    let mut counts: BTreeMap<(String, String, String), i64> = BTreeMap::new();
    for finding in findings {
        let mut count = |severity: &str, found: i64| *counts.entry((finding.source.clone(), format!("{:?}", finding.kind), severity.to_string())).or_default() += found;
        let severities = &finding.severities;
        for (severity, found) in [("critical", severities.critical), ("high", severities.high), ("medium", severities.medium), ("low", severities.low)] {
            count(severity, i64::from(found));
        }
        for control in &finding.controls {
            count(&control.severity.to_ascii_lowercase(), 1);
        }
    }
    ctx.metrics.findings.clear();
    for ((source, kind, severity), count) in counts {
        ctx.metrics.findings.get_or_create(&FindingLabels { source, kind, severity }).set(count);
    }
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use chrono::DateTime;
    use serde_json::Value;

    use super::*;
    use crate::api::{FindingType, ImageTarget, ObjectRef, RemediationPolicySpec, Severities};
    use crate::base::Cluster;
    use crate::modules::sources::Collected;
    use crate::upgrade::tests::{self as fake, cluster, object};

    const SHOP: &str = "ghcr.io/example/shop";
    const CATALOG: &str = "ghcr.io/example/catalog";

    type Found = Vec<(&'static str, Finding)>;

    struct Scanner {
        name: &'static str,
        enabled: bool,
        found: Option<Found>,
        written: Option<Vec<i64>>,
    }

    fn finds(name: &'static str, found: Found) -> Box<dyn Source> {
        Box::new(Scanner { name, enabled: true, found: Some(found), written: None })
    }

    fn fails(name: &'static str) -> Box<dyn Source> {
        Box::new(Scanner { name, enabled: true, found: None, written: None })
    }

    fn reports(name: &'static str, written: &[i64]) -> Box<dyn Source> {
        Box::new(Scanner { name, enabled: true, found: Some(Vec::new()), written: Some(written.to_vec()) })
    }

    #[async_trait]
    impl Source for Scanner {
        fn name(&self) -> &'static str {
            self.name
        }

        fn title(&self) -> &'static str {
            self.name
        }

        fn enabled(&self, _policy: &RemediationPolicy) -> bool {
            self.enabled
        }

        async fn collect(&self, _cluster: &Cluster, _policy: &RemediationPolicy) -> Result<Collected> {
            let found = self.found.as_ref().context("the scanner is away")?;
            let written = self.written.iter().map(|written| written.iter().filter_map(|at| DateTime::from_timestamp(*at, 0)).collect());
            Ok(Collected {
                observed: found.iter().map(|(image, finding)| observed(image, finding.clone())).collect(),
                reports: written.map(|written| Reports { kind: FindingType::Vulnerability, written }).collect(),
            })
        }
    }

    fn workload(namespace: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: namespace.into(), name: "app".into(), container: None }
    }

    fn finding(source: &str, name: &str, high: u32) -> Finding {
        Finding { name: name.into(), source: source.into(), workloads: vec![workload("store")], severities: Severities { high, ..Severities::default() }, ..Finding::default() }
    }

    fn observed(image: &str, finding: Finding) -> Observed {
        Observed { target: Target::image(image), finding }
    }

    fn remediation(image: &str, findings: Option<Vec<Finding>>) -> Value {
        let spec = RemediationSpec { target: Target::image(image), findings, suspend: false };
        object("Remediation", &Target::image(image).slug(), serde_json::to_value(spec).unwrap(), json!({}))
    }

    struct Scans {
        ctx: Context,
        cluster: Arc<fake::Cluster>,
        missed: Missed,
        _root: tempfile::TempDir,
    }

    impl Scans {
        async fn of(stored: Vec<Value>) -> Scans {
            let (ctx, root, cluster) = cluster(stored).await;
            Scans { ctx, cluster, missed: Missed::new(), _root: root }
        }

        async fn run(&mut self, sources: Vec<Box<dyn Source>>) -> Vec<String> {
            let policy = RemediationPolicy::new("default", RemediationPolicySpec::default());
            let scan = scan(&self.ctx, &policy, &sources).await;
            update(&self.ctx, scan, &mut self.missed).await.unwrap();
            std::mem::take(&mut *self.cluster.writes.lock().unwrap())
        }

        fn names(&self, image: &str) -> Option<Vec<String>> {
            let stored = self.cluster.objects.lock().unwrap();
            let findings = stored.get(&format!("/remediations/{}", Target::image(image).slug()))?["spec"]["findings"].as_array()?.clone();
            Some(findings.iter().map(|finding| finding["name"].as_str().unwrap().to_string()).collect())
        }

        fn changes(&self) -> Vec<String> {
            let text = self.ctx.metrics.render();
            text.lines().filter(|line| line.starts_with("remediator_finding_changes_total{")).map(str::to_string).collect()
        }
    }

    fn written(images: &[&str]) -> Vec<String> {
        images.iter().map(|image| format!("PATCH /remediations/{}", Target::image(image).slug())).collect()
    }

    #[tokio::test]
    async fn a_scan_writes_only_what_changed() {
        let mut scans = Scans::of(Vec::new()).await;
        let mut writes = Vec::new();
        for found in [vec![("a", 1), ("b", 1)], vec![("b", 1), ("a", 1)], vec![("a", 1), ("b", 2)], vec![("a", 1)], vec![("a", 1)], vec![("a", 1)], vec![("a", 1)]] {
            let found = found.into_iter().map(|(name, high)| (SHOP, finding("scans", name, high))).collect();
            writes.push(scans.run(vec![finds("scans", found)]).await);
        }
        let shop = written(&[SHOP]);
        assert_eq!(writes, [shop.clone(), Vec::new(), shop.clone(), Vec::new(), Vec::new(), shop, Vec::new()]);
        assert_eq!(scans.names(SHOP).unwrap(), ["a"]);
        let change = |change: &str, count: u32| format!("remediator_finding_changes_total{{source=\"scans\",kind=\"Vulnerability\",change=\"{change}\"}} {count}");
        let mut changes = scans.changes();
        changes.sort();
        assert_eq!(changes, [change("changed", 1), change("new", 2), change("resolved", 1)]);
    }

    #[tokio::test]
    async fn another_scan_object_with_the_same_result_is_stored_but_no_news() {
        let mut scans = Scans::of(vec![remediation(SHOP, Some(vec![finding("scans", "a", 1)]))]).await;
        let with = |object: &str, high: u32| {
            let reference = ObjectRef { api_version: "example.com/v1".into(), kind: "Scan".into(), namespace: Some("store".into()), name: object.into() };
            vec![finds("scans", vec![(SHOP, Finding { source_refs: vec![reference], ..finding("scans", "a", high) })])]
        };
        assert_eq!(scans.run(with("first", 1)).await, written(&[SHOP]));
        assert_eq!(scans.run(with("second", 1)).await, written(&[SHOP]));
        assert_eq!(scans.changes(), Vec::<String>::new());
        assert_eq!(scans.run(with("second", 2)).await, written(&[SHOP]));
        assert_eq!(scans.changes().len(), 1);
    }

    #[tokio::test]
    async fn the_age_of_the_reports_is_kept_while_a_source_gives_no_answer() {
        let mut scans = Scans::of(Vec::new()).await;
        let line = |source: &str, at: i64| format!("remediator_report_timestamp_seconds{{source=\"{source}\",kind=\"Vulnerability\"}} {at}");
        let steps = [
            (vec![reports("scans", &[500, 100, 300]), finds("audit", Vec::new())], vec![line("scans", 300)]),
            (vec![fails("scans"), reports("audit", &[900])], vec![line("audit", 900), line("scans", 300)]),
            (vec![reports("scans", &[]), reports("audit", &[900])], vec![line("audit", 900), line("scans", 0)]),
            (vec![finds("audit", Vec::new())], Vec::new()),
        ];
        for (sources, wanted) in steps {
            scans.run(sources).await;
            let text = scans.ctx.metrics.render();
            let mut found: Vec<&str> = text.lines().filter(|line| line.starts_with("remediator_report_timestamp_seconds{")).collect();
            found.sort();
            assert_eq!(found, wanted);
        }
    }

    #[tokio::test]
    async fn a_source_without_an_answer_keeps_its_findings() {
        let mut scans = Scans::of(vec![remediation(SHOP, Some(vec![finding("scans", "a", 1), finding("audit", "b", 0)]))]).await;
        for _ in 0..5 {
            assert_eq!(scans.run(vec![fails("scans"), finds("audit", vec![(SHOP, finding("audit", "b", 0))])]).await, Vec::<String>::new());
        }
        assert_eq!(scans.run(vec![fails("scans"), finds("audit", vec![(CATALOG, finding("audit", "b", 0))])]).await, written(&[CATALOG, SHOP]));
        assert_eq!((scans.names(SHOP).unwrap(), scans.names(CATALOG).unwrap()), (vec!["a".to_string()], vec!["b".to_string()]));
    }

    #[tokio::test]
    async fn the_findings_of_a_source_that_is_off_or_gone_go_after_three_scans() {
        for listed in [true, false] {
            let mut scans = Scans::of(vec![remediation(SHOP, Some(vec![finding("scans", "a", 1), finding("audit", "b", 0)]))]).await;
            let mut writes = Vec::new();
            for _ in 0..4 {
                let mut sources = vec![finds("audit", vec![(SHOP, finding("audit", "b", 0))])];
                if listed {
                    sources.push(Box::new(Scanner { name: "scans", enabled: false, found: None, written: None }));
                }
                writes.push(scans.run(sources).await);
            }
            assert_eq!(writes, [Vec::new(), Vec::new(), written(&[SHOP]), Vec::new()]);
            assert_eq!(scans.names(SHOP).unwrap(), ["b"]);
        }
    }

    #[tokio::test]
    async fn the_finding_of_an_image_goes_at_once_when_all_its_containers_run_another_one() {
        let runs = |source: &str, tag: &str, containers: &[Option<&str>]| Finding {
            image: Some(ImageTarget { name: SHOP.into(), tag: Some(tag.into()), digest: None }),
            workloads: containers.iter().map(|container| WorkloadRef { container: container.map(Into::into), ..workload("store") }).collect(),
            ..finding(source, tag, 1)
        };
        let (app, sidecar, unnamed) = (Some("app"), Some("sidecar"), None);
        for (before, after, left) in [
            (runs("scans", "1.0.0", &[app]), runs("scans", "1.1.0", &[app]), vec!["1.1.0"]),
            (runs("scans", "1.0.0", &[app]), runs("scans", "1.1.0", &[app, sidecar]), vec!["1.1.0"]),
            (runs("scans", "1.0.0", &[app, sidecar]), runs("scans", "1.1.0", &[app]), vec!["1.0.0", "1.1.0"]),
            (runs("scans", "1.0.0", &[app]), runs("scans", "1.1.0", &[sidecar]), vec!["1.0.0", "1.1.0"]),
            (runs("scans", "1.0.0", &[unnamed]), runs("scans", "1.1.0", &[unnamed]), vec!["1.0.0", "1.1.0"]),
            (runs("audit", "1.0.0", &[app]), runs("scans", "1.1.0", &[app]), vec!["1.0.0", "1.1.0"]),
            (runs("scans", "1.0.0", &[]), runs("scans", "1.1.0", &[app]), vec!["1.0.0", "1.1.0"]),
            (Finding { image: None, ..runs("scans", "1.0.0", &[app]) }, runs("scans", "1.1.0", &[app]), vec!["1.0.0", "1.1.0"]),
        ] {
            let mut scans = Scans::of(vec![remediation(SHOP, Some(vec![before]))]).await;
            assert_eq!(scans.run(vec![finds("scans", vec![(SHOP, after)])]).await, written(&[SHOP]));
            assert_eq!(scans.names(SHOP).unwrap(), left);
        }
    }

    #[tokio::test]
    async fn a_finding_that_moves_leaves_its_old_target_at_once() {
        let mut scans = Scans::of(vec![remediation(SHOP, Some(vec![finding("scans", "a", 1), finding("scans", "b", 1)]))]).await;
        let found = vec![(CATALOG, finding("scans", "a", 1)), (SHOP, finding("scans", "b", 1))];
        assert_eq!(scans.run(vec![finds("scans", found)]).await, written(&[CATALOG, SHOP]));
        assert_eq!((scans.names(SHOP).unwrap(), scans.names(CATALOG).unwrap()), (vec!["b".to_string()], vec!["a".to_string()]));
    }

    #[tokio::test]
    async fn the_first_scan_after_the_upgrade_adds_the_findings_without_calling_them_new() {
        let mut scans = Scans::of(vec![remediation(SHOP, None), remediation(CATALOG, None)]).await;
        let found = || vec![(SHOP, finding("scans", "a", 1))];
        assert_eq!(scans.run(vec![finds("scans", found()), fails("audit")]).await, written(&[SHOP]));
        assert_eq!((scans.names(SHOP), scans.names(CATALOG)), (Some(vec!["a".to_string()]), None));
        assert_eq!(scans.run(vec![finds("scans", found()), finds("audit", Vec::new())]).await, written(&[CATALOG]));
        assert_eq!(scans.names(CATALOG), Some(Vec::new()));
        assert_eq!(scans.changes(), Vec::<String>::new());
    }

    #[test]
    fn the_pods_of_a_trial_are_no_finding() {
        let named = |kind: &str, name: &str| WorkloadRef { kind: kind.into(), name: name.into(), ..workload("store") };
        let trial = ["control", "candidate"].map(|role| named("Pod", &format!("shop-0a1b2c3d4e-9f8e7d6c5b-{role}")));
        let kept = [named("Pod", "shop-0a1b2c3d4e-9f8e7d6c5b"), named("Pod", "shop-candidate"), named("Pod", "shop-9f8e7d6c5x-control"), named("Pod", "shop-9f8e7d6c5-control"), named("Job", "shop-9f8e7d6c5b-control"), workload("store")];
        let among = |workloads: Vec<WorkloadRef>| Finding { workloads, ..Finding::default() };
        let found = scope(vec![observed(SHOP, among([&trial[..], &kept].concat())), observed(CATALOG, among(trial.to_vec()))], &[], None);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].finding.workloads, kept);
    }

    #[test]
    fn the_builds_of_the_patcher_are_no_finding() {
        let policy = RemediationPolicy::new("default", serde_json::from_value(json!({"repository": {"owner": "example", "name": "infra"}, "patching": {"registryPrefix": "registry.example.com/patched"}})).unwrap());
        let named = |kind: &str, namespace: &str, name: &str| WorkloadRef { kind: kind.into(), name: name.into(), ..workload(namespace) };
        let build = named("Job", "remediator-patch", "shop-1a2b3c4d");
        let kept = [named("Job", "remediator-patch", "shop-backup1"), named("Job", "store", "shop-1a2b3c4d"), named("Deployment", "remediator-patch", "shop-1a2b3c4d")];
        let among = |workloads: Vec<WorkloadRef>| Finding { workloads, ..Finding::default() };
        let found = scope(vec![observed(SHOP, among([&[build.clone()][..], &kept].concat())), observed(CATALOG, among(vec![build]))], &[], patchers::select(&policy).as_deref());
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].finding.workloads, kept);
    }

    #[test]
    fn excluded_namespaces_drop_workloads_and_empty_findings() {
        let among = |namespaces: &[&str]| Finding { workloads: namespaces.iter().map(|namespace| workload(namespace)).collect(), ..Finding::default() };
        let kept = scope(vec![observed(SHOP, among(&["kube-system", "store"])), observed(CATALOG, among(&["kube-system"]))], &["kube-system".to_string()], None);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].finding.workloads, vec![workload("store")]);
    }
}
