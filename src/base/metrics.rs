use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::header::CONTENT_TYPE;
use axum::routing::get;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::{Metric, Registry, Unit};

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct StateLabels {
    pub phase: String,
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FindingLabels {
    pub source: String,
    pub kind: String,
    pub severity: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReportLabels {
    pub source: String,
    pub kind: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OldestLabels {
    pub phase: String,
    pub reason: String,
    pub remediation: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReconcileLabels {
    pub controller: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TransitionLabels {
    pub phase: String,
    pub reason: String,
    pub action: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ProposalLabels {
    pub phase: String,
    pub action: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ChangeLabels {
    pub source: String,
    pub kind: String,
    pub change: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReasonLabel {
    pub reason: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct OutcomeLabel {
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AnalystLabel {
    pub analyst: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AnalystLabels {
    pub analyst: String,
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DecisionLabels {
    pub action: String,
    pub risk: String,
    pub decided_by: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct CheckLabels {
    pub check: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ResultLabel {
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TrialLabels {
    pub result: String,
    pub candidate: String,
}

pub type Histograms<L> = Family<L, Histogram, fn() -> Histogram>;

const ANALYST_BUCKETS: [f64; 10] = [1.0, 2.0, 5.0, 10.0, 20.0, 30.0, 60.0, 120.0, 300.0, 600.0];
const RESEARCH_BUCKETS: [f64; 11] = [1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 1200.0, 1800.0, 3600.0];
const SCAN_BUCKETS: [f64; 9] = [1.0, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0, 600.0, 900.0];

fn analyst_histogram() -> Histogram {
    Histogram::new(ANALYST_BUCKETS)
}

fn research_histogram() -> Histogram {
    Histogram::new(RESEARCH_BUCKETS)
}

fn listed<M: Metric + Clone + Default>(registry: &mut Registry, name: &str, help: &str) -> M {
    let metric = M::default();
    registry.register(name, help, metric.clone());
    metric
}

fn timed<M: Metric + Clone>(registry: &mut Registry, name: &str, help: &str, metric: M) -> M {
    registry.register_with_unit(name, help, Unit::Seconds, metric.clone());
    metric
}

pub struct Metrics {
    registry: Registry,
    pub remediations: Family<StateLabels, Gauge>,
    pub findings: Family<FindingLabels, Gauge>,
    pub report_times: Family<ReportLabels, Gauge>,
    pub oldest_targets: Family<OldestLabels, Gauge>,
    pub policy_ready: Gauge,
    pub open_pull_requests: Gauge,
    pub reconciles: Family<ReconcileLabels, Counter>,
    pub transitions: Family<TransitionLabels, Counter>,
    pub finding_changes: Family<ChangeLabels, Counter>,
    pub research_requests: Family<ReasonLabel, Counter>,
    pub research_duration: Histograms<OutcomeLabel>,
    pub research_active: Gauge,
    pub scans: Family<OutcomeLabel, Counter>,
    pub scan_duration: Histogram,
    pub analysis_requests: Family<ReasonLabel, Counter>,
    pub analyst_requests: Family<AnalystLabels, Counter>,
    pub analyst_duration: Histograms<AnalystLabel>,
    pub decisions: Family<DecisionLabels, Counter>,
    pub patches: Family<ResultLabel, Counter>,
    pub proposal_transitions: Family<ProposalLabels, Counter>,
    pub gate_checks: Family<CheckLabels, Counter>,
    pub trials: Family<TrialLabels, Counter>,
    pub verifications: Family<ResultLabel, Counter>,
}

impl Metrics {
    pub fn new() -> Metrics {
        let mut registry = Registry::with_prefix("remediator");
        let own = &mut registry;
        let metrics = Metrics {
            remediations: listed(own, "remediations", "Remediations by phase and reason"),
            findings: listed(own, "findings", "Findings by source, type and severity"),
            report_times: timed(own, "report_timestamp", "When the middle report of a source was written, so half of its reports are older; 0 while it has none", Family::default()),
            oldest_targets: timed(own, "oldest_target_timestamp", "Since when the target that is longest in an unsettled phase is in it, by phase and reason", Family::default()),
            policy_ready: listed(own, "policy_ready", "1 while the policy can be used, 0 while it is missing or has a problem"),
            open_pull_requests: listed(own, "open_pull_requests", "Pull requests opened by the operator and still open"),
            reconciles: listed(own, "reconciles", "Reconciliations by controller and result"),
            transitions: listed(own, "transitions", "Remediation state changes by phase, reason and action"),
            finding_changes: listed(own, "finding_changes", "Findings that appeared, changed or were resolved, by source, type and change"),
            research_requests: listed(own, "research_requests", "Research runs requested by the reason that triggered them"),
            research_duration: timed(own, "research_duration", "Duration of research runs by outcome", Family::new_with_constructor(research_histogram)),
            research_active: listed(own, "research_active", "Research runs in progress"),
            scans: listed(own, "scans", "Image scans by outcome: scanned, cached or failed"),
            scan_duration: timed(own, "scan_duration", "Duration of image scans that ran the scanner", Histogram::new(SCAN_BUCKETS)),
            analysis_requests: listed(own, "analysis_requests", "Analyses requested by reason; evidence-unchanged and in-progress reuse an earlier answer"),
            analyst_requests: listed(own, "analyst_requests", "Questions to analysts by analyst and outcome: accepted, rejected or failed"),
            analyst_duration: timed(own, "analyst_request_duration", "Time analysts took to answer, by analyst", Family::new_with_constructor(analyst_histogram)),
            decisions: listed(own, "decisions", "Decisions by action, risk and who decided: analyst or ranking"),
            patches: listed(own, "patches", "Attempts to patch an image by result: Succeeded, NothingToPatch, Unsupported or Failed"),
            proposal_transitions: listed(own, "proposal_transitions", "Proposal phase changes by phase and action"),
            gate_checks: listed(own, "gate_checks", "Proposal gate check results by check and result"),
            trials: listed(own, "trials", "Finished in-cluster trials by result and candidate"),
            verifications: listed(own, "verifications", "Finished rollout verifications by result: Passed, Failed or Inconclusive"),
            registry,
        };
        for outcome in ["scanned", "failed"] {
            let _ = metrics.scans.get_or_create(&OutcomeLabel { outcome: outcome.into() });
        }
        for result in ["Succeeded", "Failed"] {
            let _ = metrics.patches.get_or_create(&ResultLabel { result: result.into() });
        }
        metrics
    }

    pub fn reconciled(&self, controller: &str, ok: bool) {
        let result = if ok { "success" } else { "error" };
        self.reconciles.get_or_create(&ReconcileLabels { controller: controller.into(), result: result.into() }).inc();
    }

    pub fn researched(&self, outcome: &str, elapsed: Duration) {
        self.research_duration.get_or_create(&OutcomeLabel { outcome: outcome.into() }).observe(elapsed.as_secs_f64());
    }

    pub fn scanned(&self, outcome: &str, elapsed: Option<Duration>) {
        self.scans.get_or_create(&OutcomeLabel { outcome: outcome.into() }).inc();
        if let Some(elapsed) = elapsed {
            self.scan_duration.observe(elapsed.as_secs_f64());
        }
    }

    pub fn answered(&self, analyst: &str, outcome: &str, elapsed: Option<Duration>) {
        self.analyst_requests.get_or_create(&AnalystLabels { analyst: analyst.into(), outcome: outcome.into() }).inc();
        if let Some(elapsed) = elapsed {
            self.analyst_duration.get_or_create(&AnalystLabel { analyst: analyst.into() }).observe(elapsed.as_secs_f64());
        }
    }

    pub fn render(&self) -> String {
        let mut text = String::new();
        if encode(&mut text, &self.registry).is_err() {
            text.clear();
        }
        text
    }
}

fn router(metrics: Arc<Metrics>) -> Router {
    Router::new().route("/healthz", get(|| async { "ok" })).route(
        "/metrics",
        get(move || {
            let metrics = metrics.clone();
            async move { ([(CONTENT_TYPE, "application/openmetrics-text; version=1.0.0; charset=utf-8")], metrics.render()) }
        }),
    )
}

pub async fn serve(metrics: Arc<Metrics>, port: u16) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await?;
    axum::serve(listener, router(metrics)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::r#try::proposal::trials::{self, Rendering};

    #[tokio::test]
    async fn health_answers_while_rendered_manifests_are_compared() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router(Arc::new(Metrics::new()))).await });
        let manifest = |image: &str| -> String {
            let document = |index: usize| {
                format!("---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: app-{index}\nspec:\n  selector:\n    matchLabels:\n      app: app-{index}\n  template:\n    metadata:\n      labels:\n        app: app-{index}\n    spec:\n      containers:\n        - name: app\n          image: {image}\n")
            };
            (0..600).map(document).collect()
        };
        let rendering = Rendering { source: "HelmRelease store/apps".into(), release: None, namespace: Some("store".into()), control: manifest("app:1"), candidate: manifest("app:2") };
        let compared = tokio::spawn(trials::compared(vec![rendering]));
        let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
        stream.write_all(b"GET /healthz HTTP/1.1\r\nHost: operator\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 200 OK") && answer.ends_with("ok"), "{answer}");
        assert!(!compared.is_finished());
        assert_eq!(compared.await.unwrap().unwrap().pairs.len(), 600);
    }

    #[test]
    fn flow_metrics_render_with_low_cardinality_labels() {
        let metrics = Metrics::new();
        metrics.answered("proxy", "accepted", Some(Duration::from_secs(3)));
        metrics.answered("fallback", "failed", None);
        metrics.researched("completed", Duration::from_secs(42));
        metrics.scanned("cached", None);
        metrics.scanned("scanned", Some(Duration::from_secs(20)));
        metrics.research_requests.get_or_create(&ReasonLabel { reason: "re-evaluation".into() }).inc();
        metrics.analysis_requests.get_or_create(&ReasonLabel { reason: "evidence-unchanged".into() }).inc();
        metrics.decisions.get_or_create(&DecisionLabels { action: "ImageBump".into(), risk: "Low".into(), decided_by: "analyst".into() }).inc();
        metrics.gate_checks.get_or_create(&CheckLabels { check: "yaml".into(), result: "passed".into() }).inc();
        metrics.trials.get_or_create(&TrialLabels { result: "Failed".into(), candidate: "strict".into() }).inc();
        metrics.verifications.get_or_create(&ResultLabel { result: "Inconclusive".into() }).inc();
        metrics.proposal_transitions.get_or_create(&ProposalLabels { phase: "DryRun".into(), action: "Hardening".into() }).inc();
        metrics.finding_changes.get_or_create(&ChangeLabels { source: "kubescape".into(), kind: "Posture".into(), change: "new".into() }).inc();
        metrics.research_active.inc();
        metrics.policy_ready.set(1);
        metrics.report_times.get_or_create(&ReportLabels { source: "scanner".into(), kind: "Vulnerability".into() }).set(1_765_447_200);
        metrics.oldest_targets.get_or_create(&OldestLabels { phase: "Trying".into(), reason: "Patching".into(), remediation: "web-0a1b2c3d4e".into() }).set(1_765_447_200);
        let text = metrics.render();
        for line in [
            "remediator_analyst_requests_total{analyst=\"proxy\",outcome=\"accepted\"} 1",
            "remediator_analyst_requests_total{analyst=\"fallback\",outcome=\"failed\"} 1",
            "remediator_analyst_request_duration_seconds_count{analyst=\"proxy\"} 1",
            "remediator_research_duration_seconds_sum{outcome=\"completed\"} 42.0",
            "remediator_scans_total{outcome=\"cached\"} 1",
            "remediator_scan_duration_seconds_count 1",
            "remediator_research_requests_total{reason=\"re-evaluation\"} 1",
            "remediator_analysis_requests_total{reason=\"evidence-unchanged\"} 1",
            "remediator_decisions_total{action=\"ImageBump\",risk=\"Low\",decided_by=\"analyst\"} 1",
            "remediator_gate_checks_total{check=\"yaml\",result=\"passed\"} 1",
            "remediator_trials_total{result=\"Failed\",candidate=\"strict\"} 1",
            "remediator_verifications_total{result=\"Inconclusive\"} 1",
            "remediator_proposal_transitions_total{phase=\"DryRun\",action=\"Hardening\"} 1",
            "remediator_finding_changes_total{source=\"kubescape\",kind=\"Posture\",change=\"new\"} 1",
            "remediator_research_active 1",
            "remediator_policy_ready 1",
            "remediator_report_timestamp_seconds{source=\"scanner\",kind=\"Vulnerability\"} 1765447200",
            "remediator_oldest_target_timestamp_seconds{phase=\"Trying\",reason=\"Patching\",remediation=\"web-0a1b2c3d4e\"} 1765447200",
            "remediator_scans_total{outcome=\"failed\"} 0",
            "remediator_patches_total{result=\"Succeeded\"} 0",
            "remediator_patches_total{result=\"Failed\"} 0",
        ] {
            assert!(text.contains(line), "{line} is missing from\n{text}");
        }
        assert!(text.lines().any(|line| line.starts_with("remediator_analyst_request_duration_seconds_bucket{") && line.contains("le=\"5.0\"") && line.ends_with(" 1")));
        assert!(!text.contains("remediator_analyst_request_duration_seconds_count{analyst=\"fallback\"}"));
    }
}
