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
use prometheus_client::registry::{Registry, Unit};

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct PhaseLabel {
    pub phase: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct FindingLabels {
    pub source: String,
    pub kind: String,
    pub severity: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReconcileLabels {
    pub controller: String,
    pub result: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct TransitionLabels {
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

pub struct Metrics {
    registry: Registry,
    pub remediations: Family<PhaseLabel, Gauge>,
    pub findings: Family<FindingLabels, Gauge>,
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
    pub proposal_transitions: Family<TransitionLabels, Counter>,
    pub gate_checks: Family<CheckLabels, Counter>,
    pub trials: Family<TrialLabels, Counter>,
    pub verifications: Family<ResultLabel, Counter>,
}

impl Metrics {
    pub fn new() -> Metrics {
        let mut registry = Registry::with_prefix("remediator");
        let remediations = Family::<PhaseLabel, Gauge>::default();
        let findings = Family::<FindingLabels, Gauge>::default();
        let open_pull_requests = Gauge::default();
        let reconciles = Family::<ReconcileLabels, Counter>::default();
        let transitions = Family::<TransitionLabels, Counter>::default();
        registry.register("remediations", "Remediations by phase", remediations.clone());
        registry.register("findings", "Findings by source, type and severity", findings.clone());
        registry.register("open_pull_requests", "Pull requests opened by the operator and still open", open_pull_requests.clone());
        registry.register("reconciles", "Reconciliations by controller and result", reconciles.clone());
        registry.register("transitions", "Remediation phase changes by phase and action", transitions.clone());
        let finding_changes = Family::<ChangeLabels, Counter>::default();
        let research_requests = Family::<ReasonLabel, Counter>::default();
        let research_duration: Histograms<OutcomeLabel> = Family::new_with_constructor(research_histogram);
        let research_active = Gauge::default();
        let scans = Family::<OutcomeLabel, Counter>::default();
        let scan_duration = Histogram::new(SCAN_BUCKETS);
        let analysis_requests = Family::<ReasonLabel, Counter>::default();
        let analyst_requests = Family::<AnalystLabels, Counter>::default();
        let analyst_duration: Histograms<AnalystLabel> = Family::new_with_constructor(analyst_histogram);
        let decisions = Family::<DecisionLabels, Counter>::default();
        let proposal_transitions = Family::<TransitionLabels, Counter>::default();
        let gate_checks = Family::<CheckLabels, Counter>::default();
        let trials = Family::<TrialLabels, Counter>::default();
        let verifications = Family::<ResultLabel, Counter>::default();
        registry.register("finding_changes", "Findings that appeared, changed or were resolved, by source, type and change", finding_changes.clone());
        registry.register("research_requests", "Research runs requested by the reason that triggered them", research_requests.clone());
        registry.register_with_unit("research_duration", "Duration of research runs by outcome", Unit::Seconds, research_duration.clone());
        registry.register("research_active", "Research runs in progress", research_active.clone());
        registry.register("scans", "Image scans by outcome: scanned, cached or failed", scans.clone());
        registry.register_with_unit("scan_duration", "Duration of image scans that ran the scanner", Unit::Seconds, scan_duration.clone());
        registry.register("analysis_requests", "Analyses requested by reason; evidence-unchanged and in-progress reuse an earlier answer", analysis_requests.clone());
        registry.register("analyst_requests", "Questions to analysts by analyst and outcome: accepted, rejected or failed", analyst_requests.clone());
        registry.register_with_unit("analyst_request_duration", "Time analysts took to answer, by analyst", Unit::Seconds, analyst_duration.clone());
        registry.register("decisions", "Decisions by action, risk and who decided: analyst or ranking", decisions.clone());
        registry.register("proposal_transitions", "Proposal phase changes by phase and action", proposal_transitions.clone());
        registry.register("gate_checks", "Proposal gate check results by check and result", gate_checks.clone());
        registry.register("trials", "Finished in-cluster trials by result and candidate", trials.clone());
        registry.register("verifications", "Finished rollout verifications by result: Passed, Failed or Inconclusive", verifications.clone());
        Metrics {
            registry,
            remediations,
            findings,
            open_pull_requests,
            reconciles,
            transitions,
            finding_changes,
            research_requests,
            research_duration,
            research_active,
            scans,
            scan_duration,
            analysis_requests,
            analyst_requests,
            analyst_duration,
            decisions,
            proposal_transitions,
            gate_checks,
            trials,
            verifications,
        }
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
    use crate::controllers::proposal::trials::{self, Rendering};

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
        let rendering = Rendering { source: "HelmRelease media/apps".into(), namespace: Some("media".into()), control: manifest("app:1"), candidate: manifest("app:2") };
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
        metrics.answered("litellm", "accepted", Some(Duration::from_secs(3)));
        metrics.answered("kagent", "failed", None);
        metrics.researched("completed", Duration::from_secs(42));
        metrics.scanned("cached", None);
        metrics.scanned("scanned", Some(Duration::from_secs(20)));
        metrics.research_requests.get_or_create(&ReasonLabel { reason: "re-evaluation".into() }).inc();
        metrics.analysis_requests.get_or_create(&ReasonLabel { reason: "evidence-unchanged".into() }).inc();
        metrics.decisions.get_or_create(&DecisionLabels { action: "ImageBump".into(), risk: "Low".into(), decided_by: "analyst".into() }).inc();
        metrics.gate_checks.get_or_create(&CheckLabels { check: "yaml".into(), result: "passed".into() }).inc();
        metrics.trials.get_or_create(&TrialLabels { result: "Failed".into(), candidate: "strict".into() }).inc();
        metrics.verifications.get_or_create(&ResultLabel { result: "Inconclusive".into() }).inc();
        metrics.proposal_transitions.get_or_create(&TransitionLabels { phase: "DryRun".into(), action: "Hardening".into() }).inc();
        metrics.finding_changes.get_or_create(&ChangeLabels { source: "kubescape".into(), kind: "Posture".into(), change: "new".into() }).inc();
        metrics.research_active.inc();
        let text = metrics.render();
        for line in [
            "remediator_analyst_requests_total{analyst=\"litellm\",outcome=\"accepted\"} 1",
            "remediator_analyst_requests_total{analyst=\"kagent\",outcome=\"failed\"} 1",
            "remediator_analyst_request_duration_seconds_count{analyst=\"litellm\"} 1",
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
        ] {
            assert!(text.contains(line), "{line} is missing from\n{text}");
        }
        assert!(text.lines().any(|line| line.starts_with("remediator_analyst_request_duration_seconds_bucket{") && line.contains("le=\"5.0\"") && line.ends_with(" 1")));
        assert!(!text.contains("remediator_analyst_request_duration_seconds_count{analyst=\"kagent\"}"));
    }
}
