use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use futures::StreamExt;
use kube::ResourceExt;
use kube::runtime::controller::{self, Action, Controller};
use kube::runtime::watcher;
use tracing::{info, warn};

use crate::api::{Analysis, AnalysisStatus, AnalystSpec, Decision, RemediationOption, RemediationPolicy, Research, StepPhase};
use crate::base::hosts::unpublishable;
use crate::base::{Error, current, now, retry};
use crate::context::Context;
use crate::decide::log::{self, Asked};
use crate::decide::question;
use crate::modules::analysts::{self, Answer, Request};
use crate::tools::text::clip;

const CONCURRENCY: u16 = 2;
const RESEARCH_WAIT: Duration = Duration::from_secs(30);
const MESSAGE_LIMIT: usize = 1000;

pub async fn run(ctx: Arc<Context>) {
    Controller::new(ctx.api::<Analysis>(), watcher::Config::default())
        .with_config(controller::Config::default().concurrency(CONCURRENCY))
        .run(reconcile, retry::error_policy::<Analysis, _>, ctx)
        .for_each(|_| async {})
        .await;
}

async fn reconcile(analysis: Arc<Analysis>, ctx: Arc<Context>) -> Result<Action, Error> {
    let result = refresh(&ctx, &analysis).await;
    ctx.metrics.reconciled("analysis", result.is_ok());
    if result.is_ok() {
        retry::recovered(analysis.as_ref());
    }
    Ok(result?)
}

fn outdated(analysis: &Analysis) -> bool {
    if analysis.metadata.deletion_timestamp.is_some() {
        return false;
    }
    match &analysis.status {
        None => true,
        Some(status) => !current(analysis, status.observed_generation) || !matches!(status.phase, StepPhase::Completed | StepPhase::Failed),
    }
}

async fn refresh(ctx: &Context, cached: &Analysis) -> anyhow::Result<Action> {
    if !outdated(cached) {
        return Ok(Action::await_change());
    }
    let name = cached.name_any();
    let latest = ctx.api::<Analysis>().get_opt(&name).await.with_context(|| format!("read analysis {name}"))?;
    let Some(analysis) = latest.filter(outdated) else {
        return Ok(Action::await_change());
    };
    analyze(ctx, &analysis).await
}

enum Input {
    Ready(Box<Research>),
    Pending,
    Broken(String),
}

async fn input(ctx: &Context, analysis: &Analysis) -> anyhow::Result<Input> {
    let name = &analysis.spec.research;
    let Some(research) = ctx.api::<Research>().get_opt(name).await? else {
        return Ok(Input::Broken(format!("Research {name} is missing")));
    };
    let status = research.status.as_ref().filter(|status| current(&research, status.observed_generation));
    Ok(match status.map(|status| status.phase) {
        Some(StepPhase::Completed) => Input::Ready(Box::new(research)),
        Some(StepPhase::Failed) => Input::Broken(format!("Research {name} failed")),
        _ => Input::Pending,
    })
}

async fn analyze(ctx: &Context, analysis: &Analysis) -> anyhow::Result<Action> {
    let research = match input(ctx, analysis).await? {
        Input::Ready(research) => research,
        Input::Pending => return Ok(Action::requeue(RESEARCH_WAIT)),
        Input::Broken(message) => return finish(ctx, analysis, failure(message)).await,
    };
    let policy = ctx.policy().await?;
    if let Err(error) = ctx.ready_to_publish().await {
        if let Some(status) = unpublishable(&error).and_then(|reason| held(analysis, reason)) {
            ctx.apply_status::<Analysis, _>(&analysis.name_any(), &status).await?;
        }
        return Err(error);
    }
    let options = question::options(&research);
    if options.is_empty() {
        return finish(ctx, analysis, failure("The research offers no option to choose from")).await;
    }
    let route = route(&options);
    let Some(first) = policy.spec.analyst(route.deep) else {
        let message = if policy.spec.analysts.is_empty() { "The policy defines no analyst" } else { "The policy routes to an analyst that is not defined" };
        return finish(ctx, analysis, failure(message)).await;
    };
    let mut chain = vec![first];
    chain.extend(policy.spec.fallback_analyst(&first.name));
    ctx.apply_status::<Analysis, _>(&analysis.name_any(), &running(first)).await?;
    let request = question::request(&research, &policy);
    let status = consult(ctx, analysis, &chain, &request, &research, &policy, &route).await;
    finish(ctx, analysis, status).await
}

struct Route {
    deep: bool,
    reason: String,
}

fn route(options: &[&RemediationOption]) -> Route {
    let judged = options.iter().find(|option| option.requires_analyst).map(|option| format!("option {} needs judgment", option.id));
    let major = || options.iter().find(|option| option.notes.iter().any(|note| mentions_major(note))).map(|option| format!("option {} is a major update", option.id));
    match judged.or_else(major) {
        Some(reason) => Route { deep: true, reason },
        None => Route { deep: false, reason: "every option is routine".into() },
    }
}

fn mentions_major(note: &str) -> bool {
    note.split(|character: char| !character.is_ascii_alphanumeric()).any(|word| word.eq_ignore_ascii_case("major"))
}

async fn consult(
    ctx: &Context,
    analysis: &Analysis,
    chain: &[&AnalystSpec],
    request: &Request,
    research: &Research,
    policy: &RemediationPolicy,
    route: &Route,
) -> AnalysisStatus {
    let name = analysis.name_any();
    let options = question::options(research);
    let mut failures: Vec<String> = Vec::new();
    for (index, spec) in chain.iter().enumerate() {
        let attempts = index as u32 + 1;
        let (path, why) = match failures.last() {
            None if route.deep => ("deep", route.reason.clone()),
            None => ("default", route.reason.clone()),
            Some(failure) => ("fallback", format!("after {failure}")),
        };
        let asked = Asked {
            remediation: &analysis.spec.remediation,
            target: &research.spec.target,
            analyst: spec,
            route: path,
            why: &why,
            attempt: attempts,
            options: &options,
            evidence_hash: &analysis.spec.evidence_hash,
        };
        match ask(ctx, &asked, request, research, policy).await {
            Ok(answer) => {
                info!(analysis = %name, analyst = %spec.name, option = %answer.decision.option, attempts, "analysis completed");
                return completed(spec, answer, attempts, &failures);
            }
            Err(error) => {
                warn!(analysis = %name, analyst = %spec.name, error = %format!("{error:#}"), "analyst failed");
                failures.push(format!("{}: {error:#}", spec.name));
            }
        }
    }
    AnalysisStatus {
        analyst: chain.last().map(|spec| spec.name.clone()),
        attempts: chain.len() as u32,
        ..failure(failures.join("; "))
    }
}

async fn ask(ctx: &Context, asked: &Asked<'_>, request: &Request, research: &Research, policy: &RemediationPolicy) -> anyhow::Result<Answer> {
    let hosts = ctx.hosts().await?;
    let (model, reply, elapsed) = match analysts::build(ctx, asked.analyst).await {
        Ok(analyst) => {
            info!(analyst = analyst.name(), "asking the analyst");
            let model = analyst.model();
            log::question(asked, &model, request);
            let started = Instant::now();
            let reply = analyst.ask(request).await;
            (model, reply, Some(started.elapsed()))
        }
        Err(error) => (asked.analyst.model.clone().unwrap_or_default(), Err(error), None),
    };
    let (reply, result) = match reply {
        Ok(reply) => {
            let result: anyhow::Result<Decision> = question::parse(&reply.text).and_then(|decision| question::validate(decision, research, policy, &hosts));
            (Some(reply), result)
        }
        Err(error) => (None, Err(error)),
    };
    let outcome = log::answer(asked, &model, reply.as_ref(), &result, elapsed);
    ctx.metrics.answered(&asked.analyst.name, outcome, elapsed);
    let decision = result?;
    let model = reply.map(|reply| reply.model).filter(|model| !model.is_empty()).unwrap_or(model);
    Ok(Answer { decision, model })
}

fn held(analysis: &Analysis, reason: String) -> Option<AnalysisStatus> {
    let status = AnalysisStatus { observed_generation: analysis.metadata.generation, phase: StepPhase::Pending, message: Some(reason), ..AnalysisStatus::default() };
    (analysis.status.as_ref() != Some(&status)).then_some(status)
}

fn running(spec: &AnalystSpec) -> AnalysisStatus {
    AnalysisStatus { phase: StepPhase::Running, message: Some(format!("Asking {}", spec.name)), analyst: Some(spec.name.clone()), ..AnalysisStatus::default() }
}

fn completed(spec: &AnalystSpec, answer: Answer, attempts: u32, failures: &[String]) -> AnalysisStatus {
    let mut message = format!("Chose {}", answer.decision.option);
    if !failures.is_empty() {
        message = format!("{message} after {}", failures.join("; "));
    }
    AnalysisStatus {
        phase: StepPhase::Completed,
        message: Some(clip(&message, MESSAGE_LIMIT)),
        analyst: Some(spec.name.clone()),
        model: Some(answer.model).filter(|model| !model.is_empty()),
        decision: Some(answer.decision),
        attempts,
        ..AnalysisStatus::default()
    }
}

fn failure(message: impl AsRef<str>) -> AnalysisStatus {
    AnalysisStatus { phase: StepPhase::Failed, message: Some(clip(message.as_ref(), MESSAGE_LIMIT)), ..AnalysisStatus::default() }
}

async fn finish(ctx: &Context, analysis: &Analysis, mut status: AnalysisStatus) -> anyhow::Result<Action> {
    status.observed_generation = analysis.metadata.generation;
    status.completed_at = Some(now());
    ctx.apply_status::<Analysis, _>(&analysis.name_any(), &status).await?;
    let failed = status.phase == StepPhase::Failed;
    let reason = if failed { "AnalysisFailed" } else { "AnalysisCompleted" };
    ctx.event(analysis, failed, reason, status.message.as_deref().unwrap_or_default()).await;
    Ok(Action::await_change())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
    use serde_json::json;

    use super::*;
    use crate::api::{ActionKind, AnalysisSpec, Decision, RemediationPolicySpec, ResearchSpec, ResearchStatus};
    use crate::context::tests::{context, with_hosts};
    use crate::modules::sources::kubescape::tests::storage;

    fn analysis(generation: Option<i64>, status: Option<AnalysisStatus>) -> Analysis {
        let spec = AnalysisSpec { remediation: "catalog-0a1b2c3d4e".into(), research: "catalog-0a1b2c3d4e".into(), evidence_hash: "abc".into() };
        let mut object = Analysis::new("catalog-0a1b2c3d4e", spec);
        object.metadata.generation = generation;
        object.status = status;
        object
    }

    fn status(generation: Option<i64>, phase: StepPhase) -> Option<AnalysisStatus> {
        Some(AnalysisStatus { observed_generation: generation, phase, ..AnalysisStatus::default() })
    }

    #[test]
    fn only_unfinished_or_changed_analyses_are_worked_on() {
        assert!(outdated(&analysis(Some(1), None)));
        assert!(outdated(&analysis(Some(2), status(Some(1), StepPhase::Completed))));
        assert!(outdated(&analysis(Some(2), status(None, StepPhase::Running))));
        assert!(outdated(&analysis(Some(2), status(Some(2), StepPhase::Running))));
        assert!(!outdated(&analysis(Some(2), status(Some(2), StepPhase::Completed))));
        assert!(!outdated(&analysis(Some(2), status(Some(2), StepPhase::Failed))));
        let mut deleted = analysis(Some(1), None);
        deleted.metadata.deletion_timestamp = Some(serde_json::from_value::<Time>(json!("2026-12-10T10:00:00Z")).unwrap());
        assert!(!outdated(&deleted));
    }

    #[tokio::test]
    async fn no_analyst_is_asked_before_the_hostnames_of_the_cluster_are_known() {
        let mut research = Research::new("web", ResearchSpec::default());
        research.metadata.generation = Some(1);
        research.status = Some(ResearchStatus { observed_generation: Some(1), phase: StepPhase::Completed, ..ResearchStatus::default() });
        let policy = RemediationPolicy::new("default", RemediationPolicySpec::default());
        let api = "/apis/remediation.gucio1200.github.io/v1alpha1/namespaces/remediator";
        let mut asked = Analysis::new("web", AnalysisSpec { research: "web".into(), ..AnalysisSpec::default() });
        asked.metadata.generation = Some(2);
        let refused = json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "message": "no", "code": 403});
        let (client, requests) = storage(vec![
            (&format!("{api}/researches/web"), StatusCode::OK, json!(research)),
            (&format!("{api}/remediationpolicies/default"), StatusCode::OK, json!(policy)),
            (&format!("{api}/analyses/web/status"), StatusCode::OK, json!(asked)),
            ("/api/v1/services", StatusCode::FORBIDDEN, refused),
            ("/apis/networking.k8s.io/v1/ingresses", StatusCode::OK, json!({"apiVersion": "v1", "kind": "List", "metadata": {}, "items": []})),
        ])
        .await;
        let root = tempfile::tempdir().unwrap();
        let mut ctx = context(root.path(), "exit 0");
        ctx.client = client;
        with_hosts(&ctx, None).await;
        let reason = "Nothing can be published before the hostnames of the cluster are known: the operator has no right to list services in all namespaces";
        let written = || requests.lock().unwrap().iter().filter(|path| path.ends_with("/analyses/web/status")).count();
        let error = analyze(&ctx, &asked).await.unwrap_err();
        assert_eq!(unpublishable(&error).as_deref(), Some(reason));
        assert_eq!(written(), 1);

        asked.status = held(&asked, reason.into());
        let status = asked.status.clone().unwrap_or_default();
        assert_eq!((status.phase, status.observed_generation, status.message.as_deref()), (StepPhase::Pending, Some(2), Some(reason)));
        assert!(outdated(&asked));
        assert!(analyze(&ctx, &asked).await.is_err());
        assert_eq!(written(), 1);
        assert!(held(&asked, "another reason".into()).is_some());
    }

    fn option(requires_analyst: bool, note: &str) -> RemediationOption {
        RemediationOption { id: "bump-2.0.0".into(), action: ActionKind::ImageBump, requires_analyst, notes: vec![note.into()], ..RemediationOption::default() }
    }

    fn spec(name: &str) -> AnalystSpec {
        AnalystSpec { name: name.into(), endpoint: "http://analyst.example/v1".into(), timeout_seconds: 300, ..AnalystSpec::default() }
    }

    #[test]
    fn deep_analysis_for_analyst_options_and_major_updates() {
        let deep = |options: &[&RemediationOption]| route(options).deep;
        assert!(!deep(&[&option(false, "Patch release")]));
        assert!(deep(&[&option(false, "Patch release"), &option(true, "Adds a securityContext")]));
        assert!(deep(&[&option(false, "Major update from 1.x to 2.x")]));
        assert!(deep(&[&option(false, "MAJOR version bump")]));
        assert!(!deep(&[&option(false, "The majority of findings are fixed")]));
        assert!(!deep(&[]));
    }

    #[test]
    fn routes_name_the_option_behind_them() {
        let judged = RemediationOption { id: "harden".into(), ..option(true, "Adds a securityContext") };
        assert_eq!(route(&[&option(false, "Major update from 1.x to 2.x"), &judged]).reason, "option harden needs judgment");
        assert_eq!(route(&[&option(false, "Major update from 1.x to 2.x")]).reason, "option bump-2.0.0 is a major update");
        assert_eq!(route(&[&option(false, "Patch release")]).reason, "every option is routine");
    }

    #[test]
    fn completed_status_names_earlier_failures() {
        let answer = Answer { decision: Decision { option: "wait".into(), action: ActionKind::Wait, ..Decision::default() }, model: "gpt-6".into() };
        let status = completed(&spec("fallback"), answer, 2, &["proxy: no answer within 300 seconds".to_string()]);
        assert_eq!(status.phase, StepPhase::Completed);
        assert_eq!(status.message.as_deref(), Some("Chose wait after proxy: no answer within 300 seconds"));
        assert_eq!(status.analyst.as_deref(), Some("fallback"));
        assert_eq!(status.model.as_deref(), Some("gpt-6"));
        assert_eq!(status.attempts, 2);
        assert_eq!(status.decision.map(|decision| decision.option), Some("wait".to_string()));
        let quiet = completed(&spec("proxy"), Answer { decision: Decision::default(), model: String::new() }, 1, &[]);
        assert_eq!(quiet.model, None);
    }

    #[test]
    fn statuses_are_readable() {
        let running = running(&spec("proxy"));
        assert_eq!((running.phase, running.message.as_deref(), running.observed_generation), (StepPhase::Running, Some("Asking proxy"), None));
        let failed = failure("x".repeat(5000));
        assert_eq!(failed.phase, StepPhase::Failed);
        assert_eq!(failed.message.map(|message| message.chars().count()), Some(MESSAGE_LIMIT));
    }
}
