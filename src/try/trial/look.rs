use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context as _, Result};
use k8s_openapi::api::core::v1::{EphemeralContainer, Pod, PodSpec};
use kube::ResourceExt;
use kube::api::{Api, LogParams, Patch, PatchParams};
use serde_json::json;

use crate::api::{PodOutcome, Trial, TrialLook, TrialPod};
use crate::context::Context;
use crate::decide::evidence::pages::{Opening, pages};
use crate::tools::process;
use crate::tools::text::clip;
use crate::tools::trial::look::{self, PREFIX, Plan};
use crate::tools::trial::{identity, root};

pub const POLL: Duration = Duration::from_secs(5);
const LIMIT_SECONDS: i64 = 300;
const PROBLEM_LIMIT: usize = 200;

pub enum Looking {
    Started,
    Busy,
    Done(Vec<TrialLook>),
}

pub struct Side<'a> {
    pub pod: Option<&'a Pod>,
    pub seen: &'a TrialPod,
    pub writes: BTreeSet<String>,
}

pub fn turned(templates: Option<&(PodSpec, PodSpec)>) -> BTreeSet<String> {
    templates.map(|(before, after)| root::turned(before, after).into_iter().map(|container| container.name.clone()).collect()).unwrap_or_default()
}

pub async fn follow(ctx: &Context, trial: &Trial, pods: &Api<Pod>, side: &Side<'_>, waited: Option<i64>) -> Result<Looking> {
    let running = matches!(side.seen.outcome, PodOutcome::Healthy | PodOutcome::Running);
    let (Some(pod), Some(image), true) = (side.pod, ctx.settings.trial_looks.as_deref(), running) else {
        return Ok(Looking::Done(Vec::new()));
    };
    let Some(spec) = pod.spec.as_ref() else {
        return Ok(Looking::Done(Vec::new()));
    };
    let helpers: Vec<&EphemeralContainer> = spec.ephemeral_containers.iter().flatten().filter(|helper| helper.name.starts_with(PREFIX)).collect();
    if helpers.is_empty() {
        start(ctx, trial, pods, pod, spec, side, image).await
    } else {
        read(pods, pod, &helpers, waited).await
    }
}

async fn start(ctx: &Context, trial: &Trial, pods: &Api<Pod>, pod: &Pod, spec: &PodSpec, side: &Side<'_>, image: &str) -> Result<Looking> {
    let openings = pages(ctx, &trial.spec.workload, spec).await?;
    let Some(address) = pod.status.as_ref().and_then(|status| status.pod_ip.clone()) else {
        return Ok(Looking::Done(Vec::new()));
    };
    let apart = spec.share_process_namespace != Some(true);
    let mut helpers = Vec::new();
    for (index, container) in spec.containers.iter().enumerate() {
        let own = |opening: &&Opening| opening.container == container.name;
        let plan = Plan { address: address.clone(), pages: openings.iter().filter(own).map(|opening| opening.page.clone()).collect(), writes: apart && side.writes.contains(&container.name) };
        if plan.writes || !plan.pages.is_empty() {
            helpers.push(look::helper(index, container, identity(pod, &container.name), image, &plan)?);
        }
    }
    if helpers.is_empty() {
        return Ok(Looking::Done(Vec::new()));
    }
    let name = pod.name_any();
    let patch = Patch::Strategic(json!({"spec": {"ephemeralContainers": helpers}}));
    match pods.patch_ephemeral_containers(&name, &PatchParams::default(), &patch).await {
        Ok(_) => Ok(Looking::Started),
        Err(kube::Error::Api(response)) if (400..500).contains(&response.code) => {
            let problem = clip(&format!("the helper container was refused: {}", process::redact(&response.message)), PROBLEM_LIMIT);
            let refused = |helper: &EphemeralContainer| TrialLook { container: helper.target_container_name.clone().unwrap_or_default(), problem: Some(problem.clone()), ..TrialLook::default() };
            Ok(Looking::Done(helpers.iter().map(refused).collect()))
        }
        Err(error) => Err(error).with_context(|| format!("add the helper containers to pod {name}")),
    }
}

async fn read(pods: &Api<Pod>, pod: &Pod, helpers: &[&EphemeralContainer], waited: Option<i64>) -> Result<Looking> {
    let statuses = pod.status.as_ref().and_then(|status| status.ephemeral_container_statuses.as_ref());
    let ended = |name: &str| statuses.into_iter().flatten().any(|status| status.name == name && status.state.as_ref().is_some_and(|state| state.terminated.is_some()));
    if waited.is_none_or(|waited| waited < LIMIT_SECONDS) && !helpers.iter().all(|helper| ended(&helper.name)) {
        return Ok(Looking::Busy);
    }
    let mut looks = Vec::new();
    for helper in helpers {
        let container = helper.target_container_name.clone().unwrap_or_default();
        let missing = |problem: &str| TrialLook { container: container.clone(), problem: Some(problem.to_string()), ..TrialLook::default() };
        if !ended(&helper.name) {
            looks.push(missing("the look did not finish in time"));
            continue;
        }
        let params = LogParams { container: Some(helper.name.clone()), ..LogParams::default() };
        let report = pods.logs(&pod.name_any(), &params).await.ok().and_then(|log| look::read(&log));
        looks.push(match report {
            Some(report) => TrialLook { container: container.clone(), pages: report.pages, writes: report.writes, problem: report.problem.map(|problem| clip(&problem, PROBLEM_LIMIT)) },
            None => missing("the look left no report"),
        });
    }
    Ok(Looking::Done(looks))
}
