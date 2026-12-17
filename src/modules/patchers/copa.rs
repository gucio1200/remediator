use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{ContainerStatus, Pod, Secret};
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, PostParams, PropagationPolicy};
use sha2::{Digest, Sha256};
use tracing::warn;

use super::Patcher;
use super::job::{self, BUILDKIT, JobPlan, RUNNER};
use crate::api::{ImageTarget, MANAGER, Patch, PatchPhase, PatchStatus, PatchingSpec, RegistryAuthType, RemediationPolicy, ScanSummary};
use crate::context::Context;
use crate::tools::copa::{BUILDKIT_ADDRESS, Outcome, Request, clip};
use crate::tools::engine::Engine;
use crate::tools::image::ImageRef;
use crate::tools::plan;
use crate::tools::scan::Report;
use crate::tools::unavailable::unavailable;

pub const DEFAULT_NAMESPACE: &str = "remediator-patch";
const LABEL_PATCH_UID: &str = "remediation.gucio1200.github.io/patch-uid";
const LABEL_GENERATION: &str = "remediation.gucio1200.github.io/generation";
const ANNOTATION_PATCH: &str = "remediation.gucio1200.github.io/patch";
const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";
const DOCKER_CONFIG_TYPE: &str = "kubernetes.io/dockerconfigjson";
const KEY_NAME: &str = "cosign.key";
const START_GRACE: TimeDelta = TimeDelta::minutes(10);
const BUILDKIT_RESTARTS: i32 = 3;
const COPA_MARGIN_SECONDS: i64 = 300;
const BLOCKED: [&str; 6] = ["ErrImagePull", "ImagePullBackOff", "InvalidImageName", "CreateContainerConfigError", "CreateContainerError", "RunContainerError"];

pub struct CopaJob;

#[async_trait]
impl Patcher for CopaJob {
    fn name(&self) -> &'static str {
        "copa-job"
    }

    async fn advance(&self, ctx: &Context, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus> {
        let patching = policy.spec.patching.as_ref().context("patching is not configured")?;
        let settings = JobSettings::from_env();
        let cluster = LiveCluster::new(ctx.client.clone(), &settings.namespace);
        let images = LiveImages { ctx, policy };
        let builder = Builder {
            cluster: &cluster,
            images: &images,
            patching,
            settings: &settings,
            timeout: TimeDelta::minutes(i64::from(policy.spec.limits.patch_timeout_minutes)),
            now: Utc::now(),
        };
        builder.advance(patch).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSettings {
    pub namespace: String,
    pub runner_image: String,
    pub buildkit_image: String,
}

impl JobSettings {
    pub fn from_env() -> JobSettings {
        let read = |name: &str| std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
        JobSettings {
            namespace: read("PATCH_NAMESPACE").unwrap_or_else(|| DEFAULT_NAMESPACE.into()),
            runner_image: read("PATCH_RUNNER_IMAGE").unwrap_or_default(),
            buildkit_image: read("PATCH_BUILDKIT_IMAGE").unwrap_or_default(),
        }
    }

    fn missing(&self) -> Option<&'static str> {
        if self.runner_image.is_empty() {
            Some("PATCH_RUNNER_IMAGE")
        } else if self.buildkit_image.is_empty() {
            Some("PATCH_BUILDKIT_IMAGE")
        } else {
            None
        }
    }
}

#[derive(Debug)]
struct Rejected(String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

#[async_trait]
trait Cluster: Send + Sync {
    async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>>;
    async fn create(&self, job: &Job) -> anyhow::Result<()>;
    async fn job(&self, name: &str) -> anyhow::Result<Option<Job>>;
    async fn jobs(&self, patch_uid: &str) -> anyhow::Result<Vec<String>>;
    async fn delete(&self, name: &str) -> anyhow::Result<()>;
    async fn pod(&self, job: &str) -> anyhow::Result<Option<Pod>>;
    async fn log(&self, pod: &str, container: &str) -> anyhow::Result<String>;
}

struct LiveCluster {
    namespace: String,
    jobs: Api<Job>,
    pods: Api<Pod>,
    secrets: Api<Secret>,
}

impl LiveCluster {
    fn new(client: kube::Client, namespace: &str) -> LiveCluster {
        LiveCluster {
            namespace: namespace.into(),
            jobs: Api::namespaced(client.clone(), namespace),
            pods: Api::namespaced(client.clone(), namespace),
            secrets: Api::namespaced(client, namespace),
        }
    }
}

#[async_trait]
impl Cluster for LiveCluster {
    async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>> {
        match self.secrets.get_opt(name).await {
            Ok(secret) => Ok(secret),
            Err(kube::Error::Api(status)) if status.is_forbidden() => {
                anyhow::bail!("the operator may not read the Secret {}/{name}: list it in the chart values patchJobs.secrets", self.namespace)
            }
            Err(error) => Err(error).with_context(|| format!("read the Secret {}/{name}", self.namespace)),
        }
    }

    async fn create(&self, job: &Job) -> anyhow::Result<()> {
        let params = PostParams { field_manager: Some(MANAGER.into()), ..PostParams::default() };
        match self.jobs.create(&params, job).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.is_already_exists() => Ok(()),
            Err(kube::Error::Api(status)) if matches!(status.code, 400 | 403 | 422) => Err(Rejected(format!("the Job was refused: {}", status.message)).into()),
            Err(error) => Err(error).context("create the patch Job"),
        }
    }

    async fn job(&self, name: &str) -> anyhow::Result<Option<Job>> {
        self.jobs.get_opt(name).await.with_context(|| format!("read the Job {}/{name}", self.namespace))
    }

    async fn jobs(&self, patch_uid: &str) -> anyhow::Result<Vec<String>> {
        let selector = format!("{LABEL_PATCH_UID}={patch_uid}");
        let jobs = self.jobs.list(&ListParams::default().labels(&selector)).await.context("list the patch Jobs")?;
        Ok(jobs.items.iter().map(ResourceExt::name_any).collect())
    }

    async fn delete(&self, name: &str) -> anyhow::Result<()> {
        let params = DeleteParams { propagation_policy: Some(PropagationPolicy::Background), ..DeleteParams::default() };
        match self.jobs.delete(name, &params).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.is_not_found() => Ok(()),
            Err(error) => Err(error).with_context(|| format!("delete the Job {}/{name}", self.namespace)),
        }
    }

    async fn pod(&self, job: &str) -> anyhow::Result<Option<Pod>> {
        let selector = format!("{JOB_NAME_LABEL}={job}");
        let pods = self.pods.list(&ListParams::default().labels(&selector)).await.context("list the patch pods")?;
        Ok(pods.items.into_iter().max_by_key(|pod| pod.creation_timestamp()))
    }

    async fn log(&self, pod: &str, container: &str) -> anyhow::Result<String> {
        let mut params = LogParams { container: Some(container.into()), tail_lines: Some(20), previous: true, ..LogParams::default() };
        if let Ok(log) = self.pods.logs(pod, &params).await {
            return Ok(log);
        }
        params.previous = false;
        self.pods.logs(pod, &params).await.with_context(|| format!("read the {container} log of {pod}"))
    }
}

#[async_trait]
trait Images: Send + Sync {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>>;
}

struct LiveImages<'a> {
    ctx: &'a Context,
    policy: &'a RemediationPolicy,
}

#[async_trait]
impl Images for LiveImages<'_> {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
        self.ctx.scan(self.policy, reference).await
    }
}

enum Finished {
    Complete,
    Failed(String),
}

struct Builder<'a> {
    cluster: &'a dyn Cluster,
    images: &'a dyn Images,
    patching: &'a PatchingSpec,
    settings: &'a JobSettings,
    timeout: TimeDelta,
    now: DateTime<Utc>,
}

impl Builder<'_> {
    async fn advance(&self, patch: &Patch) -> anyhow::Result<PatchStatus> {
        let status = patch.status.clone().unwrap_or_default();
        let base = match base_image(&patch.spec.base) {
            Ok(base) => base,
            Err(problem) => return Ok(self.finish(status, PatchPhase::Failed, problem)),
        };
        let Some(target) = ImageRef::parse(&patch.spec.target).filter(|image| image.tag.is_some() && image.digest.is_none()) else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the patch target {} is not a valid image reference with a tag", patch.spec.target)));
        };
        match status.phase {
            PatchPhase::Pending => self.start(status, patch, &base).await,
            PatchPhase::Building => {
                let next = self.follow(status, &base, &target).await?;
                Ok(if next.phase == PatchPhase::Scanning { self.verify(next, &base).await } else { next })
            }
            PatchPhase::Scanning => Ok(self.verify(status, &base).await),
            PatchPhase::Succeeded | PatchPhase::NothingToPatch | PatchPhase::Failed => Ok(status),
        }
    }

    async fn start(&self, status: PatchStatus, patch: &Patch, base: &ImageRef) -> anyhow::Result<PatchStatus> {
        if let Some(missing) = self.settings.missing() {
            return Ok(waiting(status, format!("Waiting for the operator setting {missing}, which names the image patch Jobs run")));
        }
        let name = job_name(patch);
        let plan = self.plan(patch, base, &name);
        if let Err(error) = plan.request.check() {
            return Ok(self.finish(status, PatchPhase::Failed, format!("no Job was created: {error:#}")));
        }
        match self.credentials().await {
            Ok(None) => {}
            Ok(Some(problem)) => return Ok(waiting(status, problem)),
            Err(error) => return Ok(waiting(status, format!("{error:#}"))),
        }
        let uid = patch.metadata.uid.clone().unwrap_or_default();
        for stale in self.cluster.jobs(&uid).await?.into_iter().filter(|job| *job != name) {
            self.cluster.delete(&stale).await?;
        }
        if let Err(error) = self.cluster.create(&job::build(&plan)).await {
            if let Some(rejected) = error.downcast_ref::<Rejected>() {
                return Ok(self.finish(status, PatchPhase::Failed, rejected.to_string()));
            }
            return Err(error);
        }
        let job = format!("{}/{name}", self.settings.namespace);
        Ok(PatchStatus {
            phase: PatchPhase::Building,
            message: Some(format!("Job {job} patches {base}")),
            job: Some(job),
            started_at: Some(stamp(self.now)),
            built_at: None,
            pushed: None,
            signed: false,
            patched: None,
            scan: None,
            completed_at: None,
            ..status
        })
    }

    async fn credentials(&self) -> anyhow::Result<Option<String>> {
        let namespace = &self.settings.namespace;
        if self.patching.registry_auth.kind == RegistryAuthType::DockerConfigSecret {
            let name = &self.patching.registry_auth.secret;
            if name.is_empty() {
                return Ok(Some("Waiting for patching.registryAuth.secret, which names the docker config Secret".into()));
            }
            match self.cluster.secret(name).await? {
                None => return Ok(Some(format!("Waiting for the Secret {namespace}/{name} with the registry credentials"))),
                Some(secret) if secret.type_.as_deref() != Some(DOCKER_CONFIG_TYPE) => {
                    return Ok(Some(format!("Waiting for the Secret {namespace}/{name} to have the type {DOCKER_CONFIG_TYPE}")));
                }
                Some(_) => {}
            }
        }
        if let Some(signing) = &self.patching.signing {
            let name = &signing.secret;
            match self.cluster.secret(name).await? {
                None => return Ok(Some(format!("Waiting for the Secret {namespace}/{name} with the cosign key"))),
                Some(secret) if !secret.data.as_ref().is_some_and(|data| data.contains_key(KEY_NAME)) => {
                    return Ok(Some(format!("Waiting for the Secret {namespace}/{name} to hold {KEY_NAME}")));
                }
                Some(_) => {}
            }
        }
        Ok(None)
    }

    fn plan<'b>(&'b self, patch: &Patch, base: &ImageRef, name: &str) -> JobPlan<'b> {
        let deadline = self.timeout.num_seconds().max(2 * COPA_MARGIN_SECONDS);
        let signing = self.patching.signing.as_ref();
        let request = Request {
            image: format!("{}@{}", base.name(), base.digest.clone().unwrap_or_default()),
            target: patch.spec.target.clone(),
            platform: self.patching.platform.clone(),
            buildkit: BUILDKIT_ADDRESS.into(),
            timeout_seconds: u64::try_from(deadline - COPA_MARGIN_SECONDS).unwrap_or_default(),
            source: Some(self.patching.package_repository.clone()).filter(|source| !source.is_empty()),
            key: signing.map(|_| PathBuf::from(job::KEY_FILE)),
            transparency_log: signing.is_some_and(|signing| signing.transparency_log),
            scratch: PathBuf::from(job::SCRATCH),
        };
        let uid = patch.metadata.uid.clone().unwrap_or_default();
        let labels = BTreeMap::from([
            ("app.kubernetes.io/name".to_string(), "remediator-patch".to_string()),
            ("app.kubernetes.io/managed-by".to_string(), MANAGER.to_string()),
            (LABEL_PATCH_UID.to_string(), uid),
            (LABEL_GENERATION.to_string(), patch.metadata.generation.unwrap_or_default().to_string()),
        ]);
        let owner = format!("{}/{}", patch.metadata.namespace.clone().unwrap_or_default(), patch.name_any());
        JobPlan {
            name: name.into(),
            namespace: self.settings.namespace.clone(),
            labels,
            annotations: BTreeMap::from([(ANNOTATION_PATCH.to_string(), owner)]),
            runner_image: &self.settings.runner_image,
            buildkit_image: &self.settings.buildkit_image,
            patching: self.patching,
            request,
            deadline_seconds: deadline,
        }
    }

    async fn follow(&self, status: PatchStatus, base: &ImageRef, target: &ImageRef) -> anyhow::Result<PatchStatus> {
        let Some(job) = status.job.clone() else {
            return Ok(self.finish(status, PatchPhase::Failed, "the patch lost track of its Job".into()));
        };
        let name = job.rsplit('/').next().unwrap_or_default().to_string();
        let Some(found) = self.cluster.job(&name).await? else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Job {job} is gone")));
        };
        let pod = self.cluster.pod(&name).await?;
        match finished(&found) {
            Some(Finished::Complete) => return Ok(self.built(status, pod.as_ref().map(outcome), base, target)),
            Some(Finished::Failed(reason)) => {
                let detail = match pod.as_ref() {
                    Some(pod) if terminated(pod, RUNNER) => outcome(pod).error,
                    Some(pod) if started(pod, RUNNER) => None,
                    Some(pod) => self.buildkit_log(pod).await.map(|log| format!("{reason}; BuildKit log: {log}")),
                    None => None,
                };
                let message = format!("the Job {job} failed: {}", detail.unwrap_or(reason));
                return Ok(self.finish(status, PatchPhase::Failed, message));
            }
            None => {}
        }
        let elapsed = status.started_at.as_deref().and_then(parse_time).map_or(TimeDelta::zero(), |started| self.now - started);
        let deadline = TimeDelta::seconds(found.spec.as_ref().and_then(|spec| spec.active_deadline_seconds).unwrap_or_default());
        let mut problem = None;
        if let Some(pod) = pod.as_ref() {
            if restarts(pod, BUILDKIT) >= BUILDKIT_RESTARTS {
                let log = self.buildkit_log(pod).await.unwrap_or_else(|| "no log".into());
                problem = Some(format!("BuildKit keeps restarting: {log}"));
            } else if elapsed > START_GRACE {
                problem = blocked(pod);
            }
        }
        if problem.is_none() && elapsed > deadline + START_GRACE {
            problem = Some(format!("it did not finish within {} minutes", deadline.num_minutes()));
        }
        if let Some(problem) = problem {
            if let Err(error) = self.cluster.delete(&name).await {
                warn!(job = %job, error = %format!("{error:#}"), "the stuck patch Job was not deleted");
            }
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Job {job} was stopped: {problem}")));
        }
        Ok(PatchStatus { message: Some(progress(pod.as_ref(), &job, base)), ..status })
    }

    async fn buildkit_log(&self, pod: &Pod) -> Option<String> {
        match self.cluster.log(&pod.name_any(), BUILDKIT).await {
            Ok(log) => Some(clip(log.trim())).filter(|log| !log.is_empty()),
            Err(error) => Some(format!("{error:#}")),
        }
    }

    fn built(&self, status: PatchStatus, outcome: Option<Outcome>, base: &ImageRef, target: &ImageRef) -> PatchStatus {
        let job = status.job.clone().unwrap_or_default();
        match outcome {
            None => self.finish(status, PatchPhase::Failed, format!("the Job {job} finished without a pod")),
            Some(Outcome { error: Some(error), .. }) => self.finish(status, PatchPhase::Failed, format!("the Job {job} failed: {error}")),
            Some(Outcome { patched: false, .. }) => self.finish(status, PatchPhase::NothingToPatch, format!("Copa found no package updates for {base}")),
            Some(Outcome { digest: None, .. }) => self.finish(status, PatchPhase::Failed, format!("the Job {job} reported no digest")),
            Some(Outcome { digest: Some(digest), signed, .. }) => {
                let pushed = ImageTarget { name: target.name(), tag: target.tag.clone(), digest: Some(digest) };
                PatchStatus {
                    phase: PatchPhase::Scanning,
                    message: Some(format!("Scanning {pushed}")),
                    built_at: Some(stamp(self.now)),
                    pushed: Some(pushed),
                    signed,
                    ..status
                }
            }
        }
    }

    async fn verify(&self, status: PatchStatus, base: &ImageRef) -> PatchStatus {
        let Some(patched) = status.pushed.as_ref().and_then(|pushed| ImageRef::parse(&pushed.to_string())) else {
            return self.finish(status, PatchPhase::Failed, "the patched image is unknown".into());
        };
        let scans = async {
            let before = self.images.scan(&Engine::reference(base)).await?;
            let after = self.images.scan(&Engine::reference(&patched)).await?;
            anyhow::Ok((before, after))
        };
        let (before, after) = match scans.await {
            Ok(reports) => reports,
            Err(error) => {
                if let Some(waiting) = unavailable(&error) {
                    return PatchStatus { message: Some(waiting.to_string()), ..status };
                }
                let built = status.built_at.as_deref().and_then(parse_time).unwrap_or(self.now);
                if self.now - built > self.timeout {
                    return self.finish(status, PatchPhase::Failed, format!("{patched} could not be scanned: {error:#}"));
                }
                return PatchStatus { message: Some(format!("Retrying the scan of {patched}: {error:#}")), ..status };
            }
        };
        let counts = format!("{} serious findings before, {} after", before.serious().len(), after.serious().len());
        let status = PatchStatus { scan: Some(summary(&after)), ..status };
        if !plan::acceptable(&before, &after, false) {
            return self.finish(status, PatchPhase::NothingToPatch, format!("Copa did not remove serious findings: {counts}"));
        }
        let signature = if status.signed { ", signed" } else { "" };
        let message = format!("{patched} is ready{signature}: {counts}");
        let patched = status.pushed.clone();
        self.finish(PatchStatus { patched, ..status }, PatchPhase::Succeeded, message)
    }

    fn finish(&self, status: PatchStatus, phase: PatchPhase, message: String) -> PatchStatus {
        PatchStatus { phase, message: Some(message), completed_at: Some(stamp(self.now)), ..status }
    }
}

fn waiting(status: PatchStatus, message: String) -> PatchStatus {
    PatchStatus { phase: PatchPhase::Pending, message: Some(message), ..status }
}

pub fn job_name(patch: &Patch) -> String {
    let uid = patch.metadata.uid.clone().unwrap_or_default();
    let generation = patch.metadata.generation.unwrap_or_default();
    let hash = hex::encode(&Sha256::digest(format!("{uid}/{generation}").as_bytes())[..4]);
    let stem: String = patch.name_any().chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).take(50).collect();
    let stem = stem.trim_matches('-');
    if stem.is_empty() { format!("patch-{hash}") } else { format!("{stem}-{hash}") }
}

fn finished(job: &Job) -> Option<Finished> {
    let conditions = job.status.as_ref()?.conditions.as_ref()?;
    let active = |kind: &str| conditions.iter().find(|condition| condition.type_ == kind && condition.status == "True");
    if active("Complete").is_some() {
        return Some(Finished::Complete);
    }
    active("Failed").map(|condition| {
        let reason = condition.reason.clone().unwrap_or_else(|| "Failed".into());
        Finished::Failed(match condition.message.as_deref() {
            Some(message) if !message.is_empty() => format!("{reason}: {message}"),
            _ => reason,
        })
    })
}

fn statuses(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    let status = pod.status.as_ref();
    let init = status.and_then(|status| status.init_container_statuses.as_ref()).into_iter().flatten();
    let main = status.and_then(|status| status.container_statuses.as_ref()).into_iter().flatten();
    init.chain(main)
}

fn container<'a>(pod: &'a Pod, name: &str) -> Option<&'a ContainerStatus> {
    statuses(pod).find(|status| status.name == name)
}

fn started(pod: &Pod, name: &str) -> bool {
    container(pod, name).and_then(|status| status.state.as_ref()).is_some_and(|state| state.running.is_some() || state.terminated.is_some())
}

fn terminated(pod: &Pod, name: &str) -> bool {
    container(pod, name).and_then(|status| status.state.as_ref()).is_some_and(|state| state.terminated.is_some())
}

fn restarts(pod: &Pod, name: &str) -> i32 {
    container(pod, name).map_or(0, |status| status.restart_count)
}

fn outcome(pod: &Pod) -> Outcome {
    let terminated = container(pod, RUNNER).and_then(|status| status.state.as_ref()).and_then(|state| state.terminated.as_ref());
    let Some(terminated) = terminated else {
        return Outcome { error: Some("the patch container did not run".into()), ..Outcome::default() };
    };
    terminated.message.as_deref().and_then(Outcome::parse).unwrap_or_else(|| Outcome {
        error: Some(format!("the patch container stopped with {} and exit code {}", terminated.reason.as_deref().unwrap_or("no reason"), terminated.exit_code)),
        ..Outcome::default()
    })
}

fn blocked(pod: &Pod) -> Option<String> {
    statuses(pod).find_map(|status| {
        let waiting = status.state.as_ref()?.waiting.as_ref()?;
        let reason = waiting.reason.as_deref().filter(|reason| BLOCKED.contains(reason))?;
        Some(format!("{} is {reason}: {}", status.name, waiting.message.as_deref().unwrap_or_default()))
    })
}

fn progress(pod: Option<&Pod>, job: &str, base: &ImageRef) -> String {
    let Some(pod) = pod else {
        return format!("Job {job} is waiting for its pod");
    };
    let unscheduled = pod
        .status
        .as_ref()
        .and_then(|status| status.conditions.as_ref())
        .and_then(|conditions| conditions.iter().find(|condition| condition.type_ == "PodScheduled" && condition.status == "False"));
    if let Some(condition) = unscheduled {
        return format!("Job {job} is waiting for a node: {}", condition.message.as_deref().unwrap_or("unschedulable"));
    }
    if let Some(problem) = blocked(pod) {
        return format!("Job {job} is waiting: {problem}");
    }
    if started(pod, RUNNER) {
        return format!("Job {job} runs Copa on {base}");
    }
    format!("Job {job} is starting BuildKit")
}

fn base_image(base: &ImageTarget) -> Result<ImageRef, String> {
    ImageRef::parse(&base.to_string())
        .filter(|image| image.tag.is_some() && image.digest.is_some())
        .ok_or_else(|| format!("the base image {base} is not a valid image reference with a tag and a digest"))
}

fn summary(report: &Report) -> ScanSummary {
    ScanSummary {
        serious: report.serious().len() as u32,
        fixable: report.serious_fixable() as u32,
        os_fixable: report.serious_os_fixable() as u32,
        ..ScanSummary::default()
    }
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use k8s_openapi::ByteString;
    use k8s_openapi::api::batch::v1::{JobCondition, JobStatus};
    use k8s_openapi::api::core::v1::{ContainerState, ContainerStateRunning, ContainerStateTerminated, ContainerStateWaiting, PodStatus};

    use super::*;
    use crate::api::{PatchSpec, RegistryAuthSpec, SigningSpec};
    use crate::tools::scan::Finding;
    use crate::tools::unavailable::Unavailable;

    const BASE: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const PATCHED: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
    const TARGET: &str = "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr:3.2.0-patched";
    const JOB: &str = "remediator-patch/prowlarr-0a1b2c3d4e-00000000";

    #[derive(Default)]
    struct FakeCluster {
        secrets: BTreeMap<String, Secret>,
        forbidden: bool,
        existing: Vec<String>,
        job: Option<Job>,
        pod: Option<Pod>,
        log: String,
        refuse: bool,
        created: Mutex<Vec<Job>>,
        deleted: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl Cluster for FakeCluster {
        async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>> {
            if self.forbidden {
                anyhow::bail!("the operator may not read the Secret remediator-patch/{name}");
            }
            Ok(self.secrets.get(name).cloned())
        }

        async fn create(&self, job: &Job) -> anyhow::Result<()> {
            if self.refuse {
                return Err(Rejected("the Job was refused: spec.template.spec.containers[0].resources.limits: Invalid value".into()).into());
            }
            self.created.lock().unwrap().push(job.clone());
            Ok(())
        }

        async fn job(&self, _name: &str) -> anyhow::Result<Option<Job>> {
            Ok(self.job.clone())
        }

        async fn jobs(&self, _patch_uid: &str) -> anyhow::Result<Vec<String>> {
            Ok(self.existing.clone())
        }

        async fn delete(&self, name: &str) -> anyhow::Result<()> {
            self.deleted.lock().unwrap().push(name.to_string());
            Ok(())
        }

        async fn pod(&self, _job: &str) -> anyhow::Result<Option<Pod>> {
            Ok(self.pod.clone())
        }

        async fn log(&self, _pod: &str, container: &str) -> anyhow::Result<String> {
            assert_eq!(container, BUILDKIT);
            Ok(self.log.clone())
        }
    }

    struct FakeImages {
        reports: BTreeMap<String, Report>,
        unavailable: bool,
    }

    #[async_trait]
    impl Images for FakeImages {
        async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
            if self.unavailable {
                return Err(Unavailable::database("unable to download db: connection reset by peer").into());
            }
            self.reports.get(reference).cloned().map(Arc::new).ok_or_else(|| anyhow::anyhow!("{reference} was not scanned"))
        }
    }

    fn report(ids: &[&str]) -> Report {
        let finding = |id: &&str| Finding { id: id.to_string(), package: format!("pkg-{id}"), kind: "apk".into(), severity: "High".into(), fixable: true };
        Report { findings: ids.iter().map(finding).collect(), ..Report::default() }
    }

    fn images(patched: &[&str]) -> FakeImages {
        FakeImages {
            reports: BTreeMap::from([
                (format!("ghcr.io/home-operations/prowlarr@{BASE}"), report(&["A", "B"])),
                (format!("ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr@{PATCHED}"), report(patched)),
            ]),
            unavailable: false,
        }
    }

    fn base() -> ImageTarget {
        ImageTarget { name: "ghcr.io/home-operations/prowlarr".into(), tag: Some("3.2.0".into()), digest: Some(BASE.into()) }
    }

    fn patch(status: Option<PatchStatus>) -> Patch {
        let mut patch = Patch::new("prowlarr-0a1b2c3d4e", PatchSpec { remediation: "prowlarr-0a1b2c3d4e".into(), base: base(), target: TARGET.into() });
        patch.metadata.namespace = Some("remediator".into());
        patch.metadata.uid = Some("6c1f0b9e-1d2a-4f3b-8c5d-7e6f5a4b3c2d".into());
        patch.metadata.generation = Some(2);
        patch.status = status;
        patch
    }

    fn at(minute: i64) -> DateTime<Utc> {
        parse_time("2026-12-10T10:00:00Z").unwrap() + TimeDelta::minutes(minute)
    }

    fn settings() -> JobSettings {
        JobSettings {
            namespace: DEFAULT_NAMESPACE.into(),
            runner_image: "ghcr.io/gucio1200/remediator:main@sha256:1111111111111111111111111111111111111111111111111111111111111111".into(),
            buildkit_image: "docker.io/moby/buildkit:v0.35.2-rootless@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        }
    }

    fn patching() -> PatchingSpec {
        PatchingSpec { registry_prefix: "ghcr.io/gucio1200/patched".into(), ..PatchingSpec::default() }
    }

    fn secured() -> PatchingSpec {
        PatchingSpec {
            registry_auth: RegistryAuthSpec { kind: RegistryAuthType::DockerConfigSecret, secret: "ghcr-push".into() },
            signing: Some(SigningSpec { secret: "cosign-key".into(), transparency_log: false }),
            ..patching()
        }
    }

    fn secret(kind: &str, keys: &[&str]) -> Secret {
        Secret {
            type_: Some(kind.into()),
            data: Some(keys.iter().map(|key| (key.to_string(), ByteString(b"x".to_vec()))).collect()),
            ..Secret::default()
        }
    }

    fn credentials() -> BTreeMap<String, Secret> {
        BTreeMap::from([
            ("ghcr-push".to_string(), secret(DOCKER_CONFIG_TYPE, &[".dockerconfigjson"])),
            ("cosign-key".to_string(), secret("Opaque", &["cosign.key", "cosign.pub", "cosign.password"])),
        ])
    }

    async fn advance_with(cluster: &FakeCluster, images: &FakeImages, patching: &PatchingSpec, settings: &JobSettings, patch: &Patch, minute: i64) -> PatchStatus {
        let builder = Builder { cluster, images, patching, settings, timeout: TimeDelta::minutes(60), now: at(minute) };
        builder.advance(patch).await.unwrap()
    }

    async fn advance(cluster: &FakeCluster, images: &FakeImages, patch: &Patch, minute: i64) -> PatchStatus {
        advance_with(cluster, images, &patching(), &settings(), patch, minute).await
    }

    fn building() -> Option<PatchStatus> {
        Some(PatchStatus { phase: PatchPhase::Building, job: Some(JOB.into()), started_at: Some(stamp(at(0))), ..PatchStatus::default() })
    }

    fn scanning() -> Option<PatchStatus> {
        let pushed = ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr".into(), tag: Some("3.2.0-patched".into()), digest: Some(PATCHED.into()) };
        Some(PatchStatus { phase: PatchPhase::Scanning, pushed: Some(pushed), built_at: Some(stamp(at(10))), ..building().unwrap() })
    }

    fn job_with(condition: Option<(&str, &str)>) -> Job {
        let conditions = condition.map(|(kind, reason)| {
            vec![JobCondition { type_: kind.into(), status: "True".into(), reason: Some(reason.into()), ..JobCondition::default() }]
        });
        Job {
            spec: Some(k8s_openapi::api::batch::v1::JobSpec { active_deadline_seconds: Some(3600), ..Default::default() }),
            status: Some(JobStatus { conditions, ..JobStatus::default() }),
            ..Job::default()
        }
    }

    fn state(running: bool, terminated: Option<(&str, &str)>, waiting: Option<&str>) -> ContainerState {
        ContainerState {
            running: running.then(ContainerStateRunning::default),
            terminated: terminated.map(|(reason, message)| ContainerStateTerminated {
                reason: Some(reason.into()),
                message: Some(message.into()).filter(|message: &String| !message.is_empty()),
                exit_code: if reason == "Completed" { 0 } else { 1 },
                ..ContainerStateTerminated::default()
            }),
            waiting: waiting.map(|reason| ContainerStateWaiting { reason: Some(reason.into()), message: Some("back-off pulling image".into()) }),
        }
    }

    fn pod_with(buildkit: ContainerState, buildkit_restarts: i32, runner: Option<ContainerState>) -> Pod {
        let status = |name: &str, state: ContainerState, restart_count: i32| ContainerStatus { name: name.into(), state: Some(state), restart_count, ..ContainerStatus::default() };
        let mut pod = Pod {
            status: Some(PodStatus {
                init_container_statuses: Some(vec![status(BUILDKIT, buildkit, buildkit_restarts)]),
                container_statuses: runner.map(|runner| vec![status(RUNNER, runner, 0)]),
                ..PodStatus::default()
            }),
            ..Pod::default()
        };
        pod.metadata.name = Some("prowlarr-0a1b2c3d4e-00000000-x7k2p".into());
        pod
    }

    fn finished_pod(message: &str) -> Pod {
        pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Completed", message)), None)))
    }

    fn message(status: &PatchStatus) -> String {
        status.message.clone().unwrap_or_default()
    }

    #[tokio::test]
    async fn pending_patches_start_one_job_for_the_pinned_base() {
        let cluster = FakeCluster { secrets: credentials(), ..FakeCluster::default() };
        let patch = patch(None);
        let status = advance_with(&cluster, &images(&[]), &secured(), &settings(), &patch, 0).await;
        assert_eq!(status.phase, PatchPhase::Building, "{}", message(&status));
        let name = job_name(&patch);
        assert_eq!(status.job, Some(format!("remediator-patch/{name}")));
        assert_eq!(status.started_at.as_deref(), Some("2026-12-10T10:00:00Z"));
        let created = cluster.created.lock().unwrap();
        assert_eq!(created.len(), 1);
        let job = &created[0];
        assert_eq!(job.metadata.name.as_deref(), Some(name.as_str()));
        assert_eq!(job.metadata.namespace.as_deref(), Some(DEFAULT_NAMESPACE));
        let labels = job.metadata.labels.clone().unwrap();
        assert_eq!(labels[LABEL_PATCH_UID], "6c1f0b9e-1d2a-4f3b-8c5d-7e6f5a4b3c2d");
        assert_eq!(labels[LABEL_GENERATION], "2");
        assert_eq!(job.metadata.annotations.clone().unwrap()[ANNOTATION_PATCH], "remediator/prowlarr-0a1b2c3d4e");
        let spec = job.spec.clone().unwrap();
        assert_eq!(spec.active_deadline_seconds, Some(3600));
        let runner = &spec.template.spec.unwrap().containers[0];
        let args = runner.args.clone().unwrap();
        let request = Request::parse(&args[1..]).unwrap();
        assert_eq!(request.image, format!("ghcr.io/home-operations/prowlarr@{BASE}"));
        assert_eq!(request.target, TARGET);
        assert_eq!(request.platform, "linux/amd64");
        assert_eq!(request.timeout_seconds, 3300);
        assert_eq!(request.key, Some(PathBuf::from(job::KEY_FILE)));
        assert!(!request.transparency_log);
    }

    #[test]
    fn job_names_are_short_stable_and_change_with_the_generation() {
        let first = job_name(&patch(None));
        assert_eq!(first, job_name(&patch(None)));
        assert!(first.starts_with("prowlarr-0a1b2c3d4e-") && first.len() == "prowlarr-0a1b2c3d4e-".len() + 8, "{first}");
        let mut next = patch(None);
        next.metadata.generation = Some(3);
        assert_ne!(job_name(&next), first);
        let mut long = patch(None);
        long.metadata.name = Some(format!("{}.example", "a".repeat(80)));
        let name = job_name(&long);
        assert!(name.len() <= 63 && !name.contains('.'), "{name}");
    }

    #[tokio::test]
    async fn older_generations_of_the_job_are_removed_first() {
        let patch = patch(None);
        let current = job_name(&patch);
        let cluster = FakeCluster { existing: vec!["prowlarr-0a1b2c3d4e-ffffffff".into(), current.clone()], ..FakeCluster::default() };
        advance(&cluster, &images(&[]), &patch, 0).await;
        assert_eq!(*cluster.deleted.lock().unwrap(), ["prowlarr-0a1b2c3d4e-ffffffff"]);
        assert_eq!(cluster.created.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn anonymous_patching_needs_no_secrets() {
        let cluster = FakeCluster { forbidden: true, ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(None), 0).await;
        assert_eq!(status.phase, PatchPhase::Building);
    }

    #[tokio::test]
    async fn missing_credentials_keep_the_patch_waiting() {
        let cluster = FakeCluster::default();
        let status = advance_with(&cluster, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
        assert_eq!(status.phase, PatchPhase::Pending);
        assert_eq!(message(&status), "Waiting for the Secret remediator-patch/ghcr-push with the registry credentials");
        assert!(cluster.created.lock().unwrap().is_empty());
        let wrong = FakeCluster { secrets: BTreeMap::from([("ghcr-push".to_string(), secret("Opaque", &["token"]))]), ..FakeCluster::default() };
        let status = advance_with(&wrong, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
        assert!(message(&status).contains("to have the type kubernetes.io/dockerconfigjson"), "{}", message(&status));
        let mut keyless = credentials();
        keyless.insert("cosign-key".into(), secret("Opaque", &["cosign.pub"]));
        let unsigned = FakeCluster { secrets: keyless, ..FakeCluster::default() };
        let status = advance_with(&unsigned, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
        assert!(message(&status).contains("to hold cosign.key"), "{}", message(&status));
        let hidden = FakeCluster { forbidden: true, ..FakeCluster::default() };
        let status = advance_with(&hidden, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
        assert_eq!(status.phase, PatchPhase::Pending);
        assert!(message(&status).contains("may not read the Secret"), "{}", message(&status));
    }

    #[tokio::test]
    async fn missing_operator_settings_keep_the_patch_waiting() {
        let cluster = FakeCluster::default();
        let unset = JobSettings { runner_image: String::new(), ..settings() };
        let status = advance_with(&cluster, &images(&[]), &patching(), &unset, &patch(None), 0).await;
        assert_eq!(status.phase, PatchPhase::Pending);
        assert!(message(&status).contains("PATCH_RUNNER_IMAGE"));
        assert!(cluster.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn refused_jobs_fail_with_the_reason() {
        let cluster = FakeCluster { refuse: true, ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(None), 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(message(&status).contains("Invalid value"));
    }

    #[tokio::test]
    async fn bases_without_a_digest_fail_before_a_job_starts() {
        let cluster = FakeCluster::default();
        let mut unpinned = patch(None);
        unpinned.spec.base.digest = None;
        let status = advance(&cluster, &images(&[]), &unpinned, 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(message(&status).contains("is not a valid image reference with a tag and a digest"));
        assert!(cluster.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unsafe_references_never_reach_a_job() {
        let cluster = FakeCluster::default();
        let mut flag = patch(None);
        flag.spec.target = "--output=x.y/patched/prowlarr:3.2.0-patched".into();
        let status = advance(&cluster, &images(&[]), &flag, 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert_eq!(message(&status), "the patch target --output=x.y/patched/prowlarr:3.2.0-patched is not a valid image reference with a tag");
        let mut spaced = patch(None);
        spaced.spec.target = format!(" {TARGET}");
        let status = advance(&cluster, &images(&[]), &spaced, 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert_eq!(message(&status), format!(r#"no Job was created: the target: " {TARGET}" is not an image reference of the form host[:port]/path:tag"#));
        let mut base = patch(None);
        base.spec.base.name = "ghcr.io;id/home-operations/prowlarr".into();
        let status = advance(&cluster, &images(&[]), &base, 0).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(message(&status).starts_with("the base image ghcr.io;id/home-operations/prowlarr:3.2.0@sha256:"), "{}", message(&status));
        assert!(message(&status).ends_with("is not a valid image reference with a tag and a digest"), "{}", message(&status));
        assert!(cluster.created.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn running_jobs_report_their_progress() {
        let starting = FakeCluster { job: Some(job_with(None)), pod: Some(pod_with(state(true, None, None), 0, Some(state(false, None, Some("PodInitializing"))))), ..FakeCluster::default() };
        let status = advance(&starting, &images(&[]), &patch(building()), 2).await;
        assert_eq!(status.phase, PatchPhase::Building);
        assert_eq!(message(&status), format!("Job {JOB} is starting BuildKit"));
        let running = FakeCluster { job: Some(job_with(None)), pod: Some(pod_with(state(true, None, None), 0, Some(state(true, None, None)))), ..FakeCluster::default() };
        let status = advance(&running, &images(&[]), &patch(building()), 3).await;
        assert!(message(&status).contains("runs Copa on ghcr.io/home-operations/prowlarr:3.2.0@"), "{}", message(&status));
        assert_eq!(status.completed_at, None);
    }

    #[tokio::test]
    async fn completed_jobs_record_the_pushed_digest_and_verify_it() {
        let outcome = format!(r#"{{"patched":true,"signed":true,"digest":"{PATCHED}"}}"#);
        let cluster = FakeCluster { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&["A"]), &patch(building()), 12).await;
        assert_eq!(status.phase, PatchPhase::Succeeded, "{}", message(&status));
        let patched = status.patched.clone().unwrap();
        assert_eq!(patched.name, "ghcr.io/gucio1200/patched/ghcr.io/home-operations/prowlarr");
        assert_eq!(patched.tag.as_deref(), Some("3.2.0-patched"));
        assert_eq!(patched.digest.as_deref(), Some(PATCHED));
        assert_eq!(status.pushed, Some(patched));
        assert!(status.signed);
        assert_eq!(status.scan.clone().unwrap().serious, 1);
        assert_eq!(status.built_at.as_deref(), Some("2026-12-10T10:12:00Z"));
        assert!(message(&status).contains("is ready, signed: 2 serious findings before, 1 after"), "{}", message(&status));
    }

    #[tokio::test]
    async fn patches_that_do_not_remove_serious_findings_have_nothing_to_patch() {
        let outcome = format!(r#"{{"patched":true,"signed":false,"digest":"{PATCHED}"}}"#);
        let cluster = FakeCluster { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeCluster::default() };
        let same = advance(&cluster, &images(&["A", "B"]), &patch(building()), 12).await;
        assert_eq!(same.phase, PatchPhase::NothingToPatch);
        assert_eq!(same.patched, None);
        let traded = advance(&cluster, &images(&["Z"]), &patch(building()), 12).await;
        assert_eq!(traded.phase, PatchPhase::NothingToPatch);
    }

    #[tokio::test]
    async fn up_to_date_bases_have_nothing_to_patch() {
        let cluster = FakeCluster { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(r#"{"patched":false,"signed":false}"#)), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 8).await;
        assert_eq!(status.phase, PatchPhase::NothingToPatch);
        assert!(message(&status).starts_with("Copa found no package updates"));
    }

    #[tokio::test]
    async fn failed_jobs_report_the_runner_error() {
        let outcome = r#"{"patched":false,"signed":false,"error":"copa patch failed with exit status: 1: unauthorized"}"#;
        let pod = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Error", outcome)), None)));
        let cluster = FakeCluster { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(pod), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert_eq!(message(&status), format!("the Job {JOB} failed: copa patch failed with exit status: 1: unauthorized"));
        assert!(status.completed_at.is_some());
    }

    #[tokio::test]
    async fn crashed_runners_report_their_log_tail() {
        let pod = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Error", "thread 'main' panicked")), None)));
        let cluster = FakeCluster { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(pod), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
        assert!(message(&status).ends_with("failed: thread 'main' panicked"), "{}", message(&status));
        let killed = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("OOMKilled", "")), None)));
        let cluster = FakeCluster { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(killed), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
        assert!(message(&status).contains("stopped with OOMKilled and exit code 1"), "{}", message(&status));
    }

    #[tokio::test]
    async fn jobs_past_their_deadline_report_why_copa_did_not_finish() {
        let pod = pod_with(state(false, None, Some("CrashLoopBackOff")), 2, Some(state(false, None, Some("PodInitializing"))));
        let cluster = FakeCluster {
            job: Some(job_with(Some(("Failed", "DeadlineExceeded")))),
            pod: Some(pod),
            log: "[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap: write to uid_map failed: Operation not permitted\n".into(),
            ..FakeCluster::default()
        };
        let status = advance(&cluster, &images(&[]), &patch(building()), 61).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(message(&status).contains("failed: DeadlineExceeded; BuildKit log: "), "{}", message(&status));
        assert!(message(&status).ends_with("newuidmap: write to uid_map failed: Operation not permitted"), "{}", message(&status));
        let interrupted = pod_with(state(true, None, None), 0, Some(state(true, None, None)));
        let cluster = FakeCluster { job: Some(job_with(Some(("Failed", "DeadlineExceeded")))), pod: Some(interrupted), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 61).await;
        assert_eq!(message(&status), format!("the Job {JOB} failed: DeadlineExceeded"));
    }

    #[tokio::test]
    async fn restarting_buildkit_stops_the_job_early() {
        let pod = pod_with(state(false, None, Some("CrashLoopBackOff")), 3, Some(state(false, None, Some("PodInitializing"))));
        let cluster = FakeCluster { job: Some(job_with(None)), pod: Some(pod), log: "rootlesskit: failed to create user namespace: no space left on device".into(), ..FakeCluster::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 3).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert!(message(&status).contains("BuildKit keeps restarting: rootlesskit: failed to create user namespace"), "{}", message(&status));
        assert_eq!(cluster.deleted.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn image_pull_problems_fail_after_the_start_grace() {
        let pod = pod_with(state(false, None, Some("ImagePullBackOff")), 0, None);
        let cluster = FakeCluster { job: Some(job_with(None)), pod: Some(pod), ..FakeCluster::default() };
        let early = advance(&cluster, &images(&[]), &patch(building()), 5).await;
        assert_eq!(early.phase, PatchPhase::Building);
        assert!(message(&early).contains("buildkitd is ImagePullBackOff"), "{}", message(&early));
        let late = advance(&cluster, &images(&[]), &patch(building()), 11).await;
        assert_eq!(late.phase, PatchPhase::Failed);
        assert_eq!(*cluster.deleted.lock().unwrap(), ["prowlarr-0a1b2c3d4e-00000000"]);
    }

    #[tokio::test]
    async fn vanished_jobs_fail() {
        let cluster = FakeCluster::default();
        let status = advance(&cluster, &images(&[]), &patch(building()), 4).await;
        assert_eq!(status.phase, PatchPhase::Failed);
        assert_eq!(message(&status), format!("the Job {JOB} is gone"));
    }

    #[tokio::test]
    async fn a_missing_vulnerability_database_never_fails_the_patch() {
        let cluster = FakeCluster::default();
        let unavailable = FakeImages { unavailable: true, ..images(&["A"]) };
        for minute in [11, 61, 600] {
            let status = advance(&cluster, &unavailable, &patch(scanning()), minute).await;
            assert_eq!(status.phase, PatchPhase::Scanning);
            assert_eq!(status.completed_at, None);
            assert!(message(&status).starts_with("Waiting for the vulnerability database"), "{}", message(&status));
        }
        let ready = advance(&cluster, &images(&["A"]), &patch(scanning()), 601).await;
        assert_eq!(ready.phase, PatchPhase::Succeeded);
    }

    #[tokio::test]
    async fn other_scan_errors_are_retried_until_the_timeout() {
        let cluster = FakeCluster::default();
        let unscanned = FakeImages { reports: BTreeMap::new(), unavailable: false };
        let early = advance(&cluster, &unscanned, &patch(scanning()), 30).await;
        assert_eq!(early.phase, PatchPhase::Scanning);
        assert!(message(&early).starts_with("Retrying the scan of"), "{}", message(&early));
        let late = advance(&cluster, &unscanned, &patch(scanning()), 71).await;
        assert_eq!(late.phase, PatchPhase::Failed);
        assert!(message(&late).contains("was not scanned"));
    }

    #[tokio::test]
    async fn finished_patches_are_left_alone() {
        let cluster = FakeCluster::default();
        let done = Some(PatchStatus { phase: PatchPhase::Succeeded, ..PatchStatus::default() });
        let status = advance(&cluster, &images(&[]), &patch(done.clone()), 0).await;
        assert_eq!(Some(status), done);
        assert!(cluster.created.lock().unwrap().is_empty());
    }
}
