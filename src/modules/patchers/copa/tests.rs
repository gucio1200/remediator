use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use k8s_openapi::ByteString;
use k8s_openapi::api::batch::v1::{Job, JobCondition, JobStatus};
use k8s_openapi::api::core::v1::{ContainerState, ContainerStateRunning, ContainerStateTerminated, ContainerStateWaiting, ContainerStatus, Pod, PodCondition, PodStatus, Secret};
use kube::ResourceExt;

use super::*;
use super::cluster::{Jobs, LABEL_PATCH_UID, Rejected};
use super::job::{BUILDKIT, RUNNER};
use super::runner::Request;
use super::settings::{DEFAULT_NAMESPACE, JobSettings};
use super::start::{ANNOTATION_PATCH, DOCKER_CONFIG_TYPE, LABEL_GENERATION, is_job_name, job_name};
use super::verify::Images;
use crate::api::{PatchSpec, PatchWait, PullRequestRef, RegistryAuthSpec, RegistryAuthType, SigningSpec};
use crate::modules::forges::{Checks, Draft, PullRequestState, Refused, Ticket, Withdrawal};
use crate::tools::repo::Files;
use crate::tools::scan::{Finding, Gone, Report};
use crate::tools::unavailable::Unavailable;

const BASE: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
const PATCHED: &str = "sha256:7d3ac4c5b2a1e0f9d8c7b6a5948372615f4e3d2c1b0a99887766554433221100";
const TARGET: &str = "ghcr.io/gucio1200/patched/ghcr.io/example/catalog:3.2.0-patched";
const JOB: &str = "remediator-patch/catalog-0a1b2c3d4e-00000000";
const RUN: &str = "https://github.com/example/patched/actions/runs/42";

#[derive(Default)]
struct FakeJobs {
    secrets: BTreeMap<String, Secret>,
    forbidden: bool,
    existing: Vec<String>,
    job: Option<Job>,
    pod: Option<Pod>,
    log: String,
    refuse: bool,
    locked: bool,
    created: Mutex<Vec<Job>>,
    stored: Mutex<Vec<Secret>>,
    deleted: Mutex<Vec<String>>,
}

#[async_trait]
impl Jobs for FakeJobs {
    async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>> {
        if self.forbidden {
            anyhow::bail!("the operator may not read the Secret remediator-patch/{name}");
        }
        Ok(self.secrets.get(name).cloned())
    }

    async fn create(&self, job: &Job) -> anyhow::Result<Job> {
        if self.refuse {
            return Err(Rejected("the Job was refused: spec.template.spec.containers[0].resources.limits: Invalid value".into()).into());
        }
        self.created.lock().unwrap().push(job.clone());
        let mut created = job.clone();
        created.metadata.uid = Some("the-uid-of-the-job".into());
        Ok(created)
    }

    async fn store(&self, secret: &Secret) -> anyhow::Result<()> {
        if self.locked {
            return Err(Rejected("the Secret with the ticket was refused: secrets is forbidden".into()).into());
        }
        self.stored.lock().unwrap().push(secret.clone());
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

#[derive(Default)]
struct FakeImages {
    reports: BTreeMap<String, Report>,
    gone: String,
    unavailable: bool,
    public: bool,
    unreachable: bool,
}

#[async_trait]
impl Images for FakeImages {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
        if self.unavailable {
            return Err(Unavailable::database("unable to download db: connection reset by peer").into());
        }
        if reference == self.gone {
            return Err(Gone("manifest unknown".into()).into());
        }
        self.reports.get(reference).cloned().map(Arc::new).ok_or_else(|| anyhow::anyhow!("{reference} was not scanned"))
    }

    async fn readable(&self, image: &ImageRef) -> anyhow::Result<bool> {
        assert_eq!(image.digest.as_deref(), Some(PATCHED));
        anyhow::ensure!(!self.unreachable, "the registry is unreachable");
        Ok(self.public)
    }

    async fn built(&self, image: &ImageRef) -> anyhow::Result<Option<String>> {
        assert_eq!(image.to_string(), format!("ghcr.io/example/catalog:3.2.0@{BASE}"));
        anyhow::ensure!(!self.unreachable, "the registry is unreachable");
        Ok(Some("2026-11-17".into()))
    }
}

struct FakeForge {
    refused: Option<&'static str>,
    silent: bool,
    result: Checks,
    ran: Mutex<Vec<String>>,
}

impl FakeForge {
    fn new() -> FakeForge {
        FakeForge { refused: None, silent: false, result: Checks::Pending, ran: Mutex::new(Vec::new()) }
    }

    fn answer<T>(&self, call: String, answer: T) -> anyhow::Result<T> {
        anyhow::ensure!(!self.silent, "GitHub did not answer");
        if let Some(reason) = self.refused.filter(|reason| call.starts_with(reason)) {
            return Err(Refused(format!("GitHub refused to {reason}: 404 Not Found")).into());
        }
        self.ran.lock().unwrap().push(call);
        Ok(answer)
    }
}

#[async_trait]
impl Forge for FakeForge {
    async fn head(&self) -> anyhow::Result<String> {
        anyhow::bail!("not used")
    }

    async fn snapshot(&self, _sha: &str) -> anyhow::Result<Files> {
        anyhow::bail!("not used")
    }

    async fn open_pull_requests(&self) -> anyhow::Result<u32> {
        anyhow::bail!("not used")
    }

    async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
        anyhow::bail!("not used")
    }

    async fn propose(&self, _draft: &Draft) -> anyhow::Result<PullRequestRef> {
        anyhow::bail!("not used")
    }

    async fn pull_request(&self, _number: u64) -> anyhow::Result<PullRequestState> {
        anyhow::bail!("not used")
    }

    async fn ready(&self, _number: u64) -> anyhow::Result<()> {
        anyhow::bail!("not used")
    }

    async fn contains(&self, _sha: &str, _ancestor: &str) -> anyhow::Result<bool> {
        anyhow::bail!("not used")
    }

    async fn close(&self, _number: u64, _comment: &str) -> anyhow::Result<Withdrawal> {
        anyhow::bail!("not used")
    }

    async fn revert(&self, _number: u64, _title: &str, _body: &str) -> anyhow::Result<PullRequestRef> {
        anyhow::bail!("not used")
    }

    async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
        anyhow::bail!("not used")
    }

    async fn ticket(&self, repository: &str, workflow: &str, file: &str) -> anyhow::Result<Ticket> {
        let ticket = Ticket { method: "POST".into(), url: format!("https://files.example/{file}"), authorization: "Bearer limited".into() };
        self.answer(format!("hand over {file} to {workflow} of {repository}"), ticket)
    }

    async fn run_workflow(&self, repository: &str, workflow: &str, inputs: &[(&str, &str)]) -> anyhow::Result<String> {
        self.answer(format!("run {workflow} of {repository} {inputs:?}"), RUN.to_string())
    }

    async fn workflow_run(&self, run: &str) -> anyhow::Result<Checks> {
        self.answer(format!("read {run}"), self.result)
    }
}

fn report(ids: &[&str]) -> Report {
    let finding = |id: &&str| Finding { id: id.to_string(), package: format!("pkg-{id}"), kind: "apk".into(), severity: "High".into(), fixable: true };
    Report { findings: ids.iter().map(finding).collect(), ..Report::default() }
}

fn images(patched: &[&str]) -> FakeImages {
    FakeImages {
        reports: BTreeMap::from([
            (format!("ghcr.io/example/catalog@{BASE}"), report(&["A", "B"])),
            (format!("ghcr.io/gucio1200/patched/ghcr.io/example/catalog@{PATCHED}"), report(patched)),
        ]),
        ..FakeImages::default()
    }
}

fn base() -> ImageTarget {
    ImageTarget { name: "ghcr.io/example/catalog".into(), tag: Some("3.2.0".into()), digest: Some(BASE.into()) }
}

fn patch(status: Option<PatchStatus>) -> Patch {
    let mut patch = Patch::new("catalog-0a1b2c3d4e", PatchSpec { remediation: "catalog-0a1b2c3d4e".into(), base: base(), target: TARGET.into(), ..PatchSpec::default() });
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

async fn advance_with(cluster: &FakeJobs, images: &FakeImages, patching: &PatchingSpec, settings: &JobSettings, patch: &Patch, minute: i64) -> PatchStatus {
    let builder = Builder { jobs: cluster, images, forge: None, patching, settings, timeout: TimeDelta::minutes(60), now: at(minute) };
    builder.advance(patch).await.unwrap()
}

fn workflow() -> PatchingSpec {
    PatchingSpec { package_repository: "https://github.com/example/patched".into(), package_workflow: "publish.yaml".into(), ..patching() }
}

async fn try_on(forge: Option<&FakeForge>, cluster: &FakeJobs, images: &FakeImages, status: Option<PatchStatus>, minute: i64) -> anyhow::Result<PatchStatus> {
    let forge = forge.map(|forge| forge as &dyn Forge);
    let builder = Builder { jobs: cluster, images, forge, patching: &workflow(), settings: &settings(), timeout: TimeDelta::minutes(60), now: at(minute) };
    builder.advance(&patch(status)).await
}

async fn advance_on(forge: Option<&FakeForge>, cluster: &FakeJobs, images: &FakeImages, status: Option<PatchStatus>, minute: i64) -> PatchStatus {
    try_on(forge, cluster, images, status, minute).await.unwrap()
}

async fn advance(cluster: &FakeJobs, images: &FakeImages, patch: &Patch, minute: i64) -> PatchStatus {
    advance_with(cluster, images, &patching(), &settings(), patch, minute).await
}

fn building() -> Option<PatchStatus> {
    Some(PatchStatus { phase: PatchPhase::Building, job: Some(JOB.into()), started_at: Some(stamp(at(0))), ..PatchStatus::default() })
}

fn scanning() -> Option<PatchStatus> {
    let pushed = ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/example/catalog".into(), tag: Some("3.2.0-patched".into()), digest: Some(PATCHED.into()) };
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
    pod.metadata.name = Some("catalog-0a1b2c3d4e-00000000-x7k2p".into());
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
    let cluster = FakeJobs { secrets: credentials(), ..FakeJobs::default() };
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
    assert_eq!(job.metadata.annotations.clone().unwrap()[ANNOTATION_PATCH], "remediator/catalog-0a1b2c3d4e");
    let spec = job.spec.clone().unwrap();
    assert_eq!(spec.active_deadline_seconds, Some(3600));
    let runner = &spec.template.spec.unwrap().containers[0];
    let args = runner.args.clone().unwrap();
    let request = Request::parse(&args[1..]).unwrap();
    assert_eq!(request.image, format!("ghcr.io/example/catalog@{BASE}"));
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
    assert!(is_job_name(&first) && !is_job_name("shop-backup1") && !is_job_name("-1a2b3c4d"));
    assert!(first.starts_with("catalog-0a1b2c3d4e-") && first.len() == "catalog-0a1b2c3d4e-".len() + 8, "{first}");
    let mut next = patch(None);
    next.metadata.generation = Some(3);
    assert_ne!(job_name(&next), first);
    let tried = patch(Some(PatchStatus { started_at: Some(stamp(at(0))), ..PatchStatus::default() }));
    assert_ne!(job_name(&tried), first);
    let mut long = patch(None);
    long.metadata.name = Some(format!("{}.example", "a".repeat(80)));
    let name = job_name(&long);
    assert!(name.len() <= 63 && !name.contains('.'), "{name}");
}

#[tokio::test]
async fn older_generations_of_the_job_are_removed_first() {
    let patch = patch(None);
    let current = job_name(&patch);
    let cluster = FakeJobs { existing: vec!["catalog-0a1b2c3d4e-ffffffff".into(), current.clone()], ..FakeJobs::default() };
    advance(&cluster, &images(&[]), &patch, 0).await;
    assert_eq!(*cluster.deleted.lock().unwrap(), ["catalog-0a1b2c3d4e-ffffffff"]);
    assert_eq!(cluster.created.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn anonymous_patching_needs_no_secrets() {
    let cluster = FakeJobs { forbidden: true, ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(None), 0).await;
    assert_eq!(status.phase, PatchPhase::Building);
}

#[tokio::test]
async fn missing_credentials_keep_the_patch_waiting() {
    let cluster = FakeJobs::default();
    let status = advance_with(&cluster, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
    assert_eq!((status.phase, status.waiting_for), (PatchPhase::Pending, Some(PatchWait::Settings)));
    assert_eq!(message(&status), "Waiting for the Secret remediator-patch/ghcr-push with the registry credentials");
    assert!(cluster.created.lock().unwrap().is_empty());
    let wrong = FakeJobs { secrets: BTreeMap::from([("ghcr-push".to_string(), secret("Opaque", &["token"]))]), ..FakeJobs::default() };
    let status = advance_with(&wrong, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
    assert!(message(&status).contains("to have the type kubernetes.io/dockerconfigjson"), "{}", message(&status));
    let mut keyless = credentials();
    keyless.insert("cosign-key".into(), secret("Opaque", &["cosign.pub"]));
    let unsigned = FakeJobs { secrets: keyless, ..FakeJobs::default() };
    let status = advance_with(&unsigned, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
    assert!(message(&status).contains("to hold cosign.key"), "{}", message(&status));
    let hidden = FakeJobs { forbidden: true, ..FakeJobs::default() };
    let status = advance_with(&hidden, &images(&[]), &secured(), &settings(), &patch(None), 0).await;
    assert_eq!(status.phase, PatchPhase::Pending);
    assert!(message(&status).contains("may not read the Secret"), "{}", message(&status));
}

#[tokio::test]
async fn missing_operator_settings_keep_the_patch_waiting() {
    let cluster = FakeJobs::default();
    let unset = JobSettings { runner_image: String::new(), ..settings() };
    let status = advance_with(&cluster, &images(&[]), &patching(), &unset, &patch(None), 0).await;
    assert_eq!((status.phase, status.waiting_for), (PatchPhase::Pending, Some(PatchWait::Settings)));
    assert!(message(&status).contains("PATCH_RUNNER_IMAGE"));
    assert!(cluster.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refused_jobs_and_wrong_settings_need_a_person() {
    let cluster = FakeJobs { refuse: true, ..FakeJobs::default() };
    let refused = advance(&cluster, &images(&[]), &patch(None), 0).await;
    let wrong = PatchingSpec { platform: "linux".into(), ..patching() };
    let unset = advance_with(&cluster, &images(&[]), &wrong, &settings(), &patch(None), 0).await;
    let answers = [(refused, "the Job was refused: spec.template.spec"), (unset, r#"no Job was created: the platform "linux" is not of the form os/arch[/variant]"#)];
    for (status, reason) in answers {
        assert_eq!((status.phase, status.waiting_for, status.failures, status.job.as_deref()), (PatchPhase::Pending, Some(PatchWait::Settings), 0, None));
        assert!(message(&status).starts_with(reason), "{}", message(&status));
        assert_eq!(status.retry_at.is_some(), reason.starts_with("the Job was refused"), "{reason}");
    }
}

#[tokio::test]
async fn bases_without_a_digest_fail_before_a_job_starts() {
    let cluster = FakeJobs::default();
    let mut unpinned = patch(None);
    unpinned.spec.base.digest = None;
    let status = advance(&cluster, &images(&[]), &unpinned, 0).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert!(message(&status).contains("is not a valid image reference with a tag and a digest"));
    assert!(cluster.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unsafe_references_never_reach_a_job() {
    let cluster = FakeJobs::default();
    let mut flag = patch(None);
    flag.spec.target = "--output=x.y/patched/catalog:3.2.0-patched".into();
    let status = advance(&cluster, &images(&[]), &flag, 0).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert_eq!(message(&status), "the patch target --output=x.y/patched/catalog:3.2.0-patched is not a valid image reference with a tag");
    let mut spaced = patch(None);
    spaced.spec.target = format!(" {TARGET}");
    let status = advance(&cluster, &images(&[]), &spaced, 0).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert_eq!(message(&status), format!(r#"no Job was created: the target: " {TARGET}" is not an image reference of the form host[:port]/path:tag"#));
    let mut base = patch(None);
    base.spec.base.name = "ghcr.io;id/example/catalog".into();
    let status = advance(&cluster, &images(&[]), &base, 0).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert!(message(&status).starts_with("the base image ghcr.io;id/example/catalog:3.2.0@sha256:"), "{}", message(&status));
    assert!(message(&status).ends_with("is not a valid image reference with a tag and a digest"), "{}", message(&status));
    assert!(cluster.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn running_jobs_report_their_progress() {
    let starting = FakeJobs { job: Some(job_with(None)), pod: Some(pod_with(state(true, None, None), 0, Some(state(false, None, Some("PodInitializing"))))), ..FakeJobs::default() };
    let status = advance(&starting, &images(&[]), &patch(building()), 2).await;
    assert_eq!(status.phase, PatchPhase::Building);
    assert_eq!(message(&status), format!("Job {JOB} is starting BuildKit"));
    let running = FakeJobs { job: Some(job_with(None)), pod: Some(pod_with(state(true, None, None), 0, Some(state(true, None, None)))), ..FakeJobs::default() };
    let status = advance(&running, &images(&[]), &patch(building()), 3).await;
    assert!(message(&status).contains("runs Copa on ghcr.io/example/catalog:3.2.0@"), "{}", message(&status));
    assert_eq!(status.completed_at, None);
}

#[tokio::test]
async fn completed_jobs_record_the_pushed_digest_and_verify_it() {
    let outcome = format!(r#"{{"patched":true,"signed":true,"digest":"{PATCHED}"}}"#);
    let cluster = FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&["A"]), &patch(building()), 12).await;
    assert_eq!(status.phase, PatchPhase::Succeeded, "{}", message(&status));
    let patched = status.patched.clone().unwrap();
    assert_eq!(patched.name, "ghcr.io/gucio1200/patched/ghcr.io/example/catalog");
    assert_eq!(patched.tag.as_deref(), Some("3.2.0-patched"));
    assert_eq!(patched.digest.as_deref(), Some(PATCHED));
    assert_eq!(status.pushed, Some(patched));
    assert!(status.signed);
    assert_eq!(status.scan.clone().unwrap().serious, 1);
    assert_eq!(status.built_at.as_deref(), Some("2026-12-10T10:12:00Z"));
    assert!(message(&status).contains("is ready, signed: 2 serious findings before, 1 after"), "{}", message(&status));
}

#[tokio::test]
async fn a_finished_patch_names_the_updated_packages_and_the_day_of_the_image() {
    let (before, after) = crate::tools::packages::tests::images();
    let reports = BTreeMap::from([(format!("ghcr.io/example/catalog@{BASE}"), before), (format!("ghcr.io/gucio1200/patched/ghcr.io/example/catalog@{PATCHED}"), after)]);
    let status = advance(&FakeJobs::default(), &FakeImages { reports: reports.clone(), ..FakeImages::default() }, &patch(scanning()), 12).await;
    assert_eq!((status.scan_before.as_ref().unwrap().serious, status.scan.as_ref().unwrap().serious), (5, 1));
    let packages = status.packages.unwrap();
    assert_eq!((packages.system.as_str(), packages.built.as_deref(), packages.updated, packages.installed), ("Alpine 3.24", Some("2026-11-17"), 5, 6));
    let undated = advance(&FakeJobs::default(), &FakeImages { reports, unreachable: true, ..FakeImages::default() }, &patch(scanning()), 12).await;
    assert_eq!((undated.phase, undated.packages.unwrap().built), (PatchPhase::Succeeded, None));
    let unlisted = advance(&FakeJobs::default(), &images(&["A"]), &patch(scanning()), 12).await;
    assert_eq!((unlisted.phase, unlisted.packages), (PatchPhase::Succeeded, None));
}

#[tokio::test]
async fn patches_that_do_not_remove_serious_findings_have_nothing_to_patch() {
    let outcome = format!(r#"{{"patched":true,"signed":false,"digest":"{PATCHED}"}}"#);
    let cluster = FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeJobs::default() };
    for left in [["A", "B"], ["Y", "Z"]] {
        let same = advance(&cluster, &images(&left), &patch(building()), 12).await;
        assert_eq!(same.phase, PatchPhase::NothingToPatch);
        assert_eq!(same.patched, None);
    }
    let fewer = advance(&cluster, &images(&["Z"]), &patch(building()), 12).await;
    assert_eq!(fewer.phase, PatchPhase::Succeeded);
    assert!(message(&fewer).ends_with("2 serious findings before, 1 after (1 new)"), "{}", message(&fewer));
}

#[tokio::test]
async fn a_new_build_of_a_patched_image_is_compared_with_the_running_one() {
    let running = "sha256:3333333333333333333333333333333333333333333333333333333333333333";
    let outcome = format!(r#"{{"patched":true,"signed":false,"digest":"{PATCHED}"}}"#);
    let cluster = FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeJobs::default() };
    let mut again = patch(building());
    again.spec.replaces = Some(ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/example/catalog".into(), tag: Some("3.2.0-patched".into()), digest: Some(running.into()) });
    let mut known = images(&["A"]);
    known.reports.insert(format!("ghcr.io/gucio1200/patched/ghcr.io/example/catalog@{running}"), report(&["A"]));
    assert_eq!(advance(&cluster, &known, &again, 12).await.phase, PatchPhase::NothingToPatch);
    known.reports.insert(format!("ghcr.io/gucio1200/patched/ghcr.io/example/catalog@{running}"), report(&["A", "C", "D"]));
    let better = advance(&cluster, &known, &again, 12).await;
    assert_eq!(better.phase, PatchPhase::Succeeded);
    assert!(message(&better).ends_with("3 serious findings before, 1 after"), "{}", message(&better));
}

#[tokio::test]
async fn a_running_build_that_is_gone_leaves_the_comparison_to_its_base() {
    let running = format!("ghcr.io/gucio1200/patched/ghcr.io/example/catalog@sha256:{}", "3".repeat(64));
    let mut again = patch(scanning());
    again.spec.replaces = Some(ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/example/catalog".into(), tag: Some("3.2.0-patched".into()), digest: Some(format!("sha256:{}", "3".repeat(64))) });
    let status = advance(&FakeJobs::default(), &FakeImages { gone: running, ..images(&["A"]) }, &again, 12).await;
    assert_eq!(status.phase, PatchPhase::Succeeded);
    assert!(message(&status).ends_with("2 serious findings before, 1 after"), "{}", message(&status));
}

#[tokio::test]
async fn images_that_cannot_be_patched_say_why() {
    let outcome = r#"{"patched":false,"signed":false,"reason":"unsupported osType chainguard"}"#;
    let cluster = FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(outcome)), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(building()), 8).await;
    assert_eq!(status.phase, PatchPhase::Unsupported);
    assert_eq!(message(&status), format!("Copa cannot patch ghcr.io/example/catalog:3.2.0@{BASE}: unsupported osType chainguard"));
}

#[tokio::test]
async fn a_refused_login_waits_for_the_credentials_instead_of_failing() {
    let outcome = r#"{"patched":false,"signed":false,"refused":true,"error":"crane auth failed with exit status: 1: DENIED: denied"}"#;
    let pod = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Error", outcome)), None)));
    let cluster = FakeJobs { secrets: credentials(), job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(pod), ..FakeJobs::default() };
    let status = advance_with(&cluster, &images(&[]), &secured(), &settings(), &patch(building()), 9).await;
    assert_eq!((status.phase, status.waiting_for), (PatchPhase::Pending, Some(PatchWait::Settings)));
    assert_eq!(
        message(&status),
        "ghcr.io/gucio1200/patched/ghcr.io/example/catalog may not be written with the credentials of the Secret remediator-patch/ghcr-push: crane auth failed with exit status: 1: DENIED: denied"
    );
    assert_eq!((status.job.as_deref(), status.failures, status.retry_at.as_deref()), (None, 0, Some("2026-12-10T10:39:00Z")));
    let next = advance_with(&cluster, &images(&[]), &secured(), &settings(), &patch(Some(status)), 40).await;
    assert_eq!(next.phase, PatchPhase::Building);
    assert_ne!(next.job.as_deref(), Some(format!("remediator-patch/{}", job_name(&patch(None))).as_str()));
}

#[tokio::test]
async fn up_to_date_bases_have_nothing_to_patch() {
    let cluster = FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(r#"{"patched":false,"signed":false}"#)), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(building()), 8).await;
    assert_eq!(status.phase, PatchPhase::NothingToPatch);
    assert!(message(&status).starts_with("Copa found no package updates"));
}

#[tokio::test]
async fn failed_jobs_report_the_runner_error() {
    let outcome = r#"{"patched":false,"signed":false,"error":"copa patch failed with exit status: 1: unauthorized"}"#;
    let pod = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Error", outcome)), None)));
    let cluster = FakeJobs { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(pod), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert_eq!(message(&status), format!("the Job {JOB} failed: copa patch failed with exit status: 1: unauthorized"));
    assert!(status.completed_at.is_some());
}

#[tokio::test]
async fn crashed_runners_report_their_log_tail() {
    let pod = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("Error", "thread 'main' panicked")), None)));
    let cluster = FakeJobs { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(pod), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
    assert!(message(&status).ends_with("failed: thread 'main' panicked"), "{}", message(&status));
    let killed = pod_with(state(false, Some(("Completed", "")), None), 0, Some(state(false, Some(("OOMKilled", "")), None)));
    let cluster = FakeJobs { job: Some(job_with(Some(("Failed", "BackoffLimitExceeded")))), pod: Some(killed), ..FakeJobs::default() };
    let status = advance(&cluster, &images(&[]), &patch(building()), 9).await;
    assert!(message(&status).contains("stopped with OOMKilled and exit code 1"), "{}", message(&status));
}

#[tokio::test]
async fn jobs_past_their_deadline_report_why_copa_did_not_finish() {
    let pod = pod_with(state(false, None, Some("CrashLoopBackOff")), 2, Some(state(false, None, Some("PodInitializing"))));
    let cluster = FakeJobs {
        job: Some(job_with(Some(("Failed", "DeadlineExceeded")))),
        pod: Some(pod),
        log: "[rootlesskit:parent] error: failed to setup UID/GID map: newuidmap: write to uid_map failed: Operation not permitted\n".into(),
        ..FakeJobs::default()
    };
    let status = advance(&cluster, &images(&[]), &patch(building()), 61).await;
    assert_eq!((status.phase, status.waiting_for), (PatchPhase::Pending, Some(PatchWait::Settings)));
    assert!(message(&status).contains("failed: DeadlineExceeded; BuildKit log: "), "{}", message(&status));
    assert!(message(&status).ends_with("newuidmap: write to uid_map failed: Operation not permitted"), "{}", message(&status));
    let interrupted = pod_with(state(true, None, None), 0, Some(state(true, None, None)));
    for pod in [Some(interrupted), None] {
        let cluster = FakeJobs { job: Some(job_with(Some(("Failed", "DeadlineExceeded")))), pod, ..FakeJobs::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 61).await;
        assert_eq!((status.phase, message(&status)), (PatchPhase::Failed, format!("the Job {JOB} failed: DeadlineExceeded")));
    }
}

#[tokio::test]
async fn restarting_buildkit_stops_the_job_early() {
    let log = "rootlesskit: failed to create user namespace: no space left on device";
    let cases = [
        (state(false, None, Some("PodInitializing")), (PatchPhase::Pending, Some(PatchWait::Settings), Some("2026-12-10T10:33:00Z"))),
        (state(true, None, None), (PatchPhase::Failed, None, None)),
    ];
    for (runner, expected) in cases {
        let pod = pod_with(state(false, None, Some("CrashLoopBackOff")), 3, Some(runner));
        let cluster = FakeJobs { job: Some(job_with(None)), pod: Some(pod), log: log.into(), ..FakeJobs::default() };
        let status = advance(&cluster, &images(&[]), &patch(building()), 3).await;
        assert_eq!((status.phase, status.waiting_for, status.retry_at.as_deref()), expected);
        assert_eq!(message(&status), format!("the Job {JOB} was stopped: BuildKit keeps restarting: {log}"));
        assert_eq!(cluster.deleted.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn jobs_that_never_start_need_a_person_and_are_created_again() {
    let full = "0/8 nodes are available: 8 node(s) didn't match Pod's node affinity/selector";
    let mut homeless = pod_with(ContainerState::default(), 0, None);
    let unscheduled = PodCondition { type_: "PodScheduled".into(), status: "False".into(), message: Some(full.into()), ..PodCondition::default() };
    homeless.status.get_or_insert_default().conditions = Some(vec![unscheduled]);
    let pulling = "buildkitd is ImagePullBackOff: back-off pulling image";
    let cases = [
        (Some(pod_with(state(false, None, Some("ImagePullBackOff")), 0, None)), format!("is waiting: {pulling}"), pulling.to_string()),
        (Some(homeless), format!("is waiting for a node: {full}"), format!("no node takes its pod: {full}")),
        (None, "is waiting for its pod".into(), "it has no pod".into()),
    ];
    for (pod, progress, cause) in cases {
        let cluster = FakeJobs { job: Some(job_with(None)), pod, ..FakeJobs::default() };
        let early = advance(&cluster, &images(&[]), &patch(building()), 5).await;
        assert_eq!((early.phase, message(&early)), (PatchPhase::Building, format!("Job {JOB} {progress}")));
        let late = advance(&cluster, &images(&[]), &patch(building()), 11).await;
        assert_eq!((late.phase, late.waiting_for, late.failures), (PatchPhase::Pending, Some(PatchWait::Settings), 0));
        assert_eq!((late.job.as_deref(), late.retry_at.as_deref()), (None, Some("2026-12-10T10:41:00Z")));
        assert_eq!(message(&late), format!("the Job {JOB} was stopped: after 10 minutes {cause}"));
        assert_eq!(*cluster.deleted.lock().unwrap(), ["catalog-0a1b2c3d4e-00000000"]);
        let again = advance(&cluster, &images(&[]), &patch(Some(late)), 42).await;
        assert_eq!(again.phase, PatchPhase::Building);
        assert_ne!(again.job.as_deref(), Some(JOB));
    }
}

#[tokio::test]
async fn vanished_jobs_fail() {
    let cluster = FakeJobs::default();
    let status = advance(&cluster, &images(&[]), &patch(building()), 4).await;
    assert_eq!(status.phase, PatchPhase::Failed);
    assert_eq!(message(&status), format!("the Job {JOB} is gone"));
}

#[tokio::test]
async fn a_missing_vulnerability_database_never_fails_the_patch() {
    let cluster = FakeJobs::default();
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
    let cluster = FakeJobs::default();
    let unscanned = FakeImages::default();
    let early = advance(&cluster, &unscanned, &patch(scanning()), 30).await;
    assert_eq!(early.phase, PatchPhase::Scanning);
    assert!(message(&early).starts_with("Checking ghcr.io/gucio1200/patched/ghcr.io/example/catalog:3.2.0-patched@"), "{}", message(&early));
    assert!(message(&early).contains(" again: scan ghcr.io/example/catalog:3.2.0@"), "{}", message(&early));
    let late = advance(&cluster, &unscanned, &patch(scanning()), 71).await;
    assert_eq!(late.phase, PatchPhase::Failed);
    assert!(message(&late).contains("was not scanned"));
}

#[tokio::test]
async fn finished_patches_are_left_alone() {
    let cluster = FakeJobs::default();
    let done = Some(PatchStatus { phase: PatchPhase::Succeeded, ..PatchStatus::default() });
    let status = advance(&cluster, &images(&[]), &patch(done.clone()), 0).await;
    assert_eq!(Some(status), done);
    assert!(cluster.created.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_build_that_a_workflow_publishes_starts_with_a_ticket() {
    let (forge, cluster) = (FakeForge::new(), FakeJobs { forbidden: true, ..FakeJobs::default() });
    let status = advance_on(Some(&forge), &cluster, &images(&[]), None, 0).await;
    assert_eq!(status.phase, PatchPhase::Building, "{}", message(&status));
    let name = job_name(&patch(None));
    let file = format!("{}.tar", name.rsplit('-').next().unwrap());
    assert_eq!(*forge.ran.lock().unwrap(), [format!("hand over {file} to publish.yaml of https://github.com/example/patched")]);
    let created = cluster.created.lock().unwrap();
    let args = created[0].spec.clone().unwrap().template.spec.unwrap().containers[0].args.clone().unwrap();
    let request = Request::parse(&args[1..]).unwrap();
    assert_eq!((request.target.as_str(), request.ticket), (TARGET, Some(PathBuf::from(job::TICKET_FILE))));
    let stored = cluster.stored.lock().unwrap();
    assert_eq!((stored[0].name_any(), stored[0].owner_references()[0].uid.as_str()), (name, "the-uid-of-the-job"));
    let ticket: Ticket = serde_json::from_slice(&stored[0].data.clone().unwrap()["ticket"].0).unwrap();
    assert_eq!(ticket.url, format!("https://files.example/{file}"));
}

#[tokio::test]
async fn a_build_without_a_usable_ticket_needs_a_person() {
    let closed = FakeForge { refused: Some("hand over"), ..FakeForge::new() };
    let cluster = FakeJobs::default();
    let status = advance_on(Some(&closed), &cluster, &images(&[]), None, 0).await;
    assert_eq!((status.phase, status.waiting_for, status.retry_at.as_deref()), (PatchPhase::Pending, Some(PatchWait::Settings), Some("2026-12-10T10:05:00Z")));
    assert_eq!(message(&status), "GitHub refused to hand over: 404 Not Found");
    assert!(cluster.created.lock().unwrap().is_empty());

    let locked = FakeJobs { locked: true, ..FakeJobs::default() };
    let status = advance_on(Some(&FakeForge::new()), &locked, &images(&[]), None, 0).await;
    assert_eq!((status.phase, status.waiting_for, status.job.as_deref()), (PatchPhase::Pending, Some(PatchWait::Settings), None));
    assert_eq!((message(&status).as_str(), status.retry_at.as_deref()), ("the Secret with the ticket was refused: secrets is forbidden", Some("2026-12-10T10:05:00Z")));
    assert_eq!(*locked.deleted.lock().unwrap(), [job_name(&patch(None))]);

    let cluster = FakeJobs { secrets: credentials(), ..FakeJobs::default() };
    let forge = FakeForge::new();
    let signed = PatchingSpec { signing: secured().signing, ..workflow() };
    let builder = Builder { jobs: &cluster, images: &images(&[]), forge: Some(&forge), patching: &signed, settings: &settings(), timeout: TimeDelta::minutes(60), now: at(0) };
    let status = builder.advance(&patch(None)).await.unwrap();
    assert_eq!(status.waiting_for, Some(PatchWait::Settings));
    assert!(message(&status).ends_with("an image that a workflow publishes cannot be signed by the build"), "{}", message(&status));
    assert!(cluster.created.lock().unwrap().is_empty() && forge.ran.lock().unwrap().is_empty());
}

fn handed_over() -> FakeJobs {
    let outcome = format!(r#"{{"patched":true,"signed":false,"digest":"{PATCHED}","handedOver":"ghcr.io/example/catalog@{BASE}"}}"#);
    FakeJobs { job: Some(job_with(Some(("Complete", "CompletionsReached")))), pod: Some(finished_pod(&outcome)), ..FakeJobs::default() }
}

fn publishing() -> Option<PatchStatus> {
    Some(PatchStatus { phase: PatchPhase::Publishing, workflow_run: Some(RUN.into()), ..scanning().unwrap() })
}

#[tokio::test]
async fn a_finished_build_is_published_by_the_workflow_and_then_scanned() {
    let (forge, cluster) = (FakeForge::new(), handed_over());
    let status = advance_on(Some(&forge), &cluster, &images(&["A"]), building(), 10).await;
    assert_eq!((status.phase, status.workflow_run.as_deref(), status.job.as_deref()), (PatchPhase::Publishing, Some(RUN), Some(JOB)));
    assert_eq!(message(&status), format!("Waiting for the workflow to publish {TARGET}@{PATCHED}: {RUN}"));
    let inputs = format!(r#"[("image", "{TARGET}"), ("digest", "{PATCHED}"), ("base", "ghcr.io/example/catalog@{BASE}"), ("file", "00000000.tar")]"#);
    assert_eq!(*forge.ran.lock().unwrap(), [format!("run publish.yaml of https://github.com/example/patched {inputs}")]);

    let doubted = PatchStatus { message: Some("the registry is unreachable".into()), ..status.clone() };
    for earlier in [status.clone(), doubted] {
        assert_eq!(advance_on(Some(&forge), &cluster, &images(&["A"]), Some(earlier), 11).await, status);
    }
    let public = FakeImages { public: true, ..images(&["A"]) };
    let ready = advance_on(Some(&forge), &cluster, &public, Some(status), 12).await;
    assert_eq!((ready.phase, ready.built_at.as_deref()), (PatchPhase::Succeeded, Some("2026-12-10T10:12:00Z")));
    assert_eq!(ready.patched.unwrap().digest.as_deref(), Some(PATCHED));
}

#[tokio::test]
async fn an_image_that_nobody_publishes_is_noticed() {
    let cluster = FakeJobs::default();
    let step = async |forge: &FakeForge, minute: i64| advance_on(Some(forge), &cluster, &images(&["A"]), publishing(), minute).await;
    let failed = step(&FakeForge { result: Checks::Failure, ..FakeForge::new() }, 11).await;
    assert_eq!((failed.phase, message(&failed)), (PatchPhase::Failed, format!("the workflow did not publish {TARGET}@{PATCHED}: {RUN}")));
    assert_eq!(failed.job.as_deref(), Some(JOB));

    let done = FakeForge { result: Checks::Success, ..FakeForge::new() };
    assert_eq!(step(&done, 19).await.phase, PatchPhase::Publishing);
    let hidden = step(&done, 20).await;
    assert_eq!((hidden.phase, hidden.waiting_for, hidden.job.as_deref()), (PatchPhase::Pending, Some(PatchWait::Settings), None));
    assert_eq!(message(&hidden), format!("the workflow published {TARGET}@{PATCHED}, but nobody can read it without a login: {RUN}"));

    for quiet in [FakeForge::new(), FakeForge { refused: Some("read"), ..FakeForge::new() }] {
        assert_eq!(step(&quiet, 69).await.phase, PatchPhase::Publishing);
        let late = step(&quiet, 70).await;
        assert_eq!((late.phase, message(&late)), (PatchPhase::Failed, format!("the workflow published no {TARGET}@{PATCHED} within an hour: {RUN}")));
    }
}

#[tokio::test]
async fn a_registry_or_code_host_that_never_answers_ends_the_wait() {
    let cluster = FakeJobs::default();
    let unreachable = FakeImages { unreachable: true, ..images(&["A"]) };
    let broken = FakeForge { result: Checks::Failure, ..FakeForge::new() };
    let failed = advance_on(Some(&broken), &cluster, &unreachable, publishing(), 11).await;
    assert_eq!((failed.phase, message(&failed)), (PatchPhase::Failed, format!("the workflow did not publish {TARGET}@{PATCHED}: {RUN}")));

    let done = FakeForge { result: Checks::Success, ..FakeForge::new() };
    let silent = FakeForge { silent: true, ..FakeForge::new() };
    for (forge, images, cause) in [(&done, unreachable, "the registry is unreachable"), (&silent, images(&["A"]), "GitHub did not answer")] {
        let early = try_on(Some(forge), &cluster, &images, publishing(), 69).await.unwrap_err();
        assert_eq!(early.to_string(), cause);
        let late = advance_on(Some(forge), &cluster, &images, publishing(), 70).await;
        assert_eq!((late.phase, late.job.as_deref()), (PatchPhase::Failed, Some(JOB)));
        assert_eq!(message(&late), format!("{TARGET}@{PATCHED} was not seen within an hour: {cause}"));
    }
}

#[tokio::test]
async fn a_workflow_that_may_not_run_or_is_gone_from_the_policy_stops_the_patch() {
    let unwilling = FakeForge { refused: Some("run"), ..FakeForge::new() };
    let status = advance_on(Some(&unwilling), &handed_over(), &images(&["A"]), building(), 10).await;
    assert_eq!((status.phase, status.waiting_for, status.retry_at.as_deref()), (PatchPhase::Pending, Some(PatchWait::Settings), Some("2026-12-10T10:40:00Z")));
    let status = advance_on(None, &handed_over(), &images(&["A"]), building(), 10).await;
    assert_eq!((status.phase, message(&status)), (PatchPhase::Failed, format!("the policy names no workflow that publishes {TARGET}@{PATCHED}")));
}
