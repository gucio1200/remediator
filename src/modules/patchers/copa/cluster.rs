use anyhow::Context as _;
use async_trait::async_trait;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::{Pod, Secret};
use kube::ResourceExt;
use kube::api::{Api, DeleteParams, ListParams, LogParams, PostParams, PropagationPolicy};

use crate::api::MANAGER;

pub const LABEL_PATCH_UID: &str = "remediation.gucio1200.github.io/patch-uid";
const JOB_NAME_LABEL: &str = "batch.kubernetes.io/job-name";

#[derive(Debug)]
pub struct Rejected(pub String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

#[async_trait]
pub trait Jobs: Send + Sync {
    async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>>;
    async fn create(&self, job: &Job) -> anyhow::Result<Job>;
    async fn store(&self, secret: &Secret) -> anyhow::Result<()>;
    async fn job(&self, name: &str) -> anyhow::Result<Option<Job>>;
    async fn jobs(&self, patch_uid: &str) -> anyhow::Result<Vec<String>>;
    async fn delete(&self, name: &str) -> anyhow::Result<()>;
    async fn pod(&self, job: &str) -> anyhow::Result<Option<Pod>>;
    async fn log(&self, pod: &str, container: &str) -> anyhow::Result<String>;
}

pub struct LiveJobs {
    namespace: String,
    jobs: Api<Job>,
    pods: Api<Pod>,
    secrets: Api<Secret>,
}

impl LiveJobs {
    pub fn new(client: kube::Client, namespace: &str) -> LiveJobs {
        LiveJobs {
            namespace: namespace.into(),
            jobs: Api::namespaced(client.clone(), namespace),
            pods: Api::namespaced(client.clone(), namespace),
            secrets: Api::namespaced(client, namespace),
        }
    }
}

fn params() -> PostParams {
    PostParams { field_manager: Some(MANAGER.into()), ..PostParams::default() }
}

#[async_trait]
impl Jobs for LiveJobs {
    async fn secret(&self, name: &str) -> anyhow::Result<Option<Secret>> {
        match self.secrets.get_opt(name).await {
            Ok(secret) => Ok(secret),
            Err(kube::Error::Api(status)) if status.is_forbidden() => {
                anyhow::bail!("the operator may not read the Secret {}/{name}: list it in the chart values patchJobs.secrets", self.namespace)
            }
            Err(error) => Err(error).with_context(|| format!("read the Secret {}/{name}", self.namespace)),
        }
    }

    async fn create(&self, job: &Job) -> anyhow::Result<Job> {
        match self.jobs.create(&params(), job).await {
            Ok(created) => Ok(created),
            Err(kube::Error::Api(status)) if status.is_already_exists() => self.jobs.get(&job.name_any()).await.context("read the patch Job"),
            Err(kube::Error::Api(status)) if matches!(status.code, 400 | 403 | 422) => Err(Rejected(format!("the Job was refused: {}", status.message)).into()),
            Err(error) => Err(error).context("create the patch Job"),
        }
    }

    async fn store(&self, secret: &Secret) -> anyhow::Result<()> {
        match self.secrets.create(&params(), secret).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(status)) if status.is_already_exists() => Ok(()),
            Err(kube::Error::Api(status)) if matches!(status.code, 400 | 403 | 422) => Err(Rejected(format!("the Secret with the ticket was refused: {}", status.message)).into()),
            Err(error) => Err(error).context("create the Secret with the ticket"),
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
