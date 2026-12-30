mod cluster;
mod follow;
mod handover;
mod job;
mod pod;
mod publish;
mod runner;
mod settings;
mod start;
mod verify;

use anyhow::Context as _;
use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};

use super::Patcher;
use crate::api::{ImageTarget, Patch, PatchPhase, PatchStatus, PatchingSpec, RemediationPolicy, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::Forge;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;

use cluster::{Jobs, LiveJobs};
use settings::JobSettings;
use verify::{Images, LiveImages};

pub use runner::{COMMAND, run};

pub struct CopaJob;

#[async_trait]
impl Patcher for CopaJob {
    fn name(&self) -> &'static str {
        "copa-job"
    }

    fn runs(&self, workload: &WorkloadRef) -> bool {
        workload.kind == "Job" && start::is_job_name(&workload.name) && workload.namespace == JobSettings::from_env().namespace
    }

    async fn advance(&self, cluster: &Cluster, scans: &Scans, forge: Option<&dyn Forge>, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus> {
        let patching = policy.spec.patching.as_ref().context("patching is not configured")?;
        let settings = JobSettings::from_env();
        let jobs = LiveJobs::new(cluster.client.clone(), &settings.namespace);
        let images = LiveImages { cluster, scans, policy };
        let builder = Builder {
            jobs: &jobs,
            images: &images,
            forge,
            patching,
            settings: &settings,
            timeout: TimeDelta::minutes(i64::from(policy.spec.limits.patch_timeout_minutes)),
            now: Utc::now(),
        };
        builder.advance(patch).await
    }
}

struct Builder<'a> {
    jobs: &'a dyn Jobs,
    images: &'a dyn Images,
    forge: Option<&'a dyn Forge>,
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
        let replaced = patch.spec.replaces.as_ref().and_then(|image| ImageRef::parse(&image.to_string())).unwrap_or_else(|| base.clone());
        let Some(target) = ImageRef::parse(&patch.spec.target).filter(|image| image.tag.is_some() && image.digest.is_none()) else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the patch target {} is not a valid image reference with a tag", patch.spec.target)));
        };
        let next = match status.phase {
            PatchPhase::Pending => self.start(status, patch, &base).await?,
            PatchPhase::Building => self.follow(status, &base, &target).await?,
            PatchPhase::Publishing => self.published(status).await?,
            _ => status,
        };
        Ok(if next.phase == PatchPhase::Scanning { self.verify(next, &replaced, &base).await } else { next })
    }

    fn finish(&self, status: PatchStatus, phase: PatchPhase, message: String) -> PatchStatus {
        PatchStatus { phase, message: Some(message), completed_at: Some(stamp(self.now)), ..status }
    }
}

fn base_image(base: &ImageTarget) -> Result<ImageRef, String> {
    ImageRef::parse(&base.to_string())
        .filter(|image| image.tag.is_some() && image.digest.is_some())
        .ok_or_else(|| format!("the base image {base} is not a valid image reference with a tag and a digest"))
}

fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_time(text: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text).ok().map(|at| at.with_timezone(&Utc))
}

#[cfg(test)]
mod tests;
