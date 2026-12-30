use chrono::TimeDelta;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use tracing::warn;

use super::job::{BUILDKIT, RUNNER};
use super::pod::{Finished, blocked, finished, outcome, progress, restarts, started, terminated};
use super::runner::{Outcome, clip};
use super::start::waiting;
use super::{Builder, parse_time, stamp};
use crate::api::{ImageTarget, PatchPhase, PatchStatus};
use crate::tools::image::ImageRef;

const START_GRACE: TimeDelta = TimeDelta::minutes(10);
const REFUSED_PAUSE: TimeDelta = TimeDelta::minutes(30);
const BUILDKIT_RESTARTS: i32 = 3;

impl Builder<'_> {
    pub async fn follow(&self, status: PatchStatus, base: &ImageRef, target: &ImageRef) -> anyhow::Result<PatchStatus> {
        let Some(job) = status.job.clone() else {
            return Ok(self.finish(status, PatchPhase::Failed, "the patch lost track of its Job".into()));
        };
        let name = job.rsplit('/').next().unwrap_or_default().to_string();
        let Some(found) = self.jobs.job(&name).await? else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Job {job} is gone")));
        };
        let pod = self.jobs.pod(&name).await?;
        match finished(&found) {
            Some(Finished::Complete) => return Ok(self.built(status, pod.as_ref().map(outcome), base, target)),
            Some(Finished::Failed(reason)) => {
                let ended = pod.as_ref().filter(|pod| terminated(pod, RUNNER)).map(outcome);
                if let Some(Outcome { refused: true, error, .. }) = ended {
                    return Ok(self.refused(status, target, error.unwrap_or(reason)));
                }
                let detail = self.failure(pod.as_ref(), &reason).await;
                let message = format!("the Job {job} failed: {}", detail.unwrap_or(reason));
                return Ok(self.finish(status, PatchPhase::Failed, message));
            }
            None => {}
        }
        if let Some(problem) = self.stuck(&status, &found, pod.as_ref()).await {
            if let Err(error) = self.jobs.delete(&name).await {
                warn!(job = %job, error = %format!("{error:#}"), "the stuck patch Job was not deleted");
            }
            return Ok(self.finish(status, PatchPhase::Failed, format!("the Job {job} was stopped: {problem}")));
        }
        Ok(PatchStatus { message: Some(progress(pod.as_ref(), &job, base)), ..status })
    }

    fn refused(&self, status: PatchStatus, target: &ImageRef, reason: String) -> PatchStatus {
        let secret = Some(self.patching.registry_auth.secret.as_str()).filter(|secret| !secret.is_empty());
        let with = secret.map(|secret| format!(" with the credentials of the Secret {}/{secret}", self.settings.namespace)).unwrap_or_default();
        let message = format!("{} may not be written{with}: {reason}", target.name());
        PatchStatus { retry_at: Some(stamp(self.now + REFUSED_PAUSE)), job: None, ..waiting(status, message) }
    }

    async fn failure(&self, pod: Option<&Pod>, reason: &str) -> Option<String> {
        match pod {
            Some(pod) if terminated(pod, RUNNER) => outcome(pod).error,
            Some(pod) if started(pod, RUNNER) => None,
            Some(pod) => self.buildkit_log(pod).await.map(|log| format!("{reason}; BuildKit log: {log}")),
            None => None,
        }
    }

    async fn stuck(&self, status: &PatchStatus, job: &Job, pod: Option<&Pod>) -> Option<String> {
        let elapsed = status.started_at.as_deref().and_then(parse_time).map_or(TimeDelta::zero(), |started| self.now - started);
        let deadline = TimeDelta::seconds(job.spec.as_ref().and_then(|spec| spec.active_deadline_seconds).unwrap_or_default());
        let mut problem = None;
        if let Some(pod) = pod {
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
        problem
    }

    async fn buildkit_log(&self, pod: &Pod) -> Option<String> {
        match self.jobs.log(&pod.name_any(), BUILDKIT).await {
            Ok(log) => Some(clip(log.trim())).filter(|log| !log.is_empty()),
            Err(error) => Some(format!("{error:#}")),
        }
    }

    fn built(&self, status: PatchStatus, outcome: Option<Outcome>, base: &ImageRef, target: &ImageRef) -> PatchStatus {
        let job = status.job.clone().unwrap_or_default();
        match outcome {
            None => self.finish(status, PatchPhase::Failed, format!("the Job {job} finished without a pod")),
            Some(Outcome { error: Some(error), .. }) => self.finish(status, PatchPhase::Failed, format!("the Job {job} failed: {error}")),
            Some(Outcome { patched: false, reason: Some(reason), .. }) => self.finish(status, PatchPhase::NothingToPatch, format!("Copa cannot patch {base}: {reason}")),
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
}
