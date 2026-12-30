use chrono::TimeDelta;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::api::core::v1::Pod;
use kube::ResourceExt;
use tracing::warn;

use super::job::{BUILDKIT, RUNNER};
use super::pod::{Finished, finished, outcome, progress, restarts, started, terminated, unstarted};
use super::runner::{Outcome, clip, gist};
use super::start::waiting;
use super::{Builder, parse_time, stamp};
use crate::api::{ImageTarget, PatchPhase, PatchStatus};
use crate::tools::image::ImageRef;

const START_GRACE: TimeDelta = TimeDelta::minutes(10);
const HELP_PAUSE: TimeDelta = TimeDelta::minutes(30);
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
        let idle = unstarted(pod.as_ref()).is_some();
        match finished(&found) {
            Some(Finished::Complete) => return self.built(status, pod.as_ref().map(outcome), base, target).await,
            Some(Finished::Failed(reason)) => {
                let ended = pod.as_ref().filter(|pod| terminated(pod, RUNNER)).map(outcome);
                if let Some(Outcome { refused: true, error, .. }) = ended {
                    return Ok(self.refused(status, target, error.unwrap_or(reason)));
                }
                let detail = self.failure(pod.as_ref(), &reason).await;
                let message = format!("the Job {job} failed: {}", detail.unwrap_or(reason));
                return Ok(self.stopped(status, idle && pod.is_some(), message));
            }
            None => {}
        }
        if let Some(problem) = self.stuck(&status, &found, pod.as_ref()).await {
            if let Err(error) = self.jobs.delete(&name).await {
                warn!(job = %job, error = %format!("{error:#}"), "the stuck patch Job was not deleted");
            }
            return Ok(self.stopped(status, idle, format!("the Job {job} was stopped: {problem}")));
        }
        Ok(PatchStatus { message: Some(progress(pod.as_ref(), &job, base)), ..status })
    }

    fn stopped(&self, status: PatchStatus, idle: bool, message: String) -> PatchStatus {
        if idle { self.paused(status, message) } else { self.finish(status, PatchPhase::Failed, message) }
    }

    pub fn paused(&self, status: PatchStatus, message: String) -> PatchStatus {
        PatchStatus { retry_at: Some(stamp(self.now + HELP_PAUSE)), job: None, ..waiting(status, message) }
    }

    fn refused(&self, status: PatchStatus, target: &ImageRef, reason: String) -> PatchStatus {
        let secret = Some(self.patching.registry_auth.secret.as_str()).filter(|secret| !secret.is_empty());
        let with = secret.map(|secret| format!(" with the credentials of the Secret {}/{secret}", self.settings.namespace)).unwrap_or_default();
        self.paused(status, format!("{} may not be written{with}: {reason}", target.name()))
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
        if let Some(pod) = pod.filter(|pod| restarts(pod, BUILDKIT) >= BUILDKIT_RESTARTS) {
            let log = self.buildkit_log(pod).await.unwrap_or_else(|| "no log".into());
            return Some(format!("BuildKit keeps restarting: {log}"));
        }
        if elapsed > START_GRACE
            && let Some(cause) = unstarted(pod)
        {
            return Some(format!("after {} minutes {cause}", START_GRACE.num_minutes()));
        }
        let deadline = TimeDelta::seconds(job.spec.as_ref().and_then(|spec| spec.active_deadline_seconds).unwrap_or_default());
        (elapsed > deadline + START_GRACE).then(|| format!("it did not finish within {} minutes", deadline.num_minutes()))
    }

    async fn buildkit_log(&self, pod: &Pod) -> Option<String> {
        match self.jobs.log(&pod.name_any(), BUILDKIT).await {
            Ok(log) => Some(clip(&gist(&log))).filter(|log| !log.is_empty()),
            Err(error) => Some(format!("{error:#}")),
        }
    }

    async fn built(&self, status: PatchStatus, outcome: Option<Outcome>, base: &ImageRef, target: &ImageRef) -> anyhow::Result<PatchStatus> {
        let job = status.job.clone().unwrap_or_default();
        Ok(match outcome {
            None => self.finish(status, PatchPhase::Failed, format!("the Job {job} finished without a pod")),
            Some(Outcome { error: Some(error), .. }) => self.finish(status, PatchPhase::Failed, format!("the Job {job} failed: {error}")),
            Some(Outcome { patched: false, reason: Some(reason), .. }) => self.finish(status, PatchPhase::Unsupported, format!("Copa cannot patch {base}: {reason}")),
            Some(Outcome { patched: false, .. }) => self.finish(status, PatchPhase::NothingToPatch, format!("Copa found no package updates for {base}")),
            Some(Outcome { digest: None, .. }) => self.finish(status, PatchPhase::Failed, format!("the Job {job} reported no digest")),
            Some(Outcome { digest: Some(digest), signed, handed_over, .. }) => {
                let pushed = ImageTarget { name: target.name(), tag: target.tag.clone(), digest: Some(digest) };
                if let Some(base) = handed_over {
                    return self.publish(status, pushed, target, &base).await;
                }
                PatchStatus {
                    phase: PatchPhase::Scanning,
                    message: Some(format!("Scanning {pushed}")),
                    built_at: Some(stamp(self.now)),
                    pushed: Some(pushed),
                    signed,
                    ..status
                }
            }
        })
    }
}
