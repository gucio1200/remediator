use anyhow::Result;
use chrono::TimeDelta;

use super::{Builder, parse_time, stamp};
use crate::api::{ImageTarget, PatchPhase, PatchStatus};
use crate::modules::forges::{Checks, Refused, Ticket};
use crate::tools::image::ImageRef;

const PATIENCE: TimeDelta = TimeDelta::hours(1);
const VISIBLE: TimeDelta = TimeDelta::minutes(10);

impl Builder<'_> {
    pub async fn ticket(&self, job: &str) -> Result<Option<Ticket>> {
        let Some(forge) = self.forge else {
            return Ok(None);
        };
        forge.ticket(&self.patching.package_repository, &self.patching.package_workflow, &file(job)).await.map(Some)
    }

    pub async fn publish(&self, status: PatchStatus, pushed: ImageTarget, target: &ImageRef, base: &str) -> Result<PatchStatus> {
        let Some(forge) = self.forge else {
            return Ok(self.finish(status, PatchPhase::Failed, format!("the policy names no workflow that publishes {pushed}")));
        };
        let workflow = &self.patching.package_workflow;
        let (image, file) = (target.to_string(), file(status.job.as_deref().unwrap_or_default()));
        let inputs = [("image", image.as_str()), ("digest", pushed.digest.as_deref().unwrap_or_default()), ("base", base), ("file", file.as_str())];
        match forge.run_workflow(&self.patching.package_repository, workflow, &inputs).await {
            Ok(run) => Ok(PatchStatus {
                phase: PatchPhase::Publishing,
                message: Some(format!("Waiting for the workflow to publish {pushed}: {run}")),
                built_at: Some(stamp(self.now)),
                pushed: Some(pushed),
                workflow_run: Some(run),
                ..status
            }),
            Err(error) if error.is::<Refused>() => Ok(self.paused(status, format!("{error:#}"))),
            Err(error) => Err(error),
        }
    }

    pub async fn published(&self, status: PatchStatus) -> Result<PatchStatus> {
        let Some(image) = status.pushed.as_ref().and_then(|pushed| ImageRef::parse(&pushed.to_string())) else {
            return Ok(self.finish(status, PatchPhase::Failed, "the published image is unknown".into()));
        };
        let run = status.workflow_run.clone().unwrap_or_default();
        let (result, readable) = (self.result(&run).await, self.images.readable(&image).await);
        if matches!(readable, Ok(true)) {
            return Ok(PatchStatus { phase: PatchPhase::Scanning, message: Some(format!("Scanning {image}")), built_at: Some(stamp(self.now)), ..status });
        }
        let waited = status.built_at.as_deref().and_then(parse_time).map_or(PATIENCE, |started| self.now - started);
        Ok(match (result, readable) {
            (Ok(Checks::Failure), _) => self.finish(status, PatchPhase::Failed, format!("the workflow did not publish {image}: {run}")),
            (Ok(Checks::Success), Ok(_)) if waited >= VISIBLE => self.paused(status, format!("the workflow published {image}, but nobody can read it without a login: {run}")),
            (Err(error), _) | (_, Err(error)) if waited < PATIENCE => return Err(error),
            (Err(error), _) | (_, Err(error)) => self.finish(status, PatchPhase::Failed, format!("{image} was not seen within an hour: {error:#}")),
            _ if waited >= PATIENCE => self.finish(status, PatchPhase::Failed, format!("the workflow published no {image} within an hour: {run}")),
            _ => PatchStatus { message: Some(format!("Waiting for the workflow to publish {image}: {run}")), ..status },
        })
    }

    async fn result(&self, run: &str) -> Result<Checks> {
        match self.forge {
            Some(forge) => forge.workflow_run(run).await.or_else(|error| if error.is::<Refused>() { Ok(Checks::None) } else { Err(error) }),
            None => Ok(Checks::None),
        }
    }
}

fn file(job: &str) -> String {
    format!("{}.tar", job.rsplit(['/', '-']).next().unwrap_or_default())
}
