use std::collections::BTreeMap;
use std::path::PathBuf;

use chrono::TimeDelta;
use k8s_openapi::api::batch::v1::Job;
use kube::ResourceExt;
use sha2::{Digest, Sha256};

use super::cluster::{LABEL_PATCH_UID, Rejected};
use super::job::{self, JobPlan};
use super::runner::{BUILDKIT_ADDRESS, Request};
use super::{Builder, stamp};
use crate::api::{MANAGER, Patch, PatchPhase, PatchStatus, PatchWait, RegistryAuthType};
use crate::modules::forges::{Refused, Ticket};
use crate::tools::image::ImageRef;

pub const LABEL_GENERATION: &str = "remediation.gucio1200.github.io/generation";
pub const ANNOTATION_PATCH: &str = "remediation.gucio1200.github.io/patch";
pub const DOCKER_CONFIG_TYPE: &str = "kubernetes.io/dockerconfigjson";
const KEY_NAME: &str = "cosign.key";
const COPA_MARGIN_SECONDS: i64 = 300;
const REFUSED_PAUSE: TimeDelta = TimeDelta::minutes(5);

impl Builder<'_> {
    pub async fn start(&self, status: PatchStatus, patch: &Patch, base: &ImageRef) -> anyhow::Result<PatchStatus> {
        if let Some(missing) = self.settings.missing() {
            return Ok(waiting(status, format!("Waiting for the operator setting {missing}, which names the image patch Jobs run")));
        }
        let name = job_name(patch);
        let plan = self.plan(patch, base, &name);
        if let Err(error) = plan.request.images() {
            return Ok(self.finish(status, PatchPhase::Failed, format!("no Job was created: {error:#}")));
        }
        if let Err(error) = plan.request.settings() {
            return Ok(waiting(status, format!("no Job was created: {error:#}")));
        }
        match self.credentials().await {
            Ok(None) => {}
            Ok(Some(problem)) => return Ok(waiting(status, problem)),
            Err(error) => return Ok(waiting(status, format!("{error:#}"))),
        }
        let ticket = match self.ticket(&name).await {
            Err(error) if error.is::<Refused>() => return Ok(self.held(status, format!("{error:#}"))),
            ticket => ticket?,
        };
        let uid = patch.metadata.uid.clone().unwrap_or_default();
        for stale in self.jobs.jobs(&uid).await?.into_iter().filter(|job| *job != name) {
            self.jobs.delete(&stale).await?;
        }
        if let Err(error) = self.submit(&job::build(&plan), ticket.as_ref()).await {
            if let Some(rejected) = error.downcast_ref::<Rejected>() {
                return Ok(self.held(status, rejected.to_string()));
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
            workflow_run: None,
            patched: None,
            scan: None,
            completed_at: None,
            ..status
        })
    }

    fn held(&self, status: PatchStatus, message: String) -> PatchStatus {
        PatchStatus { retry_at: Some(stamp(self.now + REFUSED_PAUSE)), ..waiting(status, message) }
    }

    async fn submit(&self, job: &Job, ticket: Option<&Ticket>) -> anyhow::Result<()> {
        let created = self.jobs.create(job).await?;
        let Some(ticket) = ticket else {
            return Ok(());
        };
        let stored = self.jobs.store(&job::handover(&created, ticket)?).await;
        if stored.as_ref().is_err_and(|error| error.is::<Rejected>()) {
            self.jobs.delete(&created.name_any()).await?;
        }
        stored
    }

    async fn credentials(&self) -> anyhow::Result<Option<String>> {
        let namespace = &self.settings.namespace;
        if self.patching.registry_auth.kind == RegistryAuthType::DockerConfigSecret {
            let name = &self.patching.registry_auth.secret;
            if name.is_empty() {
                return Ok(Some("Waiting for patching.registryAuth.secret, which names the docker config Secret".into()));
            }
            match self.jobs.secret(name).await? {
                None => return Ok(Some(format!("Waiting for the Secret {namespace}/{name} with the registry credentials"))),
                Some(secret) if secret.type_.as_deref() != Some(DOCKER_CONFIG_TYPE) => {
                    return Ok(Some(format!("Waiting for the Secret {namespace}/{name} to have the type {DOCKER_CONFIG_TYPE}")));
                }
                Some(_) => {}
            }
        }
        if let Some(signing) = &self.patching.signing {
            if self.forge.is_some() {
                return Ok(Some("Waiting for the policy to drop patching.signing or patching.packageWorkflow: an image that a workflow publishes cannot be signed by the build".into()));
            }
            let name = &signing.secret;
            match self.jobs.secret(name).await? {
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
            ticket: self.forge.map(|_| PathBuf::from(job::TICKET_FILE)),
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
}

pub fn waiting(status: PatchStatus, message: String) -> PatchStatus {
    PatchStatus { phase: PatchPhase::Pending, waiting_for: Some(PatchWait::Settings), message: Some(message), ..status }
}

pub fn job_name(patch: &Patch) -> String {
    let uid = patch.metadata.uid.clone().unwrap_or_default();
    let generation = patch.metadata.generation.unwrap_or_default();
    let earlier = patch.status.as_ref().and_then(|status| status.started_at.as_deref()).unwrap_or_default();
    let hash = hex::encode(&Sha256::digest(format!("{uid}/{generation}/{earlier}").as_bytes())[..4]);
    let stem: String = patch.name_any().chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).take(50).collect();
    let stem = stem.trim_matches('-');
    if stem.is_empty() { format!("patch-{hash}") } else { format!("{stem}-{hash}") }
}

pub fn is_job_name(name: &str) -> bool {
    name.rsplit_once('-').is_some_and(|(stem, hash)| !stem.is_empty() && hash.len() == 8 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}
