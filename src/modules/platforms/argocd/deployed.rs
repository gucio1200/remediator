use anyhow::Result;
use serde_json::Value;

use super::api::APPLICATION;
use super::deployment::{Deployment, deployments};
use super::manifest::{Manifest, Parent};
use super::resources::inventory;
use crate::api::RepositorySpec;
use crate::modules::platforms::release::{Deployed, Patching, Release, Unreadable, follow, text};
use crate::tools::repo::Files;

pub(super) const NO_PATCHES: &str = "Argo CD runs no post-renderers";

pub(super) fn deployed(application: Value, parent: Option<Parent>, files: &Files, repository: &RepositorySpec) -> Result<Deployed> {
    let release = only_release(&application, parent.as_ref(), files, repository)?;
    let workloads = inventory(&application);
    let manifest = Manifest::of(&application, parent.as_ref(), files);
    let repository = repository.clone();
    let reread = move |files: &Files| {
        let mut current = application.clone();
        if let Some(before) = manifest.document() {
            current["spec"] = follow(application.get("spec"), before.get("spec"), manifest.again(files)?.get("spec"))?;
        }
        only_release(&current, parent.as_ref(), files, &repository).ok()
    };
    Ok(Deployed { release, workloads, live_renderers: Vec::new(), patching: Patching::Refused(NO_PATCHES.into()), readers: Vec::new(), reread: Box::new(reread) })
}

pub(super) fn only_release(application: &Value, parent: Option<&Parent>, files: &Files, repository: &RepositorySpec) -> Result<Release> {
    let mut charts = deployments(application, parent, files, repository).into_iter().filter_map(|deployment| match deployment {
        Deployment::Helm { release, gaps, .. } => Some((release, gaps)),
        Deployment::Manifests { .. } => None,
    });
    let (release, gaps) = charts.next().ok_or_else(|| refused(application, "has no chart that this repository describes"))?;
    if charts.next().is_some() {
        return Err(refused(application, "renders more than one chart").into());
    }
    match gaps.first() {
        Some(gap) => Err(refused(application, gap).into()),
        None => Ok(*release),
    }
}

pub(super) fn refused(application: &Value, reason: &str) -> Unreadable {
    Unreadable(format!("{APPLICATION} {} {reason}", text(application, "/metadata/name").unwrap_or_default()))
}
