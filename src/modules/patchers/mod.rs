mod copa;

use async_trait::async_trait;

use crate::api::{Patch, PatchStatus, PatcherType, RemediationPolicy, WorkloadRef};
use crate::base::Cluster;
use crate::modules::forges::Forge;
use crate::modules::scanners::Scans;

pub use copa::{COMMAND, run};

#[async_trait]
pub trait Patcher: Send + Sync {
    fn name(&self) -> &'static str;
    fn runs(&self, _workload: &WorkloadRef) -> bool {
        false
    }
    async fn advance(&self, cluster: &Cluster, scans: &Scans, forge: Option<&dyn Forge>, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus>;
}

pub fn select(policy: &RemediationPolicy) -> Option<Box<dyn Patcher>> {
    policy.spec.patching.as_ref().map(|patching| match patching.kind {
        PatcherType::CopaJob => Box::new(copa::CopaJob) as Box<dyn Patcher>,
    })
}
