mod copa;

use async_trait::async_trait;

use crate::api::{Patch, PatchStatus, PatcherType, RemediationPolicy};
use crate::context::Context;

pub use copa::{COMMAND, run};

#[async_trait]
pub trait Patcher: Send + Sync {
    fn name(&self) -> &'static str;
    async fn advance(&self, ctx: &Context, policy: &RemediationPolicy, patch: &Patch) -> anyhow::Result<PatchStatus>;
}

pub fn select(policy: &RemediationPolicy) -> Option<Box<dyn Patcher>> {
    policy.spec.patching.as_ref().map(|patching| match patching.kind {
        PatcherType::CopaJob => Box::new(copa::CopaJob) as Box<dyn Patcher>,
    })
}
