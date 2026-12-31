use std::sync::Arc;

use anyhow::Context as _;
use async_trait::async_trait;
use tracing::warn;

use super::{Builder, parse_time};
use crate::api::{PackageUpdates, PatchPhase, PatchStatus, RemediationPolicy, ScanSummary};
use crate::base::Cluster;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;
use crate::tools::scan::{Report, gone};
use crate::tools::unavailable::unavailable;
use crate::tools::{engine, packages};

#[async_trait]
pub trait Images: Send + Sync {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>>;
    async fn readable(&self, image: &ImageRef) -> anyhow::Result<bool>;
    async fn built(&self, image: &ImageRef) -> anyhow::Result<Option<String>>;
}

pub struct LiveImages<'a> {
    pub cluster: &'a Cluster,
    pub scans: &'a Scans,
    pub policy: &'a RemediationPolicy,
}

#[async_trait]
impl Images for LiveImages<'_> {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>> {
        self.scans.lookup(self.cluster, self.policy, reference).await.map(|(report, _)| report)
    }

    async fn readable(&self, image: &ImageRef) -> anyhow::Result<bool> {
        Registry::new().readable(image).await
    }

    async fn built(&self, image: &ImageRef) -> anyhow::Result<Option<String>> {
        Registry::new().built(image).await
    }
}

impl Builder<'_> {
    async fn scanned(&self, image: &ImageRef) -> anyhow::Result<Arc<Report>> {
        self.images.scan(&engine::reference(image)).await.with_context(|| format!("scan {image}"))
    }

    async fn replaced(&self, replaced: &ImageRef, base: &ImageRef) -> anyhow::Result<Arc<Report>> {
        match self.scanned(replaced).await {
            Err(error) if replaced != base && gone(&error).is_some() => self.scanned(base).await,
            scanned => scanned,
        }
    }

    async fn updates(&self, before: &Report, after: &Report, base: &ImageRef) -> Option<PackageUpdates> {
        let updates = packages::updates(before, after)?;
        let built = self.images.built(base).await.unwrap_or_else(|error| {
            warn!(image = %base, error = %format!("{error:#}"), "the build date of the image is unknown");
            None
        });
        Some(PackageUpdates { built, ..updates })
    }

    pub async fn verify(&self, status: PatchStatus, replaced: &ImageRef, base: &ImageRef) -> PatchStatus {
        let Some(patched) = status.pushed.as_ref().and_then(|pushed| ImageRef::parse(&pushed.to_string())) else {
            return self.finish(status, PatchPhase::Failed, "the patched image is unknown".into());
        };
        let scans = async {
            let before = self.replaced(replaced, base).await?;
            let after = self.scanned(&patched).await?;
            anyhow::Ok((before, after))
        };
        let (before, after) = match scans.await {
            Ok(reports) => reports,
            Err(error) => {
                if let Some(waiting) = unavailable(&error) {
                    return PatchStatus { message: Some(waiting.to_string()), ..status };
                }
                let built = status.built_at.as_deref().and_then(parse_time).unwrap_or(self.now);
                if self.now - built > self.timeout {
                    return self.finish(status, PatchPhase::Failed, format!("{patched} could not be checked: {error:#}"));
                }
                return PatchStatus { message: Some(format!("Checking {patched} again: {error:#}")), ..status };
            }
        };
        let (found, left) = (before.serious(), after.serious());
        let new = match left.difference(&found).count() {
            0 => String::new(),
            new => format!(" ({new} new)"),
        };
        let counts = format!("{} serious findings before, {} after{new}", found.len(), left.len());
        let status = PatchStatus { scan: Some(summary(&after)), scan_before: Some(summary(&before)), ..status };
        if left.len() >= found.len() {
            return self.finish(status, PatchPhase::NothingToPatch, format!("Copa did not remove serious findings: {counts}"));
        }
        let signature = if status.signed { ", signed" } else { "" };
        let message = format!("{patched} is ready{signature}: {counts}");
        let packages = self.updates(&before, &after, base).await;
        self.finish(PatchStatus { patched: status.pushed.clone(), packages, ..status }, PatchPhase::Succeeded, message)
    }
}

fn summary(report: &Report) -> ScanSummary {
    ScanSummary {
        serious: report.serious().len() as u32,
        fixable: report.serious_fixable() as u32,
        os_fixable: report.serious_os_fixable() as u32,
        ..ScanSummary::default()
    }
}
