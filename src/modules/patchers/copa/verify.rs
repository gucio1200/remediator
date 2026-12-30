use std::sync::Arc;

use async_trait::async_trait;

use super::{Builder, parse_time};
use crate::api::{PatchPhase, PatchStatus, RemediationPolicy, ScanSummary};
use crate::base::Cluster;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;
use crate::tools::unavailable::unavailable;
use crate::tools::engine;

#[async_trait]
pub trait Images: Send + Sync {
    async fn scan(&self, reference: &str) -> anyhow::Result<Arc<Report>>;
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
}

impl Builder<'_> {
    pub async fn verify(&self, status: PatchStatus, replaced: &ImageRef) -> PatchStatus {
        let Some(patched) = status.pushed.as_ref().and_then(|pushed| ImageRef::parse(&pushed.to_string())) else {
            return self.finish(status, PatchPhase::Failed, "the patched image is unknown".into());
        };
        let scans = async {
            let before = self.images.scan(&engine::reference(replaced)).await?;
            let after = self.images.scan(&engine::reference(&patched)).await?;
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
                    return self.finish(status, PatchPhase::Failed, format!("{patched} could not be scanned: {error:#}"));
                }
                return PatchStatus { message: Some(format!("Retrying the scan of {patched}: {error:#}")), ..status };
            }
        };
        let (found, left) = (before.serious(), after.serious());
        let new = match left.difference(&found).count() {
            0 => String::new(),
            new => format!(" ({new} new)"),
        };
        let counts = format!("{} serious findings before, {} after{new}", found.len(), left.len());
        let status = PatchStatus { scan: Some(summary(&after)), ..status };
        if left.len() >= found.len() {
            return self.finish(status, PatchPhase::NothingToPatch, format!("Copa did not remove serious findings: {counts}"));
        }
        let signature = if status.signed { ", signed" } else { "" };
        let message = format!("{patched} is ready{signature}: {counts}");
        let patched = status.pushed.clone();
        self.finish(PatchStatus { patched, ..status }, PatchPhase::Succeeded, message)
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
