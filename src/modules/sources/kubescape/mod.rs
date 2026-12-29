mod container;
mod labels;
mod level;
mod manifest;
mod posture;
mod storage;
mod vulnerabilities;

use async_trait::async_trait;

use super::{Observed, Source};
use crate::api::{Finding, RemediationPolicy};
use crate::base::Cluster;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;

use labels::workload_selector;
use level::minimum_severity;
use manifest::scanned;
use posture::{SCAN_KIND, posture};
use storage::list;
use vulnerabilities::{SUMMARIES, SUMMARY_KIND, vulnerabilities};

pub const SOURCE: &str = "kubescape";

pub struct Kubescape;

#[async_trait]
impl Source for Kubescape {
    fn name(&self) -> &'static str {
        SOURCE
    }

    fn title(&self) -> &'static str {
        "Kubescape"
    }

    fn enabled(&self, policy: &RemediationPolicy) -> bool {
        policy.spec.sources.kubescape.enabled
    }

    async fn collect(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>> {
        let settings = &policy.spec.sources.kubescape;
        let minimum = settings.posture.then(|| minimum_severity(&settings.posture_minimum_severity)).transpose()?;
        let mut observed = Vec::new();
        if settings.vulnerabilities {
            let summaries = list(cluster, SUMMARY_KIND, SUMMARIES, None).await?;
            let prefix = policy.spec.patching.as_ref().map(|patching| patching.registry_prefix.as_str());
            observed.extend(vulnerabilities(&summaries, prefix));
        }
        if let Some(minimum) = minimum {
            let scans = list(cluster, SCAN_KIND, "workloadconfigurationscans", Some(&workload_selector())).await?;
            observed.extend(posture(cluster, &scans, minimum, policy.spec.sources.seccomp_default).await);
        }
        Ok(observed)
    }

    async fn scanned(&self, cluster: &Cluster, scans: &Scans, policy: &RemediationPolicy, findings: &[Finding], image: &ImageRef) -> anyhow::Result<Option<Report>> {
        scanned(cluster, scans, policy, findings, image).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
