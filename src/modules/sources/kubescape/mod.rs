mod container;
mod labels;
mod level;
mod manifest;
mod posture;
mod storage;
mod vulnerabilities;

use async_trait::async_trait;
use kube::api::DynamicObject;

use super::{Collected, Reports, Source};
use crate::api::{Finding, FindingType, RemediationPolicy};
use crate::base::Cluster;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;

use labels::{workload_selector, written};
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

    async fn collect(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Collected> {
        let settings = &policy.spec.sources.kubescape;
        let minimum = settings.posture.then(|| minimum_severity(&settings.posture_minimum_severity)).transpose()?;
        let mut found = Collected::default();
        if settings.vulnerabilities {
            let summaries = list(cluster, SUMMARY_KIND, SUMMARIES, None).await?;
            found.reports.extend(reports(FindingType::Vulnerability, &summaries));
            found.observed.extend(vulnerabilities(&summaries, policy.spec.patched_prefix()));
        }
        if let Some(minimum) = minimum {
            let scans = list(cluster, SCAN_KIND, "workloadconfigurationscans", Some(&workload_selector())).await?;
            found.reports.extend(reports(FindingType::Posture, &scans));
            found.observed.extend(posture(cluster, &scans, minimum, policy.spec.sources.seccomp_default).await);
        }
        Ok(found)
    }

    async fn scanned(&self, cluster: &Cluster, scans: &Scans, policy: &RemediationPolicy, findings: &[Finding], image: &ImageRef) -> anyhow::Result<Option<Report>> {
        scanned(cluster, scans, policy, findings, image).await
    }
}

fn reports(kind: FindingType, objects: &[DynamicObject]) -> Option<Reports> {
    let written: Vec<_> = objects.iter().filter_map(written).collect();
    (objects.is_empty() || !written.is_empty()).then_some(Reports { kind, written })
}

#[cfg(test)]
pub(crate) mod tests;
