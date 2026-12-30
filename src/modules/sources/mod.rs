pub(crate) mod kubescape;
mod own_changes;
mod values_audit;

use async_trait::async_trait;

use crate::api::{Finding, RemediationPolicy, Target};
use crate::base::Cluster;
use crate::modules::scanners::Scans;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;

pub struct Observed {
    pub target: Target,
    pub finding: Finding,
}

#[async_trait]
pub trait Source: Send + Sync {
    fn name(&self) -> &'static str;
    fn title(&self) -> &'static str;
    fn enabled(&self, policy: &RemediationPolicy) -> bool;
    async fn collect(&self, cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Vec<Observed>>;
    async fn scanned(&self, _cluster: &Cluster, _scans: &Scans, _policy: &RemediationPolicy, _findings: &[Finding], _image: &ImageRef) -> anyhow::Result<Option<Report>> {
        Ok(None)
    }
}

pub fn all() -> Vec<Box<dyn Source>> {
    vec![Box::new(kubescape::Kubescape), Box::new(values_audit::ValuesAudit), Box::new(own_changes::OwnChanges)]
}

pub fn title(name: &str) -> &str {
    all().into_iter().find(|source| source.name() == name).map_or(name, |source| source.title())
}

pub fn reporting(findings: &[Finding]) -> Vec<Box<dyn Source>> {
    let (reporting, others): (Vec<_>, Vec<_>) = all().into_iter().partition(|source| findings.iter().any(|finding| finding.source == source.name()));
    if reporting.is_empty() { others } else { reporting }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_name_their_sources() {
        let finding = |source: &str| Finding { name: "web".into(), source: source.into(), ..Finding::default() };
        let every: Vec<&str> = all().iter().map(|source| source.name()).collect();
        for source in all() {
            assert_eq!(title(source.name()), source.title());
            let found = reporting(&[finding("scanner"), finding(source.name())]);
            assert_eq!(found.iter().map(|source| source.name()).collect::<Vec<_>>(), [source.name()]);
        }
        assert_eq!(title("scanner"), "scanner");
        for findings in [vec![], vec![finding("scanner")]] {
            assert_eq!(reporting(&findings).iter().map(|source| source.name()).collect::<Vec<_>>(), every);
        }
    }
}
