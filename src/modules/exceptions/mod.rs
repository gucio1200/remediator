mod kubescape;

use std::collections::BTreeSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::api::Finding;

#[derive(Debug)]
pub struct Exception<'a> {
    pub remediation: &'a str,
    pub image: &'a str,
    pub advisories: BTreeSet<&'a str>,
    pub justification: &'a str,
    pub vex_justification: &'static str,
    pub expires: DateTime<Utc>,
}

#[async_trait]
pub trait ExceptionStore: Send + Sync {
    fn source(&self) -> &'static str;
    fn note(&self) -> &'static str;
    async fn apply(&self, client: &kube::Client, exception: &Exception<'_>) -> anyhow::Result<()>;
    async fn withdraw(&self, client: &kube::Client, remediation: &str) -> anyhow::Result<()>;
}

pub fn all() -> Vec<Box<dyn ExceptionStore>> {
    vec![Box::new(kubescape::Kubescape)]
}

pub fn store(findings: &[Finding]) -> Option<Box<dyn ExceptionStore>> {
    all().into_iter().find(|store| findings.is_empty() || findings.iter().any(|finding| finding.spec.source == store.source()))
}

pub async fn withdraw(client: &kube::Client, remediation: &str) -> anyhow::Result<()> {
    for store in all() {
        store.withdraw(client, remediation).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::FindingSpec;
    use crate::modules::sources;

    #[test]
    fn an_exception_goes_to_the_store_of_the_source_that_reported() {
        let names: Vec<&str> = sources::all().iter().map(|source| source.name()).collect();
        let finding = |source: &str| Finding::new("web", FindingSpec { source: source.into(), ..FindingSpec::default() });
        for owned in all() {
            let source = owned.source();
            assert!(names.contains(&source), "{source}");
            assert_eq!(store(&[finding("scanner"), finding(source)]).map(|store| store.source()), Some(source));
        }
        assert!(store(&[finding("scanner")]).is_none());
        assert!(store(&[]).is_some());
    }
}
