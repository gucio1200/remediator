mod grype;
mod program;
mod scans;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;

pub use scans::Scans;

use crate::api::ScannerType;
use crate::base::settings::Variables;
use crate::tools::scan::Report;

#[async_trait]
pub trait Scanner: Send + Sync {
    fn name(&self) -> &'static str;
    async fn scan(&self, reference: &str, timeout: Duration) -> Result<Report>;

    fn read(&self, _document: &str) -> Result<Option<Report>> {
        Ok(None)
    }

    async fn refresh(&self) -> Result<()> {
        Ok(())
    }

    async fn installed(&self) -> bool {
        true
    }

    async fn clean(&self) {}
}

pub fn build(kind: ScannerType, variables: &Variables, scratch: PathBuf) -> Arc<dyn Scanner> {
    match kind {
        ScannerType::Grype => Arc::new(grype::Grype::new(variables, scratch)),
    }
}

async fn remove(path: &Path) {
    if let Err(error) = tokio::fs::remove_dir_all(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %error, "could not remove scan files");
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tools::endpoint;
    use crate::tools::scan::{Detail, Finding, OS_PACKAGES, SEVERITY_ORDER, gone};
    use crate::tools::unavailable::unavailable;

    pub use super::grype::tests::{GONE, UNREACHABLE, stub};
    pub use super::scans::tests::idle;

    const REFERENCE: &str = "registry.example.com/shop/web@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const WAIT: Duration = Duration::from_secs(20);
    const SHORT_WAIT: Duration = Duration::from_millis(500);
    const LIMIT: usize = 16 << 20;
    const SCRATCH: &str = "scans";
    const BEHAVE: &str = r#". "$(dirname "$0")/behaviour""#;
    const PRINT: &str = r#"cat "$(dirname "$0")/printed""#;
    const FAIL: &str = r#"cat "$(dirname "$0")/printed" >&2; exit 1"#;
    const SECRETS: &str = "Authorization: Bearer abcdefghijklmnop\ntoken=s3cr3t-value\nno route to host\n";

    pub struct Samples {
        pub scanner: fn(PathBuf, PathBuf, usize) -> Box<dyn Scanner>,
        pub reports: &'static [&'static str],
        pub gone: &'static str,
        pub unreachable: &'static str,
    }

    pub async fn keeps_the_contract(samples: Samples) {
        let root = tempfile::tempdir().unwrap();
        let (program, scratch) = (tool(root.path(), "scanner", BEHAVE), root.path().join(SCRATCH));
        let bench = Bench { root: root.path(), scanner: (samples.scanner)(program, scratch, LIMIT) };
        bench.reports_are_neutral(samples.reports).await;
        bench.failures_are_told_apart(samples.gone, samples.unreachable).await;
        bench.scans_are_limited().await;
    }

    pub fn tool(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct Bench<'a> {
        root: &'a Path,
        scanner: Box<dyn Scanner>,
    }

    impl Bench<'_> {
        async fn scan(&self, behaviour: &str, printed: &str, wait: Duration) -> Result<Report> {
            std::fs::write(self.root.join("behaviour"), behaviour).unwrap();
            std::fs::write(self.root.join("printed"), printed).unwrap();
            let scanned = self.scanner.scan(REFERENCE, wait).await;
            assert_eq!(std::fs::read_dir(self.root.join(SCRATCH)).unwrap().count(), 0, "a scan left files behind");
            scanned
        }

        async fn reports_are_neutral(&self, printed: &[&str]) {
            let mut found = Vec::new();
            for text in printed {
                let report = self.scan(PRINT, text, WAIT).await.unwrap();
                if let Some(stored) = self.scanner.read(text).unwrap() {
                    assert_eq!((&stored.findings, &stored.details), (&report.findings, &report.details), "a stored report is read differently");
                }
                found.push(report);
            }
            assert!(found.iter().any(|report| report.serious_os_fixable() > 0), "no sample has a serious finding with a fix in a package of the operating system");
            assert!(found.iter().flat_map(|report| &report.findings).any(|finding| !OS_PACKAGES.contains(&finding.kind.as_str())), "no sample has a finding in another package");
            for report in &found {
                for finding in &report.findings {
                    is_neutral(finding, &report.details[&(finding.id.clone(), finding.package.clone())]);
                }
            }
            assert!(self.scan(PRINT, "not a report", WAIT).await.is_err());
            assert!(self.scanner.read(r#"{"tool":"another scanner","findings":[]}"#).unwrap().is_none(), "a report of another tool is read");
        }

        async fn failures_are_told_apart(&self, missing: &str, unreachable: &str) {
            let error = self.scan(FAIL, missing, WAIT).await.unwrap_err();
            assert!(gone(&error).is_some() && unavailable(&error).is_none(), "{error:#}");
            let error = self.scan(FAIL, unreachable, WAIT).await.unwrap_err();
            assert!(gone(&error).is_none() && unavailable(&error).is_none(), "{error:#}");
            let text = format!("{:#}", self.scan(FAIL, SECRETS, WAIT).await.unwrap_err());
            assert!(text.contains(REFERENCE) && is_public(&text), "{text}");
            if let Err(error) = self.scanner.refresh().await {
                assert!(is_public(&format!("{error:#}")), "{error:#}");
            }
        }

        async fn scans_are_limited(&self) {
            let error = self.scan(r#"touch "$TMPDIR/layer"; exec sleep 30"#, "", SHORT_WAIT).await.unwrap_err();
            assert!(error.chain().any(|cause| cause.is::<tokio::time::error::Elapsed>()), "{error:#}");
            let error = self.scan(&format!("head -c {} /dev/zero", LIMIT + 1), "", WAIT).await.unwrap_err();
            assert!(error.to_string().contains(&format!("more than {}", endpoint::size(LIMIT))), "{error:#}");
        }
    }

    fn is_public(text: &str) -> bool {
        text.contains("no route to host") && text.lines().count() == 1 && !text.contains("abcdefghijklmnop") && !text.contains("s3cr3t-value")
    }

    fn is_neutral(finding: &Finding, detail: &Detail) {
        assert!(!finding.id.is_empty() && !finding.package.is_empty(), "{finding:?}");
        assert!(SEVERITY_ORDER.contains(&finding.severity.as_str()) || finding.severity == "Unknown", "{finding:?}");
        assert_eq!(finding.fixable, !detail.fixed_in.is_empty(), "{finding:?} {detail:?}");
        assert!(detail.epss.is_none_or(|score| (0.0..=1.0).contains(&score)), "{detail:?}");
        assert!(detail.risk.is_none_or(|risk| (0.0..=100.0).contains(&risk)), "{detail:?}");
    }
}
