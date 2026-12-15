use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Deserializer};
use tokio::process::Command;

use crate::api::{Advisory, ScanSummary};
use crate::tools::{endpoint, process, work};

pub const SERIOUS: [&str; 2] = ["Critical", "High"];
pub const OS_PACKAGES: [&str; 5] = ["apk", "deb", "rpm", "alpm", "portage"];
const SEVERITY_ORDER: [&str; 5] = ["Critical", "High", "Medium", "Low", "Negligible"];
const SUMMARY_LENGTH: usize = 240;
const ERROR_LENGTH: usize = 600;
const MAX_REPORT: usize = 256 << 20;
const MAX_UPDATE_OUTPUT: usize = 1 << 20;
const REGISTRY_SOURCE: &str = "- oci-registry:";
const MANIFESTS: &str = "/manifests/";
const MISSING: [&str; 2] = [": MANIFEST_UNKNOWN", ": unexpected status code 404 Not Found"];

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub kind: String,
    pub severity: String,
    pub fixable: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detail {
    pub fixed_in: Vec<String>,
    pub kev: bool,
    pub epss: Option<f64>,
    pub risk: Option<f64>,
    pub description: String,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub findings: BTreeSet<Finding>,
    pub details: BTreeMap<(String, String), Detail>,
}

#[derive(Deserialize)]
struct Document {
    #[serde(default, deserialize_with = "nullable")]
    matches: Vec<Match>,
}

#[derive(Deserialize)]
struct Match {
    vulnerability: Vulnerability,
    artifact: Artifact,
    #[serde(default, rename = "relatedVulnerabilities")]
    related: Option<Vec<Related>>,
}

#[derive(Deserialize)]
struct Vulnerability {
    id: String,
    #[serde(default)]
    severity: String,
    #[serde(default, deserialize_with = "nullable")]
    fix: Fix,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "knownExploited")]
    known_exploited: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    epss: Option<Vec<Epss>>,
    #[serde(default)]
    risk: Option<f64>,
}

#[derive(Deserialize)]
struct Related {
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "knownExploited")]
    known_exploited: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    epss: Option<Vec<Epss>>,
}

#[derive(Deserialize)]
struct Epss {
    #[serde(default)]
    epss: Option<f64>,
}

#[derive(Deserialize, Default)]
struct Fix {
    #[serde(default, deserialize_with = "nullable")]
    state: String,
    #[serde(default, deserialize_with = "nullable")]
    versions: Vec<String>,
}

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

#[derive(Deserialize)]
struct Artifact {
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
}

fn exploited(entries: &Option<Vec<serde_json::Value>>) -> bool {
    entries.as_ref().is_some_and(|entries| !entries.is_empty())
}

fn highest(scores: &Option<Vec<Epss>>) -> Option<f64> {
    scores.iter().flatten().filter_map(|score| score.epss).reduce(f64::max)
}

fn detail(found: &Match) -> Detail {
    let vulnerability = &found.vulnerability;
    let related = found.related.as_deref().unwrap_or_default();
    let descriptions = std::iter::once(&vulnerability.description).chain(related.iter().map(|item| &item.description));
    Detail {
        fixed_in: vulnerability.fix.versions.clone(),
        kev: exploited(&vulnerability.known_exploited) || related.iter().any(|item| exploited(&item.known_exploited)),
        epss: highest(&vulnerability.epss).or_else(|| related.iter().filter_map(|item| highest(&item.epss)).reduce(f64::max)),
        risk: vulnerability.risk,
        description: descriptions.flatten().map(|text| text.trim()).find(|text| !text.is_empty()).unwrap_or_default().to_string(),
    }
}

fn one_line(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= limit {
        return flat;
    }
    let mut short: String = flat.chars().take(limit.saturating_sub(1)).collect();
    short.push('…');
    short
}

fn severity_rank(severity: &str) -> usize {
    SEVERITY_ORDER.iter().position(|known| *known == severity).unwrap_or(SEVERITY_ORDER.len())
}

fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl<'de> Deserialize<'de> for Report {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Report, D::Error> {
        Document::deserialize(deserializer).map(Report::from_document)
    }
}

impl Report {
    pub fn from_json(text: &str) -> Result<Report> {
        serde_json::from_str(text).context("parse grype json")
    }

    fn from_document(document: Document) -> Report {
        let mut report = Report::default();
        for found in document.matches {
            let detail = detail(&found);
            let vulnerability = found.vulnerability;
            report.details.entry((vulnerability.id.clone(), found.artifact.name.clone())).or_insert(detail);
            report.findings.insert(Finding {
                fixable: vulnerability.fix.state == "fixed" && !vulnerability.fix.versions.is_empty(),
                id: vulnerability.id,
                package: found.artifact.name,
                kind: found.artifact.kind,
                severity: vulnerability.severity,
            });
        }
        report
    }

    pub fn serious(&self) -> BTreeSet<(String, String)> {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()))
            .map(|f| (f.id.clone(), f.package.clone()))
            .collect()
    }

    pub fn serious_fixable(&self) -> usize {
        self.findings.iter().filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable).count()
    }

    pub fn serious_os_fixable(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable && OS_PACKAGES.contains(&f.kind.as_str()))
            .count()
    }

    pub fn summary(&self) -> ScanSummary {
        let exploited: BTreeSet<&str> = self.details.iter().filter(|(_, detail)| detail.kev).map(|((id, _), _)| id.as_str()).collect();
        ScanSummary {
            serious: count(self.serious().len()),
            fixable: count(self.serious_fixable()),
            os_fixable: count(self.serious_os_fixable()),
            kev: count(exploited.len()),
            max_epss: self.details.values().filter_map(|detail| detail.epss).reduce(f64::max),
            max_risk: self.details.values().filter_map(|detail| detail.risk).reduce(f64::max),
        }
    }

    pub fn advisories(&self, limit: usize) -> Vec<Advisory> {
        let mut seen = BTreeSet::new();
        let mut ranked: Vec<(f64, usize, Advisory)> = Vec::new();
        for finding in &self.findings {
            let key = (finding.id.clone(), finding.package.clone());
            if !seen.insert(key.clone()) {
                continue;
            }
            let detail = self.details.get(&key).cloned().unwrap_or_default();
            let advisory = Advisory {
                id: finding.id.clone(),
                severity: finding.severity.clone(),
                package: finding.package.clone(),
                package_type: finding.kind.clone(),
                fixed_in: detail.fixed_in,
                kev: detail.kev,
                epss: detail.epss,
                summary: one_line(&detail.description, SUMMARY_LENGTH),
                workaround: None,
            };
            ranked.push((detail.risk.unwrap_or(0.0), severity_rank(&finding.severity), advisory));
        }
        ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| (&a.2.id, &a.2.package).cmp(&(&b.2.id, &b.2.package)))
        });
        ranked.into_iter().take(limit).map(|(_, _, advisory)| advisory).collect()
    }
}

static SCANS: AtomicU64 = AtomicU64::new(0);
const DOWNLOAD_PREFIX: &str = "grype-db-download";
const DATABASE_FILE: &str = "vulnerability.db";

#[derive(Debug)]
pub struct Unavailable(pub String);

pub const WAITING: &str = "Waiting for the vulnerability database";

impl std::fmt::Display for Unavailable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{WAITING}: {}", self.0)
    }
}

impl std::error::Error for Unavailable {}

pub fn unavailable(error: &anyhow::Error) -> Option<&Unavailable> {
    error.chain().find_map(|cause| cause.downcast_ref::<Unavailable>())
}

#[derive(Debug)]
pub struct Gone(pub String);

impl std::fmt::Display for Gone {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Gone {}

pub fn gone(error: &anyhow::Error) -> Option<&Gone> {
    error.chain().find_map(|cause| cause.downcast_ref::<Gone>())
}

fn missing(stderr: &str) -> bool {
    let registry = stderr.lines().find_map(|line| line.trim_start().strip_prefix(REGISTRY_SOURCE)).unwrap_or(stderr);
    registry.split_once(MANIFESTS).is_some_and(|(_, answer)| MISSING.iter().any(|marker| answer.contains(marker)))
}

#[derive(Clone)]
pub struct Scanner {
    pub binary: PathBuf,
    pub timeout: Duration,
    pub scratch: PathBuf,
}

impl Scanner {
    pub async fn scan(&self, reference: &str) -> Result<Report> {
        let scratch = self.scratch.join(format!("{}-{}", std::process::id(), SCANS.fetch_add(1, Ordering::Relaxed)));
        tokio::fs::create_dir_all(&scratch).await.with_context(|| format!("create {}", scratch.display()))?;
        let report = self.run(reference, &scratch).await;
        remove(&scratch).await;
        report
    }

    async fn run(&self, reference: &str, scratch: &Path) -> Result<Report> {
        let mut command = Command::new(&self.binary);
        command
            .arg(format!("registry:{reference}"))
            .args(["-o", "json"])
            .env("TMPDIR", scratch)
            .env("GRYPE_DB_AUTO_UPDATE", "false");
        let output = tokio::time::timeout(self.timeout, process::output(&mut command, MAX_REPORT))
            .await
            .with_context(|| format!("grype timed out on {reference}"))?
            .with_context(|| format!("run grype on {reference}"))?;
        if output.overflow {
            bail!("grype printed more than {} for {reference}", endpoint::size(MAX_REPORT));
        }
        if !output.status.success() {
            let message = format!("grype failed on {reference}: {}", one_line(&process::redact(&output.stderr), ERROR_LENGTH));
            if missing(&output.stderr) {
                return Err(Gone(message).into());
            }
            bail!(message);
        }
        work::heavy(move || Report::from_json(&String::from_utf8_lossy(&output.stdout))).await?
    }
}

#[derive(Clone)]
pub struct Database {
    pub binary: PathBuf,
    pub cache: Option<PathBuf>,
    pub timeout: Duration,
}

impl Database {
    pub async fn update(&self) -> Result<()> {
        let result = self.run().await;
        if result.is_err() {
            self.clean().await;
        }
        result
    }

    async fn run(&self) -> Result<()> {
        let mut command = Command::new(&self.binary);
        command.args(["db", "update"]);
        let output = tokio::time::timeout(self.timeout, process::output(&mut command, MAX_UPDATE_OUTPUT))
            .await
            .context("grype db update timed out")?
            .context("run grype db update")?;
        if output.overflow {
            bail!("grype db update printed more than {}", endpoint::size(MAX_UPDATE_OUTPUT));
        }
        if !output.status.success() {
            bail!("grype db update failed: {}", one_line(&process::redact(&output.stderr), ERROR_LENGTH));
        }
        Ok(())
    }

    pub async fn installed(&self) -> bool {
        let Some(cache) = &self.cache else {
            return true;
        };
        let Ok(mut entries) = tokio::fs::read_dir(cache).await else {
            return false;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if tokio::fs::try_exists(entry.path().join(DATABASE_FILE)).await.unwrap_or(false) {
                return true;
            }
        }
        false
    }

    pub async fn clean(&self) {
        let Some(cache) = &self.cache else {
            return;
        };
        let Ok(mut entries) = tokio::fs::read_dir(cache).await else {
            return;
        };
        while let Ok(Some(entry)) = entries.next_entry().await {
            if entry.file_name().to_string_lossy().starts_with(DOWNLOAD_PREFIX) {
                remove(&entry.path()).await;
            }
        }
    }
}

pub async fn remove(path: &Path) {
    if let Err(error) = tokio::fs::remove_dir_all(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), error = %error, "could not remove scan files");
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample(entries: &[(&str, &str, &str, &str, bool)]) -> String {
        let matches: Vec<String> = entries
            .iter()
            .map(|(id, package, kind, severity, fixed)| {
                let fix = if *fixed { r#"{"state":"fixed","versions":["9.9"]}"# } else { r#"{"state":"not-fixed","versions":[]}"# };
                format!(r#"{{"vulnerability":{{"id":"{id}","severity":"{severity}","fix":{fix}}},"artifact":{{"name":"{package}","version":"1","type":"{kind}"}}}}"#)
            })
            .collect();
        format!(r#"{{"matches":[{}],"distro":{{"name":"alpine"}}}}"#, matches.join(","))
    }

    const ENRICHED: &str = r#"{"matches":[
        {"vulnerability":{"id":"VULN-1","severity":"Critical","fix":{"state":"fixed","versions":["1.37.0-r32"]},
            "description":"Busybox   reads\nout of bounds","epss":[{"cve":"VULN-1","epss":0.00726,"percentile":0.55,"date":"2026-12-08"}],
            "risk":0.58,"knownExploited":[{"cve":"VULN-1","vendorProject":"BusyBox"}]},
         "artifact":{"name":"busybox","version":"1.37.0-r31","type":"apk"}},
        {"vulnerability":{"id":"VULN-1","severity":"Critical","fix":{"state":"fixed","versions":["1.37.0-r32"]},"risk":0.58},
         "artifact":{"name":"busybox","version":"1.37.0-r31","type":"apk"}},
        {"vulnerability":{"id":"ALIAS-1","severity":"Medium","fix":{"state":"fixed","versions":["1.0.1"]},"epss":[],"risk":60.375},
         "relatedVulnerabilities":[{"id":"VULN-2","description":"Starlette host header bypass","epss":[{"epss":0.74037}],"knownExploited":[{"cve":"VULN-2"}]}],
         "artifact":{"name":"starlette","version":"0.40.0","type":"python"}},
        {"vulnerability":{"id":"VULN-3","severity":"High","fix":{"state":"not-fixed","versions":[]},"epss":null,"risk":null},
         "artifact":{"name":"openssl","type":"apk"}},
        {"vulnerability":{"id":"VULN-4","severity":"High"},"artifact":{"name":"zlib"}}
    ]}"#;

    #[test]
    fn counts_serious_and_fixable() {
        let report = Report::from_json(&sample(&[
            ("CVE-1", "busybox", "apk", "Critical", true),
            ("CVE-1", "busybox-binsh", "apk", "Critical", true),
            ("CVE-2", "openssl", "apk", "High", false),
            ("GHSA-x", "golang.org/x/net", "go-module", "High", true),
            ("CVE-3", "zlib", "apk", "Medium", true),
        ]))
        .unwrap();
        assert_eq!(report.serious().len(), 4);
        assert_eq!(report.serious_fixable(), 3);
        assert_eq!(report.serious_os_fixable(), 2);
    }

    #[test]
    fn empty_document() {
        let report = Report::from_json(r#"{"matches":[]}"#).unwrap();
        assert!(report.serious().is_empty());
        assert!(Report::from_json(r#"{"matches":null}"#).unwrap().findings.is_empty());
        assert!(Report::from_json("not json").is_err());
    }

    #[test]
    fn empty_lists_written_as_null_are_read() {
        let report = Report::from_json(
            r#"{"matches":[
            {"vulnerability":{"id":"VULN-1","severity":"High","fix":{"versions":null,"state":"unknown"},"advisories":null,"urls":null},"relatedVulnerabilities":null,"artifact":{"name":"libexpat","type":"apk"}},
            {"vulnerability":{"id":"VULN-2","severity":"Critical","fix":null},"artifact":{"name":"busybox","type":"apk"}},
            {"vulnerability":{"id":"VULN-3","severity":"High","fix":{"versions":["2.13.4-r4"],"state":"fixed"}},"artifact":{"name":"libxml2","type":"apk"}}
        ]}"#,
        )
        .unwrap();
        assert_eq!(report.serious().len(), 3);
        assert_eq!(report.serious_fixable(), 1);
        assert!(report.details[&("VULN-1".to_string(), "libexpat".to_string())].fixed_in.is_empty());
    }

    #[test]
    fn reads_exploitation_scores_and_descriptions() {
        let report = Report::from_json(ENRICHED).unwrap();
        let busybox = &report.details[&("VULN-1".to_string(), "busybox".to_string())];
        assert!(busybox.kev);
        assert_eq!(busybox.epss, Some(0.00726));
        assert_eq!(busybox.risk, Some(0.58));
        assert_eq!(busybox.fixed_in, vec!["1.37.0-r32"]);
        let starlette = &report.details[&("ALIAS-1".to_string(), "starlette".to_string())];
        assert!(starlette.kev);
        assert_eq!(starlette.epss, Some(0.74037));
        assert_eq!(starlette.description, "Starlette host header bypass");
        let zlib = &report.details[&("VULN-4".to_string(), "zlib".to_string())];
        assert_eq!(zlib, &Detail::default());
    }

    #[test]
    fn summarizes_the_report() {
        let summary = Report::from_json(ENRICHED).unwrap().summary();
        assert_eq!(summary.serious, 3);
        assert_eq!(summary.fixable, 1);
        assert_eq!(summary.os_fixable, 1);
        assert_eq!(summary.kev, 2);
        assert_eq!(summary.max_epss, Some(0.74037));
        assert_eq!(summary.max_risk, Some(60.375));
        let empty = Report::from_json(r#"{"matches":[]}"#).unwrap().summary();
        assert_eq!(empty, ScanSummary::default());
    }

    #[test]
    fn advisories_follow_risk_then_severity() {
        let report = Report::from_json(ENRICHED).unwrap();
        let advisories = report.advisories(25);
        let order: Vec<&str> = advisories.iter().map(|advisory| advisory.id.as_str()).collect();
        assert_eq!(order, vec!["ALIAS-1", "VULN-1", "VULN-3", "VULN-4"]);
        assert_eq!(advisories[0].package_type, "python");
        assert_eq!(advisories[0].summary, "Starlette host header bypass");
        assert_eq!(advisories[1].summary, "Busybox reads out of bounds");
        assert_eq!(advisories[1].fixed_in, vec!["1.37.0-r32"]);
        assert!(advisories[1].kev);
        assert_eq!(advisories[3].package_type, "");
        assert_eq!(report.advisories(2).len(), 2);
    }

    #[test]
    fn long_descriptions_are_shortened() {
        let long = "word ".repeat(200);
        let text = format!(r#"{{"matches":[{{"vulnerability":{{"id":"VULN-9","severity":"High","description":"{long}"}},"artifact":{{"name":"x","type":"deb"}}}}]}}"#);
        let advisories = Report::from_json(&text).unwrap().advisories(1);
        assert_eq!(advisories[0].summary.chars().count(), SUMMARY_LENGTH);
        assert!(advisories[0].summary.ends_with('…'));
    }

    pub fn tool(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("grype");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn used(root: &Path) -> PathBuf {
        PathBuf::from(std::fs::read_to_string(root.join("used")).unwrap().trim())
    }

    #[tokio::test]
    async fn scans_use_their_own_scratch_directory_and_skip_database_updates() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(
            root.path(),
            r#"[ "$GRYPE_DB_AUTO_UPDATE" = false ] || exit 3
touch "$TMPDIR/layer"
echo "$TMPDIR" > "$(dirname "$0")/used"
echo '{"matches":[]}'"#,
        );
        let scanner = Scanner { binary, timeout: Duration::from_secs(10), scratch: root.path().join("scans") };
        let report = scanner.scan("docker.io/library/alpine:3").await.unwrap();
        assert!(report.findings.is_empty());
        let scratch = used(root.path());
        assert_eq!(scratch.parent(), Some(root.path().join("scans").as_path()));
        let name = scratch.file_name().unwrap().to_string_lossy().into_owned();
        let (process, number) = name.split_once('-').expect("the directory is named after the process and the scan");
        assert_eq!(process, std::process::id().to_string());
        assert!(number.parse::<u64>().is_ok(), "{name}");
        assert!(!scratch.exists());
        scanner.scan("docker.io/library/alpine:3").await.unwrap();
        assert_ne!(used(root.path()), scratch);
    }

    #[test]
    fn the_database_wait_is_found_behind_context() {
        let error = anyhow::Error::new(Unavailable("network down".into())).context("scanning ghcr.io/example/app:1").context("ImageBump options");
        assert_eq!(unavailable(&error).map(ToString::to_string).as_deref(), Some("Waiting for the vulnerability database: network down"));
        assert!(unavailable(&anyhow::anyhow!("grype failed on ghcr.io/example/app:1: manifest unknown")).is_none());
    }

    pub const GONE: &str = "[0002] ERROR failed to catalog: errors occurred attempting to resolve 'ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73':
  - oci-registry: failed to get image descriptor from registry: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: MANIFEST_UNKNOWN: manifest unknown
  - oci-model: failed to fetch descriptor: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: MANIFEST_UNKNOWN: manifest unknown
";

    pub const UNREACHABLE: &str = "[0008] ERROR failed to catalog: errors occurred attempting to resolve 'ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73':
  - oci-registry: failed to get image descriptor from registry: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io on api-address: dial udp api-address: connect: network is unreachable
  - oci-model: failed to fetch descriptor: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io on api-address: dial udp api-address: connect: network is unreachable
";

    fn failed(sources: &[(&str, String)]) -> String {
        let listed: Vec<String> = sources.iter().map(|(name, detail)| format!("  - {name}: {detail}\n")).collect();
        format!("[0001] ERROR failed to catalog: errors occurred attempting to resolve 'image':\n{}", listed.concat())
    }

    fn registry(url: &str, answer: &str) -> String {
        failed(&[("oci-registry", format!("failed to get image descriptor from registry: GET {url}: {answer}"))])
    }

    #[test]
    fn only_a_missing_manifest_counts_as_gone() {
        let digest = "sha256:e3823ae9fd269faf39c4a0e22bcde2fd8537ddb473e28bf16ae663184a256618";
        assert!(missing(GONE));
        assert!(missing(&format!("grype failed on image: {}", one_line(GONE, ERROR_LENGTH))));
        let answers = [
            ("https://index.docker.io/v2/library/alpine", format!("MANIFEST_UNKNOWN: manifest unknown; unknown manifest name=library/alpine revision={digest}")),
            ("https://quay.io/v2/prometheus/node-exporter", "MANIFEST_UNKNOWN: manifest unknown; map[]".to_string()),
            ("https://gcr.io/v2/distroless/static", "MANIFEST_UNKNOWN: Requested entity was not found.".to_string()),
            ("https://public.ecr.aws/v2/docker/library/alpine", "MANIFEST_UNKNOWN: Requested image not found".to_string()),
            ("https://codeberg.org/v2/forgejo/forgejo", "MANIFEST_UNKNOWN: ".to_string()),
            ("https://registry.example.com/v2/team/app", "unexpected status code 404 Not Found".to_string()),
        ];
        for (repository, answer) in &answers {
            assert!(missing(&registry(&format!("{repository}/manifests/{digest}"), answer)), "{answer}");
        }
        assert!(!missing(UNREACHABLE));
        let failures = [
            ("https://ghcr.io/token?scope=repository%3Anginxinc%2Fno-such-repo%3Apull&service=ghcr.io", "DENIED: requested access to the resource is denied"),
            ("https://index.docker.io/v2/library/alpine/manifests/3.21", "TOOMANYREQUESTS: You have reached your pull rate limit. You may increase the limit by authenticating and upgrading: https://www.docker.com/increase-rate-limit"),
            ("https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/1.27.4-alpine", "unexpected status code 503 Service Unavailable"),
            ("https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/1.27.4-alpine", "UNAUTHORIZED: authentication required"),
            ("https://ghcr.io/v2/", "unexpected status code 404 Not Found"),
        ];
        for (url, answer) in failures {
            assert!(!missing(&registry(url, answer)), "{answer}");
        }
        let model_only = failed(&[
            ("oci-registry", "failed to get image descriptor from registry: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io on api-address: i/o timeout".to_string()),
            ("oci-model", format!("failed to fetch descriptor: GET https://ghcr.io/v2/x/app/manifests/{digest}: MANIFEST_UNKNOWN: manifest unknown")),
        ]);
        assert!(!missing(&model_only));
    }

    #[tokio::test]
    async fn gone_digests_keep_the_grype_message() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("gone"), GONE).unwrap();
        std::fs::write(root.path().join("offline"), UNREACHABLE).unwrap();
        let binary = tool(root.path(), r#"cat "$(dirname "$0")/$(cat "$(dirname "$0")/mode")" >&2
exit 1"#);
        let scanner = Scanner { binary, timeout: Duration::from_secs(10), scratch: root.path().join("scans") };
        let reference = "ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73";
        std::fs::write(root.path().join("mode"), "gone").unwrap();
        let error = scanner.scan(reference).await.unwrap_err();
        assert!(gone(&error).is_some());
        assert!(unavailable(&error).is_none());
        assert_eq!(
            error.to_string(),
            "grype failed on ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: [0002] ERROR failed to catalog: errors occurred attempting to resolve 'ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73': - oci-registry: failed to get image descriptor from registry: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: MANIFEST_UNKNOWN: manifest unknown - oci-model: failed to fetch descriptor: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73…"
        );
        assert!(gone(&error.context("ImageBump options")).is_some());
        std::fs::write(root.path().join("mode"), "offline").unwrap();
        let error = scanner.scan(reference).await.unwrap_err();
        assert!(gone(&error).is_none());
        assert!(error.to_string().ends_with("connect: network is unreachable - oci-model: failed to fetch descriptor: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io on api-address: dial udp api-address: connect: network is unreachable"), "{error}");
    }

    #[tokio::test]
    async fn failed_scans_report_the_grype_error() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(
            root.path(),
            r#"for arg in "$@"; do [ "$arg" = --quiet ] && exit 3; done
printf '[0002] ERROR failed to catalog:\n  - oci-registry: UNAUTHORIZED: authentication required\n' >&2
exit 1"#,
        );
        let scanner = Scanner { binary, timeout: Duration::from_secs(10), scratch: root.path().join("scans") };
        let error = scanner.scan("ghcr.io/example/private:1").await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "grype failed on ghcr.io/example/private:1: [0002] ERROR failed to catalog: - oci-registry: UNAUTHORIZED: authentication required"
        );
        assert!(gone(&error).is_none());
    }

    #[tokio::test]
    async fn killed_scans_leave_no_files_behind() {
        let root = tempfile::tempdir().unwrap();
        let binary = tool(root.path(), r#"touch "$TMPDIR/layer"; echo "$TMPDIR" > "$(dirname "$0")/used"; exec sleep 5"#);
        let scanner = Scanner { binary, timeout: Duration::from_secs(1), scratch: root.path().join("scans") };
        let error = scanner.scan("docker.io/library/alpine:3").await.unwrap_err();
        assert!(error.chain().any(|cause| cause.is::<tokio::time::error::Elapsed>()));
        assert!(!used(root.path()).exists());
    }

    #[tokio::test]
    async fn failed_database_updates_remove_partial_downloads() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        std::fs::create_dir_all(cache.join("6")).unwrap();
        std::fs::create_dir_all(cache.join("grype-db-download123")).unwrap();
        let binary = tool(
            root.path(),
            r#"[ "$1 $2" = "db update" ] || exit 3
mkdir "$(dirname "$0")/cache/grype-db-download456"
echo "network down" >&2
exit 1"#,
        );
        let database = Database { binary, cache: Some(cache.clone()), timeout: Duration::from_secs(10) };
        let error = database.update().await.unwrap_err();
        assert_eq!(error.to_string(), "grype db update failed: network down");
        assert!(!database.installed().await);
        std::fs::write(cache.join("6").join(DATABASE_FILE), b"").unwrap();
        assert!(database.installed().await);
        assert!(Database { cache: None, ..database.clone() }.installed().await);
        let left: Vec<String> = std::fs::read_dir(&cache).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, vec!["6".to_string()]);
    }
}
