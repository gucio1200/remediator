use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Deserializer};

use super::program::Program;
use super::{Scanner, remove};
use crate::base::settings::Variables;
use crate::tools::scan::{Detail, Finding, Report};
use crate::tools::work;

const NAME: &str = "grype";
const REGISTRY_SOURCE: &str = "- oci-registry:";
const MANIFESTS: &str = "/manifests/";
const MISSING: [&str; 2] = [": MANIFEST_UNKNOWN", ": unexpected status code 404 Not Found"];
const DOWNLOAD_PREFIX: &str = "grype-db-download";
const DATABASE_FILE: &str = "vulnerability.db";

pub struct Grype {
    program: Program,
    cache: Option<PathBuf>,
}

impl Grype {
    pub fn new(variables: &Variables, scratch: PathBuf) -> Grype {
        Grype { program: Program::new(NAME, variables.get("GRYPE_PATH"), scratch), cache: variables.get("GRYPE_DB_CACHE_DIR").map(PathBuf::from) }
    }
}

#[async_trait]
impl Scanner for Grype {
    fn name(&self) -> &'static str {
        NAME
    }

    async fn scan(&self, reference: &str, timeout: Duration) -> Result<Report> {
        let command = |list: &Path| {
            let mut command = self.program.command();
            command.arg(format!("registry:{reference}")).args(["-o", "json", "-o", &format!("cyclonedx-json={}", list.display())]).env("GRYPE_DB_AUTO_UPDATE", "false");
            command
        };
        let scanned = self.program.scan(reference, timeout, missing, command).await?;
        let read = move || {
            let found = parse(&String::from_utf8_lossy(&scanned.printed))?;
            serde_json::Result::Ok(Report { installed: scanned.installed(), ..found.unwrap_or_default() })
        };
        work::heavy(read).await?.context("parse grype json")
    }

    fn read(&self, document: &str) -> Result<Option<Report>> {
        Ok(parse(document)?)
    }

    async fn refresh(&self) -> Result<()> {
        let updated = self.program.update(&["db", "update"]).await;
        if updated.is_err() {
            self.clean().await;
        }
        updated
    }

    async fn installed(&self) -> bool {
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

    async fn clean(&self) {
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

fn missing(stderr: &str) -> bool {
    let registry = stderr.lines().find_map(|line| line.trim_start().strip_prefix(REGISTRY_SOURCE)).unwrap_or(stderr);
    registry.split_once(MANIFESTS).is_some_and(|(_, answer)| MISSING.iter().any(|marker| answer.contains(marker)))
}

fn parse(text: &str) -> serde_json::Result<Option<Report>> {
    serde_json::from_str(text).map(|document: Document| document.matches.map(report))
}

fn report(matches: Vec<Match>) -> Report {
    let mut report = Report::default();
    for found in matches {
        let detail = detail(&found);
        let vulnerability = found.vulnerability;
        let finding = Finding {
            fixable: vulnerability.fix.state == "fixed" && !vulnerability.fix.versions.is_empty(),
            id: vulnerability.id,
            package: found.artifact.name,
            kind: found.artifact.kind,
            severity: vulnerability.severity,
        };
        report.add(finding, detail);
    }
    report
}

#[derive(Deserialize)]
struct Document {
    #[serde(default, deserialize_with = "present")]
    matches: Option<Vec<Match>>,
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

fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<Match>>, D::Error> {
    nullable(deserializer).map(Some)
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

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::modules::scanners::program::ERROR_LENGTH;
    use crate::modules::scanners::tests::{Samples, keeps_the_contract, tool};
    use crate::tools::bom::tests::LISTING;
    use crate::tools::scan::tests::enriched;
    use crate::tools::scan::{Installed, gone, one_line};
    use crate::tools::unavailable::unavailable;

    const WAIT: Duration = Duration::from_secs(10);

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

    fn parsed(text: &str) -> Report {
        parse(text).unwrap().unwrap()
    }

    #[test]
    fn empty_document() {
        let report = parsed(r#"{"matches":[]}"#);
        assert!(report.serious().is_empty());
        assert!(parsed(r#"{"matches":null}"#).findings.is_empty());
        assert!(parse("not json").is_err());
    }

    #[test]
    fn empty_lists_written_as_null_are_read() {
        let report = parsed(
            r#"{"matches":[
            {"vulnerability":{"id":"VULN-1","severity":"High","fix":{"versions":null,"state":"unknown"},"advisories":null,"urls":null},"relatedVulnerabilities":null,"artifact":{"name":"libexpat","type":"apk"}},
            {"vulnerability":{"id":"VULN-2","severity":"Critical","fix":null},"artifact":{"name":"busybox","type":"apk"}},
            {"vulnerability":{"id":"VULN-3","severity":"High","fix":{"versions":["2.13.4-r4"],"state":"fixed"}},"artifact":{"name":"libxml2","type":"apk"}}
        ]}"#,
        );
        assert_eq!(report.serious().len(), 3);
        assert_eq!(report.serious_fixable(), 1);
        assert!(report.details[&("VULN-1".to_string(), "libexpat".to_string())].fixed_in.is_empty());
    }

    #[test]
    fn reads_exploitation_scores_and_descriptions() {
        let report = parsed(ENRICHED);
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

    pub fn stub(root: &Path, body: &str) -> Variables {
        let (binary, cache) = (tool(root, NAME, body), root.join("cache"));
        std::fs::create_dir_all(&cache).unwrap();
        Variables::new(move |name| {
            let path = match name {
                "GRYPE_PATH" => &binary,
                "GRYPE_DB_CACHE_DIR" => &cache,
                _ => return None,
            };
            Some(path.display().to_string())
        })
    }

    fn scanner(root: &Path, body: &str) -> Grype {
        Grype::new(&stub(root, body), root.join("scans"))
    }

    fn limited(program: PathBuf, scratch: PathBuf, limit: usize) -> Box<dyn Scanner> {
        let variables = Variables::new(move |name| (name == "GRYPE_PATH").then(|| program.display().to_string()));
        let mut scanner = Grype::new(&variables, scratch);
        scanner.program.limit = limit;
        Box::new(scanner)
    }

    #[tokio::test]
    async fn it_keeps_the_contract_of_a_scanner() {
        keeps_the_contract(Samples { scanner: limited, reports: &[ENRICHED], gone: GONE, unreachable: UNREACHABLE }).await;
    }

    #[test]
    fn stored_reports_are_read_like_its_own() {
        let root = tempfile::tempdir().unwrap();
        let scanner = scanner(root.path(), "exit 3");
        let expected = enriched();
        for report in [scanner.read(ENRICHED).unwrap().unwrap(), parsed(ENRICHED)] {
            assert_eq!((&report.findings, &report.details), (&expected.findings, &expected.details));
        }
        assert!(scanner.read(r#"{"matches":null}"#).unwrap().unwrap().findings.is_empty());
        assert!(scanner.read("{}").unwrap().is_none());
        assert_eq!(scanner.read(r#"{"matches":"none"}"#).unwrap_err().to_string(), "invalid type: string \"none\", expected a sequence at line 1 column 17");
    }

    fn used(root: &Path) -> PathBuf {
        PathBuf::from(std::fs::read_to_string(root.join("used")).unwrap().trim())
    }

    #[tokio::test]
    async fn scans_use_their_own_scratch_directory_and_skip_database_updates() {
        let root = tempfile::tempdir().unwrap();
        let scanner = scanner(
            root.path(),
            r#"[ "$GRYPE_DB_AUTO_UPDATE" = false ] || exit 3
touch "$TMPDIR/layer"
echo "$TMPDIR" > "$(dirname "$0")/used"
echo '{"matches":[]}'"#,
        );
        let report = scanner.scan("docker.io/library/alpine:3", WAIT).await.unwrap();
        assert!(report.findings.is_empty());
        let scratch = used(root.path());
        assert_eq!(scratch.parent(), Some(root.path().join("scans").as_path()));
        let name = scratch.file_name().unwrap().to_string_lossy().into_owned();
        let (process, number) = name.split_once('-').expect("the directory is named after the process and the scan");
        assert_eq!(process, std::process::id().to_string());
        assert!(number.parse::<u64>().is_ok(), "{name}");
        assert!(!scratch.exists());
        scanner.scan("docker.io/library/alpine:3", WAIT).await.unwrap();
        assert_ne!(used(root.path()), scratch);
    }

    #[tokio::test]
    async fn a_scan_lists_the_installed_packages() {
        let list = |text: &str| {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join("list"), text).unwrap();
            let copy = r#"for argument; do case "$argument" in cyclonedx-json=*) cp "$(dirname "$0")/list" "${argument#*=}";; esac; done; echo '{"matches":[]}'"#;
            let mut scanner = scanner(root.path(), copy);
            scanner.program.limit = LISTING.len();
            (root, scanner)
        };
        let (_root, listing) = list(LISTING);
        let installed = listing.scan("docker.io/library/alpine:3", WAIT).await.unwrap().installed;
        assert_eq!((installed.system.as_str(), installed.packages.len()), ("Alpine 3.24", 2));
        for text in ["", "not json", &format!("{LISTING} ")] {
            let (_root, listing) = list(text);
            assert_eq!(listing.scan("docker.io/library/alpine:3", WAIT).await.unwrap().installed, Installed::default(), "{text}");
        }
        let root = tempfile::tempdir().unwrap();
        let silent = scanner(root.path(), r#"echo '{"matches":[]}'"#);
        assert_eq!(silent.scan("docker.io/library/alpine:3", WAIT).await.unwrap().installed, Installed::default());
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
        let scanner = scanner(root.path(), r#"cat "$(dirname "$0")/$(cat "$(dirname "$0")/mode")" >&2
exit 1"#);
        let reference = "ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73";
        std::fs::write(root.path().join("mode"), "gone").unwrap();
        let error = scanner.scan(reference, WAIT).await.unwrap_err();
        assert!(gone(&error).is_some());
        assert!(unavailable(&error).is_none());
        assert_eq!(
            error.to_string(),
            "grype failed on ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: [0002] ERROR failed to catalog: errors occurred attempting to resolve 'ghcr.io/nginxinc/nginx-unprivileged:1.27.4-alpine@sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73': - oci-registry: failed to get image descriptor from registry: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73: MANIFEST_UNKNOWN: manifest unknown - oci-model: failed to fetch descriptor: GET https://ghcr.io/v2/nginxinc/nginx-unprivileged/manifests/sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73…"
        );
        assert!(gone(&error.context("ImageBump options")).is_some());
        std::fs::write(root.path().join("mode"), "offline").unwrap();
        let error = scanner.scan(reference, WAIT).await.unwrap_err();
        assert!(gone(&error).is_none());
        assert!(error.to_string().ends_with("connect: network is unreachable - oci-model: failed to fetch descriptor: Get \"https://ghcr.io/v2/\": dial tcp: lookup ghcr.io on api-address: dial udp api-address: connect: network is unreachable"), "{error}");
    }

    #[tokio::test]
    async fn failed_scans_report_the_grype_error() {
        let root = tempfile::tempdir().unwrap();
        let scanner = scanner(
            root.path(),
            r#"for arg in "$@"; do [ "$arg" = --quiet ] && exit 3; done
printf '[0002] ERROR failed to catalog:\n  - oci-registry: UNAUTHORIZED: authentication required\n' >&2
exit 1"#,
        );
        let error = scanner.scan("ghcr.io/example/private:1", WAIT).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "grype failed on ghcr.io/example/private:1: [0002] ERROR failed to catalog: - oci-registry: UNAUTHORIZED: authentication required"
        );
        assert!(gone(&error).is_none());
    }

    #[tokio::test]
    async fn killed_scans_leave_no_files_behind() {
        let root = tempfile::tempdir().unwrap();
        let scanner = scanner(root.path(), r#"touch "$TMPDIR/layer"; echo "$TMPDIR" > "$(dirname "$0")/used"; exec sleep 5"#);
        let error = scanner.scan("docker.io/library/alpine:3", Duration::from_secs(1)).await.unwrap_err();
        assert!(error.chain().any(|cause| cause.is::<tokio::time::error::Elapsed>()));
        assert!(!used(root.path()).exists());
    }

    #[tokio::test]
    async fn failed_database_updates_remove_partial_downloads() {
        let root = tempfile::tempdir().unwrap();
        let cache = root.path().join("cache");
        std::fs::create_dir_all(cache.join("6")).unwrap();
        std::fs::create_dir_all(cache.join("grype-db-download123")).unwrap();
        let database = scanner(
            root.path(),
            r#"[ "$1 $2" = "db update" ] || exit 3
mkdir "$(dirname "$0")/cache/grype-db-download456"
echo "network down" >&2
exit 1"#,
        );
        let error = database.refresh().await.unwrap_err();
        assert_eq!(error.to_string(), "grype db update failed: network down");
        assert!(!database.installed().await);
        std::fs::write(cache.join("6").join(DATABASE_FILE), b"").unwrap();
        assert!(database.installed().await);
        assert!(Grype { cache: None, ..database }.installed().await);
        let left: Vec<String> = std::fs::read_dir(&cache).unwrap().map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(left, vec!["6".to_string()]);
    }
}
