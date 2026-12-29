use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use kube::Resource;
use kube::api::{Api, ApiResource, DynamicObject, GetParams, GroupVersionKind, ListParams, ObjectMeta};
use kube::core::ObjectList;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use serde_json::value::RawValue;
use tracing::warn;

use super::{Observed, Source};
use crate::api::{FailedControl, Finding, FindingSpec, FindingType, FixPath, ImageTarget, ObjectRef, RemediationPolicy, Severities, Target, WorkloadRef, slug};
use crate::base::Cluster;
use crate::modules::scanners::{Scanner, Scans};
use crate::tools::body::capped;
use crate::tools::engine::PATCHED_SUFFIX;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;
use crate::tools::work;
use crate::tools::workload::{self, BUILTIN, Builtin};

pub const SOURCE: &str = "kubescape";
const GROUP: &str = "spdx.softwarecomposition.kubescape.io";
const VERSION: &str = "v1beta1";
const FULL_SPEC: &str = "fullSpec";
const PAGE_SIZE: u32 = 100;
const MAX_PAGES: usize = 500;
const COMPLETE_SCAN: usize = 10;
const SUMMARY_KIND: &str = "VulnerabilityManifestSummary";
const SUMMARIES: &str = "vulnerabilitymanifestsummaries";
const MANIFEST_KIND: &str = "VulnerabilityManifest";
const MANIFESTS: &str = "vulnerabilitymanifests";
const MAX_MANIFEST_BYTES: usize = 32 << 20;
const STATUS: &str = "kubescape.io/status";
const READY: &str = "ready";
const SCAN_KIND: &str = "WorkloadConfigurationScan";
const IMAGE_TAG: &str = "kubescape.io/image-tag";
const IMAGE_ID: &str = "kubescape.io/image-id";
const API_GROUP: &str = "kubescape.io/workload-api-group";
const API_VERSION: &str = "kubescape.io/workload-api-version";
const KIND: &str = "kubescape.io/workload-kind";
const NAME: &str = "kubescape.io/workload-name";
const NAMESPACE: &str = "kubescape.io/workload-namespace";
const CONTAINER: &str = "kubescape.io/workload-container-name";
const RESOURCE_CONTROLS: [&str; 7] = ["C-0004", "C-0009", "C-0050", "C-0268", "C-0269", "C-0270", "C-0271"];
const CONTAINER_LISTS: [&str; 3] = ["containers", "initContainers", "ephemeralContainers"];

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

async fn list(cluster: &Cluster, kind: &str, plural: &str, selector: Option<&str>) -> anyhow::Result<Vec<DynamicObject>> {
    let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, kind), plural);
    let mut items = Vec::new();
    let mut token: Option<String> = None;
    let mut seen = BTreeSet::new();
    for _ in 0..MAX_PAGES {
        let mut request = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(selector, token.as_deref()))?;
        *request.uri_mut() = full_spec(&request.uri().to_string()).parse()?;
        let page: ObjectList<DynamicObject> = cluster.client.request(request).await.map_err(|error| storage_error(error, plural))?;
        items.extend(page.items);
        match page.metadata.continue_.filter(|next| !next.is_empty()) {
            None => return Ok(items),
            Some(next) if !seen.insert(next.clone()) => bail!("listing Kubescape {plural}: the storage returned the same page twice"),
            Some(next) => token = Some(next),
        }
    }
    bail!("listing Kubescape {plural}: there are more than {} objects", MAX_PAGES * PAGE_SIZE as usize)
}

async fn scanned(cluster: &Cluster, scans: &Scans, policy: &RemediationPolicy, findings: &[Finding], image: &ImageRef) -> anyhow::Result<Option<Report>> {
    for summary in summaries_of(findings, image) {
        let Some(namespace) = summary.namespace.as_deref() else {
            continue;
        };
        let read = api(cluster, SUMMARY_KIND, SUMMARIES, namespace).get_opt(&summary.name).await;
        let Some(found) = read.with_context(|| format!("read the Kubescape summary {namespace}/{}", summary.name))? else {
            continue;
        };
        let Some(all) = spec::<SummarySpec>(&found).map(|spec| spec.vulnerabilities_ref.all).filter(|all| !all.name.is_empty()) else {
            continue;
        };
        let namespace = if all.namespace.is_empty() { namespace } else { all.namespace.as_str() };
        if let Some(report) = manifest(cluster, scans, policy, namespace, &all.name, image).await? {
            return Ok(Some(report));
        }
    }
    Ok(None)
}

fn summaries_of<'a>(findings: &'a [Finding], image: &ImageRef) -> Vec<&'a ObjectRef> {
    findings
        .iter()
        .filter(|finding| finding.spec.source == SOURCE)
        .filter(|finding| finding.spec.image.as_ref().and_then(|found| ImageRef::parse(&found.to_string())).is_some_and(|found| same_digest(&found, image)))
        .flat_map(|finding| &finding.spec.source_refs)
        .filter(|reference| reference.kind == SUMMARY_KIND)
        .collect()
}

fn same_digest(found: &ImageRef, wanted: &ImageRef) -> bool {
    found.name() == wanted.name() && found.digest.is_some() && found.digest == wanted.digest
}

fn api(cluster: &Cluster, kind: &str, plural: &str, namespace: &str) -> Api<DynamicObject> {
    Api::namespaced_with(cluster.client.clone(), namespace, &ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, kind), plural))
}

async fn manifest(cluster: &Cluster, scans: &Scans, policy: &RemediationPolicy, namespace: &str, name: &str, image: &ImageRef) -> anyhow::Result<Option<Report>> {
    let what = || format!("read the Kubescape vulnerability manifest {namespace}/{name}");
    let request = kube::core::Request::new(api(cluster, MANIFEST_KIND, MANIFESTS, namespace).resource_url()).get(name, &GetParams::default()).with_context(what)?;
    let body = match cluster.client.request_stream(request).await {
        Ok(body) => body,
        Err(kube::Error::Api(status)) if status.is_not_found() => return Ok(None),
        Err(error) => return Err(error).with_context(what),
    };
    let body = capped(body, MAX_MANIFEST_BYTES).await.with_context(what)?;
    let body = body.with_context(|| format!("the Kubescape vulnerability manifest {name} is larger than {} MiB", MAX_MANIFEST_BYTES >> 20))?;
    let (scanner, image) = (scans.scanner(policy.spec.scanner.kind).await, image.clone());
    work::heavy(move || stored(&body, scanner.as_ref(), &image)).await?.with_context(|| format!("the Kubescape vulnerability manifest {name} is unreadable"))
}

fn stored(body: &[u8], scanner: &dyn Scanner, image: &ImageRef) -> anyhow::Result<Option<Report>> {
    let manifest: Manifest = serde_json::from_slice(body)?;
    let report = manifest.spec.payload.map(|payload| scanner.read(payload.get())).transpose()?.flatten();
    Ok(report.filter(|_| manifest.scans(image)))
}

#[derive(Deserialize)]
struct Manifest<'a> {
    metadata: ObjectMeta,
    #[serde(default, borrow)]
    spec: ManifestSpec<'a>,
}

#[derive(Default, Deserialize)]
struct ManifestSpec<'a> {
    #[serde(borrow)]
    payload: Option<&'a RawValue>,
}

impl Manifest<'_> {
    fn scans(&self, image: &ImageRef) -> bool {
        let Some(annotations) = &self.metadata.annotations else {
            return false;
        };
        let ready = annotations.get(STATUS).is_some_and(|status| status == READY);
        ready && image_of(annotations).is_some_and(|scanned| same_digest(&scanned, image))
    }
}

fn page_params(selector: Option<&str>, token: Option<&str>) -> ListParams {
    let mut params = ListParams::default().limit(PAGE_SIZE);
    if let Some(selector) = selector {
        params = params.labels(selector);
    }
    if let Some(token) = token {
        params = params.continue_token(token);
    }
    params
}

fn full_spec(uri: &str) -> String {
    let separator = if uri.contains('?') { '&' } else { '?' };
    format!("{uri}{separator}resourceVersion={FULL_SPEC}")
}

fn storage_error(error: kube::Error, plural: &str) -> anyhow::Error {
    match error {
        kube::Error::Api(status) if status.is_not_found() => anyhow!("Kubescape storage is not installed: the {GROUP}/{VERSION} API does not serve {plural}"),
        error => anyhow::Error::new(error).context(format!("listing Kubescape {plural}")),
    }
}

fn workload_selector() -> String {
    let kinds: Vec<&str> = BUILTIN.iter().map(|known| known.kind).collect();
    format!("{KIND} in ({})", kinds.join(","))
}

fn spec<T: DeserializeOwned>(object: &DynamicObject) -> Option<T> {
    match T::deserialize(object.data.get("spec")?) {
        Ok(spec) => Some(spec),
        Err(error) => {
            warn!(name = object.metadata.name.as_deref().unwrap_or_default(), error = %error, "unreadable Kubescape object skipped");
            None
        }
    }
}

fn nullable<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn reference(object: &DynamicObject, kind: &str) -> ObjectRef {
    ObjectRef {
        api_version: format!("{GROUP}/{VERSION}"),
        kind: kind.into(),
        namespace: object.metadata.namespace.clone(),
        name: object.metadata.name.clone().unwrap_or_default(),
    }
}

fn workload_of(labels: &BTreeMap<String, String>) -> Option<WorkloadRef> {
    let label = |key: &str| labels.get(key).filter(|value| !value.is_empty()).cloned();
    let kind = label(KIND)?;
    let known = Builtin::named(&kind);
    let api_version = match (label(API_GROUP), label(API_VERSION)) {
        (Some(group), Some(version)) => format!("{group}/{version}"),
        (None, Some(version)) => version,
        (_, None) => known.map(|known| known.api_version.to_string()).unwrap_or_default(),
    };
    Some(WorkloadRef {
        api_version,
        kind: known.map(|known| known.kind.to_string()).unwrap_or(kind),
        namespace: label(NAMESPACE).unwrap_or_default(),
        name: label(NAME)?,
        container: label(CONTAINER),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SummarySpec {
    severities: SeverityCounters,
    vulnerabilities_ref: References,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct References {
    all: Reference,
    relevant: Reference,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Reference {
    name: String,
    namespace: String,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct SeverityCounters {
    critical: Counter,
    high: Counter,
    medium: Counter,
    low: Counter,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Counter {
    all: u32,
    relevant: u32,
}

struct Summary {
    image: ImageRef,
    workload: WorkloadRef,
    severities: Severities,
    reference: ObjectRef,
}

fn vulnerabilities(objects: &[DynamicObject], patched_prefix: Option<&str>) -> Vec<Observed> {
    let mut images: BTreeMap<ImageTarget, Vec<Summary>> = BTreeMap::new();
    for summary in objects.iter().filter_map(summary_of) {
        images.entry(image_target(&summary.image)).or_default().push(summary);
    }
    images.into_iter().filter_map(|(image, summaries)| vulnerability_finding(image, &summaries, patched_prefix)).collect()
}

fn summary_of(object: &DynamicObject) -> Option<Summary> {
    let image = image_of(object.metadata.annotations.as_ref()?)?;
    let workload = workload_of(object.metadata.labels.as_ref()?)?;
    let found = spec::<SummarySpec>(object)?;
    let relevancy = !found.vulnerabilities_ref.relevant.name.is_empty();
    let counters = found.severities;
    Some(Summary {
        image,
        workload,
        severities: Severities {
            critical: counters.critical.all,
            high: counters.high.all,
            medium: counters.medium.all,
            low: counters.low.all,
            relevant_critical: relevancy.then_some(counters.critical.relevant),
            relevant_high: relevancy.then_some(counters.high.relevant),
        },
        reference: reference(object, SUMMARY_KIND),
    })
}

fn image_of(annotations: &BTreeMap<String, String>) -> Option<ImageRef> {
    let tagged = annotations.get(IMAGE_TAG).and_then(|text| ImageRef::parse(text));
    let pinned = annotations.get(IMAGE_ID).and_then(|text| ImageRef::parse(text));
    match tagged {
        Some(tagged) => {
            let digest = pinned.and_then(|pinned| pinned.digest).or_else(|| tagged.digest.clone());
            Some(ImageRef { digest, ..tagged })
        }
        None => pinned,
    }
}

fn image_target(image: &ImageRef) -> ImageTarget {
    ImageTarget { name: image.name(), tag: image.tag.clone(), digest: image.digest.clone() }
}

fn vulnerability_finding(image: ImageTarget, summaries: &[Summary], patched_prefix: Option<&str>) -> Option<Observed> {
    let first = summaries.first()?;
    let severities = summaries.iter().map(|summary| summary.severities.clone()).reduce(|found, next| highest(found, &next)).unwrap_or_default();
    let patched = upstream(&first.image, patched_prefix).is_some();
    if severities.critical == 0 && severities.high == 0 && !patched {
        return None;
    }
    let repository = repository(&first.image, patched_prefix);
    let workloads: BTreeSet<WorkloadRef> = summaries.iter().map(|summary| summary.workload.clone()).collect();
    let references: BTreeSet<ObjectRef> = summaries.iter().map(|summary| summary.reference.clone()).collect();
    Some(Observed {
        name: image_finding_name(&image),
        target: Target::image(&repository),
        spec: FindingSpec {
            source: SOURCE.into(),
            kind: FindingType::Vulnerability,
            image: Some(image),
            workloads: workloads.into_iter().collect(),
            severities,
            controls: Vec::new(),
            source_refs: references.into_iter().collect(),
        },
    })
}

fn highest(found: Severities, next: &Severities) -> Severities {
    Severities {
        critical: found.critical.max(next.critical),
        high: found.high.max(next.high),
        medium: found.medium.max(next.medium),
        low: found.low.max(next.low),
        relevant_critical: found.relevant_critical.zip(next.relevant_critical).map(|(left, right)| left.max(right)),
        relevant_high: found.relevant_high.zip(next.relevant_high).map(|(left, right)| left.max(right)),
    }
}

fn repository(image: &ImageRef, patched_prefix: Option<&str>) -> String {
    upstream(image, patched_prefix).map(|upstream| upstream.name()).unwrap_or_else(|| image.name())
}

fn upstream(image: &ImageRef, patched_prefix: Option<&str>) -> Option<ImageRef> {
    let prefix = format!("{}/", patched_prefix?.trim_end_matches('/'));
    image.tag.as_deref().filter(|tag| tag.ends_with(PATCHED_SUFFIX))?;
    ImageRef::parse(image.name().strip_prefix(&prefix)?)
}

fn image_finding_name(image: &ImageTarget) -> String {
    let short = image.name.rsplit('/').next().unwrap_or(&image.name);
    let base = match &image.tag {
        Some(tag) => format!("{short}:{tag}"),
        None => short.to_string(),
    };
    format!("kubescape-{}", slug(&base, &image.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Low,
    Medium,
    High,
    Critical,
}

impl Level {
    fn parse(text: &str) -> Option<Level> {
        [Level::Low, Level::Medium, Level::High, Level::Critical].into_iter().find(|level| level.name().eq_ignore_ascii_case(text.trim()))
    }

    fn from_score(score: f64) -> Option<Level> {
        match score {
            score if score >= 9.0 => Some(Level::Critical),
            score if score >= 7.0 => Some(Level::High),
            score if score >= 4.0 => Some(Level::Medium),
            score if score >= 1.0 => Some(Level::Low),
            _ => None,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Level::Low => "Low",
            Level::Medium => "Medium",
            Level::High => "High",
            Level::Critical => "Critical",
        }
    }
}

fn minimum_severity(text: &str) -> anyhow::Result<Level> {
    Level::parse(text).ok_or_else(|| anyhow!("postureMinimumSeverity {text:?} is not Low, Medium, High or Critical"))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScanSpec {
    #[serde(deserialize_with = "nullable")]
    controls: BTreeMap<String, ScannedControl>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScannedControl {
    #[serde(rename = "controlID")]
    id: String,
    name: String,
    severity: ControlSeverity,
    status: ScanStatus,
    #[serde(deserialize_with = "nullable")]
    rules: Vec<ScannedRule>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct ControlSeverity {
    severity: String,
    score_factor: f64,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScanStatus {
    status: String,
}

impl ScanStatus {
    fn failed(&self) -> bool {
        self.status.eq_ignore_ascii_case("failed")
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ScannedRule {
    status: ScanStatus,
    #[serde(deserialize_with = "nullable")]
    paths: Vec<RulePath>,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct RulePath {
    failed_path: String,
    fix_path: String,
    fix_path_value: String,
}

struct Scan {
    workload: WorkloadRef,
    controls: Vec<FailedControl>,
    reference: ObjectRef,
}

async fn posture(cluster: &Cluster, objects: &[DynamicObject], minimum: Level, seccomp_default: bool) -> Vec<Observed> {
    let mut observed = Vec::new();
    for scan in objects.iter().filter_map(|object| scan_of(object, minimum)).filter_map(|scan| node_defaults(scan, seccomp_default)) {
        let live = if names_containers(&scan.controls) { workload::readable(&cluster.client, &scan.workload).await } else { None };
        observed.push(posture_finding(scan, live.as_ref()));
    }
    observed
}

fn scan_of(object: &DynamicObject, minimum: Level) -> Option<Scan> {
    let workload = workload_of(object.metadata.labels.as_ref()?)?;
    Builtin::named(&workload.kind)?;
    let spec = spec::<ScanSpec>(object)?;
    if spec.controls.len() < COMPLETE_SCAN {
        return None;
    }
    let controls: Vec<FailedControl> = spec.controls.into_iter().filter_map(|(key, control)| failed_control(key, control, minimum)).collect();
    (!controls.is_empty()).then(|| Scan { workload, controls, reference: reference(object, SCAN_KIND) })
}

fn failed_control(key: String, control: ScannedControl, minimum: Level) -> Option<FailedControl> {
    if !control.status.failed() {
        return None;
    }
    let level = Level::parse(&control.severity.severity).or_else(|| Level::from_score(control.severity.score_factor))?;
    if level < minimum {
        return None;
    }
    let id = if control.id.is_empty() { key } else { control.id };
    let fixes = fixes(&control.rules);
    if resource_control(&id, &fixes) {
        return None;
    }
    Some(FailedControl { id, name: control.name, severity: level.name().into(), container: None, fixes })
}

fn fixes(rules: &[ScannedRule]) -> Vec<FixPath> {
    let mut fixes: Vec<FixPath> = rules.iter().filter(|rule| rule.status.failed()).flat_map(|rule| &rule.paths).filter_map(fix).collect();
    fixes.sort_by(|left, right| (&left.path, &left.value).cmp(&(&right.path, &right.value)));
    fixes.dedup();
    fixes
}

fn fix(path: &RulePath) -> Option<FixPath> {
    if !path.fix_path.is_empty() {
        return Some(FixPath { path: path.fix_path.clone(), value: path.fix_path_value.clone() });
    }
    (!path.failed_path.is_empty()).then(|| FixPath { path: path.failed_path.clone(), value: String::new() })
}

fn node_defaults(mut scan: Scan, seccomp_default: bool) -> Option<Scan> {
    if seccomp_default {
        scan.controls.retain(|control| !seccomp_control(&control.fixes));
    }
    (!scan.controls.is_empty()).then_some(scan)
}

fn seccomp_control(fixes: &[FixPath]) -> bool {
    !fixes.is_empty() && fixes.iter().all(|fix| fix.path.contains(".seccompProfile"))
}

fn resource_control(id: &str, fixes: &[FixPath]) -> bool {
    RESOURCE_CONTROLS.contains(&id)
        || (!fixes.is_empty() && fixes.iter().all(|fix| fix.path.contains(".resources.limits") || fix.path.contains(".resources.requests")))
}

fn names_containers(controls: &[FailedControl]) -> bool {
    controls.iter().flat_map(|control| &control.fixes).any(|fix| container_path(&fix.path).is_some())
}

fn posture_finding(scan: Scan, live: Option<&Value>) -> Observed {
    let target = Target::workload(scan.workload.clone());
    Observed {
        name: format!("kubescape-posture-{}", target.slug()),
        target,
        spec: FindingSpec {
            source: SOURCE.into(),
            kind: FindingType::Posture,
            image: None,
            workloads: vec![scan.workload],
            severities: Severities::default(),
            controls: scan.controls.into_iter().map(|control| with_container(control, live)).collect(),
            source_refs: vec![scan.reference],
        },
    }
}

fn with_container(control: FailedControl, live: Option<&Value>) -> FailedControl {
    let container = live.and_then(|live| container_of(&control.fixes, live));
    FailedControl { container, ..control }
}

fn container_of(fixes: &[FixPath], live: &Value) -> Option<String> {
    let names: BTreeSet<String> = fixes.iter().map(|fix| container_at(&fix.path, live)).collect::<Option<_>>()?;
    match names.len() {
        1 => names.into_iter().next(),
        _ => None,
    }
}

fn container_at(path: &str, live: &Value) -> Option<String> {
    walk(live, &container_path(path)?)?.get("name")?.as_str().map(str::to_string)
}

fn container_path(path: &str) -> Option<String> {
    let mut segments = Vec::new();
    for segment in path.split('.') {
        segments.push(segment);
        if segment.split_once('[').is_some_and(|(key, _)| CONTAINER_LISTS.contains(&key)) {
            return Some(segments.join("."));
        }
    }
    None
}

fn walk<'a>(value: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(value, |node, segment| match segment.split_once('[') {
        Some((key, index)) => node.get(key)?.get(index.strip_suffix(']')?.parse::<usize>().ok()?),
        None => node.get(segment),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::http::{StatusCode, Uri, header};
    use serde_json::json;

    use super::*;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const OTHER: &str = "sha256:229b0685768aec0adf7f0d9536890c93bcffc06b17336e1c1fdd4372c4c27dca";
    const PREFIX: &str = "ghcr.io/gucio1200/patched";
    const CATALOG: &str = "ghcr.io/example/catalog";

    fn object(value: Value) -> DynamicObject {
        serde_json::from_value(value).unwrap()
    }

    fn summary(namespace: &str, workload: &str, container: &str, image_tag: &str, image_id: &str, critical: u32, high: u32) -> DynamicObject {
        object(json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "VulnerabilityManifestSummary",
            "metadata": {
                "name": format!("deployment-{workload}-{container}"),
                "namespace": namespace,
                "labels": {
                    "kubescape.io/context": "filtered",
                    "kubescape.io/image-id": "ghcr-io-example-catalog-sha256-0f9552bb28711333d",
                    "kubescape.io/workload-api-group": "apps",
                    "kubescape.io/workload-api-version": "v1",
                    "kubescape.io/workload-container-name": container,
                    "kubescape.io/workload-kind": "deployment",
                    "kubescape.io/workload-name": workload,
                    "kubescape.io/workload-namespace": namespace
                },
                "annotations": {
                    "kubescape.io/image-id": image_id,
                    "kubescape.io/image-tag": image_tag,
                    "kubescape.io/wlid": format!("wlid://cluster-home/namespace-{namespace}/deployment-{workload}"),
                    "kubescape.io/workload-container-name": container
                }
            },
            "spec": {
                "severities": {
                    "critical": {"all": critical, "relevant": critical.min(1)},
                    "high": {"all": high},
                    "medium": {"all": 4},
                    "low": {"all": 2},
                    "negligible": {"all": 9},
                    "unknown": {}
                },
                "vulnerabilitiesRef": {
                    "all": {"kind": "vulnerabilitymanifests", "name": "ghcr.io-example-catalog-3.1.0.5799-6346dd", "namespace": "kubescape"},
                    "relevant": {"kind": "vulnerabilitymanifests", "name": format!("deployment-{workload}-{container}-5c4f-8d2e"), "namespace": "kubescape"}
                }
            },
            "status": {}
        }))
    }

    fn fix_path(path: &str, value: &str) -> Value {
        json!({"failedPath": "", "fixPath": path, "fixPathValue": value, "fixCommand": ""})
    }

    fn control(id: &str, name: &str, severity: &str, score: f64, status: &str, paths: Value) -> Value {
        json!({
            "controlID": id,
            "name": name,
            "severity": {"severity": severity, "scoreFactor": score},
            "status": {"status": status, "subStatus": "", "info": ""},
            "rules": [{
                "name": "rule",
                "status": {"status": status, "subStatus": ""},
                "controlConfigurations": null,
                "paths": paths,
                "appliedIgnoreRules": null,
                "relatedResourcesIDs": null
            }]
        })
    }

    fn scan(kind: &str, name: &str, mut controls: Value) -> DynamicObject {
        for index in 0..COMPLETE_SCAN {
            let id = format!("C-9{index:03}");
            controls[id.as_str()] = control(&id, "Passing control", "Low", 1.0, "passed", Value::Null);
        }
        written(kind, name, controls)
    }

    fn written(kind: &str, name: &str, controls: Value) -> DynamicObject {
        let lower = kind.to_ascii_lowercase();
        let group = if kind == "ServiceAccount" { "" } else { "apps" };
        object(json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "WorkloadConfigurationScan",
            "metadata": {
                "name": format!("{lower}-{name}"),
                "namespace": "default",
                "labels": {
                    "kubescape.io/workload-api-group": group,
                    "kubescape.io/workload-api-version": "v1",
                    "kubescape.io/workload-kind": kind,
                    "kubescape.io/workload-name": name,
                    "kubescape.io/workload-namespace": "default"
                },
                "annotations": {"kubescape.io/wlid": format!("wlid://cluster-home/namespace-default/{lower}-{name}")}
            },
            "spec": {"controls": controls, "relatedObjects": null}
        }))
    }

    #[test]
    fn node_seccomp_default_ignores_seccomp_only_controls() {
        let controls = json!({
            "C-0210": control("C-0210", "Set seccomp profile RuntimeDefault", "Medium", 4.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].securityContext.seccompProfile.type", "RuntimeDefault")
            ])),
            "C-0055": control("C-0055", "Linux hardening", "Medium", 4.0, "failed", json!([
                fix_path("spec.template.spec.containers[0].securityContext.seccompProfile.type", "RuntimeDefault"),
                fix_path("spec.template.spec.containers[0].securityContext.capabilities.drop[0]", "ALL")
            ]))
        });
        let found = |controls: &Value| scan_of(&scan("Deployment", "web", controls.clone()), Level::Low).unwrap();
        assert_eq!(ids(&node_defaults(found(&controls), false).unwrap().controls), ["C-0055", "C-0210"]);
        assert_eq!(ids(&node_defaults(found(&controls), true).unwrap().controls), ["C-0055"]);
        let seccomp = json!({"C-0210": controls["C-0210"].clone()});
        assert!(node_defaults(found(&seccomp), true).is_none());
        assert!(node_defaults(found(&seccomp), false).is_some());
    }

    #[test]
    fn scans_still_being_written_are_skipped() {
        let ssh = || json!({"C-0042": control("C-0042", "SSH server running inside container", "Medium", 5.0, "failed", Value::Null)});
        assert!(scan_of(&written("Deployment", "ssh", ssh()), Level::Low).is_none());
        assert_eq!(ids(&scan_of(&scan("Deployment", "ssh", ssh()), Level::Low).unwrap().controls), ["C-0042"]);
    }

    fn web() -> DynamicObject {
        scan(
            "Deployment",
            "web",
            json!({
                "C-0012": control("C-0012", "Applications credentials in configuration files", "High", 8.0, "passed", Value::Null),
                "C-0013": control("C-0013", "Non-root containers", "Medium", 6.0, "failed", json!([
                    fix_path("spec.template.spec.containers[0].securityContext.runAsNonRoot", "true"),
                    fix_path("spec.template.spec.containers[0].securityContext.runAsGroup", "1000")
                ])),
                "C-0017": control("C-0017", "Immutable container filesystem", "Low", 3.0, "failed", json!([
                    fix_path("spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem", "true")
                ])),
                "C-0030": control("C-0030", "Ingress and Egress blocked", "Medium", 6.0, "failed", Value::Null),
                "C-0034": control("C-0034", "Automatic mapping of service account", "Medium", 6.0, "failed", json!([
                    fix_path("spec.template.spec.automountServiceAccountToken", "false")
                ])),
                "C-0057": control("C-0057", "Privileged container", "", 8.0, "failed", json!([
                    {"failedPath": "spec.template.spec.containers[1].securityContext.privileged", "fixPath": "", "fixPathValue": "", "fixCommand": ""}
                ])),
                "C-0270": control("C-0270", "Ensure CPU limits are set", "High", 8.0, "failed", json!([
                    fix_path("spec.template.spec.containers[0].resources.limits.cpu", "YOUR_VALUE")
                ])),
                "C-0271": control("C-0271", "Ensure memory limits are set", "High", 8.0, "failed", json!([
                    fix_path("spec.template.spec.containers[0].resources.limits.memory", "YOUR_VALUE")
                ])),
                "C-0999": control("C-0999", "Ensure ephemeral storage requests are set", "Medium", 5.0, "failed", json!([
                    fix_path("spec.template.spec.containers[1].resources.requests.ephemeral-storage", "YOUR_VALUE")
                ]))
            }),
        )
    }

    fn ids(controls: &[FailedControl]) -> Vec<&str> {
        controls.iter().map(|control| control.id.as_str()).collect()
    }

    #[test]
    fn summaries_without_relevancy_leave_it_unknown() {
        let tag = format!("{CATALOG}:3.1.0.5799");
        let id = format!("{CATALOG}@{DIGEST}");
        let mut unfiltered = summary("store", "catalog", "init", &tag, &id, 1, 5);
        unfiltered.data["spec"]["vulnerabilitiesRef"].as_object_mut().unwrap().remove("relevant");
        let alone = vulnerabilities(std::slice::from_ref(&unfiltered), None);
        assert_eq!((alone[0].spec.severities.relevant_critical, alone[0].spec.severities.relevant_high), (None, None));
        let mixed = vulnerabilities(&[summary("store", "catalog", "app", &tag, &id, 2, 5), unfiltered], None);
        assert_eq!(mixed.len(), 1);
        assert_eq!((mixed[0].spec.severities.critical, mixed[0].spec.severities.relevant_critical), (2, None));
        let filtered = vulnerabilities(&[summary("store", "catalog", "app", &tag, &id, 0, 5)], None);
        assert_eq!((filtered[0].spec.severities.relevant_critical, filtered[0].spec.severities.relevant_high), (Some(0), Some(0)));
    }

    #[test]
    fn same_image_in_two_workloads_is_one_finding() {
        let tag = format!("{CATALOG}:3.1.0.5799");
        let id = format!("{CATALOG}@{DIGEST}");
        let objects = vec![
            summary("store", "catalog", "app", &tag, &id, 2, 5),
            summary("depot", "catalog", "app", &tag, &id, 2, 5),
            summary("store", "catalog", "init", &format!("{tag}@{DIGEST}"), &id, 1, 5),
        ];
        let found = vulnerabilities(&objects, Some(PREFIX));
        assert_eq!(found.len(), 1);
        let finding = &found[0];
        assert_eq!(finding.spec.image, Some(ImageTarget { name: CATALOG.into(), tag: Some("3.1.0.5799".into()), digest: Some(DIGEST.into()) }));
        assert_eq!(finding.target, Target::image(CATALOG));
        assert_eq!(finding.spec.source, "kubescape");
        assert_eq!(finding.spec.kind, FindingType::Vulnerability);
        let workloads: Vec<String> = finding
            .spec
            .workloads
            .iter()
            .map(|workload| format!("{} {} {}/{} {}", workload.api_version, workload.kind, workload.namespace, workload.name, workload.container.as_deref().unwrap_or("-")))
            .collect();
        assert_eq!(workloads, ["apps/v1 Deployment depot/catalog app", "apps/v1 Deployment store/catalog app", "apps/v1 Deployment store/catalog init"]);
        assert_eq!(finding.spec.severities, Severities { critical: 2, high: 5, medium: 4, low: 2, relevant_critical: Some(1), relevant_high: Some(0) });
        assert_eq!(finding.spec.source_refs.len(), 3);
        assert_eq!(
            finding.spec.source_refs[0],
            ObjectRef {
                api_version: "spdx.softwarecomposition.kubescape.io/v1beta1".into(),
                kind: "VulnerabilityManifestSummary".into(),
                namespace: Some("depot".into()),
                name: "deployment-catalog-app".into(),
            }
        );
        assert!(finding.spec.controls.is_empty());
    }

    #[test]
    fn different_digests_of_one_repository_share_the_target() {
        let tag = format!("{CATALOG}:3.1.0.5799");
        let objects = vec![
            summary("store", "catalog", "app", &tag, &format!("{CATALOG}@{DIGEST}"), 1, 0),
            summary("store", "catalog-canary", "app", &tag, &format!("{CATALOG}@{OTHER}"), 1, 0),
        ];
        let found = vulnerabilities(&objects, None);
        assert_eq!(found.len(), 2);
        assert_ne!(found[0].name, found[1].name);
        assert_eq!(found[0].target.slug(), found[1].target.slug());
    }

    #[test]
    fn patched_image_follows_its_upstream_target() {
        let patched = format!("{PREFIX}/{CATALOG}");
        let objects = vec![summary("store", "catalog", "app", &format!("{patched}:3.1.0.5799-patched@{OTHER}"), &format!("{patched}@{OTHER}"), 0, 1)];
        let found = vulnerabilities(&objects, Some(&format!("{PREFIX}/")));
        assert_eq!(found[0].target, Target::image(CATALOG));
        assert_eq!(found[0].target.slug(), Target::image(CATALOG).slug());
        assert_eq!(found[0].spec.image, Some(ImageTarget { name: patched.clone(), tag: Some("3.1.0.5799-patched".into()), digest: Some(OTHER.into()) }));
        assert_eq!(vulnerabilities(&objects, None)[0].target, Target::image(&patched));
        let unpatched_tag = vec![summary("store", "catalog", "app", &format!("{patched}:3.1.0.5799"), &format!("{patched}@{OTHER}"), 0, 1)];
        assert_eq!(vulnerabilities(&unpatched_tag, Some(PREFIX))[0].target, Target::image(&patched));
        let hub = format!("{PREFIX}/docker.io/library/python");
        let python = vec![summary("tools", "python", "app", &format!("{hub}:3.15-alpine-patched"), &format!("{hub}@{DIGEST}"), 3, 0)];
        assert_eq!(vulnerabilities(&python, Some(PREFIX))[0].target, Target::image("docker.io/library/python"));
    }

    #[test]
    fn images_without_serious_vulnerabilities_are_skipped() {
        let tag = "python:3.15-alpine";
        let id = format!("docker.io/library/python@{DIGEST}");
        let mut stub = summary("tools", "stub", "app", tag, &id, 4, 4);
        stub.metadata.annotations = Some([("kubescape.io/status".to_string(), "too-large".to_string())].into());
        let mut registry_scan = summary("kubescape", "registry", "app", tag, &id, 4, 4);
        registry_scan.metadata.labels = Some(BTreeMap::new());
        let objects = vec![summary("tools", "python", "app", tag, &id, 0, 0), stub, registry_scan];
        assert!(vulnerabilities(&objects, None).is_empty());
        let serious = vulnerabilities(&[summary("tools", "python", "app", tag, &id, 0, 1)], None);
        assert_eq!(serious[0].spec.image.as_ref().map(|image| image.name.as_str()), Some("docker.io/library/python"));
        let patched = format!("{PREFIX}/docker.io/library/python");
        let clean_patched = vec![summary("tools", "python", "app", &format!("{patched}:3.15-alpine-patched"), &format!("{patched}@{DIGEST}"), 0, 0)];
        assert!(vulnerabilities(&clean_patched, None).is_empty());
        let kept = vulnerabilities(&clean_patched, Some(PREFIX));
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].target, Target::image("docker.io/library/python"));
    }

    #[test]
    fn workload_labels_are_normalized() {
        let labels: BTreeMap<String, String> = [(KIND, "cronjob"), (NAME, "backup"), (NAMESPACE, "database"), (CONTAINER, "dump")]
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        let workload = workload_of(&labels).unwrap();
        assert_eq!(
            workload,
            WorkloadRef { api_version: "batch/v1".into(), kind: "CronJob".into(), namespace: "database".into(), name: "backup".into(), container: Some("dump".into()) }
        );
        let mut custom = labels.clone();
        custom.insert(KIND.into(), "rollout".into());
        custom.insert(API_GROUP.into(), "argoproj.io".into());
        custom.insert(API_VERSION.into(), "v1alpha1".into());
        let workload = workload_of(&custom).unwrap();
        assert_eq!((workload.api_version.as_str(), workload.kind.as_str()), ("argoproj.io/v1alpha1", "rollout"));
        custom.remove(NAME);
        assert!(workload_of(&custom).is_none());
    }

    #[test]
    fn posture_keeps_failed_controls_at_or_above_the_minimum() {
        let account = scan("ServiceAccount", "default", json!({"C-0034": control("C-0034", "Automatic mapping of service account", "Medium", 6.0, "failed", Value::Null)}));
        let clean = scan("Deployment", "clean", json!({"C-0012": control("C-0012", "Applications credentials in configuration files", "High", 8.0, "passed", Value::Null)}));
        let empty = object(json!({
            "metadata": {"name": "deployment-empty", "namespace": "default", "labels": {KIND: "Deployment", NAME: "empty", NAMESPACE: "default"}},
            "spec": {"controls": null, "relatedObjects": null}
        }));
        let objects = [web(), account, clean, empty];
        let found: Vec<Observed> = objects.iter().filter_map(|object| scan_of(object, Level::Medium)).map(|scan| posture_finding(scan, None)).collect();
        assert_eq!(found.len(), 1);
        let finding = &found[0];
        assert_eq!(ids(&finding.spec.controls), ["C-0013", "C-0030", "C-0034", "C-0057"]);
        assert_eq!(finding.spec.controls[3].severity, "High");
        assert_eq!(finding.spec.controls[0].severity, "Medium");
        assert_eq!(finding.spec.controls[0].name, "Non-root containers");
        assert_eq!(finding.spec.kind, FindingType::Posture);
        assert_eq!(finding.spec.image, None);
        assert_eq!(finding.spec.severities, Severities::default());
        let workload = WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "default".into(), name: "web".into(), container: None };
        assert_eq!(finding.spec.workloads, vec![workload.clone()]);
        assert_eq!(finding.target, Target::workload(workload));
        assert_eq!(finding.spec.source_refs[0].kind, "WorkloadConfigurationScan");
        assert_eq!(finding.spec.source_refs[0].name, "deployment-web");
        assert_eq!(ids(&scan_of(&web(), Level::Low).unwrap().controls), ["C-0013", "C-0017", "C-0030", "C-0034", "C-0057"]);
        assert_eq!(ids(&scan_of(&web(), Level::High).unwrap().controls), ["C-0057"]);
        assert!(scan_of(&web(), Level::Critical).is_none());
    }

    #[test]
    fn fix_paths_and_containers_come_from_rule_paths() {
        let live = json!({"spec": {"template": {"spec": {"initContainers": [{"name": "init"}], "containers": [{"name": "app"}, {"name": "sidecar"}]}}}});
        let finding = posture_finding(scan_of(&web(), Level::Medium).unwrap(), Some(&live));
        let control = |id: &str| finding.spec.controls.iter().find(|control| control.id == id).unwrap();
        assert_eq!(
            control("C-0013").fixes,
            vec![
                FixPath { path: "spec.template.spec.containers[0].securityContext.runAsGroup".into(), value: "1000".into() },
                FixPath { path: "spec.template.spec.containers[0].securityContext.runAsNonRoot".into(), value: "true".into() },
            ]
        );
        assert_eq!(control("C-0013").container.as_deref(), Some("app"));
        assert_eq!(control("C-0057").fixes, vec![FixPath { path: "spec.template.spec.containers[1].securityContext.privileged".into(), value: String::new() }]);
        assert_eq!(control("C-0057").container.as_deref(), Some("sidecar"));
        assert_eq!(control("C-0034").fixes, vec![FixPath { path: "spec.template.spec.automountServiceAccountToken".into(), value: "false".into() }]);
        assert_eq!(control("C-0034").container, None);
        assert!(control("C-0030").fixes.is_empty());
        assert_eq!(control("C-0030").container, None);
        let unresolved = posture_finding(scan_of(&web(), Level::Medium).unwrap(), None);
        assert!(unresolved.spec.controls.iter().all(|control| control.container.is_none()));
        let both = [
            FixPath { path: "spec.template.spec.containers[0].securityContext.privileged".into(), value: "false".into() },
            FixPath { path: "spec.template.spec.containers[1].securityContext.privileged".into(), value: "false".into() },
        ];
        assert_eq!(container_of(&both, &live), None);
        assert_eq!(container_at("spec.template.spec.initContainers[0].securityContext.runAsNonRoot", &live).as_deref(), Some("init"));
        assert_eq!(container_at("spec.template.spec.containers[5].securityContext.runAsNonRoot", &live), None);
        let cronjob = json!({"spec": {"jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "backup"}]}}}}}});
        assert_eq!(container_at("spec.jobTemplate.spec.template.spec.containers[0].securityContext.runAsNonRoot", &cronjob).as_deref(), Some("backup"));
        assert!(names_containers(&finding.spec.controls));
    }

    #[test]
    fn finding_names_are_stable() {
        let image = ImageTarget { name: CATALOG.into(), tag: Some("3.1.0.5799".into()), digest: Some(DIGEST.into()) };
        assert_eq!(image_finding_name(&image), "kubescape-catalog-3-1-0-5799-7f30d9bc16");
        assert_eq!(image_finding_name(&image), format!("kubescape-{}", slug("catalog:3.1.0.5799", &format!("{CATALOG}:3.1.0.5799@{DIGEST}"))));
        assert_ne!(image_finding_name(&image), image_finding_name(&ImageTarget { digest: Some(OTHER.into()), ..image.clone() }));
        assert!(image_finding_name(&ImageTarget { tag: None, ..image.clone() }).starts_with("kubescape-catalog-"));
        let finding = posture_finding(scan_of(&web(), Level::Medium).unwrap(), None);
        assert_eq!(finding.name, "kubescape-posture-default-web-a16d562268");
        assert_eq!(finding.name, format!("kubescape-posture-{}", slug("default-web", "apps/v1/Deployment/default/web")));
        assert_eq!(finding.name, format!("kubescape-posture-{}", finding.target.slug()));
    }

    #[test]
    fn severity_levels_follow_kubescape() {
        assert_eq!(Level::parse("high"), Some(Level::High));
        assert_eq!(Level::parse(" Critical "), Some(Level::Critical));
        assert_eq!(Level::parse("Negligible"), None);
        assert_eq!(Level::from_score(9.0), Some(Level::Critical));
        assert_eq!(Level::from_score(8.9), Some(Level::High));
        assert_eq!(Level::from_score(4.0), Some(Level::Medium));
        assert_eq!(Level::from_score(1.0), Some(Level::Low));
        assert_eq!(Level::from_score(0.5), None);
        assert!(Level::Low < Level::Medium && Level::Medium < Level::High && Level::High < Level::Critical);
        assert_eq!(minimum_severity("medium").unwrap(), Level::Medium);
        assert_eq!(minimum_severity("Mediun").unwrap_err().to_string(), "postureMinimumSeverity \"Mediun\" is not Low, Medium, High or Critical");
        assert_eq!(workload_selector(), "kubescape.io/workload-kind in (Deployment,StatefulSet,DaemonSet,ReplicaSet,Job,CronJob,Pod,ReplicationController)");
        let resource = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(GROUP, VERSION, SCAN_KIND), "workloadconfigurationscans");
        let first = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(Some("a=b"), None)).unwrap();
        let uri = full_spec(&first.uri().to_string());
        assert!(uri.starts_with("/apis/spdx.softwarecomposition.kubescape.io/v1beta1/workloadconfigurationscans?"), "{uri}");
        assert!(uri.contains("labelSelector=a%3Db") && uri.contains("limit=100") && uri.ends_with("&resourceVersion=fullSpec"), "{uri}");
        let next = kube::core::Request::new(DynamicObject::url_path(&resource, None)).list(&page_params(None, Some("42"))).unwrap();
        let uri = full_spec(&next.uri().to_string());
        assert!(uri.contains("limit=100") && uri.contains("continue=42") && uri.ends_with("&resourceVersion=fullSpec"), "{uri}");
    }

    pub(crate) const NGINX: &str = "ghcr.io/nginxinc/nginx-unprivileged";
    pub(crate) const RUNNING: &str = "sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73";
    pub(crate) const REBUILT: &str = "sha256:e234d4f7e346c098f7b22245690372382aded5be988611eb2c53ae62231eece7";
    pub(crate) const SUMMARY_PATH: &str = "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/monitoring/vulnerabilitymanifestsummaries/deployment-logstore-gateway-nginx";
    pub(crate) const MANIFEST_PATH: &str =
        "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/kubescape/vulnerabilitymanifests/ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73";

    pub(crate) fn gateway_finding(digest: &str) -> Finding {
        let spec = FindingSpec {
            source: SOURCE.into(),
            kind: FindingType::Vulnerability,
            image: Some(ImageTarget { name: NGINX.into(), tag: Some("1.27.4-alpine".into()), digest: Some(digest.into()) }),
            workloads: vec![WorkloadRef { api_version: "apps/v1".into(), kind: "Deployment".into(), namespace: "monitoring".into(), name: "logstore-gateway".into(), container: Some("nginx".into()) }],
            severities: Severities { critical: 1, high: 2, medium: 1, low: 0, relevant_critical: Some(1), relevant_high: Some(1) },
            controls: Vec::new(),
            source_refs: vec![ObjectRef {
                api_version: format!("{GROUP}/{VERSION}"),
                kind: SUMMARY_KIND.into(),
                namespace: Some("monitoring".into()),
                name: "deployment-logstore-gateway-nginx".into(),
            }],
        };
        Finding::new("kubescape-nginx-unprivileged-1-27-4-alpine-473e6f496f", spec)
    }

    pub(crate) fn gateway_summary() -> Value {
        json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "VulnerabilityManifestSummary",
            "metadata": {
                "name": "deployment-logstore-gateway-nginx",
                "namespace": "monitoring",
                "labels": {"kubescape.io/workload-kind": "deployment", "kubescape.io/workload-name": "logstore-gateway", "kubescape.io/workload-container-name": "nginx"},
                "annotations": {"kubescape.io/image-id": format!("{NGINX}@{RUNNING}"), "kubescape.io/image-tag": format!("{NGINX}:1.27.4-alpine"), "kubescape.io/status": "ready"}
            },
            "spec": {
                "severities": {"critical": {"all": 1, "relevant": 1}, "high": {"all": 2, "relevant": 1}, "medium": {"all": 1, "relevant": 1}, "low": {"all": 0}, "negligible": {"all": 0}, "unknown": {"all": 0}},
                "vulnerabilitiesRef": {
                    "all": {"kind": "vulnerabilitymanifests", "name": "ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73", "namespace": "kubescape"},
                    "relevant": {"kind": "vulnerabilitymanifests", "name": "replicaset-logstore-gateway-7655cf4f7b-nginx-0bf9-ede2", "namespace": "kubescape"}
                }
            }
        })
    }

    fn found(id: &str, severity: &str, package: &str, version: &str, fix: Value) -> Value {
        let related = match fix["versions"] {
            Value::Null => Value::Null,
            _ => json!([{"id": id, "dataSource": "https://nvd.nist.gov/vuln/detail", "namespace": "nvd:cpe", "severity": severity, "urls": null, "description": format!("{package} reads out of bounds"), "cvss": []}]),
        };
        json!({
            "vulnerability": {
                "id": id,
                "dataSource": format!("https://security.alpinelinux.org/vuln/{id}"),
                "namespace": "alpine:distro:alpine:3.21",
                "severity": severity,
                "urls": null,
                "cvss": [],
                "fix": fix,
                "advisories": null
            },
            "relatedVulnerabilities": related,
            "matchDetails": [{"type": "exact-indirect-match", "matcher": "apk-matcher", "searchedBy": {"distro": {"type": "alpine", "version": "3.21.2"}, "package": {"name": package, "version": version}, "namespace": "alpine:distro:alpine:3.21"}, "found": {"versionConstraint": "< 9 (apk)", "vulnerabilityID": id}}],
            "artifact": {
                "name": package,
                "version": version,
                "type": "apk",
                "locations": [{"path": "/lib/apk/db/installed", "layerID": "sha256:0d0f73"}],
                "language": "",
                "licenses": ["MIT"],
                "cpes": [],
                "purl": format!("pkg:apk/alpine/{package}@{version}?arch=x86_64&distro=alpine-3.21.2"),
                "upstreams": []
            }
        })
    }

    pub(crate) fn gateway_manifest(digest: &str, status: &str) -> Value {
        json!({
            "apiVersion": "spdx.softwarecomposition.kubescape.io/v1beta1",
            "kind": "VulnerabilityManifest",
            "metadata": {
                "name": "ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73",
                "namespace": "kubescape",
                "annotations": {
                    "kubescape.io/image-id": format!("{NGINX}@{digest}"),
                    "kubescape.io/image-tag": format!("{NGINX}:1.27.4-alpine"),
                    "kubescape.io/status": status,
                    "kubescape.io/tool-version": "v1.55.0"
                }
            },
            "spec": {
                "metadata": {"withRelevancy": false, "tool": {"name": "", "version": "v0.121.0-matching-adaptive", "databaseVersion": "6"}, "report": {"createdAt": "2026-12-14T12:35:11Z"}},
                "payload": {
                    "matches": [
                        found("VULN-1", "Critical", "brotli-libs", "1.1.0-r2", json!({"versions": ["1.1.1-r0"], "state": "fixed"})),
                        found("VULN-2", "High", "libxml2", "2.13.4-r3", json!({"versions": ["2.13.4-r4"], "state": "fixed"})),
                        found("VULN-3", "High", "libexpat", "2.6.4-r0", json!({"versions": null, "state": "unknown"})),
                        found("VULN-4", "Medium", "busybox", "1.37.0-r12", json!({"versions": null, "state": ""}))
                    ],
                    "source": {"type": "image", "target": {"userInput": format!("{NGINX}@{digest}"), "repoDigests": [format!("{NGINX}@{digest}")], "tags": [format!("{NGINX}:1.27.4-alpine")]}},
                    "distro": {"name": "alpine", "version": "3.21.2", "idLike": null},
                    "descriptor": {"name": "", "version": "", "db": {"built": "2026-12-11T06:24:32Z", "schemaVersion": "v6.1.10"}}
                }
            }
        })
    }

    pub(crate) async fn storage(objects: Vec<(&str, StatusCode, Value)>) -> (kube::Client, Arc<Mutex<Vec<String>>>) {
        serving(objects, |log, _| log.into()).await
    }

    pub(crate) async fn serving(objects: Vec<(&str, StatusCode, Value)>, read: impl Fn(&str, &str) -> Vec<u8> + Clone + Send + Sync + 'static) -> (kube::Client, Arc<Mutex<Vec<String>>>) {
        let objects: Arc<BTreeMap<String, (StatusCode, Value)>> = Arc::new(objects.into_iter().map(|(path, status, body)| (path.to_string(), (status, body))).collect());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let app = Router::new().fallback(move |uri: Uri| {
            let (objects, seen, read) = (objects.clone(), seen.clone(), read.clone());
            async move {
                let log = uri.path().ends_with("/log");
                seen.lock().unwrap().push(if log { uri.to_string() } else { uri.path().to_string() });
                let missing = (StatusCode::NOT_FOUND, json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "NotFound", "code": 404}));
                let (status, body) = objects.get(uri.path()).cloned().unwrap_or(missing);
                let body = body.as_str().filter(|_| log).map_or_else(|| serde_json::to_vec(&body).unwrap(), |text| read(text, uri.query().unwrap_or_default()));
                (status, [(header::CONTENT_TYPE, "application/json")], body)
            }
        });
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        (kube::Client::try_from(kube::Config::new(format!("http://{address}").parse().unwrap())).unwrap(), requests)
    }

    async fn scanned_with(objects: Vec<(&str, StatusCode, Value)>, findings: &[Finding]) -> (anyhow::Result<Option<Report>>, Vec<String>) {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = crate::context::tests::context(root.path(), "exit 0");
        let (client, requests) = storage(objects).await;
        ctx.client = client;
        let running = ImageRef::parse(&format!("{NGINX}:1.27.4-alpine@{RUNNING}")).unwrap();
        let found = scanned(&ctx, &ctx.scans, &RemediationPolicy::new("default", Default::default()), findings, &running).await;
        let requests = requests.lock().unwrap().clone();
        (found, requests)
    }

    #[tokio::test]
    async fn the_running_image_scan_comes_from_its_vulnerability_manifest() {
        let stored = || vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "ready"))];
        let (found, requests) = scanned_with(stored(), &[gateway_finding(RUNNING)]).await;
        let report = found.unwrap().unwrap();
        let serious: Vec<(String, String)> = report.serious().into_iter().collect();
        let pair = |id: &str, package: &str| (id.to_string(), package.to_string());
        assert_eq!(serious, vec![pair("VULN-1", "brotli-libs"), pair("VULN-2", "libxml2"), pair("VULN-3", "libexpat")]);
        let summary = report.summary();
        assert_eq!((summary.serious, summary.fixable, summary.os_fixable, summary.kev), (3, 2, 2, 0));
        assert_eq!(report.advisories(1)[0].summary, "brotli-libs reads out of bounds");
        assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
        let (found, requests) = scanned_with(stored(), &[gateway_finding(REBUILT)]).await;
        assert!(found.unwrap().is_none());
        assert!(requests.is_empty());
        let mut other_source = gateway_finding(RUNNING);
        other_source.spec.source = "values-audit".into();
        assert!(scanned_with(stored(), &[other_source]).await.0.unwrap().is_none());
    }

    #[tokio::test]
    async fn only_a_ready_scan_of_the_same_digest_is_used() {
        let summary = (SUMMARY_PATH, StatusCode::OK, gateway_summary());
        let (found, requests) = scanned_with(vec![summary.clone(), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(REBUILT, "ready"))], &[gateway_finding(RUNNING)]).await;
        assert!(found.unwrap().is_none());
        assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
        let (found, _) = scanned_with(vec![summary.clone(), (MANIFEST_PATH, StatusCode::OK, gateway_manifest(RUNNING, "incomplete"))], &[gateway_finding(RUNNING)]).await;
        assert!(found.unwrap().is_none());
        let (found, requests) = scanned_with(vec![summary.clone()], &[gateway_finding(RUNNING)]).await;
        assert!(found.unwrap().is_none());
        assert_eq!(requests, vec![SUMMARY_PATH, MANIFEST_PATH]);
        let (found, requests) = scanned_with(Vec::new(), &[gateway_finding(RUNNING)]).await;
        assert!(found.unwrap().is_none());
        assert_eq!(requests, vec![SUMMARY_PATH]);
        let forbidden = json!({"apiVersion": "v1", "kind": "Status", "metadata": {}, "status": "Failure", "reason": "Forbidden", "message": "access denied", "code": 403});
        let (found, _) = scanned_with(vec![summary, (MANIFEST_PATH, StatusCode::FORBIDDEN, forbidden)], &[gateway_finding(RUNNING)]).await;
        let error = found.unwrap_err();
        assert!(
            format!("{error:#}").starts_with("read the Kubescape vulnerability manifest kubescape/ghcr.io-nginxinc-nginx-unprivileged-1.27.4-alpine-0d0f73: "),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_stored_report_counts_only_in_the_format_of_the_selected_scanner() {
        let findings = [gateway_finding(RUNNING)];
        let mut found = Vec::new();
        for payload in [json!(null), json!({"tool": "another scanner", "findings": []}), json!({"matches": "none"})] {
            let mut manifest = gateway_manifest(RUNNING, "ready");
            manifest["spec"]["payload"] = payload;
            found.push(scanned_with(vec![(SUMMARY_PATH, StatusCode::OK, gateway_summary()), (MANIFEST_PATH, StatusCode::OK, manifest)], &findings).await.0);
        }
        let broken = format!("{:#}", found.pop().unwrap().unwrap_err());
        assert!(broken.starts_with("the Kubescape vulnerability manifest ") && broken.contains(" is unreadable: invalid type: string \"none\", expected a sequence"), "{broken}");
        assert!(found.into_iter().all(|found| found.unwrap().is_none()));
    }

    #[test]
    fn missing_storage_api_is_reported() {
        let missing = kube::Error::Api(kube::core::Status::failure("the server could not find the requested resource", "NotFound").with_code(404).boxed());
        assert_eq!(
            storage_error(missing, "workloadconfigurationscans").to_string(),
            "Kubescape storage is not installed: the spdx.softwarecomposition.kubescape.io/v1beta1 API does not serve workloadconfigurationscans"
        );
        let forbidden = kube::Error::Api(kube::core::Status::failure("access denied", "Forbidden").with_code(403).boxed());
        assert!(format!("{:#}", storage_error(forbidden, "vulnerabilitymanifestsummaries")).starts_with("listing Kubescape vulnerabilitymanifestsummaries: "));
    }
}
