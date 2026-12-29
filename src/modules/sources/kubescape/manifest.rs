use anyhow::Context as _;
use kube::api::{GetParams, ObjectMeta};
use serde::Deserialize;
use serde_json::value::RawValue;

use super::SOURCE;
use super::labels::image_of;
use super::storage::{api, spec};
use super::vulnerabilities::{SUMMARIES, SUMMARY_KIND, SummarySpec};
use crate::api::{Finding, ObjectRef, RemediationPolicy};
use crate::base::Cluster;
use crate::modules::scanners::{Scanner, Scans};
use crate::tools::body::capped;
use crate::tools::image::ImageRef;
use crate::tools::scan::Report;
use crate::tools::work;

const MANIFEST_KIND: &str = "VulnerabilityManifest";
const MANIFESTS: &str = "vulnerabilitymanifests";
const MAX_MANIFEST_BYTES: usize = 32 << 20;
const STATUS: &str = "kubescape.io/status";
const READY: &str = "ready";

pub async fn scanned(cluster: &Cluster, scans: &Scans, policy: &RemediationPolicy, findings: &[Finding], image: &ImageRef) -> anyhow::Result<Option<Report>> {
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

impl Manifest<'_> {
    fn scans(&self, image: &ImageRef) -> bool {
        let Some(annotations) = &self.metadata.annotations else {
            return false;
        };
        let ready = annotations.get(STATUS).is_some_and(|status| status == READY);
        ready && image_of(annotations).is_some_and(|scanned| same_digest(&scanned, image))
    }
}

#[derive(Default, Deserialize)]
struct ManifestSpec<'a> {
    #[serde(borrow)]
    payload: Option<&'a RawValue>,
}

fn same_digest(found: &ImageRef, wanted: &ImageRef) -> bool {
    found.name() == wanted.name() && found.digest.is_some() && found.digest == wanted.digest
}
