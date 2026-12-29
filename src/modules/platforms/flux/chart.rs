use serde_json::Value;
use tracing::warn;

use super::api::{HELM_RELEASE, scalar, source_resource};
use crate::api::ChartRef;
use crate::modules::platforms::release::text;
use crate::modules::platforms::shared::{Key, fetch_with};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChartSource {
    pub kind: String,
    pub key: Key,
    pub chart: Option<String>,
    pub version: String,
    pub path: String,
}

pub fn chart_source(document: &Value, path: &str, namespace: &str) -> Option<ChartSource> {
    let (reference, chart, version) = match document.pointer("/spec/chartRef") {
        Some(reference) => (reference, None, String::new()),
        None => {
            let spec = document.pointer("/spec/chart/spec")?;
            (spec.get("sourceRef")?, text(spec, "/chart").map(String::from), scalar(spec, "/version").unwrap_or_default())
        }
    };
    let key = Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?);
    Some(ChartSource { kind: text(reference, "/kind")?.to_string(), key, chart, version, path: path.to_string() })
}

pub fn chart_from(source: &ChartSource, source_document: &Value, source_path: Option<String>) -> Option<ChartRef> {
    match source.kind.as_str() {
        "OCIRepository" => {
            let url = text(source_document, "/spec/url")?.trim_end_matches('/');
            let name = url.rsplit('/').next().filter(|name| !name.is_empty() && !name.contains(':'))?.to_string();
            let version = ["/spec/ref/tag", "/spec/ref/semver", "/spec/ref/digest"].iter().find_map(|pointer| scalar(source_document, pointer)).unwrap_or_default();
            Some(ChartRef { name, version, repository: url.to_string(), source_path })
        }
        "HelmRepository" => Some(ChartRef {
            name: source.chart.clone()?,
            version: source.version.clone(),
            repository: text(source_document, "/spec/url")?.to_string(),
            source_path: Some(source.path.clone()),
        }),
        _ => None,
    }
}

pub async fn live_chart_with(client: &kube::Client, source: &ChartSource) -> Option<ChartRef> {
    let resource = source_resource(&source.kind)?;
    match fetch_with(client, &resource, &source.key).await {
        Ok(found) => found.and_then(|document| chart_from(source, &document, None)),
        Err(error) => {
            warn!(source = %source.key.name, error = %format!("{error:#}"), "chart source could not be read");
            None
        }
    }
}

pub fn pinned_version(document: &Value, chart: &ChartRef) -> Option<(String, &'static str)> {
    let field = |pointer: &str| scalar(document, pointer);
    let pins = |pointer: &str| field(pointer).as_ref() == Some(&chart.version);
    let (kind, name) = (text(document, "/kind")?, field("/metadata/name")?);
    let key = match kind {
        "OCIRepository" if pins("/spec/ref/tag") && field("/spec/url").is_some_and(|url| url.trim_end_matches('/').ends_with(&format!("/{}", chart.name))) => "spec.ref.tag",
        HELM_RELEASE if pins("/spec/chart/spec/version") && field("/spec/chart/spec/chart").as_ref() == Some(&chart.name) => "spec.chart.spec.version",
        _ => return None,
    };
    Some((format!("{kind}/{name}"), key))
}
