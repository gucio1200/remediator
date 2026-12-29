use anyhow::Result;
use serde_json::Value;

use super::api::{helm_releases, kustomizations, source_resource};
use super::conditions::{condition, condition_status, failure, label, number};
use super::source::{SourceState, kustomization_source};
use crate::base::Cluster;
use crate::modules::platforms::Rollout;
use crate::modules::platforms::release::text;
use crate::modules::platforms::shared::{Key, Wanted, fetch, short};

pub async fn kustomization_rollout(cluster: &Cluster, key: &Key, wanted: &mut Wanted) -> Result<Rollout> {
    let Some(kustomization) = fetch(cluster, &kustomizations(), key).await? else {
        return Ok(Rollout::Pending(format!("Kustomization {}/{} was not found", key.namespace, key.name)));
    };
    let source = kustomization_source(cluster, &kustomization).await?;
    if let Some(sha) = &source.sha {
        wanted.learn(sha).await;
    }
    Ok(kustomization_state(&kustomization, &source, wanted))
}

pub fn kustomization_state(kustomization: &Value, source: &SourceState, wanted: &Wanted) -> Rollout {
    let name = label("Kustomization", kustomization);
    let Some(sha) = source.sha.as_deref() else {
        return Rollout::Pending(format!("{} reports no Git revision yet", source.label));
    };
    if !wanted.includes(sha) {
        return Rollout::Pending(format!("{} is at {}, waiting for {}", source.label, short(sha), wanted.merged()));
    }
    let revision = source.revision.as_deref().unwrap_or_default();
    if text(kustomization, "/status/lastAttemptedRevision") != Some(revision) {
        return Rollout::Pending(format!("{name} has not reconciled {} yet", short(sha)));
    }
    if let Some(failure) = failure(kustomization) {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    if up_to_date(kustomization, source) {
        return Rollout::Applied;
    }
    Rollout::Pending(format!("{name} is applying {}", short(sha)))
}

pub fn up_to_date(kustomization: &Value, source: &SourceState) -> bool {
    let applied = source.revision.is_some() && text(kustomization, "/status/lastAppliedRevision") == source.revision.as_deref();
    applied && condition_status(kustomization, "Ready") == Some("True")
}

pub async fn helm_release_rollout(cluster: &Cluster, key: &Key) -> Result<Rollout> {
    let Some(release) = fetch(cluster, &helm_releases(), key).await? else {
        return Ok(Rollout::Pending(format!("HelmRelease {}/{} was not found", key.namespace, key.name)));
    };
    let chart = match release_chart_source(&release) {
        Some((kind, source)) => match source_resource(&kind) {
            Some(resource) => fetch(cluster, &resource, &source).await?,
            None => None,
        },
        None => None,
    };
    Ok(helm_release_state(&release, chart.as_ref()))
}

pub fn helm_release_state(release: &Value, chart: Option<&Value>) -> Rollout {
    let name = label("HelmRelease", release);
    let generation = number(release, "/metadata/generation").unwrap_or_default();
    if number(release, "/status/observedGeneration").unwrap_or(-1) < generation {
        return Rollout::Pending(format!("{name} has not reconciled its latest change yet"));
    }
    let ready_generation = condition(release, "Ready").and_then(|ready| ready.get("observedGeneration")).and_then(Value::as_i64).unwrap_or(generation);
    if let Some(failure) = failure(release)
        && ready_generation >= generation
    {
        return Rollout::Failed(format!("{name}: {failure}"));
    }
    if let Some(chart) = chart {
        let source = label(text(chart, "/kind").unwrap_or("chart source"), chart);
        let current = number(chart, "/status/observedGeneration").unwrap_or(-1) >= number(chart, "/metadata/generation").unwrap_or_default();
        if !current || condition_status(chart, "Ready") != Some("True") {
            return Rollout::Pending(format!("{source} is fetching the chart"));
        }
        if let Some(revision) = text(chart, "/status/artifact/revision")
            && !installed(release, revision)
        {
            let version = revision.split_once('@').map_or(revision, |(version, _)| version);
            return Rollout::Pending(format!("{name} has not installed chart {version} yet"));
        }
    }
    if condition_status(release, "Ready") == Some("True") {
        return Rollout::Applied;
    }
    let reason = condition(release, "Ready").and_then(|ready| text(ready, "/reason")).unwrap_or("Progressing");
    Rollout::Pending(format!("{name} is {reason}"))
}

pub fn release_chart_source(release: &Value) -> Option<(String, Key)> {
    let namespace = text(release, "/metadata/namespace").unwrap_or_default();
    if let Some(reference) = release.pointer("/spec/chartRef") {
        return Some((text(reference, "/kind")?.to_string(), Key::new(text(reference, "/namespace").unwrap_or(namespace), text(reference, "/name")?)));
    }
    let (chart_namespace, name) = text(release, "/status/helmChart")?.split_once('/')?;
    Some(("HelmChart".into(), Key::new(chart_namespace, name)))
}

pub fn installed(release: &Value, revision: &str) -> bool {
    let attempted = text(release, "/status/lastAttemptedRevision");
    match revision.split_once("@sha256:") {
        Some((version, digest)) => match text(release, "/status/lastAttemptedRevisionDigest") {
            Some(found) => found == format!("sha256:{digest}"),
            None => attempted == Some(format!("{version}+{}", digest.get(..12).unwrap_or(digest)).as_str()),
        },
        None => attempted == Some(revision),
    }
}
