use anyhow::Result;
use chrono::{DateTime, FixedOffset};
use serde_json::Value;

use super::api::source_resource;
use crate::base::Cluster;
use crate::modules::platforms::release::text;
use crate::modules::platforms::shared::{Key, fetch, revision_sha};

const ORIGIN_REVISION: &str = "/status/artifact/metadata/org.opencontainers.image.revision";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceState {
    pub label: String,
    pub revision: Option<String>,
    pub sha: Option<String>,
}

pub async fn kustomization_source(cluster: &Cluster, kustomization: &Value) -> Result<SourceState> {
    let namespace = text(kustomization, "/metadata/namespace").unwrap_or_default();
    let kind = text(kustomization, "/spec/sourceRef/kind").unwrap_or("GitRepository");
    let key = Key::new(text(kustomization, "/spec/sourceRef/namespace").unwrap_or(namespace), text(kustomization, "/spec/sourceRef/name").unwrap_or_default());
    let label = format!("{kind} {}/{}", key.namespace, key.name);
    let unknown = SourceState { label: label.clone(), revision: None, sha: None };
    let Some(resource) = source_resource(kind) else {
        return Ok(unknown);
    };
    let Some(source) = fetch(cluster, &resource, &key).await? else {
        return Ok(unknown);
    };
    let mut state = source_state(label, &source);
    if state.sha.is_none() && kind == "ExternalArtifact" {
        state.sha = generator_sha(cluster, &source).await?;
    }
    Ok(state)
}

pub fn source_state(label: String, source: &Value) -> SourceState {
    let revision = text(source, "/status/artifact/revision").map(String::from);
    let sha = revision.as_deref().and_then(revision_sha).or_else(|| text(source, ORIGIN_REVISION).and_then(revision_sha));
    SourceState { label, revision, sha }
}

async fn generator_sha(cluster: &Cluster, artifact: &Value) -> Result<Option<String>> {
    let namespace = text(artifact, "/metadata/namespace").unwrap_or_default();
    let (Some("ArtifactGenerator"), Some(name), Some(generators)) =
        (text(artifact, "/spec/sourceRef/kind"), text(artifact, "/spec/sourceRef/name"), source_resource("ArtifactGenerator"))
    else {
        return Ok(None);
    };
    let key = Key::new(text(artifact, "/spec/sourceRef/namespace").unwrap_or(namespace), name);
    let Some(generator) = fetch(cluster, &generators, &key).await? else {
        return Ok(None);
    };
    let git = generator.pointer("/spec/sources").and_then(Value::as_array).and_then(|sources| {
        sources.iter().find(|source| text(source, "/kind") == Some("GitRepository")).and_then(|source| {
            Some(Key::new(text(source, "/namespace").unwrap_or(text(&generator, "/metadata/namespace").unwrap_or(namespace)), text(source, "/name")?))
        })
    });
    let (Some(git), Some(repositories)) = (git, source_resource("GitRepository")) else {
        return Ok(None);
    };
    let Some(repository) = fetch(cluster, &repositories, &git).await? else {
        return Ok(None);
    };
    Ok(generated_after(artifact, &repository).then(|| text(&repository, "/status/artifact/revision").and_then(revision_sha)).flatten())
}

pub fn generated_after(artifact: &Value, repository: &Value) -> bool {
    let updated = "/status/artifact/lastUpdateTime";
    matches!((timestamp(artifact, updated), timestamp(repository, updated)), (Some(artifact), Some(repository)) if artifact >= repository)
}

fn timestamp(object: &Value, pointer: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(text(object, pointer)?).ok()
}
