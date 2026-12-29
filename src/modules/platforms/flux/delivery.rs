use std::collections::BTreeMap;

use anyhow::Result;
use serde_json::Value;

use super::api::{kustomizations, source_resource};
use super::owner::{KUSTOMIZE_LABELS, owner_key};
use crate::api::RepositorySpec;
use crate::modules::platforms::release::{normalize, same_repository, text};
use crate::modules::platforms::shared::{Key, fetch_with, labels_of};

const DEFAULT_BRANCH: &str = "master";
const REFERENCES: [(&str, &str); 5] = [("commit", "the commit"), ("name", "the reference"), ("semver", "the tags in the range"), ("tag", "the tag"), ("branch", "the branch")];

#[derive(Default)]
pub struct Directories {
    known: BTreeMap<Key, Option<Option<String>>>,
}

impl Directories {
    pub async fn of(&mut self, client: &kube::Client, repository: &RepositorySpec, live: &Value) -> Result<Option<Option<String>>> {
        let Some(kustomization) = owner_key(&labels_of(live), KUSTOMIZE_LABELS) else {
            return Ok(Some(None));
        };
        if !self.known.contains_key(&kustomization) {
            let read = directory(client, repository, &kustomization).await?.ok();
            self.known.insert(kustomization.clone(), read);
        }
        Ok(self.known.get(&kustomization).cloned().flatten())
    }
}

pub async fn directory(client: &kube::Client, repository: &RepositorySpec, kustomization: &Key) -> Result<Result<Option<String>, String>> {
    let found = fetch_with(client, &kustomizations(), kustomization).await?;
    if let Some(found) = &found
        && let Some(reason) = delivered(client, found, repository).await?
    {
        return Ok(Err(reason));
    }
    Ok(Ok(found.and_then(|found| normalize(text(&found, "/spec/path").unwrap_or_default()))))
}

pub async fn delivered(client: &kube::Client, kustomization: &Value, repository: &RepositorySpec) -> Result<Option<String>> {
    let branch = repository.base_branch.trim();
    if branch.is_empty() {
        return Ok(None);
    }
    let namespace = text(kustomization, "/metadata/namespace").unwrap_or_default();
    let key = Key::new(text(kustomization, "/spec/sourceRef/namespace").unwrap_or(namespace), text(kustomization, "/spec/sourceRef/name").unwrap_or_default());
    let repositories = match text(kustomization, "/spec/sourceRef/kind").unwrap_or("GitRepository") {
        "GitRepository" => git_repository(client, key).await?.into_iter().collect(),
        "ExternalArtifact" => generated_from(client, &key, repository).await?,
        _ => Vec::new(),
    };
    if repositories.iter().any(|(_, git)| follows(git, branch)) {
        return Ok(None);
    }
    Ok(repositories.first().map(|(key, git)| format!("is applied from GitRepository {}/{}, which follows {} and not the branch {branch}", key.namespace, key.name, following(git))))
}

async fn git_repository(client: &kube::Client, key: Key) -> Result<Option<(Key, Value)>> {
    let Some(resource) = source_resource("GitRepository") else {
        return Ok(None);
    };
    Ok(fetch_with(client, &resource, &key).await?.map(|found| (key, found)))
}

async fn generated_from(client: &kube::Client, artifact: &Key, repository: &RepositorySpec) -> Result<Vec<(Key, Value)>> {
    let (Some(artifacts), Some(generators)) = (source_resource("ExternalArtifact"), source_resource("ArtifactGenerator")) else {
        return Ok(Vec::new());
    };
    let Some(found) = fetch_with(client, &artifacts, artifact).await? else {
        return Ok(Vec::new());
    };
    let (Some("ArtifactGenerator"), Some(name)) = (text(&found, "/spec/sourceRef/kind"), text(&found, "/spec/sourceRef/name")) else {
        return Ok(Vec::new());
    };
    let key = Key::new(text(&found, "/spec/sourceRef/namespace").unwrap_or(&artifact.namespace), name);
    let Some(generator) = fetch_with(client, &generators, &key).await? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for source in generator.pointer("/spec/sources").and_then(Value::as_array).into_iter().flatten().filter(|source| text(source, "/kind") == Some("GitRepository")) {
        if let Some(name) = text(source, "/name") {
            found.extend(git_repository(client, Key::new(text(source, "/namespace").unwrap_or(&key.namespace), name)).await?);
        }
    }
    let ours = |git: &Value| text(git, "/spec/url").is_some_and(|url| same_repository(url, repository));
    if found.iter().any(|(_, git)| ours(git)) {
        found.retain(|(_, git)| ours(git));
    }
    Ok(found)
}

fn follows(repository: &Value, branch: &str) -> bool {
    match git_reference(repository) {
        ("branch" | "", followed) => followed == branch,
        ("name", followed) => followed.strip_prefix("refs/heads/") == Some(branch),
        _ => false,
    }
}

fn following(repository: &Value) -> String {
    match git_reference(repository) {
        ("", followed) => format!("the branch {followed}, as it names no reference,"),
        (field, followed) => format!("{} {followed}", REFERENCES.iter().find(|(name, _)| *name == field).map_or("", |(_, noun)| *noun)),
    }
}

fn git_reference(repository: &Value) -> (&'static str, String) {
    let field = |name: &str| text(repository, &format!("/spec/ref/{name}")).map(str::trim).filter(|value| !value.is_empty()).map(String::from);
    REFERENCES.iter().find_map(|(name, _)| Some((*name, field(name)?))).unwrap_or(("", DEFAULT_BRANCH.to_string()))
}
