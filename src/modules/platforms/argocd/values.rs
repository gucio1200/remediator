use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::application::Application;
use super::manifest::Manifest;
use super::sources::{OCI, elsewhere};
use crate::api::RepositorySpec;
use crate::modules::platforms::release::{Place, Source, defining, layered, leaves, normalize, same_repository, text, value_with_octals};
use crate::tools::repo::{Files, relevant};

const PATTERN: [char; 3] = ['*', '?', '['];

#[derive(Debug, Default)]
pub(super) struct Layers {
    pub sources: Vec<Source>,
    pub gaps: Vec<String>,
    pub elsewhere: Option<String>,
}

struct Listed {
    path: String,
    elsewhere: Option<String>,
}

fn expanded(entry: &str, variable: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut path = String::new();
    let mut rest = entry;
    while let Some((before, after)) = rest.split_once('$') {
        path.push_str(before);
        let (name, left) = match after.strip_prefix('{') {
            Some(braced) => braced.split_once('}').ok_or(after)?,
            None => after.split_at(after.find(|character: char| !character.is_ascii_alphanumeric() && character != '_').unwrap_or(after.len())),
        };
        rest = match (name, after.strip_prefix('$')) {
            ("", Some(escaped)) => {
                path.push('$');
                escaped
            }
            _ => {
                path.push_str(&variable(name).ok_or(name)?);
                left
            }
        };
    }
    path.push_str(rest);
    Ok(path)
}

fn matches(pattern: &[u8], path: &[u8]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((b'*', rest)) if rest.first() == Some(&b'*') => (0..=path.len()).any(|index| matches(&rest[1..], &path[index..])),
        Some((b'*', rest)) => (0..=path.len()).take_while(|index| *index == 0 || path[index - 1] != b'/').any(|index| matches(rest, &path[index..])),
        Some((b'?', rest)) => path.first().is_some_and(|byte| *byte != b'/') && matches(rest, &path[1..]),
        Some((b'[', rest)) => match rest.iter().position(|byte| *byte == b']') {
            Some(end) => path.first().is_some_and(|byte| *byte != b'/') && matches(&rest[end + 1..], &path[1..]),
            None => path.first() == Some(&b'[') && matches(rest, &path[1..]),
        },
        Some((byte, rest)) => path.first() == Some(byte) && matches(rest, &path[1..]),
    }
}

fn differ(first: &[Source], last: &[Source]) -> bool {
    let mut pointers = BTreeSet::new();
    first.iter().for_each(|source| leaves(&source.values, "", &mut pointers));
    layered(first) != layered(last) || pointers.iter().any(|pointer| defining(first, pointer) != defining(last, pointer))
}

impl Application<'_> {
    fn variable(&self, name: &str, source: &Value) -> Option<String> {
        let field = |pointer: &str| text(source, pointer).unwrap_or_default().to_string();
        match name {
            "ARGOCD_APP_NAME" => self.instance.clone(),
            "ARGOCD_APP_NAMESPACE" => Some(self.namespace.clone()),
            "ARGOCD_APP_PROJECT_NAME" => Some(self.project.clone()),
            "ARGOCD_APP_SOURCE_REPO_URL" => Some(field("/repoURL")),
            "ARGOCD_APP_SOURCE_PATH" => Some(field("/path")),
            "ARGOCD_APP_SOURCE_TARGET_REVISION" => Some(field("/targetRevision")),
            _ => None,
        }
    }

    fn listed(&self, source: &Value, directory: Option<&str>, entry: &str) -> Result<Listed, String> {
        let absent = || "which is not in this repository".to_string();
        let expand = |path: &str| expanded(path, |name| self.variable(name, source)).map_err(|name| format!("and what {name} stands for is not known here"));
        let (first, rest) = entry.split_once('/').unwrap_or((entry, ""));
        let referenced = first.strip_prefix('$').and_then(|name| self.sources.iter().find(|(_, source)| text(source, "/ref") == Some(name)));
        let (path, elsewhere) = match referenced {
            Some((_, other)) => {
                if !text(other, "/repoURL").is_some_and(|url| same_repository(url, self.repository)) {
                    return Err(absent());
                }
                let followed = elsewhere(other, &self.repository.base_branch).map(|reason| format!("takes values from {entry}, whose source {reason}"));
                (normalize(&expand(rest)?), followed)
            }
            None => {
                let path = expand(entry)?;
                let Some(directory) = directory.filter(|_| !path.contains("://")) else {
                    return Err(if path.contains("://") { absent() } else { "which is a file of the chart, not of this repository".into() });
                };
                let root = if path.starts_with('/') { "" } else { directory };
                (normalize(&format!("{root}/{path}")), None)
            }
        };
        let path = path.ok_or_else(absent)?;
        let prefix = &self.repository.path_prefix;
        if path.contains(PATTERN) {
            return Err("a pattern, and which files it stands for is not looked up".into());
        }
        if !path.starts_with(prefix.as_str()) {
            return Err(format!("which is outside {prefix}, the part of this repository that is read"));
        }
        if !relevant(&path, prefix) {
            return Err("and only .yaml and .yml files of this repository are read".into());
        }
        Ok(Listed { path, elsewhere })
    }

    fn pattern(&self, source: &Value, directory: Option<&str>, entry: &str) -> Option<String> {
        let expand = |path: &str| expanded(path, |name| Some(self.variable(name, source).unwrap_or_else(|| "*".into()))).ok();
        let (first, rest) = entry.split_once('/').unwrap_or((entry, ""));
        match first.strip_prefix('$').and_then(|name| self.sources.iter().find(|(_, source)| text(source, "/ref") == Some(name))) {
            Some((_, other)) => {
                let ours = text(other, "/repoURL").is_some_and(|url| same_repository(url, self.repository));
                (ours && elsewhere(other, &self.repository.base_branch).is_none()).then_some(())?;
                normalize(&expand(rest)?)
            }
            None => {
                let path = expand(entry)?;
                let directory = directory.filter(|_| !path.contains("://"))?;
                normalize(&format!("{}/{path}", if path.starts_with('/') { "" } else { directory }))
            }
        }
    }

    pub(super) fn reads(&self, source: &Value, directory: Option<&str>) -> BTreeSet<String> {
        let entries = source.pointer("/helm/valueFiles").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
        let patterns: Vec<String> = entries.filter_map(|entry| self.pattern(source, directory, entry)).chain(directory.map(|directory| format!("{directory}/values.yaml"))).collect();
        self.files.keys().filter(|path| patterns.iter().any(|pattern| matches(pattern.as_bytes(), path.as_bytes()))).cloned().collect()
    }

    pub(super) fn layers(&self, source: &Value, directory: Option<&str>) -> Layers {
        let optional = source.pointer("/helm/ignoreMissingValueFiles").and_then(Value::as_bool) == Some(true);
        let entries = source.pointer("/helm/valueFiles").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
        let mut layers = Layers::default();
        let mut paths: Vec<String> = Vec::new();
        for entry in entries {
            match self.listed(source, directory, entry) {
                Ok(Listed { path, elsewhere }) => {
                    layers.elsewhere = layers.elsewhere.or(elsewhere);
                    if self.files.contains_key(&path) {
                        paths.push(path);
                    } else if !optional {
                        layers.gaps.push(format!("takes values from {entry}, which is not in this repository"));
                    }
                }
                Err(reason) => layers.gaps.push(format!("takes values from {entry}, {reason}")),
            }
        }
        let own = directory.map(|directory| format!("{directory}/values.yaml")).filter(|path| self.files.contains_key(path) && !paths.contains(path));
        paths.splice(0..0, own);
        let mut read: BTreeMap<&String, Source> = BTreeMap::new();
        for path in paths.iter().collect::<BTreeSet<_>>() {
            match self.files.get(path).and_then(|content| value_with_octals(content)) {
                Some(values) if values.is_object() => {
                    read.insert(path, Source { place: Place::whole(path), values });
                }
                Some(Value::Null) => {}
                _ => layers.gaps.push(format!("takes values from {path}, which holds no mapping")),
            }
        }
        let ordered = |order: &mut dyn Iterator<Item = &String>| -> Vec<Source> {
            let mut seen = BTreeSet::new();
            order.filter(|path| seen.insert(*path)).filter_map(|path| read.get(path).cloned()).collect()
        };
        layers.sources = ordered(&mut paths.iter());
        let mut reversed = ordered(&mut paths.iter().rev());
        reversed.reverse();
        let twice = paths.iter().enumerate().find(|(index, path)| paths[index + 1..].contains(path));
        if let Some((_, path)) = twice.filter(|_| differ(&layers.sources, &reversed)) {
            layers.gaps.push(format!("lists {path} twice, and which of the two places counts depends on the version of Argo CD"));
        }
        layers
    }
}

pub(super) fn read_places(application: &Value, files: &Files, repository: &RepositorySpec) -> Vec<Place> {
    let view = Application::of(application, files, repository, Manifest::default());
    let mut read = BTreeSet::new();
    for (_, source) in &view.sources {
        let Some(url) = text(source, "/repoURL") else {
            continue;
        };
        if text(source, "/chart").is_some_and(|chart| !chart.is_empty()) || url.starts_with(OCI) {
            read.extend(view.reads(source, None));
            continue;
        }
        if !same_repository(url, repository) || elsewhere(source, &repository.base_branch).is_some() {
            continue;
        }
        if let Some(directory) = normalize(text(source, "/path").unwrap_or_default()).filter(|directory| files.contains_key(&format!("{directory}/Chart.yaml"))) {
            read.extend(view.reads(source, Some(&directory)));
        }
    }
    read.into_iter().map(|path| Place::whole(&path)).collect()
}
