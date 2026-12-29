use serde_json::Value;

use super::api::APPLICATION;
use super::sources::{elsewhere, sources};
use crate::api::RepositorySpec;
use crate::modules::platforms::release::{alike, documents_with_octals, is_object, normalize, same_repository, text};
use crate::modules::platforms::shared::Key;
use crate::tools::repo::Files;

const APPLICATION_SET: &str = "ApplicationSet";

#[derive(Clone, Debug, Default)]
pub(super) struct Parent {
    name: String,
    directories: Vec<(String, Option<String>)>,
}

impl Parent {
    pub fn of(application: &Value, repository: &RepositorySpec) -> Parent {
        let ours = |source: &Value| text(source, "/repoURL").is_some_and(|url| same_repository(url, repository));
        let reading = sources(&application["spec"]).into_iter().map(|(_, source)| source).filter(|source| ours(source));
        let directories = reading.filter_map(|source| Some((normalize(text(source, "/path")?)?, elsewhere(source, &repository.base_branch)))).collect();
        Parent { name: text(application, "/metadata/name").unwrap_or_default().into(), directories }
    }

    fn reads(&self, file: &str) -> Vec<&(String, Option<String>)> {
        self.directories.iter().filter(|(directory, _)| directory.is_empty() || file.strip_prefix(directory.as_str()).is_some_and(|rest| rest.starts_with('/'))).collect()
    }

    fn elsewhere(&self, file: &str) -> Option<String> {
        let reading = self.reads(file);
        let from = if reading.is_empty() { self.directories.iter().collect() } else { reading };
        if from.iter().any(|(_, elsewhere)| elsewhere.is_none()) {
            return None;
        }
        from.into_iter().find_map(|(_, elsewhere)| elsewhere.as_ref()).map(|reason| format!("is declared in {file}, and {APPLICATION} {} that reads it {reason}", self.name))
    }
}

#[derive(Clone, Debug)]
struct Declared {
    file: String,
    index: usize,
    document: Value,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Manifest {
    pub files: Vec<String>,
    pub gap: Option<String>,
    pub elsewhere: Option<String>,
    shown: Option<Declared>,
    declared: Vec<Declared>,
}

fn declared(files: &Files, kind: &str, name: &str, namespace: Option<&str>) -> Vec<Declared> {
    let mut found: Vec<Declared> = Vec::new();
    for (file, content) in files.iter().filter(|(_, content)| content.contains(kind) && content.contains(name)) {
        let named = documents_with_octals(content).into_iter().enumerate().filter(|(_, document)| is_object(document, kind, name));
        found.extend(named.map(|(index, document)| Declared { file: file.clone(), index, document }));
    }
    let exact = |declared: &Declared| namespace.is_some() && text(&declared.document, "/metadata/namespace") == namespace;
    let any = found.iter().any(exact);
    found.retain(|declared| if any { exact(declared) } else { namespace.is_none() || text(&declared.document, "/metadata/namespace").is_none() });
    found
}

pub(super) fn offline(files: &Files, key: &Key) -> Option<Value> {
    let mut document = declared(files, APPLICATION, &key.name, Some(&key.namespace)).into_iter().next()?.document;
    document.get_mut("metadata")?.as_object_mut()?.insert("namespace".into(), Value::String(key.namespace.clone()));
    Some(document)
}

fn crowded(files: &Files, file: &str, name: &str) -> bool {
    files.get(file).is_some_and(|content| documents_with_octals(content).iter().filter(|document| is_object(document, APPLICATION, name)).count() > 1)
}

fn generator(application: &Value) -> Option<&str> {
    let owners = application.pointer("/metadata/ownerReferences").and_then(Value::as_array)?;
    owners.iter().find(|owner| text(owner, "/kind") == Some(APPLICATION_SET)).and_then(|owner| text(owner, "/name"))
}

fn paired(left: Option<&Value>, right: Option<&Value>, same: impl Fn(&Value, &Value) -> bool) -> bool {
    let [left, right] = [left, right].map(|spec| spec.map(sources).unwrap_or_default());
    left.len() == right.len() && left.iter().zip(&right).all(|((key, left), (other, right))| key == other && same(left, right))
}

fn same_values(left: &Value, right: &Value) -> bool {
    alike(left.pointer("/helm/valuesObject"), right.pointer("/helm/valuesObject"))
}

fn same_chart(left: &Value, right: &Value) -> bool {
    same_values(left, right) && ["/repoURL", "/chart", "/path", "/ref"].iter().all(|field| text(left, field) == text(right, field))
}

fn same_source(left: &Value, right: &Value) -> bool {
    alike(Some(left), Some(right))
}

pub(super) fn same_sources(left: &Value, right: &Value) -> bool {
    paired(Some(left), Some(right), same_source)
}

impl Manifest {
    pub fn of(application: &Value, parent: Option<&Parent>, files: &Files) -> Manifest {
        let files_of = files;
        let (name, namespace) = (text(application, "/metadata/name").unwrap_or_default(), text(application, "/metadata/namespace"));
        if let Some(set) = generator(application) {
            let files = declared(files, APPLICATION_SET, set, namespace).into_iter().map(|declared| declared.file).collect();
            return Manifest { files, gap: Some(format!("is generated by {APPLICATION_SET} {set}")), ..Manifest::default() };
        }
        let mut found = declared(files, APPLICATION, name, namespace);
        if let Some(parent) = parent.filter(|parent| found.iter().any(|declared| !parent.reads(&declared.file).is_empty())) {
            found.retain(|declared| !parent.reads(&declared.file).is_empty());
        }
        let levels: [&dyn Fn(&Value) -> bool; 3] = [
            &|document| alike(document.get("spec"), application.get("spec")),
            &|document| paired(document.get("spec"), application.get("spec"), same_source),
            &|document| paired(document.get("spec"), application.get("spec"), same_chart),
        ];
        let paths = |declared: &[&Declared]| declared.iter().map(|declared| declared.file.clone()).collect::<Vec<_>>();
        for level in levels {
            let shown: Vec<&Declared> = found.iter().filter(|declared| level(&declared.document)).collect();
            match shown.as_slice() {
                [] => {}
                [only] => {
                    let (files, shown, elsewhere) = (paths(&shown), Some((*only).clone()), parent.and_then(|parent| parent.elsewhere(&only.file)));
                    let gap = crowded(files_of, &only.file, name).then(|| format!("is declared in {} next to another {APPLICATION} {name}, so a change cannot name its document", only.file));
                    return Manifest { files, elsewhere, shown, gap, declared: found };
                }
                several => {
                    let files = paths(several);
                    let gap = Some(format!("is declared alike by {} manifests ({})", files.len(), files.join(" and ")));
                    return Manifest { gap, files, declared: found, ..Manifest::default() };
                }
            }
        }
        let files = paths(&found.iter().collect::<Vec<_>>());
        let other = if found.iter().any(|declared| paired(declared.document.get("spec"), application.get("spec"), same_values)) { "another chart" } else { "other values" };
        let gap = if files.is_empty() { "is declared by no manifest in this repository".into() } else { format!("is declared with {other} in {}", files.join(" and ")) };
        Manifest { files, gap: Some(gap), declared: found, ..Manifest::default() }
    }

    pub fn file(&self) -> Option<&String> {
        self.shown.as_ref().filter(|_| self.gap.is_none()).map(|shown| &shown.file)
    }

    pub fn declared(&self) -> impl Iterator<Item = &Value> {
        self.declared.iter().map(|declared| &declared.document)
    }

    pub fn document(&self) -> Option<&Value> {
        self.shown.as_ref().map(|shown| &shown.document)
    }

    pub fn again(&self, files: &Files) -> Option<Value> {
        let shown = self.shown.as_ref()?;
        documents_with_octals(files.get(&shown.file)?).into_iter().nth(shown.index).filter(|document| text(document, "/metadata/name") == text(&shown.document, "/metadata/name"))
    }
}
