use std::collections::{BTreeSet, HashMap};

use serde_json::{Map, Value};
use serde_saphyr::Options;
use tracing::warn;

use crate::api::{ChartRef, Location, LocationForm, ObjectRef, RepositorySpec, WorkloadRef};
use crate::tools::chart::ChartDefaults;
use crate::tools::image::ImageRef;
use crate::tools::render::{self, ValuesPath};
use crate::tools::repo::Files;
use crate::tools::workload::Builtin;
use crate::tools::yamledit;

const IMAGE_FIELDS: [&str; 4] = ["/digest", "/tag", "/repository", ""];
const BRANCHES: &str = "refs/heads/";

pub type Defaults = HashMap<ChartRef, Option<ChartDefaults>>;
type Reread = Box<dyn Fn(&Files) -> Option<Release> + Send + Sync>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Place {
    pub file: String,
    pub object: Option<String>,
    pub root: String,
}

impl Place {
    pub fn whole(file: &str) -> Place {
        Place { file: file.into(), ..Place::default() }
    }

    pub fn key<S: AsRef<str>>(&self, path: &[S]) -> String {
        self.under(&dotted(path))
    }

    pub fn under(&self, path: &str) -> String {
        [self.root.as_str(), path].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(".")
    }

    pub fn selector(&self, files: &Files) -> Option<String> {
        self.object.clone().filter(|_| files.get(&self.file).is_some_and(|text| yamledit::documents(text).len() > 1))
    }

    pub fn read(&self, text: &str) -> Option<Value> {
        let Some((kind, name)) = self.object.as_deref().and_then(|object| object.split_once('/')) else {
            return serde_saphyr::from_str(text).ok();
        };
        let document = documents(text).into_iter().find(|document| is_object(document, kind, name))?;
        yamledit::lookup(&document, &self.root).cloned()
    }
}

#[derive(Clone, Debug)]
pub struct Source {
    pub place: Place,
    pub values: Value,
}

#[derive(Clone, Debug)]
pub struct Release {
    pub platform: &'static str,
    pub owner: ObjectRef,
    pub name: String,
    pub namespace: String,
    pub chart: Option<ChartRef>,
    pub sources: Vec<Source>,
    pub overrides: Place,
    pub own: Option<Place>,
    pub skip_schema: bool,
    pub renderers: Vec<Value>,
}

impl Release {
    pub fn merged(&self) -> Value {
        layered(&self.sources)
    }

    pub fn defining(&self, pointer: &str) -> Option<&Place> {
        defining(&self.sources, pointer)
    }

    pub fn fallback(&self) -> &Place {
        self.sources.last().map_or(&self.overrides, |source| &source.place)
    }

    pub fn places(&self) -> Vec<&Place> {
        let mut places: Vec<&Place> = Vec::new();
        for place in self.sources.iter().map(|source| &source.place).chain([&self.overrides]).chain(&self.own) {
            if !place.file.is_empty() && !places.contains(&place) {
                places.push(place);
            }
        }
        places
    }

    fn location(&self, form: LocationForm, place: &Place, values_path: Option<String>) -> Location {
        Location { platform: self.platform.into(), form, path: place.file.clone(), owner: Some(self.owner.clone()), values_path, chart: self.chart.clone() }
    }

    pub fn source_locations(&self) -> Vec<Location> {
        let mut locations = Vec::new();
        let places = self.sources.iter().map(|source| &source.place).chain([&self.overrides]).chain(&self.own);
        extend_unique(&mut locations, places.map(|place| self.location(LocationForm::HelmValues, place, None)).collect());
        locations
    }

    pub async fn locations(&self, image: Option<&ImageRef>, defaults: &mut Defaults) -> Vec<Location> {
        let Some(image) = image else {
            let mut locations = vec![self.location(LocationForm::HelmValues, self.fallback(), None)];
            extend_unique(&mut locations, self.source_locations());
            return locations;
        };
        let configured = self.configured(image);
        if !configured.is_empty() {
            return configured;
        }
        let Some(chart) = &self.chart else {
            return Vec::new();
        };
        if !defaults.contains_key(chart) {
            let loaded = match ChartDefaults::load(chart).await {
                Ok(loaded) => Some(loaded),
                Err(error) => {
                    warn!(chart = %chart.name, version = %chart.version, error = %format!("{error:#}"), "chart default values are not available");
                    None
                }
            };
            defaults.insert(chart.clone(), loaded);
        }
        let Some(loaded) = defaults.get(chart).and_then(Option::as_ref) else {
            return Vec::new();
        };
        self.defaulted(loaded.image_paths(&self.merged(), &self.name, &self.namespace, image, self.skip_schema).await)
    }

    fn configured(&self, image: &ImageRef) -> Vec<Location> {
        let pinned = |pointer: &str| IMAGE_FIELDS.iter().find_map(|field| self.defining(&format!("{pointer}{field}"))).unwrap_or_else(|| self.fallback());
        render::image_paths(&self.merged(), image).into_iter().map(|path| self.location(LocationForm::HelmValues, pinned(&path.pointer), Some(path.key))).collect()
    }

    fn defaulted(&self, paths: Vec<ValuesPath>) -> Vec<Location> {
        paths.into_iter().map(|path| self.location(LocationForm::ChartDefault, &self.overrides, Some(path.key))).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderInputs {
    pub name: String,
    pub namespace: String,
    pub values: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Patching {
    Allowed(Place),
    Refused(String),
}

pub struct Deployed {
    pub release: Release,
    pub workloads: Vec<WorkloadRef>,
    pub live_renderers: Vec<Value>,
    pub patching: Patching,
    pub readers: Vec<(Place, ObjectRef)>,
    pub(super) reread: Reread,
}

impl Deployed {
    pub fn read(&self, files: &Files) -> Option<Release> {
        (self.reread)(files)
    }

    pub fn readers_of(&self, place: &Place) -> Vec<&ObjectRef> {
        self.readers.iter().filter(|(shared, _)| shared == place).map(|(_, reader)| reader).collect()
    }
}

pub fn read_by(readers: &[&ObjectRef]) -> String {
    let names: Vec<String> = readers.iter().map(|reader| format!("{} {}/{}", reader.kind, reader.namespace.as_deref().unwrap_or_default(), reader.name)).collect();
    match names.split_last() {
        Some((last, [])) => format!("{last} reads"),
        Some((last, others)) => format!("{} and {last} read", others.join(", ")),
        None => String::new(),
    }
}

#[derive(Debug)]
pub struct Unreadable(pub String);

impl std::fmt::Display for Unreadable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Unreadable {}

pub fn unreadable(error: &anyhow::Error) -> Option<&Unreadable> {
    error.chain().find_map(|cause| cause.downcast_ref::<Unreadable>())
}

pub fn charted(location: &Location) -> bool {
    matches!(location.form, LocationForm::HelmValues | LocationForm::ChartDefault)
}

pub fn is_a(reference: &ObjectRef, api_version: &str, kind: &str) -> bool {
    reference.kind == kind && group_of(&reference.api_version) == group_of(api_version)
}

pub fn group_of(api_version: &str) -> &str {
    api_version.rsplit_once('/').map_or("", |(group, _)| group)
}

pub fn known_workload(group: &str, version: &str, kind: &str, namespace: &str, name: &str) -> Option<WorkloadRef> {
    let api_version = if group.is_empty() { version.to_string() } else { format!("{group}/{version}") };
    let known = Builtin::named(kind).is_some_and(|known| known.group() == group);
    (known && !namespace.is_empty() && !name.is_empty()).then(|| WorkloadRef { api_version, kind: kind.into(), namespace: namespace.into(), name: name.into(), container: None })
}

pub fn defining<'s>(sources: &'s [Source], pointer: &str) -> Option<&'s Place> {
    sources.iter().rev().find(|source| source.values.pointer(pointer).is_some_and(|value| !value.is_null())).map(|source| &source.place)
}

pub fn leaves(value: &Value, at: &str, found: &mut BTreeSet<String>) {
    match value.as_object().filter(|object| !object.is_empty()) {
        Some(object) => object.iter().for_each(|(key, value)| leaves(value, &format!("{at}/{}", key.replace('~', "~0").replace('/', "~1")), found)),
        None => {
            found.insert(at.to_string());
        }
    }
}

pub fn layered<'s>(sources: impl IntoIterator<Item = &'s Source>) -> Value {
    let mut merged = Value::Object(Map::new());
    for source in sources {
        merge(&mut merged, &source.values);
    }
    merged
}

fn merge(base: &mut Value, overlay: &Value) {
    if let (Value::Object(target), Value::Object(source)) = (&mut *base, overlay) {
        for (key, value) in source {
            merge(target.entry(key.clone()).or_insert(Value::Null), value);
        }
        return;
    }
    *base = overlay.clone();
}

pub fn alike(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left.unwrap_or(&Value::Null), right.unwrap_or(&Value::Null)) {
        (Value::Object(left), Value::Object(right)) => left.keys().chain(right.keys()).all(|key| alike(left.get(key), right.get(key))),
        (Value::Array(left), Value::Array(right)) => left.len() == right.len() && left.iter().zip(right).all(|(left, right)| alike(Some(left), Some(right))),
        (Value::Number(left), Value::Number(right)) if left.is_f64() || right.is_f64() => left.as_f64() == right.as_f64(),
        (left, right) => left == right,
    }
}

pub fn follow(live: Option<&Value>, before: Option<&Value>, after: Option<&Value>) -> Option<Value> {
    if before == after {
        return live.cloned();
    }
    match (live, before, after) {
        (Some(Value::Object(live)), Some(Value::Object(before)), Some(Value::Object(after))) => {
            let keys: BTreeSet<&String> = live.keys().chain(after.keys()).collect();
            let followed = keys.into_iter().filter_map(|key| Some((key.clone(), follow(live.get(key), before.get(key), after.get(key))?)));
            Some(Value::Object(followed.collect()))
        }
        (Some(Value::Array(live)), Some(Value::Array(before)), Some(Value::Array(after))) if live.len() == before.len() && live.len() == after.len() => {
            Some(live.iter().zip(before).zip(after).filter_map(|((live, before), after)| follow(Some(live), Some(before), Some(after))).collect())
        }
        _ if alike(live, before) => after.cloned(),
        _ => live.cloned(),
    }
}

pub fn names_branch(reference: &str, branch: &str) -> bool {
    let short = |name: &str| name.strip_prefix(BRANCHES).unwrap_or(name).to_string();
    short(reference) == short(branch)
}

fn repository_id(url: &str) -> Option<String> {
    let trimmed = url.trim().trim_end_matches('/');
    let trimmed = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let parts: Vec<&str> = trimmed.split(['/', ':']).filter(|part| !part.is_empty()).collect();
    let [.., owner, name] = parts.as_slice() else {
        return None;
    };
    Some(format!("{owner}/{name}").to_ascii_lowercase())
}

pub fn same_repository(url: &str, repository: &RepositorySpec) -> bool {
    url.contains('/') && repository_id(url) == Some(format!("{}/{}", repository.owner, repository.name).to_ascii_lowercase())
}

pub fn extend_unique(locations: &mut Vec<Location>, found: Vec<Location>) {
    for location in found {
        if !locations.contains(&location) {
            locations.push(location);
        }
    }
}

pub fn text<'a>(value: &'a Value, pointer: &str) -> Option<&'a str> {
    value.pointer(pointer).and_then(Value::as_str)
}

pub fn is_object(document: &Value, kind: &str, name: &str) -> bool {
    text(document, "/kind").is_some_and(|found| found.eq_ignore_ascii_case(kind)) && text(document, "/metadata/name") == Some(name)
}

pub fn normalize(path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

pub fn documents(text: &str) -> Vec<Value> {
    objects(text, Options::default())
}

pub fn documents_with_octals(text: &str) -> Vec<Value> {
    objects(text, octals())
}

pub fn value_with_octals(text: &str) -> Option<Value> {
    serde_saphyr::from_str_with_options(text, octals()).ok()
}

fn octals() -> Options {
    serde_saphyr::options! { legacy_octal_numbers: true }
}

fn objects(text: &str, options: Options) -> Vec<Value> {
    serde_saphyr::from_multiple_with_options::<Value>(text, options.clone())
        .unwrap_or_else(|_| yamledit::documents(text).into_iter().filter_map(|document| serde_saphyr::from_str_with_options(document, options.clone()).ok()).collect())
        .into_iter()
        .filter(Value::is_object)
        .collect()
}

pub fn find_document(files: &Files, directory: Option<&str>, kind: &str, name: &str, namespace: Option<&str>) -> Option<(String, Value)> {
    let matching = |path: &String, content: &String| -> Vec<(String, Value)> {
        if !content.contains(name) {
            return Vec::new();
        }
        documents(content)
            .into_iter()
            .filter(|document| is_object(document, kind, name) && text(document, "/metadata/namespace").is_none_or(|found| namespace.is_none_or(|wanted| found == wanted)))
            .map(|document| (path.clone(), document))
            .collect()
    };
    if let Some(directory) = directory {
        let prefix = if directory.is_empty() { String::new() } else { format!("{directory}/") };
        let inside = files.iter().filter(|(path, _)| path.starts_with(&prefix)).flat_map(|(path, content)| matching(path, content)).next();
        if inside.is_some() {
            return inside;
        }
    }
    let mut everywhere = files.iter().flat_map(|(path, content)| matching(path, content));
    let first = everywhere.next()?;
    everywhere.next().is_none().then_some(first)
}

pub fn pointer<S: AsRef<str>>(steps: &[S]) -> String {
    steps.iter().map(|step| format!("/{}", step.as_ref().replace('~', "~0").replace('/', "~1"))).collect()
}

pub fn dotted<S: AsRef<str>>(steps: &[S]) -> String {
    let plain = |step: &str| !step.is_empty() && step.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '-'));
    steps.iter().map(|step| if plain(step.as_ref()) { step.as_ref().to_string() } else { format!("\"{}\"", step.as_ref()) }).collect::<Vec<_>>().join(".")
}

pub fn clip(text: &str, limit: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() <= limit {
        return text;
    }
    format!("{}...", text.chars().take(limit.saturating_sub(3)).collect::<String>())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const WEB: &str = "kind: Release\nmetadata:\n  name: web\nspec:\n  sources:\n    - values:\n        tag: 1.0.0\n";
    const API: &str = "kind: Release\nmetadata:\n  name: api\nspec:\n  sources:\n    - values:\n        tag: 2.0.0\n";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, content)| (path.to_string(), content.to_string())).collect()
    }

    fn image(name: &str) -> ImageRef {
        ImageRef::parse(name).unwrap()
    }

    fn values_paths(locations: &[Location]) -> Vec<(&str, &str)> {
        locations.iter().map(|location| (location.path.as_str(), location.values_path.as_deref().unwrap_or_default())).collect()
    }

    #[test]
    fn a_place_names_the_object_and_the_key_of_its_values() {
        let both = format!("{WEB}---\n{API}");
        let repo = files(&[("values.yaml", "tag: 3.0.0\n"), ("web.yaml", WEB), ("both.yaml", &both)]);
        let inline = |file: &str, name: &str| Place { file: file.into(), object: Some(format!("Release/{name}")), root: "spec.sources[0].values".into() };
        let cases = [
            (Place::whole("values.yaml"), "image.\"a.b\"", None, Some(json!({"tag": "3.0.0"}))),
            (inline("web.yaml", "web"), "spec.sources[0].values.image.\"a.b\"", None, Some(json!({"tag": "1.0.0"}))),
            (inline("both.yaml", "api"), "spec.sources[0].values.image.\"a.b\"", Some("Release/api"), Some(json!({"tag": "2.0.0"}))),
            (inline("both.yaml", "worker"), "spec.sources[0].values.image.\"a.b\"", Some("Release/worker"), None),
            (Place { root: "spec.other".into(), ..inline("web.yaml", "web") }, "spec.other.image.\"a.b\"", None, None),
        ];
        for (place, key, selector, values) in cases {
            assert_eq!(place.key(&["image", "a.b"]), key, "{place:?}");
            assert_eq!(place.selector(&repo).as_deref(), selector, "{place:?}");
            assert_eq!(place.read(&repo[&place.file]), values, "{place:?}");
        }
        assert_eq!(Place::whole("values.yaml").read("a: [unclosed"), None);
    }

    fn layered(values: &[(&str, Value)]) -> Release {
        Release {
            platform: "gitops",
            owner: ObjectRef { name: "web".into(), ..ObjectRef::default() },
            name: "web".into(),
            namespace: "apps".into(),
            chart: None,
            sources: values.iter().map(|(path, values)| Source { place: Place::whole(path), values: values.clone() }).collect(),
            overrides: Place { file: "release.yaml".into(), object: Some("Release/web".into()), root: "spec.values".into() },
            own: None,
            skip_schema: false,
            renderers: Vec::new(),
        }
    }

    #[test]
    fn the_file_that_pins_an_image_wins() {
        let base = json!({"image": {"repository": "ghcr.io/example/web", "tag": "1.0.0"}});
        let cases = [
            (json!({"image": {"tag": "1.1.0"}}), vec![("release.yaml", "image")]),
            (json!({"image": {"pullPolicy": "Always"}}), vec![("values.yaml", "image")]),
            (json!({"replicas": 2}), vec![("values.yaml", "image")]),
            (json!({"image": {"repository": "ghcr.io/example/other"}}), Vec::new()),
            (json!({"worker": {"image": "ghcr.io/example/web:1.0.0"}}), vec![("values.yaml", "image"), ("release.yaml", "worker.image")]),
        ];
        for (overlay, expected) in cases {
            let release = layered(&[("values.yaml", base.clone()), ("release.yaml", overlay.clone())]);
            assert_eq!(values_paths(&release.configured(&image("ghcr.io/example/web"))), expected, "overlay: {overlay}");
        }
    }

    #[tokio::test]
    async fn a_workload_without_an_image_names_every_values_file() {
        let release = layered(&[("common.yaml", json!({"a": 1})), ("values.yaml", json!({"b": 1}))]);
        let found = release.locations(None, &mut Defaults::new()).await;
        assert_eq!(values_paths(&found), [("values.yaml", ""), ("common.yaml", ""), ("release.yaml", "")]);
        let missing = release.locations(Some(&image("ghcr.io/example/web")), &mut Defaults::new()).await;
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn chart_defaults_are_overridden_in_the_release_itself() {
        let release = layered(&[("values.yaml", json!({"replicas": 1}))]);
        assert!(release.configured(&image("ghcr.io/example/web")).is_empty());
        let defaults = render::image_paths(&json!({"web": {"image": {"repository": "ghcr.io/example/web"}}}), &image("ghcr.io/example/web"));
        let found = release.defaulted(defaults);
        assert_eq!(values_paths(&found), [("release.yaml", "web.image")]);
        assert_eq!(found[0].form, LocationForm::ChartDefault);
    }

    #[test]
    fn only_workloads_of_the_known_api_groups_count() {
        let cases = [
            (("apps", "v1", "Deployment", "apps", "web"), Some("apps/v1")),
            (("", "v1", "Pod", "apps", "web"), Some("v1")),
            (("batch", "v1beta1", "CronJob", "apps", "web"), Some("batch/v1beta1")),
            (("example.com", "v1", "Deployment", "apps", "web"), None),
            (("", "v1", "Service", "apps", "web"), None),
            (("apps", "v1", "Deployment", "", "web"), None),
        ];
        for ((group, version, kind, namespace, name), expected) in cases {
            let found = known_workload(group, version, kind, namespace, name);
            assert_eq!(found.as_ref().map(|workload| workload.api_version.as_str()), expected, "{group}/{version} {kind} {namespace}/{name}");
        }
        let owner = ObjectRef { api_version: "example.com/v1".into(), kind: "Release".into(), ..ObjectRef::default() };
        for (api_version, kind, same) in [("example.com/v2", "Release", true), ("example.org/v1", "Release", false), ("example.com/v1", "Application", false)] {
            assert_eq!(is_a(&owner, api_version, kind), same, "{api_version} {kind}");
        }
    }

    #[test]
    fn documents_are_found_in_the_directory_first() {
        let repo = files(&[
            ("k8s/a/app.yaml", "kind: ConfigMap\nmetadata:\n  name: shared\n  namespace: one\n"),
            ("k8s/b/app.yaml", "kind: ConfigMap\nmetadata:\n  name: shared\n"),
            ("k8s/c/app.yaml", "kind: ConfigMap\nmetadata:\n  name: lonely\n"),
        ]);
        assert_eq!(find_document(&repo, Some("k8s/b"), "ConfigMap", "shared", Some("two")).map(|(path, _)| path).as_deref(), Some("k8s/b/app.yaml"));
        assert_eq!(find_document(&repo, Some("k8s/c"), "ConfigMap", "shared", Some("one")), None);
        assert_eq!(find_document(&repo, None, "configmap", "lonely", None).map(|(path, _)| path).as_deref(), Some("k8s/c/app.yaml"));
        assert_eq!(find_document(&repo, Some("k8s/a"), "ConfigMap", "shared", Some("two")).map(|(path, _)| path).as_deref(), Some("k8s/b/app.yaml"));
        assert_eq!(normalize("./k8s/apps/ai/remote/app/").as_deref(), Some("k8s/apps/ai/remote/app"));
        assert_eq!(normalize("k8s/../.."), None);
        assert_eq!(dotted(&["controllers", "app.kubernetes.io/name", "image"]), "controllers.\"app.kubernetes.io/name\".image");
        assert_eq!(pointer(&["a/b", "c~d"]), "/a~1b/c~0d");
    }
}
