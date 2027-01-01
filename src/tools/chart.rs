use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use serde_json::{Map, Value};
use tracing::debug;

use crate::api::ChartRef;
use crate::tools::image::ImageRef;
use crate::tools::render::{self, LocalChart, ValuesPath};
use crate::tools::{work, yaml};

const PROBE_TAG: &str = "0.0.0-remediator-probe";
const PROBE_DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
const MAX_DEPTH: usize = 3;
const MAX_FILE: u64 = 8 << 20;
const MAX_FILES: usize = 4096;

#[async_trait]
pub trait ImageTemplates: Sync {
    async fn images(&self, values: &Value, release: &str, namespace: &str) -> Result<Vec<String>>;
}

#[async_trait]
impl ImageTemplates for LocalChart {
    async fn images(&self, values: &Value, release: &str, namespace: &str) -> Result<Vec<String>> {
        Templated { chart: self, skip_schema: false }.images(values, release, namespace).await
    }
}

pub struct ChartDefaults {
    values: Value,
    chart: LocalChart,
}

impl ChartDefaults {
    pub async fn load(chart: &ChartRef) -> Result<ChartDefaults> {
        let local = render::helm_pull(chart).await?;
        let (local, values) = work::heavy(move || {
            let values = default_values(&local.directory);
            (local, values)
        })
        .await
        .context("read the chart values")?;
        let values = values.with_context(|| format!("the values of chart {} {} could not be read", chart.name, chart.version))?;
        Ok(ChartDefaults { values, chart: local })
    }

    pub fn values(&self) -> &Value {
        &self.values
    }

    pub async fn image_paths(&self, values: &Value, release: &str, namespace: &str, image: &ImageRef, skip_schema: bool) -> Vec<ValuesPath> {
        image_paths(&self.values, &Templated { chart: &self.chart, skip_schema }, values, release, namespace, image).await
    }

    pub async fn image_set(&self, values: &Value, release: &str, namespace: &str, image: &ImageRef, skip_schema: bool) -> Option<ImageRef> {
        match (Templated { chart: &self.chart, skip_schema }).images(values, release, namespace).await {
            Ok(images) => only(&images, image),
            Err(error) => {
                debug!(release, error = %format!("{error:#}"), "the chart could not be rendered to read the image it sets");
                None
            }
        }
    }
}

struct Templated<'c> {
    chart: &'c LocalChart,
    skip_schema: bool,
}

#[async_trait]
impl ImageTemplates for Templated<'_> {
    async fn images(&self, values: &Value, release: &str, namespace: &str) -> Result<Vec<String>> {
        let text = serde_json::to_string(values).context("writing the values for helm")?;
        let manifests = self.chart.template(&text, release, namespace, self.skip_schema).await?;
        work::heavy(move || render::images(&manifests)).await.context("read the images of the rendered manifests")
    }
}

#[async_trait]
impl ImageTemplates for ChartDefaults {
    async fn images(&self, values: &Value, release: &str, namespace: &str) -> Result<Vec<String>> {
        self.chart.images(values, release, namespace).await
    }
}

pub fn default_values(directory: &Path) -> Option<Value> {
    defaults_of(&ChartFiles::directory(directory), 0)
}

pub fn coalesce(values: &Value, defaults: &Value) -> Value {
    let mut merged = values.clone();
    fill(&mut merged, defaults.clone());
    merged
}

async fn image_paths(defaults: &Value, templates: &dyn ImageTemplates, values: &Value, release: &str, namespace: &str, image: &ImageRef) -> Vec<ValuesPath> {
    let exact = render::image_paths(defaults, image);
    if !exact.is_empty() {
        return exact;
    }
    let candidates = render::image_candidates(defaults, image);
    if candidates.is_empty() {
        return Vec::new();
    }
    let before = match templates.images(values, release, namespace).await {
        Ok(images) => images,
        Err(error) => {
            debug!(release, error = %format!("{error:#}"), "the chart could not be rendered to find its image settings");
            return Vec::new();
        }
    };
    let mut found = Vec::new();
    for candidate in candidates {
        let digest = [values, defaults].iter().any(|source| {
            source.pointer(&format!("{}/digest", candidate.pointer)).and_then(Value::as_str).is_some_and(|digest| !digest.trim().is_empty())
        });
        let Some(probed) = probe(values, &candidate.pointer, digest) else {
            continue;
        };
        if templates.images(&probed, release, namespace).await.is_ok_and(|after| moved(&before, &after, image)) {
            found.push(candidate);
        }
    }
    found
}

fn only(images: &[String], image: &ImageRef) -> Option<ImageRef> {
    let mut found = images.iter().filter_map(|text| ImageRef::parse(text)).filter(|found| found.name() == image.name());
    let first = found.next()?;
    found.all(|other| other == first).then_some(first)
}

fn probe(values: &Value, pointer: &str, digest: bool) -> Option<Value> {
    let mut probed = values.clone();
    let mut current = &mut probed;
    for segment in pointer.split('/').skip(1) {
        if current.is_null() {
            *current = Value::Object(Map::new());
        }
        current = current.as_object_mut()?.entry(segment.replace("~1", "/").replace("~0", "~")).or_insert(Value::Null);
    }
    if current.is_null() {
        *current = Value::Object(Map::new());
    }
    let settings = current.as_object_mut()?;
    settings.insert("tag".into(), Value::String(PROBE_TAG.into()));
    if digest {
        settings.insert("digest".into(), Value::String(PROBE_DIGEST.into()));
    }
    Some(probed)
}

fn moved(before: &[String], after: &[String], image: &ImageRef) -> bool {
    let changed: Vec<Option<ImageRef>> = after.iter().filter(|found| !before.contains(found)).map(|found| ImageRef::parse(found)).collect();
    !changed.is_empty()
        && changed.iter().all(|found| {
            found.as_ref().is_some_and(|found| found.name() == image.name() && (found.tag.as_deref() == Some(PROBE_TAG) || found.digest.as_deref() == Some(PROBE_DIGEST)))
        })
}

fn defaults_of(chart: &ChartFiles, depth: usize) -> Option<Value> {
    let mut values = match chart.text("values.yaml").map(str::trim) {
        None | Some("") => Value::Object(Map::new()),
        Some(text) => yaml::value(text).filter(|values| values.is_object() || values.is_null())?,
    };
    if values.is_null() {
        values = Value::Object(Map::new());
    }
    if depth >= MAX_DEPTH {
        return Some(values);
    }
    let subcharts = chart.subcharts();
    for (key, name) in chart.dependencies() {
        let Some(subchart) = subcharts.iter().find(|subchart| subchart.name().as_deref() == Some(name.as_str())) else {
            continue;
        };
        let Some(defaults) = defaults_of(subchart, depth + 1).filter(|defaults| defaults.as_object().is_some_and(|map| !map.is_empty())) else {
            continue;
        };
        if let Some(map) = values.as_object_mut() {
            fill(map.entry(key).or_insert(Value::Null), defaults);
        }
    }
    Some(values)
}

fn fill(target: &mut Value, defaults: Value) {
    if target.is_null() {
        *target = defaults;
        return;
    }
    if let (Value::Object(target), Value::Object(defaults)) = (target, defaults) {
        for (key, value) in defaults {
            fill(target.entry(key).or_insert(Value::Null), value);
        }
    }
}

struct ChartFiles(BTreeMap<String, Vec<u8>>);

impl ChartFiles {
    fn directory(root: &Path) -> ChartFiles {
        let mut files = BTreeMap::new();
        let mut pending = vec![(root.to_path_buf(), String::new())];
        while let Some((directory, prefix)) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let (Ok(kind), Ok(name)) = (entry.file_type(), entry.file_name().into_string()) else {
                    continue;
                };
                let relative = format!("{prefix}{name}");
                if kind.is_dir() && (relative == "charts" || relative.starts_with("charts/")) {
                    pending.push((entry.path(), format!("{relative}/")));
                } else if kind.is_file()
                    && wanted(&relative)
                    && files.len() < MAX_FILES
                    && entry.metadata().is_ok_and(|metadata| metadata.len() <= MAX_FILE)
                    && let Ok(bytes) = std::fs::read(entry.path())
                {
                    files.insert(relative, bytes);
                }
            }
        }
        ChartFiles(files)
    }

    fn archive(bytes: &[u8]) -> Option<ChartFiles> {
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
        let mut files = BTreeMap::new();
        for entry in archive.entries().ok()? {
            let mut entry = entry.ok()?;
            if !entry.header().entry_type().is_file() || entry.size() > MAX_FILE || files.len() >= MAX_FILES {
                continue;
            }
            let path = entry.path().ok()?.to_string_lossy().into_owned();
            let Some((_, inner)) = path.split_once('/') else {
                continue;
            };
            if !wanted(inner) || inner.split('/').any(|part| part == "..") {
                continue;
            }
            let mut bytes = Vec::new();
            if entry.read_to_end(&mut bytes).is_ok() {
                files.insert(inner.to_string(), bytes);
            }
        }
        Some(ChartFiles(files))
    }

    fn text(&self, path: &str) -> Option<&str> {
        std::str::from_utf8(self.0.get(path)?).ok()
    }

    fn meta(&self) -> Option<Value> {
        yaml::value(self.text("Chart.yaml")?)
    }

    fn name(&self) -> Option<String> {
        self.meta()?.get("name")?.as_str().map(String::from)
    }

    fn dependencies(&self) -> Vec<(String, String)> {
        let listed = self.meta().and_then(|meta| meta.get("dependencies").and_then(Value::as_array).cloned()).unwrap_or_default();
        listed
            .iter()
            .filter_map(|dependency| {
                let name = dependency.get("name")?.as_str()?.to_string();
                let key = dependency.get("alias").and_then(Value::as_str).filter(|alias| !alias.is_empty()).map_or_else(|| name.clone(), String::from);
                Some((key, name))
            })
            .collect()
    }

    fn subcharts(&self) -> Vec<ChartFiles> {
        let unpacked = self.0.keys().filter_map(|path| path.strip_prefix("charts/")?.strip_suffix("/Chart.yaml")).filter(|directory| !directory.contains('/')).map(|directory| {
            let prefix = format!("charts/{directory}/");
            ChartFiles(self.0.iter().filter_map(|(path, bytes)| Some((path.strip_prefix(&prefix)?.to_string(), bytes.clone()))).collect())
        });
        let archived = self
            .0
            .iter()
            .filter(|(path, _)| path.strip_prefix("charts/").is_some_and(|file| !file.contains('/') && file.ends_with(".tgz")))
            .filter_map(|(_, bytes)| ChartFiles::archive(bytes));
        unpacked.chain(archived).collect()
    }
}

fn wanted(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    if path.starts_with("charts/") {
        file == "Chart.yaml" || file == "values.yaml" || file.ends_with(".tgz")
    } else {
        !path.contains('/') && (file == "Chart.yaml" || file == "values.yaml")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    pub(crate) struct Rendered(pub(crate) fn(&Value) -> Vec<String>, pub(crate) Value);

    #[async_trait]
    impl ImageTemplates for Rendered {
        async fn images(&self, values: &Value, _release: &str, _namespace: &str) -> Result<Vec<String>> {
            let mut merged = values.clone();
            fill(&mut merged, self.1.clone());
            Ok((self.0)(&merged))
        }
    }

    pub(crate) struct Broken;

    #[async_trait]
    impl ImageTemplates for Broken {
        async fn images(&self, _values: &Value, _release: &str, _namespace: &str) -> Result<Vec<String>> {
            anyhow::bail!("helm template failed")
        }
    }

    fn reference(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    #[test]
    fn the_image_a_release_sets_is_the_only_one_with_its_name() {
        let set = |images: &[&str]| only(&images.iter().map(|image| image.to_string()).collect::<Vec<_>>(), &reference("docker.io/library/cache"));
        assert_eq!(set(&["cache:1.5.0", "ghcr.io/example/cache:2.0.0"]), Some(reference("docker.io/library/cache:1.5.0")));
        assert_eq!(set(&["cache:1.5.0", "docker.io/library/cache:1.5.0"]), Some(reference("docker.io/library/cache:1.5.0")));
        assert_eq!(set(&["cache:1.5.0", "cache:1.4.0"]), None);
        assert_eq!(set(&["ghcr.io/example/cache:2.0.0", "{{ broken }}"]), None);
    }

    fn keys(paths: &[ValuesPath]) -> Vec<&str> {
        paths.iter().map(|path| path.key.as_str()).collect()
    }

    fn text<'a>(image: &'a Value, key: &str) -> Option<&'a str> {
        image.get(key).and_then(Value::as_str).filter(|text| !text.is_empty())
    }

    pub(crate) fn issuer(values: &Value) -> Vec<String> {
        ["/image", "/webhook/image", "/cainjector/image", "/startupapicheck/image"]
            .iter()
            .filter_map(|pointer| values.pointer(pointer))
            .map(|image| {
                let mut repository = match text(image, "repository") {
                    Some(repository) => repository.to_string(),
                    None => ["imageNamespace", "imageRegistry"].iter().filter_map(|key| text(values, key)).fold(text(image, "name").unwrap_or_default().to_string(), |name, prefix| format!("{prefix}/{name}")),
                };
                if let Some(registry) = text(image, "registry") {
                    repository = format!("{registry}/{repository}");
                }
                match (text(image, "tag"), text(image, "digest")) {
                    (Some(tag), Some(digest)) => format!("{repository}:{tag}@{digest}"),
                    (Some(tag), None) => format!("{repository}:{tag}"),
                    (None, Some(digest)) => format!("{repository}@{digest}"),
                    (None, None) => format!("{repository}:v1.21.3"),
                }
            })
            .collect()
    }

    pub(crate) fn guard(values: &Value) -> Vec<String> {
        let global = values.pointer("/global/image").and_then(|image| text(image, "registry"));
        ["/admissionController/initContainer/image", "/admissionController/container/image", "/backgroundController/image"]
            .iter()
            .filter_map(|pointer| values.pointer(pointer))
            .map(|image| {
                let registry = text(image, "registry").or(global).or(text(image, "defaultRegistry"));
                let repository = text(image, "repository").unwrap_or_default();
                let tag = text(image, "tag").unwrap_or("v1.20.0");
                match registry {
                    Some(registry) => format!("{registry}/{repository}:{tag}"),
                    None => format!("{repository}:{tag}"),
                }
            })
            .collect()
    }

    fn digest_first(values: &Value) -> Vec<String> {
        let image = &values["image"];
        let name = format!("{}/{}", text(values, "imageRegistry").unwrap_or_default(), text(image, "name").unwrap_or_default());
        match text(image, "digest") {
            Some(digest) => vec![format!("{name}@{digest}")],
            None => vec![format!("{name}:{}", text(image, "tag").unwrap_or("1.0"))],
        }
    }

    fn shared_tag(values: &Value) -> Vec<String> {
        let tag = values.pointer("/image/tag").and_then(Value::as_str).unwrap_or("1.0");
        ["controller", "webhook"].iter().map(|name| format!("quay.io/example/{name}:{tag}")).collect()
    }

    fn chart_directory(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        for (path, bytes) in files {
            let path = directory.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        directory
    }

    fn packed(name: &str, files: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default()));
        for (path, text) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(text.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, format!("{name}/{path}"), text.as_bytes()).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    #[tokio::test]
    async fn values_with_long_comment_blocks_are_read() {
        let options = ["noPublish: false", "enableTaints: false", "informerPageSize: 200", "labelWhiteList: \"foo\"", "resyncPeriod: \"2h\"", "nfdApiParallelism: 10"];
        let mut values = String::from("master:\n  enable: true\n  dnsPolicy: ClusterFirstWithHostNet\n  config: ### <LABELS-MASTER-CONF-START-DO-NOT-REMOVE>\n");
        for option in options.iter().cycle().take(120) {
            values.push_str(&format!("    # {option}\n"));
        }
        values.push_str("  ### <LABELS-MASTER-CONF-END-DO-NOT-REMOVE>\n\n  port: 8080\nimage:\n  repository: registry.k8s.io/labels/labeller\n  pullPolicy: IfNotPresent\n");
        let chart = chart_directory(&[("Chart.yaml", b"apiVersion: v2\nname: labeller\nversion: 0.20.1\n"), ("values.yaml", values.as_bytes())]);
        let defaults = default_values(chart.path()).expect("the chart values are read");
        assert_eq!(defaults.pointer("/master/port"), Some(&json!(8080)));
        let found = image_paths(&defaults, &Broken, &json!({}), "labeller", "kube-system", &reference("registry.k8s.io/labels/labeller")).await;
        assert_eq!(keys(&found), ["image"]);
    }

    #[test]
    fn subchart_defaults_sit_under_their_alias() {
        let parent = "apiVersion: v2\nname: storage\nversion: v1.20.11\ndependencies:\n  - name: library\n    repository: file://../library\n    version: 0.0.1\n  - alias: driver-operator\n    condition: csi.installCsiOperator\n    name: driver-operator\n    repository: https://ceph.github.io/driver-operator\n    version: 1.0.4\n";
        let values = "image:\n  repository: docker.io/example/storage\n  tag: v1.20.11\n  pullPolicy: IfNotPresent\ncsi:\n  installCsiOperator: true\ndriver-operator:\n  nameOverride: driver\n  fullnameOverride: driver\n  controllerManager:\n    manager:\n      env:\n        csiServiceAccountPrefix: \"\"\n";
        let operator = "apiVersion: v2\nname: driver-operator\nversion: 1.0.4\nappVersion: v1.0.4\ntype: application\n";
        let operator_values = "controllerManager:\n  replicas: 1\n  manager:\n    image:\n      repository: quay.io/example/driver-operator\n      tag: v1.0.4\n    env:\n      csiServiceAccountPrefix: driver-operator-\n      watchNamespace: \"\"\n";
        let library = "apiVersion: v2\nname: library\nversion: 0.0.1\ntype: library\n";
        let archive = packed("driver-operator", &[("Chart.yaml", operator), ("values.yaml", operator_values), ("templates/deployment.yaml", "kind: Deployment\n")]);
        let unpacked = chart_directory(&[
            ("Chart.yaml", parent.as_bytes()),
            ("values.yaml", values.as_bytes()),
            ("charts/driver-operator/Chart.yaml", operator.as_bytes()),
            ("charts/driver-operator/values.yaml", operator_values.as_bytes()),
            ("charts/library/Chart.yaml", library.as_bytes()),
        ]);
        let packaged = chart_directory(&[
            ("Chart.yaml", parent.as_bytes()),
            ("values.yaml", values.as_bytes()),
            ("charts/driver-operator-1.0.4.tgz", archive.as_slice()),
            ("charts/library/Chart.yaml", library.as_bytes()),
        ]);
        for chart in [unpacked, packaged] {
            let defaults = default_values(chart.path()).expect("the chart values are read");
            assert_eq!(keys(&render::image_paths(&defaults, &reference("quay.io/example/driver-operator"))), ["driver-operator.controllerManager.manager.image"]);
            assert_eq!(keys(&render::image_paths(&defaults, &reference("docker.io/example/storage"))), ["image"]);
            let operator = &defaults["driver-operator"];
            assert_eq!(operator["nameOverride"], json!("driver"));
            assert_eq!(operator.pointer("/controllerManager/manager/env"), Some(&json!({"csiServiceAccountPrefix": "", "watchNamespace": ""})));
            assert_eq!(operator.pointer("/controllerManager/replicas"), Some(&json!(1)));
            assert!(defaults.get("library").is_none());
        }
        let broken = chart_directory(&[("Chart.yaml", parent.as_bytes()), ("values.yaml", b"image: [\n")]);
        assert_eq!(default_values(broken.path()), None);
    }

    #[tokio::test]
    async fn images_named_by_parts_are_found_by_rendering() {
        let defaults = json!({
            "imageRegistry": "quay.io",
            "imageNamespace": "example",
            "image": {"name": "issuer-controller", "repository": "", "pullPolicy": "IfNotPresent"},
            "webhook": {"image": {"name": "issuer-webhook", "repository": "", "pullPolicy": "IfNotPresent"}},
            "cainjector": {"image": {"name": "issuer-cainjector", "repository": "", "pullPolicy": "IfNotPresent"}},
            "acmesolver": {"image": {"name": "issuer-acmesolver", "repository": "", "pullPolicy": "IfNotPresent"}},
            "startupapicheck": {"image": {"name": "issuer-startupapicheck", "repository": "", "pullPolicy": "IfNotPresent"}}
        });
        let chart = Rendered(issuer, defaults.clone());
        let values = json!({"installCRDs": true, "replicaCount": 1, "webhook": {"replicaCount": 1}, "cainjector": {"replicaCount": 1}});
        for (name, key) in [("controller", "image"), ("webhook", "webhook.image"), ("cainjector", "cainjector.image")] {
            let found = image_paths(&defaults, &chart, &values, "issuer", "issuer", &reference(&format!("quay.io/example/issuer-{name}"))).await;
            assert_eq!(keys(&found), [key], "{name}");
        }
        let pinned = json!({"image": {"digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"}});
        assert_eq!(keys(&image_paths(&defaults, &chart, &pinned, "issuer", "issuer", &reference("quay.io/example/issuer-controller")).await), ["image"]);
        assert!(image_paths(&defaults, &chart, &values, "issuer", "issuer", &reference("ghcr.io/example/issuer-controller")).await.is_empty());
        assert!(image_paths(&defaults, &Broken, &values, "issuer", "issuer", &reference("quay.io/example/issuer-controller")).await.is_empty());

        let defaults = json!({
            "global": {"image": {"registry": null}},
            "admissionController": {
                "initContainer": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/guardpre", "tag": "v1.20.0", "pullPolicy": null}},
                "container": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/guard", "tag": "v1.20.0", "pullPolicy": "IfNotPresent"}}
            },
            "backgroundController": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/background-controller", "tag": "v1.20.0", "pullPolicy": "IfNotPresent"}}
        });
        let chart = Rendered(guard, defaults.clone());
        let values = json!({"admissionController": {"replicas": 1}});
        assert_eq!(keys(&image_paths(&defaults, &chart, &values, "guard", "guard", &reference("images.example.org/guard/guard")).await), ["admissionController.container.image"]);
        assert_eq!(keys(&image_paths(&defaults, &chart, &values, "guard", "guard", &reference("images.example.org/guard/guardpre")).await), ["admissionController.initContainer.image"]);
        let mirrored = json!({"global": {"image": {"registry": "registry.example.com"}}});
        assert_eq!(keys(&image_paths(&defaults, &chart, &mirrored, "guard", "guard", &reference("registry.example.com/guard/guard")).await), ["admissionController.container.image"]);
        assert!(image_paths(&defaults, &chart, &values, "guard", "guard", &reference("ghcr.io/guard/guard")).await.is_empty());
    }

    #[tokio::test]
    async fn probes_must_move_only_the_wanted_image() {
        let defaults = json!({"imageRegistry": "quay.io/example", "image": {"name": "controller", "pullPolicy": "IfNotPresent"}});
        let image = reference("quay.io/example/controller");
        let digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
        let chart = Rendered(digest_first, defaults.clone());
        assert_eq!(keys(&image_paths(&defaults, &chart, &json!({}), "app", "default", &image).await), ["image"]);
        assert_eq!(keys(&image_paths(&defaults, &chart, &json!({"image": {"digest": digest}}), "app", "default", &image).await), ["image"]);
        let shared = Rendered(shared_tag, defaults.clone());
        assert!(image_paths(&defaults, &shared, &json!({}), "app", "default", &image).await.is_empty());
        assert_eq!(probe(&json!({"image": "quay.io/example/controller:1.0"}), "/image", false), None);
        assert_eq!(probe(&json!({}), "/a~1b/image", false), Some(json!({"a/b": {"image": {"tag": PROBE_TAG}}})));
    }
}
