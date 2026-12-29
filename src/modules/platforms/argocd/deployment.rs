use serde_json::Value;

use super::api::{APPLICATION, PLATFORM, reference};
use super::application::Application;
use super::manifest::{Manifest, Parent};
use super::sources::{HELM, OCI, VALUES, chart_repository, elsewhere};
use super::values::Layers;
use crate::api::{ChartRef, Location, LocationForm, ObjectRef, RepositorySpec};
use crate::modules::platforms::release::{Place, Release, Source, normalize, same_repository, text};
use crate::tools::repo::Files;

pub(super) enum Deployment {
    Manifests { owner: ObjectRef, directory: String, elsewhere: Option<String> },
    Helm { release: Box<Release>, gaps: Vec<String>, elsewhere: Option<String> },
}

impl Deployment {
    pub fn located(self) -> Option<Box<Release>> {
        match self {
            Deployment::Helm { release, .. } if !release.overrides.file.is_empty() => Some(release),
            _ => None,
        }
    }

    pub fn elsewhere(&self) -> Option<&str> {
        match self {
            Deployment::Manifests { elsewhere, .. } | Deployment::Helm { elsewhere, .. } => elsewhere.as_deref(),
        }
    }
}

pub(super) fn deployments(object: &Value, parent: Option<&Parent>, files: &Files, repository: &RepositorySpec) -> Vec<Deployment> {
    let application = Application::of(object, files, repository, Manifest::of(object, parent, files));
    application.sources.iter().enumerate().filter_map(|(index, (key, source))| application.deployment(index, key, source)).collect()
}

impl Application<'_> {
    fn deployment(&self, index: usize, key: &str, source: &Value) -> Option<Deployment> {
        let url = text(source, "/repoURL")?;
        if let Some(chart) = text(source, "/chart").filter(|chart| !chart.is_empty()) {
            return Some(self.release(key, source, self.chart(chart, source, chart_repository(url)), None));
        }
        let directory = normalize(text(source, "/path").unwrap_or_default());
        if let Some(package) = url.strip_prefix(OCI) {
            let helm = self.kinds.get(index).is_some_and(|kind| *kind == HELM) || source.get("helm").is_some();
            let name = package.trim_end_matches('/').rsplit('/').next().filter(|_| helm)?;
            let mut deployment = self.release(key, source, self.chart(name, source, chart_repository(url)), None);
            if let (Deployment::Helm { gaps, .. }, Some(inside)) = (&mut deployment, directory.filter(|directory| !directory.is_empty())) {
                gaps.push(format!("takes its chart from {inside} inside an OCI artifact, so there is no package to render"));
            }
            return Some(deployment);
        }
        if !same_repository(url, self.repository) {
            return None;
        }
        text(source, "/path")?;
        let directory = directory?;
        if self.files.contains_key(&format!("{directory}/Chart.yaml")) {
            return Some(self.release(key, source, None, Some(&directory)));
        }
        let elsewhere = elsewhere(source, &self.repository.base_branch).map(|reason| format!("takes its manifests from a source that {reason}"));
        Some(Deployment::Manifests { owner: self.owner.clone(), directory, elsewhere })
    }

    fn release(&self, key: &str, source: &Value, chart: Option<ChartRef>, directory: Option<&str>) -> Deployment {
        let mut layers = self.layers(source, directory);
        if directory.is_some() {
            let chart = elsewhere(source, &self.repository.base_branch).map(|reason| format!("takes its chart from a source that {reason}"));
            layers.elsewhere = chart.or(layers.elsewhere);
        }
        let own = self.inline(key, source, &mut layers);
        let Layers { sources, mut gaps, elsewhere } = layers;
        for field in ["parameters", "fileParameters"] {
            if source.pointer(&format!("/helm/{field}")).and_then(Value::as_array).is_some_and(|set| !set.is_empty()) {
                gaps.push(format!("sets Helm {field}, which win over its values"));
            }
        }
        if chart.is_none() {
            gaps.push("keeps its chart in Git, so there is no package to render".into());
        }
        if let Some(reason) = &elsewhere {
            gaps.insert(0, reason.clone());
        }
        let beside = directory.map(|directory| Place::whole(&format!("{directory}/values.yaml")));
        let overrides = sources.last().map(|source| source.place.clone()).or(beside).or_else(|| own.clone()).unwrap_or_default();
        let named = |pointer: &str| text(source, pointer).filter(|name| !name.is_empty()).map(String::from);
        let release = Release {
            platform: PLATFORM,
            owner: self.owner.clone(),
            name: named("/helm/releaseName").unwrap_or_else(|| self.owner.name.clone()),
            namespace: named("/helm/namespace").or_else(|| Some(self.namespace.clone()).filter(|namespace| !namespace.is_empty())).unwrap_or_else(|| "default".into()),
            chart,
            sources,
            overrides,
            own,
            skip_schema: source.pointer("/helm/skipSchemaValidation").and_then(Value::as_bool) == Some(true),
            renderers: Vec::new(),
        };
        Deployment::Helm { release: Box::new(release), gaps, elsewhere }
    }

    fn inline(&self, key: &str, source: &Value, layers: &mut Layers) -> Option<Place> {
        let place = self.manifest.file().map(|file| Place { file: file.clone(), object: Some(format!("{APPLICATION}/{}", self.owner.name)), root: format!("{key}{VALUES}") });
        let own = place.clone().filter(|_| self.manifest.elsewhere.is_none());
        match source.pointer("/helm/valuesObject").filter(|values| values.is_object()) {
            Some(values) => {
                layers.elsewhere = layers.elsewhere.take().or_else(|| self.manifest.elsewhere.clone());
                match place {
                    Some(place) => layers.sources.push(Source { place, values: values.clone() }),
                    None => layers.gaps.push(format!("has inline values and {}", self.manifest.gap.as_deref().unwrap_or("no manifest"))),
                }
            }
            None if text(source, "/helm/values").is_some_and(|values| !values.trim().is_empty()) => layers.gaps.push("keeps its values as text, so no key of them can be changed".into()),
            None if layers.sources.is_empty() && own.is_none() => layers.gaps.push("has no values in this repository".into()),
            None => {}
        }
        own
    }

    fn chart(&self, name: &str, source: &Value, repository: String) -> Option<ChartRef> {
        let version = text(source, "/targetRevision").unwrap_or_default().to_string();
        Some(ChartRef { name: name.to_string(), version, repository, source_path: self.manifest.files.first().filter(|_| self.manifest.files.len() == 1).cloned() })
    }
}

pub(super) fn release_locations(application: &Value, parent: Option<&Parent>, files: &Files, repository: &RepositorySpec) -> Vec<Location> {
    let found: Vec<Location> = deployments(application, parent, files, repository).into_iter().filter_map(Deployment::located).flat_map(|release| release.source_locations()).collect();
    if !found.is_empty() {
        return found;
    }
    let declared = Manifest::of(application, parent, files).files.into_iter();
    declared.map(|path| Location { platform: PLATFORM.into(), form: LocationForm::HelmValues, path, owner: Some(reference(application)), values_path: None, chart: None }).collect()
}
