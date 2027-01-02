use anyhow::{Context as _, Result, bail, ensure};
use async_trait::async_trait;
use serde_json::Value;
use tracing::debug;

use super::image_bump::{disabled, from, image_of, public_fields, release_notes, running_images, scan_candidates, tagged};
use super::{ActionModule, Input, Rendered, counted, wait};
use crate::api::{ActionKind, Decision, ImageTarget, Location, LocationForm, ReleaseNote, RemediationOption, ValueChange};
use crate::modules::platforms::{self, Place, RenderInputs};
use crate::tools::chart::{self, ChartDefaults, ImageTemplates};
use crate::tools::engine::{self, Candidate, Current};
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Change, Scanned};
use crate::tools::repo::Files;
use crate::tools::sanitize::Hosts;
use crate::tools::version::Jump;
use crate::tools::{yaml, yamledit};

pub struct ValuesImageOverride;

#[async_trait]
impl ActionModule for ValuesImageOverride {
    fn kind(&self) -> ActionKind {
        ActionKind::ValuesImageOverride
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let files = &input.snapshot.files;
        let Some(site) = chart_default(input.locations, files) else {
            return Ok(Vec::new());
        };
        let Some(image) = engine::released(&running_images(input.target, input.findings, None), [&site.location]) else {
            return Ok(Vec::new());
        };
        let current = Current::new(image, None);
        let baseline = input.baseline(&current.image).await?;
        let scanned = scan_candidates(input, &current, |candidate| worth_overriding(candidate, input.rejected)).await?;
        let reason = plan::passed_over(&baseline, scanned.iter().map(Scanned::named));
        let preferred = plan::preferred(&baseline, scanned, false);
        let Some((first, _)) = preferred.first() else {
            return Ok(wait::for_better(reason));
        };
        let chart = site.location.chart.as_ref().context("the release names no chart to render the override with")?;
        ensure!(files.contains_key(&site.place.file), "{} is missing from the repository snapshot", site.place.file);
        let loaded = ChartDefaults::load(chart).await?;
        let shape = shape_for(&loaded, loaded.values(), &site, files, &current, first).await?;
        Ok(override_options(&site, &current, preferred, &shape))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no current image")?;
        let target = image_of(option.target.as_ref()).context("the option names no target image")?;
        let change = option.changes.first().context("the option carries no values change")?;
        let hosts = input.ctx.hosts().await?;
        let set = input.snapshot.files.get(&change.file).is_some_and(|text| yamledit::get(text, change.document.as_deref(), &change.key).is_some());
        let (title, body) = override_text(&base, &target, kind_of(change.document.as_deref()), set, &input.evidence.releases, &hosts)?;
        Ok(Rendered { title, body, findings: counted(input, option), changes: option.changes.clone(), ..Rendered::default() })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    place: Place,
    values_path: String,
    location: Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pin {
    Tag,
    InTag,
    Digest,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Shape {
    pin: Pin,
    name: Vec<(String, String)>,
}

fn chart_default(locations: &[Location], files: &Files) -> Option<Site> {
    locations.iter().filter(|location| location.form == LocationForm::ChartDefault).find_map(|location| {
        let place = platforms::of(location)?.override_place(files, location)?;
        let values_path = location.values_path.as_deref().map(|path| path.trim_matches('.')).filter(|path| !path.is_empty())?;
        Some(Site { place, values_path: values_path.to_string(), location: location.clone() })
    })
}

fn kind_of(object: Option<&str>) -> Option<&str> {
    object?.split_once('/').map(|(kind, _)| kind)
}

fn inputs_of(site: &Site, files: &Files) -> Option<RenderInputs> {
    platforms::of(&site.location)?.render_inputs(files, &site.location)
}

async fn shape_for(templates: &dyn ImageTemplates, defaults: &Value, site: &Site, files: &Files, current: &Current, candidate: &Scanned) -> Result<Shape> {
    let kind = kind_of(site.place.object.as_deref()).unwrap_or("release");
    let release = inputs_of(site, files).with_context(|| format!("{} holds no {kind} to override", site.place.file))?;
    let values = values_of(&release).context("the release values could not be read")?;
    let before = templates.images(&values, &release.name, &release.namespace).await.context("the chart could not be rendered with the release values")?;
    let empty = Value::Null;
    let settings = chart::coalesce(yamledit::lookup(&values, &site.values_path).unwrap_or(&empty), yamledit::lookup(defaults, &site.values_path).unwrap_or(&empty));
    let wanted = target_of(current, candidate, false);
    let names = name_layouts(&settings, &current.image, &wanted.name);
    for pin in [Pin::InTag, Pin::Digest, Pin::Tag] {
        let target = target_of(current, candidate, pin != Pin::Tag);
        for name in &names {
            let shape = Shape { pin, name: name.clone() };
            let Some((release, values)) = overridden(site, files, &target, &shape).and_then(|release| values_of(&release).map(|values| (release, values))) else {
                continue;
            };
            match templates.images(&values, &release.name, &release.namespace).await {
                Ok(after) if renders_exactly(&before, &after, &current.image, &target) => return Ok(shape),
                Ok(_) => {}
                Err(error) => debug!(values_path = %site.values_path, error = %format!("{error:#}"), "the chart could not be rendered with an override"),
            }
        }
    }
    bail!("no values under {} make the chart render {}:{} exactly, so the chart default image is not overridden", site.values_path, wanted.name, candidate.tag)
}

fn values_of(release: &RenderInputs) -> Option<Value> {
    yaml::value(&release.values).filter(Value::is_object)
}

fn name_layouts(settings: &Value, current: &ImageRef, name: &str) -> Vec<Vec<(String, String)>> {
    let Some(target) = ImageRef::parse(name) else {
        return Vec::new();
    };
    if target.name() == current.name() {
        return vec![Vec::new()];
    }
    let (registry, path) = (target.registry.as_str(), target.repository.as_str());
    let mut layouts = vec![vec![("repository", target.name())], vec![("registry", registry.to_string()), ("repository", path.to_string())], vec![("registry", registry.to_string()), ("image", path.to_string())]];
    if let Some((namespace, last)) = path.rsplit_once('/') {
        for field in ["repository", "name"] {
            layouts.push(vec![("registry", registry.to_string()), ("namespace", namespace.to_string()), (field, last.to_string())]);
        }
    }
    let known = settings.as_object();
    layouts
        .into_iter()
        .filter(|layout| known.is_none_or(|map| layout.iter().all(|(field, _)| map.contains_key(*field))))
        .map(|layout| layout.into_iter().map(|(field, value)| (field.to_string(), value)).collect())
        .collect()
}

fn renders_exactly(before: &[String], after: &[String], current: &ImageRef, target: &ImageTarget) -> bool {
    let apart = |images: &[String], other: &[String]| images.iter().filter(|image| !other.contains(image)).map(|image| ImageRef::parse(image)).collect::<Vec<_>>();
    let (gone, new) = (apart(before, after), apart(after, before));
    (!gone.is_empty() || !new.is_empty())
        && after.iter().filter_map(|image| ImageRef::parse(image)).any(|image| exact(target, &image))
        && new.iter().all(|image| image.as_ref().is_some_and(|image| exact(target, image)))
        && gone.iter().all(|image| image.as_ref().is_some_and(|image| image.name() == current.name() && !is(target, image)))
}

fn is(target: &ImageTarget, image: &ImageRef) -> bool {
    ImageRef::parse(&target.to_string()).is_some_and(|target| target.same_build(image))
}

fn exact(target: &ImageTarget, image: &ImageRef) -> bool {
    ImageRef::parse(&target.name).is_some_and(|wanted| wanted.name() == image.name())
        && match &target.digest {
            Some(digest) => image.digest.as_ref() == Some(digest) && (image.tag.is_none() || image.tag == target.tag),
            None => image.digest.is_none() && image.tag == target.tag,
        }
}

fn overridden(site: &Site, files: &Files, target: &ImageTarget, shape: &Shape) -> Option<RenderInputs> {
    let mut text = files.get(&site.place.file)?.clone();
    for change in changes(site, target, shape) {
        text = yamledit::set(&text, change.document.as_deref(), &change.key, &change.value).ok()?;
    }
    let mut edited = files.clone();
    edited.insert(site.place.file.clone(), text);
    inputs_of(site, &edited)
}

fn target_of(current: &Current, candidate: &Scanned, digest: bool) -> ImageTarget {
    ImageTarget { name: current.upstream.name(), tag: Some(candidate.tag.clone()), digest: digest.then(|| candidate.digest.clone()) }
}

fn override_id(tag: &str) -> String {
    format!("override:{tag}")
}

fn worth_overriding(candidate: &Candidate, rejected: &[String]) -> bool {
    candidate.jump != Jump::Rebuild && !rejected.contains(&override_id(&candidate.tag))
}

fn override_options(site: &Site, current: &Current, preferred: Vec<(Scanned, Change)>, shape: &Shape) -> Vec<RemediationOption> {
    preferred
        .into_iter()
        .enumerate()
        .map(|(position, (candidate, change))| {
            let target = target_of(current, &candidate, shape.pin != Pin::Tag);
            RemediationOption {
                id: override_id(&candidate.tag),
                action: ActionKind::ValuesImageOverride,
                base: Some(engine::image_target(&current.image)),
                changes: changes(site, &target, shape),
                target: Some(target),
                requires_analyst: candidate.jump == Jump::Major,
                scan: Some(candidate.report.summary()),
                brings: change.brings,
                notes: [candidate.jump.describe().to_string(), "overrides the chart default image".into()].into_iter().chain(change.note()).collect(),
                rank: plan::rank(ActionKind::ValuesImageOverride, position),
                ..RemediationOption::default()
            }
        })
        .collect()
}

fn changes(site: &Site, target: &ImageTarget, shape: &Shape) -> Vec<ValueChange> {
    let change = |field: &str, value: &str| ValueChange {
        file: site.place.file.clone(),
        document: site.place.object.clone(),
        key: site.place.under(&format!("{}.{field}", site.values_path)),
        value: value.to_string(),
        reason: String::new(),
    };
    let tag = target.tag.as_deref().unwrap_or_default();
    let mut changes = match (shape.pin, target.digest.as_deref()) {
        (Pin::InTag, Some(digest)) => vec![change("tag", &format!("{tag}@{digest}"))],
        (Pin::Digest, Some(digest)) => vec![change("tag", tag), change("digest", digest)],
        _ => vec![change("tag", tag)],
    };
    changes.extend(shape.name.iter().map(|(field, value)| change(field, value)));
    changes
}

fn override_text(base: &ImageRef, target: &ImageRef, kind: Option<&str>, set: bool, releases: &[ReleaseNote], hosts: &Hosts) -> Result<(String, String)> {
    let old = base.tag.as_deref().unwrap_or_default();
    let new = target.tag.as_deref().unwrap_or_default();
    let name = target.name();
    public_fields(&[&base.name(), &name], &[old, new])?;
    let values = kind.map_or_else(|| "values".to_string(), |kind| format!("{kind} values"));
    let origin = if set { values.as_str() } else { "chart defaults" };
    let title = format!("Override {} image to {new}", target.short());
    let mut body = format!(
        "Issue:\n- {} from the {origin} is out of date\n\nSolution:\n- Override {name}{} to {new} in the {values}",
        tagged(&base.short(), old),
        from(old)
    );
    if let Some(url) = release_notes(releases, new, hosts) {
        body.push_str(&format!("\n- Release notes: {url}"));
    }
    Ok((title, body))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::api::{Evidence, ObjectRef, Target};
    use crate::context::tests::{OFFLINE, context};
    use crate::check::live::deployed_as;
    use crate::tools::repo::Snapshot;
    use crate::decide::actions::image_bump::tests::{NEW, OLD, PREFIX, assert_public, policy};
    use crate::tools::chart::tests::{Broken, Rendered, issuer, guard};
    use crate::tools::plan::tests::{report, scanned};

    fn location(form: LocationForm, kind: &str, values_path: Option<&str>) -> Location {
        Location {
            platform: "flux".into(),
            form,
            path: "k8s/apps/database/broker/operator/helmrelease.yaml".into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: kind.into(), namespace: Some("database".into()), name: "broker-operator".into() }),
            values_path: values_path.map(str::to_string),
            ..Location::default()
        }
    }

    fn current() -> Current {
        Current::new(ImageRef::parse(&format!("ghcr.io/broker/broker-operator:2.2.29@{OLD}")).unwrap(), None)
    }

    fn tag_only() -> Shape {
        Shape { pin: Pin::Tag, name: Vec::new() }
    }

    fn site_of(name: &str, values_path: &str) -> Site {
        let location = Location {
            platform: "flux".into(),
            form: LocationForm::ChartDefault,
            path: format!("k8s/apps/{name}/{name}/app/helmrelease.yaml"),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some(name.into()), name: name.into() }),
            values_path: Some(values_path.into()),
            ..Location::default()
        };
        chart_default(&[location], &Files::new()).unwrap()
    }

    fn helm_release(name: &str, values: &str) -> Files {
        let content = format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: {name}\n  namespace: {name}\nspec:\n  values:\n{values}");
        Files::from([(format!("k8s/apps/{name}/{name}/app/helmrelease.yaml"), content)])
    }

    fn moved(image: &str, target: &str) -> Current {
        let image = ImageRef::parse(image).unwrap();
        Current { upstream: ImageRef::parse(target).unwrap(), image, patched: false }
    }

    fn candidate() -> Scanned {
        Scanned { digest: NEW.into(), ..scanned("1.0.1", Jump::Patch, report(&[])) }
    }

    fn written(site: &Site, current: &Current, shape: &Shape) -> Vec<(String, String)> {
        let target = target_of(current, &candidate(), shape.pin != Pin::Tag);
        let prefix = format!("spec.values.{}.", site.values_path);
        changes(site, &target, shape).into_iter().map(|change| (change.key.trim_start_matches(&prefix).to_string(), change.value)).collect()
    }

    fn pairs(expected: &[(&str, &str)]) -> Vec<(String, String)> {
        expected.iter().map(|(field, value)| (field.to_string(), value.to_string())).collect()
    }

    fn text<'a>(map: &'a Value, key: &str) -> Option<&'a str> {
        map.get(key).and_then(Value::as_str).filter(|text| !text.is_empty())
    }

    fn reference(name: &str, image: &Value) -> String {
        match (text(image, "tag"), text(image, "digest")) {
            (Some(tag), Some(digest)) => format!("{name}:{tag}@{digest}"),
            (Some(tag), None) => format!("{name}:{tag}"),
            (None, Some(digest)) => format!("{name}@{digest}"),
            (None, None) => format!("{name}:1.0.0"),
        }
    }

    fn plain(values: &Value) -> Vec<String> {
        let image = &values["image"];
        vec![reference(text(image, "repository").unwrap_or_default(), image)]
    }

    fn example(values: &Value) -> Vec<String> {
        let image = &values["image"];
        let registry = values.pointer("/global/imageRegistry").and_then(Value::as_str).filter(|registry| !registry.is_empty()).or(text(image, "registry"));
        let repository = text(image, "repository").unwrap_or_default();
        vec![reference(&registry.map_or_else(|| repository.to_string(), |registry| format!("{registry}/{repository}")), image)]
    }

    fn guard_defaults() -> Value {
        json!({
            "global": {"image": {"registry": null}},
            "admissionController": {
                "initContainer": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/guardpre", "tag": "v1.20.0", "pullPolicy": null}},
                "container": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/guard", "tag": "v1.20.0", "pullPolicy": "IfNotPresent"}}
            },
            "backgroundController": {"image": {"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/background-controller", "tag": "v1.20.0", "pullPolicy": "IfNotPresent"}}
        })
    }

    #[test]
    fn only_chart_defaults_of_helm_releases_are_overridden() {
        assert!(chart_default(&[location(LocationForm::ImageSplit, "HelmRelease", Some("image"))], &Files::new()).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "Application", Some("image"))], &Files::new()).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("."))], &Files::new()).is_none());
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("controller.image"))], &Files::new()).unwrap();
        assert_eq!(site.place.object.as_deref(), Some("HelmRelease/broker-operator"));
        assert_eq!(site.values_path, "controller.image");
    }

    #[test]
    fn options_set_the_tag_in_the_values() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))], &Files::new()).unwrap();
        let baseline = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![scanned("3.0.1", Jump::Major, report(&[])), scanned("2.2.30", Jump::Patch, report(&[("B", "go-module", true)]))];
        let options = override_options(&site, &current(), plan::preferred(&baseline, candidates, false), &tag_only());
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["override:3.0.1", "override:2.2.30"]);
        assert!(options[0].requires_analyst);
        assert!(!options[1].requires_analyst);
        assert_eq!(options[1].rank, plan::rank(ActionKind::ValuesImageOverride, 1));
        assert_eq!(
            options[1].changes,
            vec![ValueChange {
                file: "k8s/apps/database/broker/operator/helmrelease.yaml".into(),
                document: Some("HelmRelease/broker-operator".into()),
                key: "spec.values.image.tag".into(),
                value: "2.2.30".into(),
                reason: String::new(),
            }]
        );
        assert_eq!(options[1].target.as_ref().and_then(|target| target.digest.clone()), None);
    }

    #[test]
    fn an_override_counts_as_deployed() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))], &Files::new()).unwrap();
        let baseline = report(&[("A", "apk", true)]);
        let options = override_options(&site, &current(), plan::preferred(&baseline, vec![scanned("2.2.30", Jump::Patch, report(&[]))], false), &tag_only());
        let option = &options[0];
        let target = option.target.clone().unwrap();
        let tag = &option.changes.iter().find(|change| change.key.ends_with(".tag")).unwrap().value;
        let rendered = ImageRef::parse(&format!("{}:{tag}", target.name)).unwrap();
        assert!(deployed_as(&target, &rendered), "verification waits for {target}, the chart renders {rendered}");
    }

    #[test]
    fn pinned_overrides_count_as_deployed() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))], &Files::new()).unwrap();
        let candidate = Scanned { digest: NEW.into(), ..scanned("2.2.30", Jump::Patch, report(&[])) };
        let value = |option: &RemediationOption, field: &str| option.changes.iter().find(|change| change.key.ends_with(field)).map(|change| change.value.clone());
        let in_tag = override_options(&site, &current(), vec![(candidate.clone(), Change::default())], &Shape { pin: Pin::InTag, name: Vec::new() }).remove(0);
        let target = in_tag.target.clone().unwrap();
        assert_eq!(target.digest.as_deref(), Some(NEW));
        assert_eq!(value(&in_tag, ".tag"), Some(format!("2.2.30@{NEW}")));
        assert!(deployed_as(&target, &ImageRef::parse(&format!("{}:{}", target.name, value(&in_tag, ".tag").unwrap())).unwrap()));
        let split = override_options(&site, &current(), vec![(candidate, Change::default())], &Shape { pin: Pin::Digest, name: Vec::new() }).remove(0);
        assert_eq!(value(&split, ".tag").as_deref(), Some("2.2.30"));
        assert_eq!(value(&split, ".digest").as_deref(), Some(NEW));
        assert!(deployed_as(&target, &ImageRef::parse(&format!("{}@{NEW}", target.name)).unwrap()));
    }

    #[test]
    fn only_the_exact_target_counts_as_rendered() {
        let target = ImageTarget { name: "ghcr.io/broker/broker-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        let current = current().image;
        let before = vec!["ghcr.io/broker/broker-operator:2.2.29".to_string(), "ghcr.io/broker/sidecar:1.0".to_string()];
        let after = |image: &str| vec![image.to_string(), "ghcr.io/broker/sidecar:1.0".to_string()];
        assert!(renders_exactly(&before, &after(&format!("ghcr.io/broker/broker-operator:2.2.30@{NEW}")), &current, &target));
        assert!(renders_exactly(&before, &after(&format!("ghcr.io/broker/broker-operator@{NEW}")), &current, &target));
        assert!(!renders_exactly(&before, &after("ghcr.io/broker/broker-operator:2.2.30"), &current, &target));
        assert!(!renders_exactly(&before, &after(&format!("ghcr.io/broker/broker-operator:2.2.29@{NEW}")), &current, &target));
        assert!(!renders_exactly(&before, &after(&format!("docker.io/ghcr.io/broker/broker-operator:2.2.30@{NEW}")), &current, &target));
        assert!(!renders_exactly(&before, &before, &current, &target));
        let shared = vec![format!("ghcr.io/broker/broker-operator:2.2.30@{NEW}"), "ghcr.io/broker/sidecar:2.2.30".to_string()];
        assert!(!renders_exactly(&before, &shared, &current, &target));
        for (set, again) in [(format!(":2.2.30@{NEW}"), format!("@{NEW}")), (format!("@{NEW}"), format!(":2.2.30@{NEW}")), (":2.2.30".to_string(), format!(":2.2.30@{NEW}"))] {
            let image = |reference: &str| after(&format!("ghcr.io/broker/broker-operator{reference}"));
            assert!(!renders_exactly(&image(&set), &image(&again), &current, &target), "{set} to {again}");
        }
        let tagged = ImageTarget { digest: None, ..target };
        assert!(renders_exactly(&before, &after("ghcr.io/broker/broker-operator:2.2.30"), &current, &tagged));
        assert!(!renders_exactly(&before, &after(&format!("ghcr.io/broker/broker-operator:2.2.30@{OLD}")), &current, &tagged));
    }

    #[test]
    fn the_override_is_rendered_from_the_release_values() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))], &Files::new()).unwrap();
        let release = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: broker-operator\n  namespace: database\nspec:\n  values:\n    replicaCount: 1\n";
        let files = Files::from([(site.place.file.clone(), release.to_string())]);
        let target = ImageTarget { name: "ghcr.io/broker/broker-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        let rendered = overridden(&site, &files, &target, &Shape { pin: Pin::InTag, name: Vec::new() }).unwrap();
        assert_eq!((rendered.name.as_str(), rendered.namespace.as_str()), ("broker-operator", "database"));
        assert!(rendered.values.contains(&format!("2.2.30@{NEW}")), "{}", rendered.values);
        assert!(rendered.values.contains("replicaCount: 1"), "{}", rendered.values);
        let split = overridden(&site, &files, &target, &Shape { pin: Pin::Digest, name: Vec::new() }).unwrap();
        assert!(split.values.contains(&format!("digest: {NEW}")), "{}", split.values);
    }

    #[test]
    fn name_layouts_follow_the_fields_the_chart_has() {
        let target = format!("{PREFIX}/images.example.org/guard/guard");
        let running = ImageRef::parse("images.example.org/guard/guard:v1.20.0").unwrap();
        assert_eq!(name_layouts(&json!({"repository": "guard/guard"}), &running, "images.example.org/guard/guard"), vec![Vec::<(String, String)>::new()]);
        let fields = |settings: Value| name_layouts(&settings, &running, &target).into_iter().map(|layout| layout.into_iter().map(|(field, _)| field).collect::<Vec<_>>().join("+")).collect::<Vec<_>>();
        assert_eq!(fields(json!({"registry": null, "defaultRegistry": "images.example.org", "repository": "guard/guard", "tag": "v1.20.0"})), ["repository", "registry+repository"]);
        assert_eq!(fields(json!({"name": "issuer-controller", "repository": "", "pullPolicy": "IfNotPresent"})), ["repository"]);
        assert_eq!(fields(json!({"registry": "registry.k8s.io", "image": "ingress-nginx/controller", "tag": "v1.13.0"})), ["registry+image"]);
        assert_eq!(fields(json!({"registry": "docker.io", "namespace": "library", "name": "nginx"})), ["registry+namespace+name"]);
        assert_eq!(fields(Value::Null).len(), 5);
        let layouts = name_layouts(&json!({"registry": null, "repository": "guard/guard"}), &running, &target);
        assert_eq!(layouts[1], pairs(&[("registry", "ghcr.io"), ("repository", "gucio1200/patched/images.example.org/guard/guard")]));
        assert!(name_layouts(&json!({}), &running, "not a valid image name").is_empty());
    }

    #[tokio::test]
    async fn renamed_images_are_written_in_the_layout_the_chart_renders() {
        let defaults = guard_defaults();
        let site = site_of("guard", "admissionController.container.image");
        let content = helm_release("guard", "    admissionController:\n      replicas: 1\n");
        let current = moved("images.example.org/guard/guard:v1.20.0", &format!("{PREFIX}/images.example.org/guard/guard"));
        let shape = shape_for(&Rendered(guard, defaults.clone()), &defaults, &site, &content, &current, &candidate()).await.unwrap();
        assert_eq!(written(&site, &current, &shape), pairs(&[("tag", &format!("1.0.1@{NEW}")), ("registry", "ghcr.io"), ("repository", "gucio1200/patched/images.example.org/guard/guard")]));

        let mirrored = helm_release("guard", "    global:\n      image:\n        registry: registry.example.com\n");
        let current = moved("registry.example.com/guard/guard:v1.20.0", &format!("{PREFIX}/registry.example.com/guard/guard"));
        let shape = shape_for(&Rendered(guard, defaults.clone()), &defaults, &site, &mirrored, &current, &candidate()).await.unwrap();
        assert_eq!(shape.name, pairs(&[("registry", "ghcr.io"), ("repository", "gucio1200/patched/registry.example.com/guard/guard")]));

        let defaults = json!({
            "imageRegistry": "quay.io",
            "imageNamespace": "example",
            "image": {"name": "issuer-controller", "repository": "", "pullPolicy": "IfNotPresent"},
            "webhook": {"image": {"name": "issuer-webhook", "repository": "", "pullPolicy": "IfNotPresent"}}
        });
        let site = site_of("issuer", "image");
        let content = helm_release("issuer", "    replicaCount: 1\n");
        let current = moved("quay.io/example/issuer-controller:v1.21.3", &format!("{PREFIX}/quay.io/example/issuer-controller"));
        let shape = shape_for(&Rendered(issuer, defaults.clone()), &defaults, &site, &content, &current, &candidate()).await.unwrap();
        assert_eq!(written(&site, &current, &shape), pairs(&[("tag", &format!("1.0.1@{NEW}")), ("repository", &format!("{PREFIX}/quay.io/example/issuer-controller"))]));

        let defaults = json!({"image": {"repository": "ghcr.io/broker/broker-operator", "tag": "2.2.29"}});
        let site = site_of("broker-operator", "image");
        let content = helm_release("broker-operator", "    replicaCount: 1\n");
        let current = moved("ghcr.io/broker/broker-operator:2.2.29", &format!("{PREFIX}/ghcr.io/broker/broker-operator"));
        let shape = shape_for(&Rendered(plain, defaults.clone()), &defaults, &site, &content, &current, &candidate()).await.unwrap();
        assert_eq!(written(&site, &current, &shape), pairs(&[("tag", &format!("1.0.1@{NEW}")), ("repository", &format!("{PREFIX}/ghcr.io/broker/broker-operator"))]));
        let same = Current::new(ImageRef::parse("ghcr.io/broker/broker-operator:2.2.29").unwrap(), None);
        let shape = shape_for(&Rendered(plain, defaults.clone()), &defaults, &site, &content, &same, &candidate()).await.unwrap();
        assert_eq!(written(&site, &same, &shape), pairs(&[("tag", &format!("1.0.1@{NEW}"))]));
    }

    #[tokio::test]
    async fn overrides_the_chart_cannot_render_exactly_are_refused() {
        let defaults = json!({"global": {"imageRegistry": ""}, "image": {"registry": "docker.io", "repository": "example/redis", "tag": "8.0.2"}});
        let site = site_of("redis", "image");
        let current = moved("docker.io/example/redis:8.0.2", &format!("{PREFIX}/docker.io/example/redis"));
        let open = helm_release("redis", "    replicaCount: 1\n");
        let shape = shape_for(&Rendered(example, defaults.clone()), &defaults, &site, &open, &current, &candidate()).await.unwrap();
        assert_eq!(shape.name, pairs(&[("registry", "ghcr.io"), ("repository", "gucio1200/patched/docker.io/example/redis")]));
        let mirrored = helm_release("redis", "    global:\n      imageRegistry: registry.example.com\n");
        let current = moved("registry.example.com/example/redis:8.0.2", &format!("{PREFIX}/registry.example.com/example/redis"));
        let refused = shape_for(&Rendered(example, defaults.clone()), &defaults, &site, &mirrored, &current, &candidate()).await.unwrap_err();
        assert_eq!(
            refused.to_string(),
            format!("no values under image make the chart render {PREFIX}/registry.example.com/example/redis:1.0.1 exactly, so the chart default image is not overridden")
        );
        let broken = shape_for(&Broken, &defaults, &site, &open, &current, &candidate()).await.unwrap_err();
        assert_eq!(broken.to_string(), "the chart could not be rendered with the release values");
    }

    #[tokio::test]
    async fn an_image_the_release_already_sets_is_not_set_again_in_another_form() {
        let defaults = json!({"image": {"repository": "ghcr.io/broker/broker-operator", "tag": "2.2.29", "digest": ""}});
        let site = site_of("broker-operator", "image");
        let current = Current::new(ImageRef::parse("ghcr.io/broker/broker-operator:2.2.29").unwrap(), None);
        for (values, set) in [("    replicaCount: 1\n".to_string(), false), (format!("    image:\n      tag: 1.0.1@{NEW}\n"), true), (format!("    image:\n      tag: 1.0.1\n      digest: {NEW}\n"), true)] {
            let shape = shape_for(&Rendered(plain, defaults.clone()), &defaults, &site, &helm_release("broker-operator", &values), &current, &candidate()).await;
            assert_eq!(shape.is_err(), set, "{values}");
        }
    }

    #[test]
    fn rebuilds_and_rejected_tags_are_skipped() {
        let candidate = |tag: &str, jump: Jump| Candidate { tag: tag.into(), digest: NEW.into(), jump };
        assert!(!worth_overriding(&candidate("2.2.29", Jump::Rebuild), &[]));
        assert!(!worth_overriding(&candidate("2.2.30", Jump::Patch), &["override:2.2.30".into()]));
        assert!(worth_overriding(&candidate("2.2.30", Jump::Patch), &["bump:2.2.30".into()]));
    }

    #[tokio::test]
    async fn the_pull_request_names_the_object_whose_values_change() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, policy, target) = (context(root.path(), OFFLINE), policy(false), Target::image("ghcr.io/broker/broker-operator"));
        let evidence = Evidence::default();
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))], &Files::new()).unwrap();
        let written = override_options(&site, &current(), vec![(scanned("2.2.30", Jump::Patch, report(&[])), Change::default())], &tag_only()).remove(0);
        let mut plain = written.clone();
        plain.changes[0].document = None;
        let release = |values: &str| format!("kind: HelmRelease\nmetadata:\n  name: broker-operator\nspec:\n  values:\n{values}");
        for (option, values, from, to) in [
            (&written, "    replicaCount: 1\n", "2.2.29 from the chart defaults is", "to 2.2.30 in the HelmRelease values"),
            (&written, "    image:\n      tag: 2.2.29\n", "2.2.29 from the HelmRelease values is", "to 2.2.30 in the HelmRelease values"),
            (&plain, "    replicaCount: 1\n", "2.2.29 from the chart defaults is", "to 2.2.30 in the values"),
        ] {
            let snapshot = Snapshot { sha: "abc".into(), files: Files::from([(site.place.file.clone(), release(values))]) };
            let input = Input { ctx: &ctx, policy: &policy, name: "web-0a1b2c3d4e", target: &target, findings: &[], snapshot: &snapshot, locations: &[], evidence: &evidence, rejected: &[], patch: None };
            let body = ValuesImageOverride.render(&input, option, None).await.unwrap().body;
            assert!(body.contains(from) && body.ends_with(to), "{body}");
        }
    }

    #[test]
    fn pull_request_text_is_public() {
        let base = current().image;
        let target = ImageRef::parse(&format!("ghcr.io/broker/broker-operator:2.2.30@{NEW}")).unwrap();
        let (title, body) = override_text(&base, &target, Some("HelmRelease"), false, &[], &Hosts::default()).unwrap();
        assert_eq!(title, "Override broker-operator image to 2.2.30");
        assert_eq!(
            body,
            "Issue:\n- broker-operator 2.2.29 from the chart defaults is out of date\n\nSolution:\n- Override ghcr.io/broker/broker-operator from 2.2.29 to 2.2.30 in the HelmRelease values"
        );
        assert_public(&title);
        assert_public(&body);
    }
}
