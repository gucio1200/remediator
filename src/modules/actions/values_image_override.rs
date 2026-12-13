use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use tracing::debug;

use super::chart_bump::{Release, release_of};
use super::image_bump::{disabled, from, image_of, public_fields, release_notes, running_images, scan_candidates, tagged};
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Decision, ImageTarget, Location, LocationForm, ReleaseNote, RemediationOption, ValueChange};
use crate::controllers::verification::deployed_as;
use crate::tools::engine::{self, Candidate, Current};
use crate::tools::image::ImageRef;
use crate::tools::plan::{self, Scanned};
use crate::tools::repo::Files;
use crate::tools::render;
use crate::tools::version::Jump;
use crate::tools::yamledit;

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
        let Some(site) = chart_default(input.locations) else {
            return Ok(Vec::new());
        };
        let Some(image) = running_images(input.target, input.findings, None).into_iter().next() else {
            return Ok(Vec::new());
        };
        let current = Current::new(image, None);
        let baseline = input.scan("current", &engine::reference(&current.image), current.image.tag.as_deref()).await?;
        let scanned = scan_candidates(input, &current, |candidate| worth_overriding(candidate, input.rejected)).await?;
        let preferred = plan::preferred(&baseline, scanned, false);
        let pin = match preferred.first() {
            Some(first) => pin_for(input, &site, &current, first).await,
            None => Pin::Tag,
        };
        Ok(override_options(&site, &current, preferred, pin))
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no current image")?;
        let target = image_of(option.target.as_ref()).context("the option names no target image")?;
        if option.changes.is_empty() {
            bail!("the option carries no values change");
        }
        let (title, body) = override_text(&base, &target, &input.evidence.releases)?;
        Ok(Rendered { title, body, changes: option.changes.clone(), ..Rendered::default() })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    file: String,
    document: String,
    values_path: String,
    location: Location,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pin {
    Tag,
    InTag,
    Digest,
}

fn chart_default(locations: &[Location]) -> Option<Site> {
    locations.iter().filter(|location| location.form == LocationForm::ChartDefault).find_map(|location| {
        let owner = location.owner.as_ref().filter(|owner| owner.kind == "HelmRelease")?;
        let values_path = location.values_path.as_deref().map(|path| path.trim_matches('.')).filter(|path| !path.is_empty())?;
        Some(Site {
            file: location.path.clone(),
            document: format!("HelmRelease/{}", owner.name),
            values_path: values_path.to_string(),
            location: location.clone(),
        })
    })
}

async fn pin_for(input: &Input<'_>, site: &Site, current: &Current, candidate: &Scanned) -> Pin {
    let (Some(chart), Some(content)) = (site.location.chart.as_ref(), input.snapshot.files.get(&site.file)) else {
        return Pin::Tag;
    };
    let target = target_of(current, candidate, true);
    for pin in [Pin::InTag, Pin::Digest] {
        let Some(release) = overridden(site, content, &current.image, &target, pin) else {
            continue;
        };
        match render::helm_template(chart, &release.values, &release.name, &release.namespace).await {
            Ok(manifests) if pinned(&manifests, &target) => return pin,
            Ok(_) => {}
            Err(error) => {
                debug!(chart = %chart.name, error = %format!("{error:#}"), "the chart could not be rendered with a pinned image");
                return Pin::Tag;
            }
        }
    }
    Pin::Tag
}

fn overridden(site: &Site, content: &str, current: &ImageRef, target: &ImageTarget, pin: Pin) -> Option<Release> {
    let mut text = content.to_string();
    for change in changes(site, current, target, pin) {
        text = yamledit::set(&text, change.document.as_deref(), &change.key, &change.value).ok()?;
    }
    release_of(&Files::from([(site.file.clone(), text)]), &site.location)
}

fn pinned(manifests: &str, target: &ImageTarget) -> bool {
    let (Some(tag), Some(digest)) = (target.tag.as_deref(), target.digest.as_deref()) else {
        return false;
    };
    let marker = format!("{tag}@");
    let mut lines = manifests.lines().filter(|line| line.contains(digest) || line.contains(&marker)).peekable();
    lines.peek().is_some() && lines.all(|line| image_line(line).is_some_and(|image| deployed_as(target, &image)))
}

fn image_line(line: &str) -> Option<ImageRef> {
    let line = line.trim_start();
    let value = line.strip_prefix("- ").unwrap_or(line).trim_start().strip_prefix("image:")?;
    ImageRef::parse(value.trim().trim_matches(['"', '\'']))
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

fn override_options(site: &Site, current: &Current, preferred: Vec<Scanned>, pin: Pin) -> Vec<RemediationOption> {
    preferred
        .into_iter()
        .enumerate()
        .map(|(position, candidate)| {
            let target = target_of(current, &candidate, pin != Pin::Tag);
            RemediationOption {
                id: override_id(&candidate.tag),
                action: ActionKind::ValuesImageOverride,
                base: Some(engine::image_target(&current.image)),
                changes: changes(site, &current.image, &target, pin),
                target: Some(target),
                requires_analyst: candidate.jump == Jump::Major,
                scan: Some(candidate.report.summary()),
                notes: vec![candidate.jump.describe().to_string(), "overrides the chart default image".into()],
                rank: plan::rank(ActionKind::ValuesImageOverride, position),
                ..RemediationOption::default()
            }
        })
        .collect()
}

fn changes(site: &Site, current: &ImageRef, target: &ImageTarget, pin: Pin) -> Vec<ValueChange> {
    let change = |field: &str, value: &str| ValueChange {
        file: site.file.clone(),
        document: Some(site.document.clone()),
        key: format!("spec.values.{}.{field}", site.values_path),
        value: value.to_string(),
        reason: String::new(),
    };
    let tag = target.tag.as_deref().unwrap_or_default();
    let mut changes = match (pin, target.digest.as_deref()) {
        (Pin::InTag, Some(digest)) => vec![change("tag", &format!("{tag}@{digest}"))],
        (Pin::Digest, Some(digest)) => vec![change("tag", tag), change("digest", digest)],
        _ => vec![change("tag", tag)],
    };
    if target.name != current.name() {
        changes.push(change("repository", &target.name));
    }
    changes
}

fn override_text(base: &ImageRef, target: &ImageRef, releases: &[ReleaseNote]) -> Result<(String, String)> {
    let old = base.tag.as_deref().unwrap_or_default();
    let new = target.tag.as_deref().unwrap_or_default();
    let name = target.name();
    public_fields(&[&base.name(), &name], &[old, new])?;
    let title = format!("Override {} image to {new}", target.short());
    let mut body = format!(
        "Issue:\n- {} from the chart defaults is out of date\n\nSolution:\n- Override {name}{} to {new} in the HelmRelease values",
        tagged(&base.short(), old),
        from(old)
    );
    if let Some(url) = release_notes(releases, new) {
        body.push_str(&format!("\n- Release notes: {url}"));
    }
    Ok((title, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ObjectRef;
    use crate::modules::actions::image_bump::tests::{NEW, OLD, assert_public};
    use crate::tools::plan::tests::{report, scanned};

    fn location(form: LocationForm, kind: &str, values_path: Option<&str>) -> Location {
        Location {
            platform: "flux".into(),
            form,
            path: "k8s/apps/database/emqx/operator/helmrelease.yaml".into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: kind.into(), namespace: Some("database".into()), name: "emqx-operator".into() }),
            values_path: values_path.map(str::to_string),
            chart: None,
        }
    }

    fn current() -> Current {
        Current::new(ImageRef::parse(&format!("ghcr.io/emqx/emqx-operator:2.2.29@{OLD}")).unwrap(), None)
    }

    #[test]
    fn only_chart_defaults_of_helm_releases_are_overridden() {
        assert!(chart_default(&[location(LocationForm::ImageSplit, "HelmRelease", Some("image"))]).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "Application", Some("image"))]).is_none());
        assert!(chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("."))]).is_none());
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("controller.image"))]).unwrap();
        assert_eq!(site.document, "HelmRelease/emqx-operator");
        assert_eq!(site.values_path, "controller.image");
    }

    #[test]
    fn options_set_the_tag_in_the_values() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))]).unwrap();
        let baseline = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![scanned("3.0.1", Jump::Major, report(&[])), scanned("2.2.30", Jump::Patch, report(&[("B", "go-module", true)]))];
        let options = override_options(&site, &current(), plan::preferred(&baseline, candidates, false), Pin::Tag);
        let ids: Vec<&str> = options.iter().map(|option| option.id.as_str()).collect();
        assert_eq!(ids, vec!["override:3.0.1", "override:2.2.30"]);
        assert!(options[0].requires_analyst);
        assert!(!options[1].requires_analyst);
        assert_eq!(options[1].rank, plan::rank(ActionKind::ValuesImageOverride, 1));
        assert_eq!(
            options[1].changes,
            vec![ValueChange {
                file: "k8s/apps/database/emqx/operator/helmrelease.yaml".into(),
                document: Some("HelmRelease/emqx-operator".into()),
                key: "spec.values.image.tag".into(),
                value: "2.2.30".into(),
                reason: String::new(),
            }]
        );
        assert_eq!(options[1].target.as_ref().and_then(|target| target.digest.clone()), None);
    }

    #[test]
    fn an_override_counts_as_deployed() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))]).unwrap();
        let baseline = report(&[("A", "apk", true)]);
        let options = override_options(&site, &current(), plan::preferred(&baseline, vec![scanned("2.2.30", Jump::Patch, report(&[]))], false), Pin::Tag);
        let option = &options[0];
        let target = option.target.clone().unwrap();
        let tag = &option.changes.iter().find(|change| change.key.ends_with(".tag")).unwrap().value;
        let rendered = ImageRef::parse(&format!("{}:{tag}", target.name)).unwrap();
        assert!(deployed_as(&target, &rendered), "verification waits for {target}, the chart renders {rendered}");
    }

    #[test]
    fn pinned_overrides_count_as_deployed() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))]).unwrap();
        let candidate = Scanned { digest: NEW.into(), ..scanned("2.2.30", Jump::Patch, report(&[])) };
        let value = |option: &RemediationOption, field: &str| option.changes.iter().find(|change| change.key.ends_with(field)).map(|change| change.value.clone());
        let in_tag = override_options(&site, &current(), vec![candidate.clone()], Pin::InTag).remove(0);
        let target = in_tag.target.clone().unwrap();
        assert_eq!(target.digest.as_deref(), Some(NEW));
        assert_eq!(value(&in_tag, ".tag"), Some(format!("2.2.30@{NEW}")));
        assert!(deployed_as(&target, &ImageRef::parse(&format!("{}:{}", target.name, value(&in_tag, ".tag").unwrap())).unwrap()));
        let split = override_options(&site, &current(), vec![candidate], Pin::Digest).remove(0);
        assert_eq!(value(&split, ".tag").as_deref(), Some("2.2.30"));
        assert_eq!(value(&split, ".digest").as_deref(), Some(NEW));
        assert!(deployed_as(&target, &ImageRef::parse(&format!("{}@{NEW}", target.name)).unwrap()));
    }

    #[test]
    fn pinning_needs_the_digest_in_the_image_fields_only() {
        let target = ImageTarget { name: "ghcr.io/emqx/emqx-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        let image = format!("ghcr.io/emqx/emqx-operator:2.2.30@{NEW}");
        assert!(pinned(&format!("spec:\n  containers:\n    - name: manager\n      image: \"{image}\"\n"), &target));
        assert!(pinned(&format!("containers:\n- image: {image}\n  name: manager\n"), &target));
        assert!(!pinned("containers:\n- image: ghcr.io/emqx/emqx-operator:2.2.30\n", &target));
        let label = format!("metadata:\n  labels:\n    app.kubernetes.io/version: \"{}\"\n", &format!("2.2.30@{NEW}")[..63]);
        assert!(!pinned(&format!("{label}spec:\n  containers:\n    - image: {image}\n"), &target));
        assert!(!pinned(&format!("containers:\n- image: ghcr.io/emqx/other:2.2.30@{NEW}\n"), &target));
        assert!(!pinned(&format!("containers:\n- image: {image}\n"), &ImageTarget { digest: None, ..target }));
    }

    #[test]
    fn the_override_is_rendered_from_the_release_values() {
        let site = chart_default(&[location(LocationForm::ChartDefault, "HelmRelease", Some("image"))]).unwrap();
        let release = "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: emqx-operator\n  namespace: database\nspec:\n  values:\n    replicaCount: 1\n";
        let target = ImageTarget { name: "ghcr.io/emqx/emqx-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        let rendered = overridden(&site, release, &current().image, &target, Pin::InTag).unwrap();
        assert_eq!((rendered.name.as_str(), rendered.namespace.as_str()), ("emqx-operator", "database"));
        assert!(rendered.values.contains(&format!("2.2.30@{NEW}")), "{}", rendered.values);
        assert!(rendered.values.contains("replicaCount: 1"), "{}", rendered.values);
        let split = overridden(&site, release, &current().image, &target, Pin::Digest).unwrap();
        assert!(split.values.contains(&format!("digest: {NEW}")), "{}", split.values);
    }

    #[test]
    fn repository_changes_only_with_a_new_name() {
        let site = Site { file: "f.yaml".into(), document: "HelmRelease/app".into(), values_path: "image".into(), location: Location::default() };
        let same = ImageTarget { name: "ghcr.io/emqx/emqx-operator".into(), tag: Some("2.2.30".into()), digest: Some(NEW.into()) };
        assert_eq!(changes(&site, &current().image, &same, Pin::Tag).len(), 1);
        let renamed = ImageTarget { name: "ghcr.io/gucio1200/patched/ghcr.io/emqx/emqx-operator".into(), ..same };
        let keys: Vec<String> = changes(&site, &current().image, &renamed, Pin::Tag).into_iter().map(|change| change.key).collect();
        assert_eq!(keys, vec!["spec.values.image.tag", "spec.values.image.repository"]);
    }

    #[test]
    fn rebuilds_and_rejected_tags_are_skipped() {
        let candidate = |tag: &str, jump: Jump| Candidate { tag: tag.into(), digest: NEW.into(), jump };
        assert!(!worth_overriding(&candidate("2.2.29", Jump::Rebuild), &[]));
        assert!(!worth_overriding(&candidate("2.2.30", Jump::Patch), &["override:2.2.30".into()]));
        assert!(worth_overriding(&candidate("2.2.30", Jump::Patch), &["bump:2.2.30".into()]));
    }

    #[test]
    fn pull_request_text_is_public() {
        let base = current().image;
        let target = ImageRef::parse(&format!("ghcr.io/emqx/emqx-operator:2.2.30@{NEW}")).unwrap();
        let (title, body) = override_text(&base, &target, &[]).unwrap();
        assert_eq!(title, "Override emqx-operator image to 2.2.30");
        assert_eq!(
            body,
            "Issue:\n- emqx-operator 2.2.29 from the chart defaults is out of date\n\nSolution:\n- Override ghcr.io/emqx/emqx-operator from 2.2.29 to 2.2.30 in the HelmRelease values"
        );
        assert_public(&title);
        assert_public(&body);
    }
}
