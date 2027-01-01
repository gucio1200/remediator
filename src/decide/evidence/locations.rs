use std::collections::{BTreeSet, HashSet};

use anyhow::{Context as _, Result};

use crate::api::{ImageTarget, Location, LocationForm, RemediationPolicy, Target, WorkloadRef};
use crate::context::Context;
use crate::modules::platforms;
use crate::tools::engine;
use crate::tools::image::ImageRef;
use crate::tools::repo::{Form, Occurrence, Snapshot};

const REPOSITORY: &str = "repository";

pub async fn collect(
    ctx: &Context,
    policy: &RemediationPolicy,
    snapshot: &Snapshot,
    target: &Target,
    workloads: &[WorkloadRef],
    occurrences: &[(ImageRef, Vec<Occurrence>)],
) -> Result<Vec<Location>> {
    let mut found = Vec::new();
    let written = written(target, occurrences);
    for platform in platforms::select(ctx, policy).await {
        for target in &written {
            let located = platform.locate(ctx, &policy.spec.repository, snapshot, target, workloads).await.with_context(|| format!("{} could not locate the target", platform.name()))?;
            found.extend(located);
        }
    }
    found.extend(occurrences.iter().flat_map(|(_, list)| list.iter().map(repository)));
    Ok(dedupe(found))
}

fn written(target: &Target, occurrences: &[(ImageRef, Vec<Occurrence>)]) -> Vec<Target> {
    let names: BTreeSet<String> = occurrences.iter().map(|(image, _)| image.name()).collect();
    let named = |name| Target { image: Some(ImageTarget { name, ..ImageTarget::default() }), ..target.clone() };
    if names.is_empty() { vec![target.clone()] } else { names.into_iter().map(named).collect() }
}

pub fn current(occurrences: &[(ImageRef, Vec<Occurrence>)], locations: &[Location]) -> Option<ImageRef> {
    let Some((image, found)) = occurrences.iter().find(|(_, found)| !found.is_empty()) else {
        let running: Vec<ImageRef> = occurrences.iter().map(|(image, _)| image.clone()).collect();
        return engine::released(&running, locations).or_else(|| running.first().cloned());
    };
    let mut image = image.clone();
    if image.tag.is_none() {
        image.tag = found.iter().find_map(|occurrence| occurrence.tag.clone());
    }
    Some(image)
}

fn repository(occurrence: &Occurrence) -> Location {
    let form = match occurrence.form {
        Form::Inline { .. } => LocationForm::ImageInline,
        Form::Split { .. } => LocationForm::ImageSplit,
    };
    Location { platform: REPOSITORY.into(), form, path: occurrence.path.clone(), ..Location::default() }
}

fn dedupe(locations: Vec<Location>) -> Vec<Location> {
    let mut seen = HashSet::new();
    locations.into_iter().filter(|location| seen.insert((location.path.clone(), location.form, location.values_path.clone()))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ObjectRef;
    use crate::tools::repo::{self, Files};

    const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    fn files(entries: &[(&str, &str)]) -> Files {
        entries.iter().map(|(path, text)| (path.to_string(), text.to_string())).collect()
    }

    #[test]
    fn repository_occurrences_become_locations() {
        let repo = files(&[
            ("k8s/apps/depot/catalog/app/helmrelease.yaml", "image:\n  repository: ghcr.io/example/catalog\n  tag: 3.1.0.5799\n"),
            ("k8s/apps/depot/catalog/app/job.yaml", &format!("image: ghcr.io/example/catalog:3.1.0.5799@{OLD}\nother: ghcr.io/example/catalog:3.1.0.5799@{OLD}\n")),
        ]);
        let image = ImageRef::parse(&format!("ghcr.io/example/catalog:3.1.0.5799@{OLD}")).unwrap();
        let occurrences = repo::locate(&repo, &image);
        let flux = Location {
            platform: "flux".into(),
            form: LocationForm::ImageSplit,
            path: "k8s/apps/depot/catalog/app/helmrelease.yaml".into(),
            owner: Some(ObjectRef { api_version: "helm.toolkit.fluxcd.io/v2".into(), kind: "HelmRelease".into(), namespace: Some("depot".into()), name: "catalog".into() }),
            ..Location::default()
        };
        let mut found = vec![flux.clone()];
        found.extend(occurrences.iter().map(repository));
        let located = dedupe(found);
        assert_eq!(located.len(), 2);
        assert_eq!(located[0], flux);
        assert_eq!(located[1].platform, "repository");
        assert_eq!(located[1].form, LocationForm::ImageInline);
        assert_eq!(located[1].path, "k8s/apps/depot/catalog/app/job.yaml");
    }

    #[test]
    fn a_patched_image_is_located_under_the_name_the_repository_holds() {
        let publisher = ImageRef::parse("ghcr.io/example/catalog:3.1.0").unwrap();
        let patched = ImageRef::parse("ghcr.io/acme/patched/ghcr.io/example/catalog:3.1.0-patched").unwrap();
        let target = Target::image("ghcr.io/example/catalog");
        let names = |images: &[&ImageRef]| {
            let occurrences: Vec<_> = images.iter().map(|image| ((*image).clone(), Vec::new())).collect();
            written(&target, &occurrences).into_iter().filter_map(|target| target.image).map(|image| image.name).collect::<Vec<_>>()
        };
        assert_eq!(names(&[&patched]), [patched.name()]);
        assert_eq!(names(&[&patched, &publisher, &publisher]), [patched.name(), publisher.name()]);
        let workload = Target::workload(WorkloadRef { kind: "Deployment".into(), namespace: "shop".into(), name: "web".into(), ..WorkloadRef::default() });
        assert_eq!(written(&workload, &[]), [workload]);
    }

    #[test]
    fn current_image_prefers_the_pinned_one() {
        let repo = files(&[("k8s/a.yaml", "image:\n  repository: ghcr.io/example/catalog\n  tag: 3.2.0\n")]);
        let older = ImageRef::parse(&format!("ghcr.io/example/catalog@{OLD}")).unwrap();
        let pinned = ImageRef::parse("ghcr.io/example/catalog:3.2.0").unwrap();
        let occurrences = [(older.clone(), repo::locate(&repo, &older)), (pinned.clone(), repo::locate(&repo, &pinned))];
        assert_eq!(current(&occurrences, &[]), Some(pinned));
        assert_eq!(current(&[(older.clone(), Vec::new())], &[]), Some(older));
        assert_eq!(current(&[], &[]), None);
    }

    #[test]
    fn current_image_is_the_one_the_release_sets() {
        let image = |text: &str| ImageRef::parse(text).unwrap();
        let (before, now) = (image("ghcr.io/example/catalog:3.1.0"), image(&format!("ghcr.io/example/catalog@{OLD}")));
        let sets = |text: &str| [Location { form: LocationForm::ChartDefault, image: Some(crate::tools::engine::image_target(&image(text))), ..Location::default() }];
        let running = [(before.clone(), Vec::new()), (now, Vec::new())];
        assert_eq!(current(&running, &sets(&format!("ghcr.io/example/catalog:3.2.0@{OLD}"))), Some(image(&format!("ghcr.io/example/catalog:3.2.0@{OLD}"))));
        assert_eq!(current(&running, &sets("ghcr.io/example/catalog:3.1.0")), Some(before.clone()));
        assert_eq!(current(&running, &sets("ghcr.io/example/catalog:3.3.0")), Some(before));
    }

    #[test]
    fn current_image_borrows_the_tag_from_the_repository() {
        let repo = files(&[("k8s/a.yaml", &format!("image: ghcr.io/example/catalog:3.1.0.5799@{OLD}\n"))]);
        let digest_only = ImageRef::parse(&format!("ghcr.io/example/catalog@{OLD}")).unwrap();
        let found = repo::locate(&repo, &digest_only);
        let image = current(&[(digest_only, found)], &[]).unwrap();
        assert_eq!(image.tag.as_deref(), Some("3.1.0.5799"));
        assert_eq!(image.digest.as_deref(), Some(OLD));
    }
}
