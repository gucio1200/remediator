use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{Result, bail};
use tracing::{info, warn};

use crate::api::{ImageTarget, Location};
use crate::tools::image::ImageRef;
use crate::tools::plan::Scanned;
use crate::tools::registry::Registry;
use crate::tools::repo::{self, Files, Occurrence};
use crate::tools::scan::Report;
use crate::tools::unavailable::unavailable;
use crate::tools::version::{self, Jump};

pub const PATCHED_SUFFIX: &str = "-patched";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub image: ImageRef,
    pub upstream: ImageRef,
    pub patched: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pinned {
    pub image: ImageRef,
    pub occurrences: Vec<Occurrence>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub tag: String,
    pub digest: String,
    pub jump: Jump,
}

impl Current {
    pub fn new(image: ImageRef, patched_prefix: Option<&str>) -> Current {
        match patched_prefix.and_then(|prefix| upstream_of(prefix, &image)) {
            Some(upstream) => Current { image, upstream, patched: true },
            None => Current { upstream: ImageRef { digest: None, ..image.clone() }, image, patched: false },
        }
    }
}

pub fn upstream_of(prefix: &str, image: &ImageRef) -> Option<ImageRef> {
    let prefix = format!("{}/", prefix.trim_end_matches('/'));
    let rest = image.name().strip_prefix(&prefix)?.to_string();
    let mut upstream = ImageRef::parse(&rest)?;
    upstream.tag = image.tag.as_ref().map(|tag| tag.strip_suffix(PATCHED_SUFFIX).unwrap_or(tag).to_string());
    upstream.digest = None;
    Some(upstream)
}

pub fn patched(prefix: Option<&str>, image: &ImageRef) -> bool {
    prefix.is_some_and(|prefix| upstream_of(prefix, image).is_some())
}

pub fn patched_target(prefix: &str, base: &ImageRef) -> Option<ImageRef> {
    let tag = base.tag.as_ref()?;
    ImageRef::parse(&format!("{}/{}:{tag}{PATCHED_SUFFIX}", prefix.trim_end_matches('/'), base.name()))
}

pub fn reference(image: &ImageRef) -> String {
    match &image.digest {
        Some(digest) => format!("{}@{digest}", image.name()),
        None => image.to_string(),
    }
}

pub fn image_target(image: &ImageRef) -> ImageTarget {
    ImageTarget { name: image.name(), tag: image.tag.clone(), digest: image.digest.clone() }
}

pub fn released<'l>(running: &[ImageRef], locations: impl IntoIterator<Item = &'l Location>) -> Option<ImageRef> {
    let set: Vec<ImageRef> = locations.into_iter().filter_map(|location| ImageRef::parse(&location.image.as_ref()?.to_string())).collect();
    if set.is_empty() {
        return running.first().cloned();
    }
    running.iter().find_map(|image| {
        let set = set.iter().find(|set| set.same_build(image))?;
        Some(ImageRef { tag: set.tag.clone().or_else(|| image.tag.clone()), ..image.clone() })
    })
}

pub fn pinned(files: &Files, image: &ImageRef) -> Result<Option<Pinned>> {
    let occurrences = repo::locate(files, image);
    if occurrences.is_empty() {
        return Ok(None);
    }
    let tags: BTreeSet<String> = occurrences.iter().filter_map(|occurrence| occurrence.tag.clone()).collect();
    if tags.len() > 1 {
        bail!("{} is pinned with different tags: {}", image.name(), tags.into_iter().collect::<Vec<_>>().join(", "));
    }
    let image = ImageRef { tag: tags.into_iter().next().or_else(|| image.tag.clone()), ..image.clone() };
    Ok(Some(Pinned { image, occurrences }))
}

pub async fn candidates(registry: &Registry, current: &Current) -> Result<Vec<Candidate>> {
    let upstream = &current.upstream;
    let Some(tag) = &upstream.tag else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    if let Some(digest) = registry.digest(upstream, tag).await?
        && (current.patched || current.image.digest.as_ref() != Some(&digest))
    {
        found.push(Candidate { tag: tag.clone(), digest, jump: Jump::Rebuild });
    }
    let available = registry.tags(upstream).await?;
    for newer in version::candidates(tag, &available) {
        if let Some(digest) = registry.digest(upstream, &newer).await? {
            found.push(Candidate { jump: version::jump(tag, &newer), tag: newer, digest });
        }
    }
    Ok(found)
}

pub async fn newest_upstream(registry: &Registry, current: &Current) -> Result<Option<ImageRef>> {
    let upstream = &current.upstream;
    let Some(tag) = &upstream.tag else {
        return Ok(None);
    };
    let Some(newest) = version::newest(tag, &registry.tags(upstream).await?) else {
        return Ok(None);
    };
    Ok(registry.digest(upstream, &newest).await?.map(|digest| upstream.with(&newest, &digest)))
}

pub async fn scan_candidates<Scan, Pending>(registry: &Registry, current: &Current, wanted: impl Fn(&Candidate) -> bool, scan: Scan) -> Result<Vec<Scanned>>
where
    Scan: Fn(&Candidate, String) -> Pending,
    Pending: Future<Output = Result<Arc<Report>>>,
{
    let mut found = candidates(registry, current).await?;
    found.retain(|candidate| wanted(candidate));
    scan_each(current, found, scan).await
}

async fn scan_each<Scan, Pending>(current: &Current, candidates: Vec<Candidate>, scan: Scan) -> Result<Vec<Scanned>>
where
    Scan: Fn(&Candidate, String) -> Pending,
    Pending: Future<Output = Result<Arc<Report>>>,
{
    let mut scanned = Vec::new();
    for candidate in candidates {
        let reference = format!("{}@{}", current.upstream.name(), candidate.digest);
        info!(image = %current.upstream.name(), tag = %candidate.tag, "scanning candidate");
        match scan(&candidate, reference.clone()).await {
            Ok(report) => scanned.push(Scanned { tag: candidate.tag, digest: candidate.digest, jump: candidate.jump, report }),
            Err(error) if unavailable(&error).is_some() => return Err(error),
            Err(error) => warn!(image = %reference, error = %format!("{error:#}"), "skipping a candidate that could not be scanned"),
        }
    }
    Ok(scanned)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "ghcr.io/gucio1200/patched";
    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    #[test]
    fn patched_names_round_trip() {
        let base = ImageRef::parse("ghcr.io/example/catalog:3.2.0.5840").unwrap();
        let target = patched_target(PREFIX, &base).unwrap();
        assert_eq!(target.to_string(), "ghcr.io/gucio1200/patched/ghcr.io/example/catalog:3.2.0.5840-patched");
        let upstream = upstream_of(PREFIX, &target).unwrap();
        assert_eq!(upstream.to_string(), "ghcr.io/example/catalog:3.2.0.5840");
        let python = ImageRef::parse("python:3.15-alpine").unwrap();
        let patched = patched_target(PREFIX, &python).unwrap();
        assert_eq!(patched.to_string(), "ghcr.io/gucio1200/patched/docker.io/library/python:3.15-alpine-patched");
        assert_eq!(upstream_of(PREFIX, &patched).unwrap(), ImageRef { tag: Some("3.15-alpine".into()), digest: None, ..python.clone() });
        assert!(upstream_of(PREFIX, &base).is_none());
        assert!(super::patched(Some(PREFIX), &target) && !super::patched(Some(PREFIX), &base) && !super::patched(None, &target));
        assert!(patched_target(PREFIX, &ImageRef::parse("registry.local:5000/tools/app:1.0").unwrap()).is_none());
        assert_eq!(patched_target(&format!("{PREFIX}/"), &base), Some(target.clone()));
        assert_eq!(upstream_of(&format!("{PREFIX}/"), &target).map(|image| image.to_string()), Some(upstream.to_string()));
    }

    #[test]
    fn current_knows_its_upstream() {
        let patched = ImageRef::parse(&format!("{PREFIX}/ghcr.io/example/catalog:3.2.0.5840-patched@{DIGEST}")).unwrap();
        let current = Current::new(patched.clone(), Some(PREFIX));
        assert!(current.patched);
        assert_eq!(current.upstream.to_string(), "ghcr.io/example/catalog:3.2.0.5840");
        let plain = Current::new(patched.clone(), None);
        assert!(!plain.patched);
        assert_eq!(plain.upstream, ImageRef { digest: None, ..patched });
    }

    #[test]
    fn the_release_decides_which_running_image_is_the_current_one() {
        let image = |text: &str| ImageRef::parse(text).unwrap();
        let sets = |images: &[&str]| images.iter().map(|text| Location { image: Some(image_target(&image(text))), ..Location::default() }).collect::<Vec<_>>();
        let (before, now) = (image("docker.io/library/cache:1.4.0-alpine"), image(&format!("docker.io/library/cache@{DIGEST}")));
        let running = [before.clone(), now];
        let found = |set: &[&str]| released(&running, &sets(set));
        assert_eq!(found(&[&format!("cache:1.5.0-alpine@{DIGEST}")]), Some(image(&format!("docker.io/library/cache:1.5.0-alpine@{DIGEST}"))));
        assert_eq!(found(&[&format!("cache@{DIGEST}")]), Some(image(&format!("docker.io/library/cache@{DIGEST}"))));
        assert_eq!(found(&["cache:1.4.0-alpine"]), Some(before.clone()));
        assert_eq!(found(&["cache:1.5.0-alpine"]), None);
        assert_eq!(found(&["cache:1.5.0-alpine", "cache:1.4.0-alpine"]), Some(before.clone()));
        assert_eq!(found(&[]), Some(before.clone()));
        assert_eq!(released(&running, &[Location::default()]), Some(before));
        assert_eq!(released(&[], &sets(&["cache:1.5.0-alpine"])), None);
    }

    #[test]
    fn pinned_takes_the_tag_from_the_repository() {
        let files: Files = [("k8s/a.yaml".to_string(), format!("image: ghcr.io/x/app:1.2.0@{DIGEST}\n"))].into();
        let running = ImageRef::parse(&format!("ghcr.io/x/app@{DIGEST}")).unwrap();
        let found = pinned(&files, &running).unwrap().unwrap();
        assert_eq!(found.image.tag.as_deref(), Some("1.2.0"));
        assert_eq!(found.occurrences.len(), 1);
        let split: Files = [("k8s/b.yaml".to_string(), format!("a: ghcr.io/x/app:1.2.0@{DIGEST}\nb: ghcr.io/x/app:1.2@{DIGEST}\n"))].into();
        assert!(pinned(&split, &running).is_err());
        assert!(pinned(&Files::new(), &running).unwrap().is_none());
    }

    #[test]
    fn references_prefer_digests() {
        let image = ImageRef::parse(&format!("ghcr.io/x/app:1.2.0@{DIGEST}")).unwrap();
        assert_eq!(reference(&image), format!("ghcr.io/x/app@{DIGEST}"));
        assert_eq!(reference(&ImageRef { digest: None, ..image.clone() }), "ghcr.io/x/app:1.2.0");
        assert_eq!(image_target(&image).to_string(), image.to_string());
    }

    #[tokio::test]
    async fn a_missing_database_stops_candidate_scans() {
        let current = Current::new(ImageRef::parse(&format!("ghcr.io/x/app:1.2.0@{DIGEST}")).unwrap(), None);
        let candidate = |tag: &str| Candidate { tag: tag.into(), digest: format!("sha256:{tag}"), jump: Jump::Minor };
        let found = vec![candidate("1.2.1"), candidate("1.3.0")];
        let scanned = scan_each(&current, found.clone(), |_, reference| async move {
            if reference.ends_with("1.2.1") {
                bail!("grype failed on {reference}: manifest unknown");
            }
            Ok(Arc::new(Report::default()))
        })
        .await
        .unwrap();
        assert_eq!(scanned.iter().map(|scanned| scanned.tag.as_str()).collect::<Vec<_>>(), vec!["1.3.0"]);
        let tried = std::cell::Cell::new(0);
        let error = scan_each(&current, found, |_, _| {
            tried.set(tried.get() + 1);
            async { Err(anyhow::Error::new(crate::tools::unavailable::Unavailable::database("network down")).context("scanning")) }
        })
        .await
        .unwrap_err();
        assert!(unavailable(&error).is_some());
        assert_eq!(tried.get(), 1);
    }
}
