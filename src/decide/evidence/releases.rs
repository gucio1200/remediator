use super::shorten;
use crate::api::{ReleaseNote, RemediationPolicy};
use crate::context::Context;
use crate::modules::release_notes::{self, Release};
use crate::tools::engine::upstream_of;
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;
use crate::tools::version::Version;

const SOURCE_LABEL: &str = "org.opencontainers.image.source";
const RELEASES: usize = 5;
const EXCERPT: usize = 1200;

#[derive(Default)]
pub struct Upstream {
    pub repository: Option<String>,
    pub releases: Vec<ReleaseNote>,
}

pub async fn collect(ctx: &Context, policy: &RemediationPolicy, image: &ImageRef, notes: &mut Vec<String>) -> Upstream {
    let Some(image) = &published_image(image, policy.spec.patched_prefix()) else {
        return Upstream::default();
    };
    let labels = match Registry::new().labels(image).await {
        Ok(labels) => labels,
        Err(error) => {
            notes.push(format!("Image labels are not readable: {error:#}"));
            return Upstream::default();
        }
    };
    let Some(source) = labels.get(SOURCE_LABEL).map(|value| value.trim().to_string()).filter(|value| !value.is_empty()) else {
        return Upstream::default();
    };
    let mut upstream = Upstream { repository: Some(source.clone()), releases: Vec::new() };
    let Some(tag) = image.tag.as_deref() else {
        return upstream;
    };
    match published(ctx, policy, &source).await {
        Ok(releases) => upstream.releases = newer(tag, &image.short(), releases),
        Err(error) => notes.push(format!("Release notes skipped: {error:#}")),
    }
    upstream
}

fn published_image(image: &ImageRef, patched_prefix: Option<&str>) -> Option<ImageRef> {
    match patched_prefix.and_then(|prefix| upstream_of(prefix, image)) {
        Some(upstream) => Some(upstream).filter(|upstream| upstream.tag.is_some()),
        None => Some(image.clone()),
    }
}

async fn published(ctx: &Context, policy: &RemediationPolicy, source: &str) -> anyhow::Result<Vec<Release>> {
    let own = match ctx.forge(policy).await {
        Ok(forge) => forge.release_notes(),
        Err(error) if release_notes::serving(source, None).is_some() => return Err(error),
        Err(_) => None,
    };
    match release_notes::serving(source, own) {
        Some((reader, repository)) => reader.releases(&repository).await,
        None => Ok(Vec::new()),
    }
}

fn release_version(tag: &str, image: &str) -> Option<Version> {
    let start = tag.find(|character: char| character.is_ascii_digit())?;
    let (prefix, version) = tag.split_at(start);
    let prefix = prefix.trim_end_matches(['v', 'V']).trim_end_matches(['-', '_', '/', '@', '.']);
    let own = prefix.is_empty() || prefix.eq_ignore_ascii_case("release") || prefix.eq_ignore_ascii_case(image);
    if own { Version::parse(version) } else { None }
}

pub fn newer(current: &str, image: &str, releases: Vec<Release>) -> Vec<ReleaseNote> {
    let Some(base) = Version::parse(current) else {
        return Vec::new();
    };
    let mut found: Vec<(Version, Release)> = releases
        .into_iter()
        .filter(|release| !release.draft && !release.prerelease)
        .filter_map(|release| release_version(&release.tag, image).map(|version| (version, release)))
        .filter(|(version, _)| *version > base)
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().take(RELEASES).map(|(_, release)| note(release)).collect()
}

fn note(release: Release) -> ReleaseNote {
    let notes = release.notes.unwrap_or_default().replace("\r\n", "\n");
    ReleaseNote { tag: release.tag, url: release.url, published_at: release.published_at, excerpt: shorten(notes.trim(), EXCERPT) }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::context::tests::{context, with_forge};
    use crate::modules::forges::github::tests::recording;
    use crate::tools::endpoint::tests::reply;

    #[tokio::test]
    async fn the_code_host_of_the_policy_reads_the_release_notes_it_serves() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "exit 0");
        let policy = RemediationPolicy::new("default", Default::default());
        let (github, requests) = recording(vec![reply("200 OK", &[("content-type", "application/json")], r#"[{"tag_name":"v1.1.0"}]"#)]).await;
        with_forge(&ctx, &policy, Arc::new(github)).await;
        assert_eq!(published(&ctx, &policy, "https://git.example.com/example/shop").await.unwrap(), []);
        let found = published(&ctx, &policy, "https://github.com/example/shop").await.unwrap();
        assert_eq!(found, [Release { tag: "v1.1.0".into(), ..Release::default() }]);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/example/shop/releases"]);
    }

    #[tokio::test]
    async fn an_unreachable_code_host_matters_only_for_known_sources() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), "exit 0");
        let mut policy = RemediationPolicy::new("default", Default::default());
        policy.spec.repository.credentials_secret = "forge".into();
        let error = published(&ctx, &policy, "https://github.com/example/shop").await.unwrap_err();
        assert_eq!(error.to_string(), "secret forge is not readable");
        assert_eq!(published(&ctx, &policy, "https://git.example.com/example/shop").await.unwrap(), []);
    }

    #[test]
    fn a_patched_image_has_the_release_notes_of_its_publisher() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let read = |image: &str| published_image(&ImageRef::parse(image).unwrap(), Some("ghcr.io/owner/patched")).map(|image| image.to_string());
        let own = format!("ghcr.io/example/catalog:3.1.0@{digest}");
        assert_eq!(read(&own), Some(own.clone()));
        assert_eq!(read(&format!("ghcr.io/owner/patched/{}", own.replace("3.1.0", "3.1.0-patched"))).as_deref(), Some("ghcr.io/example/catalog:3.1.0"));
        assert_eq!(read(&format!("ghcr.io/owner/patched/ghcr.io/example/catalog@{digest}")), None);
    }

    fn release(tag: &str) -> Release {
        Release {
            tag: tag.into(),
            url: format!("https://github.com/Catalog/Catalog/releases/tag/{tag}"),
            published_at: Some("2026-12-01T10:00:00Z".into()),
            notes: Some(format!("Changes in {tag}\r\n- fixes")),
            ..Release::default()
        }
    }

    #[test]
    fn keeps_only_newer_stable_releases() {
        let mut draft = release("v3.4.0.6000");
        draft.draft = true;
        let mut candidate = release("v3.5.0.6100");
        candidate.prerelease = true;
        let releases = vec![
            release("v3.0.0.4000"),
            release("v3.1.0.5799"),
            release("v3.2.0.5840"),
            draft,
            candidate,
            release("shop-v9.0.0"),
            release("catalog-v3.2.1.5900"),
            release("release-3.3.0.5950"),
            release("nightly"),
        ];
        let notes = newer("3.1.0.5799", "catalog", releases);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["release-3.3.0.5950", "catalog-v3.2.1.5900", "v3.2.0.5840"]);
        assert_eq!(notes[2].excerpt, "Changes in v3.2.0.5840\n- fixes");
        assert_eq!(notes[2].published_at.as_deref(), Some("2026-12-01T10:00:00Z"));
        assert!(notes[2].url.ends_with("/v3.2.0.5840"));
    }

    #[test]
    fn caps_the_count_and_the_excerpt() {
        let mut releases: Vec<Release> = (1..=8).map(|minor| release(&format!("v1.{minor}.0"))).collect();
        releases[7].notes = Some("x".repeat(5000));
        let notes = newer("1.0.0", "app", releases);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["v1.8.0", "v1.7.0", "v1.6.0", "v1.5.0", "v1.4.0"]);
        assert_eq!(notes[0].excerpt.chars().count(), EXCERPT);
        assert!(newer("latest", "app", vec![release("v2.0.0")]).is_empty());
        assert!(newer("2.0.0", "app", vec![release("v2.0.0"), release("v1.9.9")]).is_empty());
    }

    #[test]
    fn suffixed_image_tags_compare_by_number() {
        let notes = newer("1.2.3-ls10", "app", vec![release("1.2.3"), release("v1.2.4")]);
        let tags: Vec<&str> = notes.iter().map(|note| note.tag.as_str()).collect();
        assert_eq!(tags, vec!["v1.2.4"]);
    }
}
