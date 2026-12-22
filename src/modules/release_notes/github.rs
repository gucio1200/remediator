use anyhow::Result;
use async_trait::async_trait;
use octocrab::Octocrab;
use serde::Deserialize;

use super::{Release, ReleaseNotes};
use crate::modules::forges::github::client::{self, Credentials, retried};

pub struct GitHub {
    client: Option<Octocrab>,
}

impl GitHub {
    pub fn anonymous() -> GitHub {
        GitHub { client: None }
    }

    pub fn with(client: Octocrab) -> GitHub {
        GitHub { client: Some(client) }
    }
}

#[async_trait]
impl ReleaseNotes for GitHub {
    fn repository(&self, source: &str) -> Option<String> {
        github_repository(source)
    }

    async fn releases(&self, repository: &str) -> Result<Vec<Release>> {
        let client = match &self.client {
            Some(client) => client.clone(),
            None => client::build(Credentials::Anonymous)?,
        };
        let published: Vec<Published> = retried!(format!("read the releases of {repository}"), client.get(format!("/repos/{repository}/releases"), Some(&[("per_page", "30")][..])))?;
        Ok(published.into_iter().map(Release::from).collect())
    }
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Published {
    tag_name: String,
    html_url: String,
    published_at: Option<String>,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
}

impl From<Published> for Release {
    fn from(release: Published) -> Release {
        Release {
            tag: release.tag_name,
            url: release.html_url,
            published_at: release.published_at,
            notes: release.body,
            draft: release.draft,
            prerelease: release.prerelease,
        }
    }
}

fn github_repository(source: &str) -> Option<String> {
    let (host, path) = source.trim().split_once("github.com")?;
    if !(host.is_empty() || host.ends_with(['/', '@', '.'])) {
        return None;
    }
    let mut parts = path.trim_start_matches([':', '/']).split(['/', '#', '?']);
    let owner = parts.next()?;
    let name = parts.next()?.trim_end_matches(".git");
    (valid_owner(owner) && valid_name(name)).then(|| format!("{owner}/{name}"))
}

fn valid_owner(owner: &str) -> bool {
    (1..=39).contains(&owner.len()) && !owner.starts_with('-') && owner.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_name(name: &str) -> bool {
    (1..=100).contains(&name.len())
        && !name.bytes().all(|b| b == b'.')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::tools::endpoint::tests::{recorded, reply};

    const JSON: [(&str, &str); 1] = [("content-type", "application/json")];

    async fn reading(responses: Vec<String>) -> (GitHub, Arc<Mutex<Vec<String>>>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (address, requests) = recorded(responses).await;
        (GitHub::with(client::build_at(Credentials::Anonymous, Some(&format!("http://{address}"))).unwrap()), requests)
    }

    #[tokio::test]
    async fn releases_are_read_again_after_a_server_error() {
        let failed = reply("503 Service Unavailable", &JSON, r#"{"message":"Unavailable"}"#);
        let found = r#"[{"tag_name":"v1.1.0","html_url":"https://github.com/example/shop/releases/tag/v1.1.0","published_at":"2026-12-01T10:00:00Z","body":"Fixes","prerelease":true},{"tag_name":"v1.0.0","published_at":null,"body":null,"draft":true}]"#;
        let (reader, requests) = reading(vec![failed, reply("200 OK", &JSON, found)]).await;
        let first = Release {
            tag: "v1.1.0".into(),
            url: "https://github.com/example/shop/releases/tag/v1.1.0".into(),
            published_at: Some("2026-12-01T10:00:00Z".into()),
            notes: Some("Fixes".into()),
            draft: false,
            prerelease: true,
        };
        assert_eq!(reader.releases("example/shop").await.unwrap(), [first, Release { tag: "v1.0.0".into(), draft: true, ..Release::default() }]);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/example/shop/releases"; 2]);
    }

    #[tokio::test]
    async fn a_refusal_names_the_repository_and_is_not_repeated() {
        let (reader, requests) = reading(vec![reply("404 Not Found", &JSON, r#"{"message":"Not Found"}"#)]).await;
        let error = reader.releases("example/shop").await.unwrap_err();
        assert_eq!(format!("{error:#}"), "GitHub refused to read the releases of example/shop: 404 Not Found");
        assert_eq!(requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn recognizes_github_sources() {
        assert_eq!(github_repository("https://github.com/Catalog/Catalog").as_deref(), Some("Catalog/Catalog"));
        assert_eq!(github_repository("https://github.com/example/containers.git").as_deref(), Some("example/containers"));
        assert_eq!(github_repository("https://github.com/example/containers/tree/main/apps/catalog").as_deref(), Some("example/containers"));
        assert_eq!(github_repository("git@github.com:owner/repo.git").as_deref(), Some("owner/repo"));
        assert_eq!(github_repository("github.com/owner/repo#readme").as_deref(), Some("owner/repo"));
        assert_eq!(github_repository("https://gitlab.com/owner/repo"), None);
        assert_eq!(github_repository("https://github.com/owner"), None);
        assert_eq!(github_repository("https://notgithub.com/owner/repo"), None);
    }

    #[test]
    fn review_b_rejects_dot_segments_in_sources() {
        assert_eq!(github_repository("https://github.com/../.."), None);
        assert_eq!(github_repository("https://github.com/owner/.."), None);
    }

    #[test]
    fn owners_and_names_follow_github_rules() {
        assert_eq!(github_repository("https://github.com/owner/..."), None);
        assert_eq!(github_repository("https://github.com/-owner/repo"), None);
        assert_eq!(github_repository("https://github.com/own_er/repo"), None);
        assert_eq!(github_repository(&format!("https://github.com/{}/repo", "a".repeat(40))), None);
        assert_eq!(github_repository(&format!("https://github.com/owner/{}", "a".repeat(101))), None);
        assert_eq!(github_repository("https://github.com/owner/re%2Fpo"), None);
        assert_eq!(github_repository("https://github.com/my-org/.github").as_deref(), Some("my-org/.github"));
        assert_eq!(github_repository("https://github.com/owner/repo_name.rs").as_deref(), Some("owner/repo_name.rs"));
    }
}
