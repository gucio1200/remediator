mod github;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use secrecy::SecretString;
use serde::Deserialize;

use crate::api::{PullRequestRef, RemediationPolicy, RepositorySpec};
use crate::context::Context;
use crate::tools::repo::Files;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullState {
    Open,
    Merged,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Checks {
    None,
    Pending,
    Success,
    Failure,
}

#[derive(Clone, Debug)]
pub struct PullRequestState {
    pub number: u64,
    pub url: String,
    pub state: PullState,
    pub draft: bool,
    pub head_sha: String,
    pub merged_sha: Option<String>,
    pub checks: Checks,
}

#[derive(Clone, Debug, Default)]
pub struct Draft {
    pub branch: String,
    pub base: String,
    pub title: String,
    pub body: String,
    pub files: BTreeMap<String, Option<String>>,
    pub labels: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Release {
    pub tag_name: String,
    pub html_url: String,
    pub published_at: Option<String>,
    pub body: Option<String>,
    pub draft: bool,
    pub prerelease: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MergedFile {
    pub path: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Merged {
    pub number: u64,
    pub merged_at: String,
    pub files: Vec<MergedFile>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Closed {
    pub declined: bool,
    pub files: Vec<MergedFile>,
}

#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

#[async_trait]
pub trait Forge: Send + Sync {
    async fn head(&self) -> anyhow::Result<String>;
    async fn snapshot(&self, sha: &str) -> anyhow::Result<Files>;
    async fn open_pull_requests(&self) -> anyhow::Result<u32>;
    async fn propose(&self, draft: &Draft) -> anyhow::Result<PullRequestRef>;
    async fn pull_request(&self, number: u64) -> anyhow::Result<PullRequestState>;
    async fn state(&self, number: u64) -> anyhow::Result<PullState> {
        Ok(self.pull_request(number).await?.state)
    }
    async fn ready(&self, number: u64) -> anyhow::Result<()>;
    async fn revert(&self, number: u64, title: &str, body: &str) -> anyhow::Result<PullRequestRef>;
    async fn open_pull_request(&self, _branch: &str) -> anyhow::Result<Option<PullRequestRef>> {
        Ok(None)
    }
    async fn open_revert(&self, _number: u64) -> anyhow::Result<Option<PullRequestRef>> {
        Ok(None)
    }
    async fn releases(&self, _repository: &str) -> anyhow::Result<Vec<Release>> {
        anyhow::bail!("this repository provider cannot read release notes")
    }
    async fn contains(&self, _sha: &str, _ancestor: &str) -> anyhow::Result<bool> {
        anyhow::bail!("this repository provider cannot compare commits")
    }
    async fn close(&self, number: u64, _comment: &str) -> anyhow::Result<PullState> {
        anyhow::bail!("this repository provider cannot close PR #{number}")
    }
    async fn merged(&self, _branch: &str, _paths: &[String]) -> anyhow::Result<Vec<Merged>> {
        anyhow::bail!("this repository provider cannot read merged pull requests")
    }
    async fn unmerged(&self, branch: &str) -> anyhow::Result<Vec<u64>> {
        Err(Refused(format!("this repository provider cannot list the closed pull requests of {branch}")).into())
    }
    async fn closed(&self, _branch: &str, number: u64, _withdrawals: &[&str]) -> anyhow::Result<Option<Closed>> {
        Err(Refused(format!("this repository provider cannot read what closed PR #{number} changed")).into())
    }
    async fn changes(&self, number: u64) -> anyhow::Result<Vec<MergedFile>> {
        Err(Refused(format!("this repository provider cannot read what PR #{number} changes")).into())
    }
}

pub async fn build(ctx: &Context, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
    let repository = &policy.spec.repository;
    match repository.provider.as_str() {
        "github" => Ok(Arc::new(github::GitHub::connect(ctx, repository).await?)),
        other => anyhow::bail!("repository provider {other} is not supported"),
    }
}

pub fn reading(repository: &RepositorySpec, token: Option<SecretString>) -> anyhow::Result<Arc<dyn Forge>> {
    match repository.provider.as_str() {
        "github" => Ok(Arc::new(github::GitHub::reading(repository, token)?)),
        other => anyhow::bail!("repository provider {other} is not supported"),
    }
}
