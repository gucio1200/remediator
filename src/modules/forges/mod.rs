pub mod checkout;
pub(crate) mod github;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::api::{PullRequestRef, RemediationPolicy, RepositoryProvider, RepositorySpec};
use crate::base::Cluster;
use crate::modules::release_notes::ReleaseNotes;
use crate::tools::repo::Files;

pub const LABEL: &str = "remediator";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PullState {
    Open,
    Merged,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawal {
    Done,
    WasMerged,
    WasClosed,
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
    pub conflicting: bool,
    pub head_sha: String,
    pub merged_sha: Option<String>,
    pub checks: Checks,
}

#[derive(Clone, Debug, Default)]
pub struct Draft {
    pub branch: String,
    pub base_sha: String,
    pub title: String,
    pub commit: String,
    pub body: String,
    pub files: BTreeMap<String, Option<String>>,
    pub labels: Vec<String>,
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

#[derive(Clone, Default, Deserialize, Serialize)]
pub struct Ticket {
    pub method: String,
    pub url: String,
    pub authorization: String,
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
    async fn open_pull_request(&self, branch: &str) -> anyhow::Result<Option<PullRequestRef>>;
    async fn propose(&self, draft: &Draft) -> anyhow::Result<PullRequestRef>;
    async fn pull_request(&self, number: u64) -> anyhow::Result<PullRequestState>;
    async fn state(&self, number: u64) -> anyhow::Result<PullState> {
        Ok(self.pull_request(number).await?.state)
    }
    async fn ready(&self, number: u64) -> anyhow::Result<()>;
    async fn contains(&self, sha: &str, ancestor: &str) -> anyhow::Result<bool>;
    async fn close(&self, number: u64, comment: &str) -> anyhow::Result<Withdrawal>;
    async fn revert(&self, number: u64, title: &str, body: &str) -> anyhow::Result<PullRequestRef>;
    async fn open_revert(&self, number: u64) -> anyhow::Result<Option<PullRequestRef>>;
    fn release_notes(&self) -> Option<Arc<dyn ReleaseNotes>> {
        None
    }
    async fn merged(&self, _branch: &str, _paths: &[String]) -> anyhow::Result<Vec<Merged>> {
        anyhow::bail!("this repository provider cannot read merged pull requests")
    }
    async fn merged_branches(&self, _prefix: &str, _mention: &str) -> anyhow::Result<BTreeSet<String>> {
        Ok(BTreeSet::new())
    }
    async fn closed(&self, _branch: &str, number: u64, _withdrawals: &[&str]) -> anyhow::Result<Option<Closed>> {
        Err(Refused(format!("this repository provider cannot read what closed PR #{number} changed")).into())
    }
    async fn changes(&self, number: u64) -> anyhow::Result<Vec<MergedFile>> {
        Err(Refused(format!("this repository provider cannot read what PR #{number} changes")).into())
    }
    async fn ticket(&self, _repository: &str, workflow: &str, _file: &str) -> anyhow::Result<Ticket> {
        Err(Refused(format!("this repository provider cannot hand a file over to the workflow {workflow}")).into())
    }
    async fn run_workflow(&self, _repository: &str, workflow: &str, _inputs: &[(&str, &str)]) -> anyhow::Result<String> {
        Err(Refused(format!("this repository provider cannot run the workflow {workflow}")).into())
    }
    async fn workflow_run(&self, run: &str) -> anyhow::Result<Checks> {
        Err(Refused(format!("this repository provider cannot read the workflow run {run}")).into())
    }
}

pub async fn build(cluster: &Cluster, policy: &RemediationPolicy) -> anyhow::Result<Arc<dyn Forge>> {
    let repository = &policy.spec.repository;
    Ok(match repository.provider {
        RepositoryProvider::GitHub => Arc::new(github::GitHub::connect(cluster, repository).await?),
    })
}

pub fn reading(repository: &RepositorySpec, variable: impl Fn(&str) -> Option<String>) -> anyhow::Result<Arc<dyn Forge>> {
    Ok(match repository.provider {
        RepositoryProvider::GitHub => Arc::new(github::GitHub::reading(repository, variable)?),
    })
}

pub fn protected(provider: RepositoryProvider) -> &'static [&'static str] {
    match provider {
        RepositoryProvider::GitHub => github::PROTECTED,
    }
}
