use anyhow::{Context as _, Result, bail};
use octocrab::models::IssueState;
use octocrab::models::pulls::PullRequest;
use octocrab::params::State;
use tracing::warn;

use super::GitHub;
use super::client::{explain, retried};
use crate::api::PullRequestRef;
use crate::modules::forges::{Draft, LABEL, PullState};

const PULL_PAGES: u32 = 10;
pub const PULLS_PER_PAGE: u8 = 100;

impl GitHub {
    pub async fn read_pull(&self, number: u64) -> Result<PullRequest> {
        retried!(format!("read PR #{number}"), self.client.pulls(&self.owner, &self.name).get(number))
    }

    pub async fn node_id(&self, number: u64) -> Result<String> {
        self.read_pull(number).await?.node_id.with_context(|| format!("PR #{number} has no node id"))
    }

    pub async fn find_pull(&self, branch: &str) -> Result<Option<PullRequest>> {
        let page = retried!(
            format!("look up the pull request of {branch}"),
            self.client.pulls(&self.owner, &self.name).list().state(State::Open).head(format!("{}:{branch}", self.owner)).per_page(10).send()
        )?;
        Ok(page.items.into_iter().next())
    }

    pub async fn open_pulls(&self) -> Result<Vec<PullRequest>> {
        let mut pulls = Vec::new();
        for number in 1..=PULL_PAGES {
            let mut page = retried!(
                "list the open pull requests",
                self.client.pulls(&self.owner, &self.name).list().state(State::Open).per_page(PULLS_PER_PAGE).page(number).send()
            )?;
            pulls.append(&mut page.items);
            if page.next.is_none() {
                return Ok(pulls);
            }
        }
        bail!("list the open pull requests: there are more than {} open pull requests", PULL_PAGES * u32::from(PULLS_PER_PAGE))
    }

    pub async fn closed_pulls(&self, branch: &str) -> Result<Vec<PullRequest>> {
        let mut pulls = Vec::new();
        for number in 1..=PULL_PAGES {
            let mut page = retried!(
                format!("list the closed pull requests of {branch}"),
                self.client.pulls(&self.owner, &self.name).list().state(State::Closed).head(format!("{}:{branch}", self.owner)).per_page(PULLS_PER_PAGE).page(number).send()
            )?;
            pulls.append(&mut page.items);
            if page.next.is_none() {
                pulls.retain(|pull| own_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, branch));
                pulls.sort_by_key(|pull| (pull.merged_at, pull.number));
                return Ok(pulls);
            }
        }
        bail!("list the closed pull requests of {branch}: there are more than {}", PULL_PAGES * u32::from(PULLS_PER_PAGE))
    }

    pub async fn upsert_pull(&self, draft: &Draft, found: Option<PullRequest>) -> Result<PullRequest> {
        let pull = self.write_pull(draft, found).await?;
        if !labelled(&pull) {
            self.label(pull.number).await;
        }
        Ok(pull)
    }

    async fn write_pull(&self, draft: &Draft, found: Option<PullRequest>) -> Result<PullRequest> {
        let pulls = self.client.pulls(&self.owner, &self.name);
        match found {
            Some(pull) if pull.title.as_deref() == Some(draft.title.as_str()) && pull.body.as_deref() == Some(draft.body.as_str()) => Ok(pull),
            Some(pull) => pulls
                .update(pull.number)
                .title(draft.title.clone())
                .body(draft.body.clone())
                .send()
                .await
                .map_err(explain(format!("update PR #{}", pull.number))),
            None => match pulls.create(&draft.title, &draft.branch, &self.base).body(draft.body.clone()).draft(true).send().await {
                Ok(pull) => Ok(pull),
                Err(error) => match self.find_pull(&draft.branch).await {
                    Ok(Some(pull)) => Ok(pull),
                    _ => Err(explain("open the pull request")(error)),
                },
            },
        }
    }

    pub async fn label(&self, number: u64) {
        let added = retried!(format!("label PR #{number}"), self.client.issues(&self.owner, &self.name).add_labels(number, &[LABEL.to_string()]));
        if let Err(error) = added {
            warn!(number, error = %format!("{error:#}"), "the pull request got no {LABEL} label");
        }
    }
}

pub fn pull_state(pull: &PullRequest) -> PullState {
    if pull.merged_at.is_some() {
        PullState::Merged
    } else if matches!(pull.state, Some(IssueState::Closed)) {
        PullState::Closed
    } else {
        PullState::Open
    }
}

pub fn conflicting(pull: &PullRequest) -> bool {
    pull.mergeable == Some(false)
}

pub fn reference(pull: &PullRequest) -> PullRequestRef {
    PullRequestRef {
        number: pull.number,
        url: pull.html_url.as_ref().map(ToString::to_string).unwrap_or_default(),
        head_sha: pull.head.sha.clone(),
        ..PullRequestRef::default()
    }
}

fn labelled(pull: &PullRequest) -> bool {
    pull.labels.iter().flatten().any(|label| label.name == LABEL)
}

pub fn operator_branch(label: Option<&str>, branch: &str, owner: &str, prefix: &str) -> bool {
    same_owner(label, owner) && !prefix.is_empty() && branch.starts_with(prefix)
}

pub fn own_branch(label: Option<&str>, branch: &str, owner: &str, wanted: &str) -> bool {
    same_owner(label, owner) && branch == wanted && !branch.starts_with("revert-") && !branch.ends_with("-revert")
}

pub fn reverts(label: Option<&str>, branch: &str, owner: &str, number: u64) -> bool {
    same_owner(label, owner) && branch.starts_with(&format!("revert-{number}-"))
}

fn same_owner(label: Option<&str>, owner: &str) -> bool {
    label.and_then(|label| label.split_once(':')).is_some_and(|(login, _)| login.eq_ignore_ascii_case(owner))
}
