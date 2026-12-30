mod checks;
pub(crate) mod client;
mod commits;
mod diff;
mod files;
mod graphql;
mod pulls;
mod push;

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use octocrab::Octocrab;
use octocrab::models::IssueState;
use octocrab::models::repos::Object;
use octocrab::params::repos::Reference;
use serde_json::{Value, json};

use super::{Checks, Closed, Draft, Forge, Merged, MergedFile, PullRequestState, PullState, Refused, Withdrawal};
use crate::api::{PullRequestRef, RepositorySpec};
use crate::base::Cluster;
use crate::modules::release_notes::{self, ReleaseNotes};
use crate::tools::repo::{self, Files};
use crate::tools::work;

use client::{Credentials, explain, retried};
use graphql::{READY, REVERT};
use pulls::{operator_branch, own_branch, pull_state, reference, reverts};

pub const PROTECTED: &[&str] = &[".github"];

const MAX_ARCHIVE: usize = 256 * 1024 * 1024;

pub struct GitHub {
    client: Octocrab,
    owner: String,
    name: String,
    base: String,
    prefix: String,
    branch_prefix: String,
}

impl GitHub {
    pub async fn connect(cluster: &Cluster, repository: &RepositorySpec) -> Result<GitHub> {
        let credentials = match client::secret_name(repository) {
            Some(secret) => client::credentials(cluster, secret).await?,
            None => Credentials::Anonymous,
        };
        GitHub::with(credentials, repository)
    }

    pub fn reading(repository: &RepositorySpec, variable: impl Fn(&str) -> Option<String>) -> Result<GitHub> {
        GitHub::with(client::environment(variable), repository)
    }

    fn with(credentials: Credentials, repository: &RepositorySpec) -> Result<GitHub> {
        Ok(GitHub {
            client: client::build(credentials)?,
            owner: repository.owner.clone(),
            name: repository.name.clone(),
            base: repository.base_branch.clone(),
            prefix: repository.path_prefix.clone(),
            branch_prefix: repository.branch_prefix.clone(),
        })
    }

    fn route(&self, path: &str) -> String {
        format!("/repos/{}/{}/{path}", self.owner, self.name)
    }
}

fn repository_of(address: &str) -> Option<(&str, &str)> {
    address.strip_prefix("https://github.com/")?.trim_end_matches('/').split_once('/').filter(|(owner, name)| plain(owner) && plain(name))
}

fn plain(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('.') && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

#[async_trait]
impl Forge for GitHub {
    async fn head(&self) -> Result<String> {
        let reference = retried!(format!("read branch {}", self.base), self.client.repos(&self.owner, &self.name).get_ref(&Reference::Branch(self.base.clone())))?;
        match reference.object {
            Object::Commit { sha, .. } => Ok(sha),
            _ => bail!("branch {} does not point at a commit", self.base),
        }
    }

    async fn snapshot(&self, sha: &str) -> Result<Files> {
        let action = format!("download {}/{} at {sha}", self.owner, self.name);
        let response = retried!(&action, async {
            let response = self.client.repos(&self.owner, &self.name).download_tarball(sha.to_string()).await?;
            octocrab::map_github_error(response).await
        })?;
        let bytes = axum::body::to_bytes(axum::body::Body::new(response.into_body()), MAX_ARCHIVE)
            .await
            .map_err(|error| anyhow!("{action}: the archive could not be read: {error}"))?;
        let prefix = self.prefix.clone();
        work::heavy(move || repo::from_tarball(&bytes, &prefix)).await?
    }

    async fn open_pull_requests(&self) -> Result<u32> {
        let ours = self
            .open_pulls()
            .await?
            .iter()
            .filter(|pull| operator_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, &self.branch_prefix))
            .count();
        Ok(u32::try_from(ours).unwrap_or(u32::MAX))
    }

    async fn open_pull_request(&self, branch: &str) -> Result<Option<PullRequestRef>> {
        Ok(self.find_pull(branch).await?.as_ref().map(reference))
    }

    async fn open_revert(&self, number: u64) -> Result<Option<PullRequestRef>> {
        let pulls = self.open_pulls().await?;
        Ok(pulls.iter().find(|pull| reverts(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, number)).map(reference))
    }

    async fn propose(&self, draft: &Draft) -> Result<PullRequestRef> {
        if self.branch_prefix.is_empty() || draft.branch == self.base || !draft.branch.starts_with(&self.branch_prefix) {
            bail!("branch {} is not an operator branch under {}", draft.branch, self.branch_prefix);
        }
        if draft.files.is_empty() {
            bail!("the change for {} has no files", draft.branch);
        }
        if draft.base_sha.is_empty() {
            bail!("the change for {} names no base commit", draft.branch);
        }
        let found = self.find_pull(&draft.branch).await?;
        if let Some(pull) = &found
            && self.taken_over(pull).await?
        {
            return Err(Refused(format!("someone else committed to the branch of PR #{}, so the operator no longer changes it", pull.number)).into());
        }
        let commit = self.push(draft, found.as_ref()).await?;
        let pull = self.upsert_pull(draft, found).await?;
        if !draft.labels.is_empty() {
            self.client
                .issues(&self.owner, &self.name)
                .add_labels(pull.number, &draft.labels)
                .await
                .map_err(explain(format!("label PR #{}", pull.number)))?;
        }
        Ok(PullRequestRef { head_sha: commit, ..reference(&pull) })
    }

    async fn pull_request(&self, number: u64) -> Result<PullRequestState> {
        let pull = self.read_pull(number).await?;
        let state = pull_state(&pull);
        let checks = if state == PullState::Open { self.checks(&pull.head.sha).await? } else { Checks::None };
        Ok(PullRequestState {
            number,
            url: pull.html_url.as_ref().map(ToString::to_string).unwrap_or_default(),
            state,
            draft: pull.draft.unwrap_or(false),
            head_sha: pull.head.sha.clone(),
            merged_sha: if state == PullState::Merged { pull.merge_commit_sha.clone() } else { None },
            checks,
        })
    }

    async fn state(&self, number: u64) -> Result<PullState> {
        Ok(pull_state(&self.read_pull(number).await?))
    }

    async fn ready(&self, number: u64) -> Result<()> {
        let id = self.node_id(number).await?;
        self.graphql(&format!("mark PR #{number} ready for review"), READY, json!({"id": id})).await?;
        Ok(())
    }

    async fn revert(&self, number: u64, title: &str, body: &str) -> Result<PullRequestRef> {
        let id = self.node_id(number).await?;
        let data = self.graphql(&format!("revert PR #{number}"), REVERT, json!({"id": id, "title": title, "body": body})).await?;
        let created = &data["revertPullRequest"]["revertPullRequest"];
        let reverting = created["number"].as_u64().with_context(|| format!("GitHub did not return the revert of PR #{number}"))?;
        self.label(reverting).await;
        Ok(PullRequestRef {
            number: reverting,
            url: created["url"].as_str().unwrap_or_default().to_string(),
            head_sha: created["headRefOid"].as_str().unwrap_or_default().to_string(),
            checks: String::new(),
            merged_sha: None,
        })
    }

    async fn close(&self, number: u64, comment: &str) -> Result<Withdrawal> {
        let pull = self.read_pull(number).await?;
        if !operator_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, &self.branch_prefix) {
            bail!("PR #{number} is not on an operator branch under {}", self.branch_prefix);
        }
        match pull_state(&pull) {
            PullState::Open => {}
            PullState::Merged => return Ok(Withdrawal::WasMerged),
            PullState::Closed => return Ok(Withdrawal::WasClosed),
        }
        if !comment.is_empty() {
            let route = self.route(&format!("issues/{number}/comments"));
            let _: Value = self.client.post(route, Some(&json!({"body": comment}))).await.map_err(explain(format!("comment on PR #{number}")))?;
        }
        let closed = self
            .client
            .pulls(&self.owner, &self.name)
            .update(number)
            .state(octocrab::params::pulls::State::Closed)
            .send()
            .await
            .map_err(explain(format!("close PR #{number}")))?;
        Ok(if pull_state(&closed) == PullState::Merged { Withdrawal::WasMerged } else { Withdrawal::Done })
    }

    fn release_notes(&self) -> Option<Arc<dyn ReleaseNotes>> {
        Some(Arc::new(release_notes::github::GitHub::with(self.client.clone())))
    }

    async fn contains(&self, sha: &str, ancestor: &str) -> Result<bool> {
        let query = [("per_page", "1")];
        let route = self.route(&format!("compare/{ancestor}...{sha}"));
        let compared: Option<Value> = retried!(format!("compare {ancestor} with {sha}"), async {
            match self.client.get::<Value, _, _>(&route, Some(&query[..])).await {
                Err(octocrab::Error::GitHub { source, .. }) if source.status_code.as_u16() == 404 => Ok(None),
                other => other.map(Some),
            }
        })?;
        let Some(comparison) = compared else {
            return Ok(false);
        };
        comparison["behind_by"].as_u64().map(|behind| behind == 0).with_context(|| format!("GitHub did not compare {ancestor} with {sha}"))
    }

    async fn merged(&self, branch: &str, paths: &[String]) -> Result<Vec<Merged>> {
        let mut merged = Vec::new();
        for pull in self.closed_pulls(branch).await?.into_iter().filter(|pull| pull.merged_at.is_some()) {
            let Some(commit) = self.pushed(&pull).await? else {
                continue;
            };
            let mut files = Vec::new();
            for changed in commit.files.iter().filter(|changed| paths.contains(&changed.filename)) {
                files.push(self.merged_file(pull.number, &commit.sha, changed).await?);
            }
            merged.push(Merged { number: pull.number, merged_at: pull.merged_at.map(|at| at.to_string()).unwrap_or_default(), files });
        }
        Ok(merged)
    }

    async fn closed(&self, branch: &str, number: u64, withdrawals: &[&str]) -> Result<Option<Closed>> {
        let pull = retried!(format!("read PR #{number}"), self.client.pulls(&self.owner, &self.name).get(number))?;
        let unmerged = matches!(pull.state, Some(IssueState::Closed)) && pull.merged_at.is_none();
        if !unmerged || !own_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, branch) {
            return Ok(None);
        }
        if !self.declined(number, withdrawals).await? {
            return Ok(Some(Closed::default()));
        }
        Ok(Some(Closed { declined: true, files: self.files_of(&pull).await? }))
    }

    async fn changes(&self, number: u64) -> Result<Vec<MergedFile>> {
        let pull = self.read_pull(number).await?;
        self.files_of(&pull).await
    }

    async fn run_workflow(&self, repository: &str, workflow: &str, inputs: &[(&str, &str)]) -> Result<()> {
        let action = format!("run the workflow {workflow} of {repository}");
        let (owner, name) = repository_of(repository)
            .filter(|_| plain(workflow))
            .ok_or_else(|| Refused(format!("cannot {action}: it is not a workflow file of a GitHub repository")))?;
        let found = retried!(&action, self.client.repos(owner, name).get())?;
        let branch = found.default_branch.with_context(|| format!("{action}: GitHub named no default branch"))?;
        let inputs = json!(inputs.iter().copied().collect::<BTreeMap<_, _>>());
        self.client.actions().create_workflow_dispatch(owner, name, workflow, branch).inputs(inputs).send().await.map_err(explain(action))
    }
}

#[cfg(test)]
pub mod tests;
