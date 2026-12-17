use std::fmt::Display;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use async_trait::async_trait;
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, HeaderValue};
use chrono::{DateTime, SecondsFormat, Utc};
use octocrab::models::pulls::PullRequest;
use octocrab::models::repos::Object;
use octocrab::models::{AppId, InstallationId, IssueState};
use octocrab::params::State;
use octocrab::params::repos::Reference;
use octocrab::service::middleware::retry::RetryConfig;
use octocrab::{EncodingKey, GitHubError, Octocrab};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use super::{Checks, Closed, Draft, Forge, Merged, MergedFile, PullRequestState, PullState, Refused, Release};
use crate::api::{PullRequestRef, RepositorySpec};
use crate::context::Context;
use crate::tools::repo::{self, Files};
use crate::tools::unavailable::Unavailable;
use crate::tools::work;

const MAX_ARCHIVE: usize = 256 * 1024 * 1024;
const READY: &str = "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { isDraft } } }";
const CLOSING: &str = "query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $number) { timelineItems(last: 50, itemTypes: [ISSUE_COMMENT, CLOSED_EVENT]) { nodes { __typename ... on IssueComment { body } ... on ClosedEvent { actor { __typename } } } } } } }";
const LABEL: &str = "remediator";
const REVERT: &str = "mutation($id: ID!, $title: String!, $body: String!) { revertPullRequest(input: {pullRequestId: $id, title: $title, body: $body}) { revertPullRequest { number url headRefOid } } }";
const REFUSING_GRAPHQL_ERRORS: [&str; 3] = ["FORBIDDEN", "NOT_FOUND", "UNPROCESSABLE"];
const ATTEMPTS: u32 = 4;
const BACKOFF: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
const SHORTEST_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(60 * 60);
const PULL_PAGES: u32 = 10;
const PULLS_PER_PAGE: u8 = 100;
const FILE_PAGES: u32 = 30;
const MAX_COMMIT_FILES: usize = 300;
const WEB_FLOW: &str = "web-flow";
const BOT: &str = "Bot";
const MAX_FILE: usize = 2 * 1024 * 1024;
const RAW: &str = "application/vnd.github.raw";

macro_rules! retried {
    ($action:expr, $call:expr) => {{
        let mut attempt = 1;
        loop {
            match $call.await {
                Ok(value) => break Ok(value),
                Err(error) => match retry_delay(&error, attempt, Utc::now().timestamp().max(0) as u64) {
                    Some(wait) => {
                        attempt += 1;
                        tokio::time::sleep(wait).await;
                    }
                    None => break Err(explain($action)(error)),
                },
            }
        }
    }};
}

pub struct GitHub {
    client: Octocrab,
    owner: String,
    name: String,
    base: String,
    prefix: String,
    branch_prefix: String,
}

impl GitHub {
    pub async fn connect(ctx: &Context, repository: &RepositorySpec) -> Result<GitHub> {
        let credentials = match secret_name(repository) {
            Some(secret) => credentials(ctx, secret).await?,
            None => Credentials::Anonymous,
        };
        GitHub::with(credentials, repository)
    }

    pub fn reading(repository: &RepositorySpec, token: Option<SecretString>) -> Result<GitHub> {
        GitHub::with(token.map_or(Credentials::Anonymous, Credentials::Token), repository)
    }

    fn with(credentials: Credentials, repository: &RepositorySpec) -> Result<GitHub> {
        Ok(GitHub {
            client: client(credentials)?,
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

    async fn entries(&self, draft: &Draft) -> Result<Vec<Value>> {
        let git = self.client.git(&self.owner, &self.name);
        let mut entries = Vec::new();
        for (path, content) in &draft.files {
            let sha = match content {
                Some(content) => Value::String(git.create_blob(content.clone()).encoding("utf-8").send().await.map_err(explain(format!("upload {path}")))?.sha),
                None => Value::Null,
            };
            entries.push(json!({"path": path, "mode": "100644", "type": "blob", "sha": sha}));
        }
        Ok(entries)
    }

    async fn git_commit(&self, sha: &str) -> Result<GitCommit> {
        retried!(format!("read commit {sha}"), self.client.get(self.route(&format!("git/commits/{sha}")), None::<&()>))
    }

    async fn tree(&self, base: &str, entries: &[Value]) -> Result<String> {
        let tree: Created = self.client.post(self.route("git/trees"), Some(&json!({"base_tree": base, "tree": entries}))).await.map_err(explain("create the tree"))?;
        Ok(tree.sha)
    }

    async fn commit(&self, base: &str, draft: &Draft, entries: &[Value]) -> Result<String> {
        let parent = self.git_commit(base).await?;
        let tree = self.tree(&parent.tree.sha, entries).await?;
        let message = commit_message(&draft.title, &draft.body);
        let commit: Created = self
            .client
            .post(self.route("git/commits"), Some(&json!({"message": message, "tree": tree, "parents": [base]})))
            .await
            .map_err(explain("create the commit"))?;
        Ok(commit.sha)
    }

    async fn unchanged(&self, head: &str, entries: &[Value]) -> Result<bool> {
        let commit = self.git_commit(head).await?;
        let [parent] = commit.parents.as_slice() else {
            return Ok(false);
        };
        let parent = self.git_commit(&parent.sha).await?;
        Ok(self.tree(&parent.tree.sha, entries).await? == commit.tree.sha)
    }

    async fn point_branch(&self, branch: &str, sha: &str) -> Result<()> {
        let git = self.client.git(&self.owner, &self.name);
        let reference = Reference::Branch(branch.to_string());
        let existing = retried!(format!("look up branch {branch}"), git.list_matching_refs(format!("heads/{branch}")))?;
        if existing.iter().any(|found| found.ref_field == format!("refs/heads/{branch}")) {
            git.update_ref(&reference, sha).force(true).send().await.map_err(explain(format!("update branch {branch}")))?;
        } else {
            git.create_ref(&reference, sha).await.map_err(explain(format!("create branch {branch}")))?;
        }
        Ok(())
    }

    async fn find_pull(&self, branch: &str) -> Result<Option<PullRequest>> {
        let page = retried!(
            format!("look up the pull request of {branch}"),
            self.client.pulls(&self.owner, &self.name).list().state(State::Open).head(format!("{}:{branch}", self.owner)).per_page(10).send()
        )?;
        Ok(page.items.into_iter().next())
    }

    async fn open_pulls(&self) -> Result<Vec<PullRequest>> {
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

    async fn closed_pulls(&self, branch: &str) -> Result<Vec<PullRequest>> {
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

    async fn declined(&self, number: u64, withdrawals: &[&str]) -> Result<bool> {
        let variables = json!({"owner": self.owner, "name": self.name, "number": number});
        let data = self.graphql(&format!("read who closed PR #{number}"), CLOSING, variables).await?;
        let items = data.pointer("/repository/pullRequest/timelineItems/nodes").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        let closing = items.iter().rposition(|item| item["__typename"] == "ClosedEvent").unwrap_or(items.len());
        let by_bot = items.get(closing).is_some_and(|event| event["actor"]["__typename"] == "Bot");
        let mut comments = items[..closing].iter().rev().take_while(|item| item["__typename"] == "IssueComment").filter_map(|comment| comment["body"].as_str());
        Ok(!by_bot && !comments.any(|comment| withdrawals.iter().any(|text| comment.starts_with(text))))
    }

    async fn changed_files(&self, number: u64) -> Result<Vec<ChangedFile>> {
        let mut files = Vec::new();
        for page in 1..=FILE_PAGES {
            let query = [("per_page", PULLS_PER_PAGE.to_string()), ("page", page.to_string())];
            let mut found: Vec<ChangedFile> = retried!(format!("list the files of PR #{number}"), self.client.get(self.route(&format!("pulls/{number}/files")), Some(&query[..])))?;
            let last = found.len() < usize::from(PULLS_PER_PAGE);
            files.append(&mut found);
            if last {
                return Ok(files);
            }
        }
        bail!("list the files of PR #{number}: it changes more than {} files", FILE_PAGES * u32::from(PULLS_PER_PAGE))
    }

    async fn files_of(&self, pull: &PullRequest) -> Result<Vec<MergedFile>> {
        let mut files = Vec::new();
        for changed in self.changed_files(pull.number).await?.iter().filter(|changed| repo::relevant(&changed.filename, &self.prefix)) {
            files.push(self.merged_file(pull.number, &pull.head.sha, changed).await?);
        }
        Ok(files)
    }

    async fn taken_over(&self, pull: &PullRequest) -> Result<bool> {
        let number = pull.number;
        let query = [("per_page", PULLS_PER_PAGE.to_string())];
        let commits: Vec<Commit> = retried!(format!("list the commits of PR #{number}"), self.client.get(self.route(&format!("pulls/{number}/commits")), Some(&query[..])))?;
        let mut changes = commits.iter().filter(|commit| commit.parents.len() < 2);
        Ok(changes.next().is_some_and(|first| !first.authored_for(pull)) || changes.next().is_some())
    }

    async fn pushed(&self, pull: &PullRequest) -> Result<Option<Commit>> {
        let number = pull.number;
        let query = [("per_page", "1")];
        let first: Vec<Commit> = retried!(format!("list the commits of PR #{number}"), self.client.get(self.route(&format!("pulls/{number}/commits")), Some(&query[..])))?;
        let Some(first) = first.into_iter().next().filter(|commit| commit.written_for(pull)) else {
            info!(number, "the first commit of the pull request is not from the operator, so the operator set none of its keys");
            return Ok(None);
        };
        let commit: Commit = retried!(format!("read commit {}", first.sha), self.client.get(self.route(&format!("commits/{}", first.sha)), None::<&()>))?;
        if commit.files.len() >= MAX_COMMIT_FILES {
            bail!("read commit {}: it changes {MAX_COMMIT_FILES} files or more", commit.sha);
        }
        Ok(Some(commit))
    }

    async fn file_at(&self, path: &str, sha: &str) -> Result<String> {
        let action = format!("read {path} at {sha}");
        let route = format!("{}?ref={}", self.route(&format!("contents/{}", escaped(path))), escaped(sha));
        let response = retried!(&action, async {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static(RAW));
            let response = self.client._get_with_headers(route.as_str(), Some(headers)).await?;
            octocrab::map_github_error(response).await
        })?;
        let bytes = axum::body::to_bytes(axum::body::Body::new(response.into_body()), MAX_FILE)
            .await
            .map_err(|error| anyhow!("{action}: the file could not be read: {error}"))?;
        String::from_utf8(bytes.to_vec()).map_err(|_| anyhow!("{action}: the file is not UTF-8 text"))
    }

    async fn merged_file(&self, number: u64, sha: &str, changed: &ChangedFile) -> Result<MergedFile> {
        let path = &changed.filename;
        let patch = changed.patch.as_deref().ok_or_else(|| Refused(format!("PR #{number} shows no diff of {path}")))?;
        let after = match changed.status.as_str() {
            "removed" => None,
            _ => Some(self.file_at(path, sha).await?),
        };
        let before = unpatch(after.as_deref().unwrap_or_default(), patch).ok_or_else(|| Refused(format!("the diff of {path} in PR #{number} does not match the file")))?;
        Ok(MergedFile { path: path.clone(), before: (changed.status != "added").then_some(before), after })
    }

    async fn upsert_pull(&self, draft: &Draft, found: Option<PullRequest>) -> Result<PullRequest> {
        let pull = self.write_pull(draft, found).await?;
        if !labelled(&pull) {
            self.label(pull.number).await;
        }
        Ok(pull)
    }

    async fn label(&self, number: u64) {
        let added = retried!(format!("label PR #{number}"), self.client.issues(&self.owner, &self.name).add_labels(number, &[LABEL.to_string()]));
        if let Err(error) = added {
            warn!(number, error = %format!("{error:#}"), "the pull request got no {LABEL} label");
        }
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

    async fn checks(&self, sha: &str) -> Result<Checks> {
        let page = [("per_page", "100")];
        let runs: CheckRuns = retried!("read the check runs", self.client.get(self.route(&format!("commits/{sha}/check-runs")), Some(&page[..])))?;
        let statuses: CombinedStatus = retried!("read the commit statuses", self.client.get(self.route(&format!("commits/{sha}/status")), Some(&page[..])))?;
        let results: Vec<Checks> = runs
            .check_runs
            .iter()
            .map(|run| run_result(&run.status, run.conclusion.as_deref()))
            .chain(statuses.statuses.iter().map(|status| status_result(&status.state)))
            .collect();
        Ok(combine(&results))
    }

    async fn read_pull(&self, number: u64) -> Result<PullRequest> {
        retried!(format!("read PR #{number}"), self.client.pulls(&self.owner, &self.name).get(number))
    }

    async fn node_id(&self, number: u64) -> Result<String> {
        self.read_pull(number).await?.node_id.with_context(|| format!("PR #{number} has no node id"))
    }

    async fn graphql(&self, action: &str, query: &str, variables: Value) -> Result<Value> {
        let response: Value = self.client.post("/graphql", Some(&json!({"query": query, "variables": variables}))).await.map_err(explain(action))?;
        let errors = response.get("errors").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if !errors.is_empty() {
            return Err(graphql_error(action, errors));
        }
        Ok(response.get("data").cloned().unwrap_or(Value::Null))
    }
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
        if draft.base.is_empty() {
            bail!("the change for {} names no base commit", draft.branch);
        }
        let found = self.find_pull(&draft.branch).await?;
        if let Some(pull) = &found
            && self.taken_over(pull).await?
        {
            return Err(Refused(format!("someone else committed to the branch of PR #{}, so the operator no longer changes it", pull.number)).into());
        }
        let entries = self.entries(draft).await?;
        let kept = match &found {
            Some(pull) => self.unchanged(&pull.head.sha, &entries).await?.then(|| pull.head.sha.clone()),
            None => None,
        };
        let commit = match kept {
            Some(head) => head,
            None => {
                let commit = self.commit(&draft.base, draft, &entries).await?;
                self.point_branch(&draft.branch, &commit).await?;
                commit
            }
        };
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

    async fn close(&self, number: u64, comment: &str) -> Result<PullState> {
        let pull = self.read_pull(number).await?;
        if !operator_branch(pull.head.label.as_deref(), &pull.head.ref_field, &self.owner, &self.branch_prefix) {
            bail!("PR #{number} is not on an operator branch under {}", self.branch_prefix);
        }
        let found = pull_state(&pull);
        if found != PullState::Open {
            return Ok(found);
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
        Ok(if pull_state(&closed) == PullState::Merged { PullState::Merged } else { found })
    }

    async fn releases(&self, repository: &str) -> Result<Vec<Release>> {
        retried!(format!("read the releases of {repository}"), self.client.get(format!("/repos/{repository}/releases"), Some(&[("per_page", "30")][..])))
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

    async fn unmerged(&self, branch: &str) -> Result<Vec<u64>> {
        Ok(self.closed_pulls(branch).await?.iter().filter(|pull| pull.merged_at.is_none()).map(|pull| pull.number).collect())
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
}

#[derive(Deserialize)]
struct Created {
    sha: String,
}

#[derive(Deserialize)]
struct ChangedFile {
    filename: String,
    #[serde(default)]
    status: String,
    patch: Option<String>,
}

#[derive(Deserialize)]
struct Commit {
    sha: String,
    commit: CommitText,
    author: Option<Account>,
    committer: Option<Account>,
    #[serde(default)]
    parents: Vec<Created>,
    #[serde(default)]
    files: Vec<ChangedFile>,
}

#[derive(Deserialize)]
struct CommitText {
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct Account {
    #[serde(default)]
    login: String,
}

impl Commit {
    fn authored_for(&self, pull: &PullRequest) -> bool {
        matches!((&self.author, pull.user.as_deref()), (Some(author), Some(operator)) if author.login == operator.login)
    }

    fn written_for(&self, pull: &PullRequest) -> bool {
        let Some(operator) = pull.user.as_deref() else {
            return false;
        };
        let committed = self.committer.as_ref().is_some_and(|account| [operator.login.as_str(), WEB_FLOW].contains(&account.login.as_str()));
        let signed = committed && self.authored_for(pull);
        let message = commit_message(pull.title.as_deref().unwrap_or_default(), pull.body.as_deref().unwrap_or_default());
        signed && (operator.r#type == BOT || self.commit.message.trim() == message.trim())
    }
}

#[derive(Deserialize)]
struct GitCommit {
    tree: Created,
    #[serde(default)]
    parents: Vec<Created>,
}

#[derive(Deserialize)]
struct CheckRuns {
    #[serde(default)]
    check_runs: Vec<CheckRun>,
}

#[derive(Deserialize)]
struct CheckRun {
    status: String,
    conclusion: Option<String>,
}

#[derive(Deserialize)]
struct CombinedStatus {
    #[serde(default)]
    statuses: Vec<CommitStatus>,
}

#[derive(Deserialize)]
struct CommitStatus {
    state: String,
}

enum Credentials {
    Anonymous,
    Token(SecretString),
    App { app_id: u64, installation_id: u64, key: EncodingKey },
}

fn secret_name(repository: &RepositorySpec) -> Option<&str> {
    Some(repository.credentials_secret.as_str()).filter(|name| !name.is_empty())
}

async fn credentials(ctx: &Context, secret: &str) -> Result<Credentials> {
    let token = ctx.secret_value(secret, "token").await.ok().map(|token| SecretString::from(token.expose_secret().trim()));
    if let Some(token) = token.filter(|token| !token.expose_secret().is_empty()) {
        return Ok(Credentials::Token(token));
    }
    let missing = || format!("secret {secret} has neither a token nor app-id, installation-id and private-key");
    let app_id = number(ctx.secret_value(secret, "app-id").await.with_context(missing)?.expose_secret(), secret, "app-id")?;
    let installation_id = number(ctx.secret_value(secret, "installation-id").await.with_context(missing)?.expose_secret(), secret, "installation-id")?;
    let pem = ctx.secret_value(secret, "private-key").await.with_context(missing)?;
    let key = EncodingKey::from_rsa_pem(pem.expose_secret().as_bytes()).map_err(|_| anyhow!("secret {secret} key private-key is not an RSA private key in PEM form"))?;
    Ok(Credentials::App { app_id, installation_id, key })
}

fn client(credentials: Credentials) -> Result<Octocrab> {
    client_at(credentials, None)
}

fn client_at(credentials: Credentials, address: Option<&str>) -> Result<Octocrab> {
    let mut builder = Octocrab::builder()
        .add_retry_config(RetryConfig::None)
        .set_connect_timeout(Some(Duration::from_secs(10)))
        .set_read_timeout(Some(Duration::from_secs(60)));
    if let Some(address) = address {
        builder = builder.base_uri(address).map_err(explain("use the GitHub address"))?;
    }
    match credentials {
        Credentials::Anonymous => builder.build().map_err(explain("build the anonymous GitHub client")),
        Credentials::Token(token) => builder.personal_token(token).build().map_err(explain("build the GitHub client")),
        Credentials::App { app_id, installation_id, key } => builder
            .app(AppId(app_id), key)
            .build()
            .map_err(explain("build the GitHub App client"))?
            .installation(InstallationId(installation_id))
            .map_err(explain("use the GitHub App installation")),
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Limits {
    retry_after: Option<u64>,
    remaining: Option<u64>,
    reset: Option<u64>,
}

impl Limits {
    fn of(source: &GitHubError) -> Limits {
        let header = |name: &str| {
            let value = source.headers.as_ref()?.get(name)?.to_str().ok()?;
            value.trim().parse::<u64>().ok()
        };
        Limits { retry_after: header("retry-after"), remaining: header("x-ratelimit-remaining"), reset: source.rate_limit_reset.or_else(|| header("x-ratelimit-reset")) }
    }
}

fn backoff(attempt: u32) -> Option<Duration> {
    (attempt < ATTEMPTS).then(|| BACKOFF * 2u32.pow(attempt.saturating_sub(1)))
}

fn limited(status: u16, message: &str, limits: Limits) -> bool {
    status == 429 || (status == 403 && (limits.retry_after.is_some() || limits.remaining == Some(0) || message.to_ascii_lowercase().contains("rate limit")))
}

fn limit_wait(limits: Limits, now: u64) -> Option<Duration> {
    match (limits.retry_after, limits.reset) {
        (Some(seconds), _) => Some(Duration::from_secs(seconds)),
        (None, Some(reset)) if limits.remaining == Some(0) => Some(Duration::from_secs(reset.saturating_sub(now) + 1)),
        _ => None,
    }
}

fn used_up(action: impl Display, limits: Limits, now: DateTime<Utc>) -> Unavailable {
    let wait = limit_wait(limits, now.timestamp().max(0) as u64).unwrap_or_default().clamp(SHORTEST_PAUSE, LONGEST_PAUSE);
    let until = (now + wait).to_rfc3339_opts(SecondsFormat::Secs, true);
    Unavailable::new("GitHub", format!("{action}: the request limit is used up, the next try is at {until}"), Some(wait))
}

fn answer_wait(status: u16, message: &str, limits: Limits, now: u64, backoff: Duration) -> Option<Duration> {
    let wait = if limited(status, message, limits) {
        limit_wait(limits, now)?
    } else if matches!(status, 500 | 502 | 503 | 504) {
        backoff
    } else {
        return None;
    };
    (wait <= LONGEST_WAIT).then_some(wait)
}

fn retry_delay(error: &octocrab::Error, attempt: u32, now: u64) -> Option<Duration> {
    let backoff = backoff(attempt)?;
    match error {
        octocrab::Error::GitHub { source, .. } => answer_wait(source.status_code.as_u16(), &source.message, Limits::of(source), now, backoff),
        octocrab::Error::Hyper { .. } | octocrab::Error::Service { .. } => Some(backoff),
        _ => None,
    }
}

fn number(value: &str, secret: &str, key: &str) -> Result<u64> {
    value.trim().parse().map_err(|_| anyhow!("secret {secret} key {key} is not a number"))
}

fn explain(action: impl Display) -> impl FnOnce(octocrab::Error) -> anyhow::Error {
    move |error| match &error {
        octocrab::Error::GitHub { source, .. } if refused(source) => Refused(format!("GitHub refused to {action}: {}", answer(source))).into(),
        octocrab::Error::GitHub { source, .. } if limited(source.status_code.as_u16(), &source.message, Limits::of(source)) => used_up(action, Limits::of(source), Utc::now()).into(),
        octocrab::Error::GitHub { source, .. } => anyhow!("{action}: GitHub answered {}", answer(source)),
        other => anyhow!("{action}: {}", other.to_string().lines().next().unwrap_or_default()),
    }
}

fn answer(source: &GitHubError) -> String {
    let details: Vec<String> = source
        .errors
        .iter()
        .flatten()
        .map(|detail| detail.get("message").and_then(Value::as_str).map_or_else(|| detail.to_string(), str::to_string))
        .collect();
    let answer = format!("{} {}", source.status_code.as_u16(), source.message);
    if details.is_empty() { answer } else { format!("{answer} ({})", details.join("; ")) }
}

fn refused(source: &GitHubError) -> bool {
    let retry_after = source.headers.as_ref().is_some_and(|headers| headers.contains_key("retry-after"));
    permanent(source.status_code.as_u16(), &source.message, retry_after)
}

fn permanent(status: u16, message: &str, retry_after: bool) -> bool {
    match status {
        401 | 404 | 422 => true,
        403 => !retry_after && !message.to_ascii_lowercase().contains("rate limit"),
        _ => false,
    }
}

fn graphql_error(action: &str, errors: &[Value]) -> anyhow::Error {
    let messages: Vec<&str> = errors.iter().filter_map(|error| error.get("message").and_then(Value::as_str)).collect();
    let refusal = errors.iter().filter_map(|error| error.get("type").and_then(Value::as_str)).find(|kind| REFUSING_GRAPHQL_ERRORS.contains(kind));
    match refusal {
        Some(kind) => Refused(format!("GitHub refused to {action}: {kind} {}", messages.join("; "))).into(),
        None => anyhow!("{action}: GitHub GraphQL answered {}", messages.join("; ")),
    }
}

fn commit_message(title: &str, body: &str) -> String {
    format!("{}\n\n{}\n", title.trim(), body.trim())
}

fn pull_state(pull: &PullRequest) -> PullState {
    if pull.merged_at.is_some() {
        PullState::Merged
    } else if matches!(pull.state, Some(IssueState::Closed)) {
        PullState::Closed
    } else {
        PullState::Open
    }
}

fn reference(pull: &PullRequest) -> PullRequestRef {
    PullRequestRef {
        number: pull.number,
        url: pull.html_url.as_ref().map(ToString::to_string).unwrap_or_default(),
        head_sha: pull.head.sha.clone(),
        checks: String::new(),
        merged_sha: None,
    }
}

fn same_owner(label: Option<&str>, owner: &str) -> bool {
    label.and_then(|label| label.split_once(':')).is_some_and(|(login, _)| login.eq_ignore_ascii_case(owner))
}

fn operator_branch(label: Option<&str>, branch: &str, owner: &str, prefix: &str) -> bool {
    same_owner(label, owner) && !prefix.is_empty() && branch.starts_with(prefix)
}

fn reverts(label: Option<&str>, branch: &str, owner: &str, number: u64) -> bool {
    same_owner(label, owner) && branch.starts_with(&format!("revert-{number}-"))
}

fn own_branch(label: Option<&str>, branch: &str, owner: &str, wanted: &str) -> bool {
    same_owner(label, owner) && branch == wanted && !branch.starts_with("revert-") && !branch.ends_with("-revert")
}

fn escaped(text: &str) -> String {
    text.bytes()
        .map(|byte| if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') { char::from(byte).to_string() } else { format!("%{byte:02X}") })
        .collect()
}

fn span(text: &str) -> Option<(usize, usize)> {
    match text.split_once(',') {
        Some((start, count)) => Some((start.parse().ok()?, count.parse().ok()?)),
        None => Some((text.parse().ok()?, 1)),
    }
}

fn hunk(header: &str) -> Option<((usize, usize), (usize, usize))> {
    let (ranges, _) = header.strip_prefix("@@ -")?.split_once(" @@")?;
    let (old, new) = ranges.split_once(" +")?;
    Some((span(old)?, span(new)?))
}

fn unpatch(after: &str, patch: &str) -> Option<String> {
    let lines: Vec<&str> = after.lines().collect();
    let mut before: Vec<&str> = Vec::new();
    let mut next = 0;
    let mut rows = patch.lines().peekable();
    while let Some(header) = rows.next() {
        let ((old_start, old_count), (new_start, new_count)) = hunk(header)?;
        let at = if new_count == 0 { new_start } else { new_start.checked_sub(1)? };
        if at < next || at > lines.len() {
            return None;
        }
        before.extend_from_slice(&lines[next..at]);
        next = at;
        let starts = if old_count == 0 { old_start } else { old_start.checked_sub(1)? };
        if before.len() != starts {
            return None;
        }
        let (mut old_seen, mut new_seen) = (0, 0);
        while let Some(row) = rows.next_if(|row| !row.starts_with("@@")) {
            let mut characters = row.chars();
            let mark = characters.next();
            let text = characters.as_str();
            match mark {
                Some(' ') | None => {
                    if lines.get(next) != Some(&text) {
                        return None;
                    }
                    before.push(text);
                    next += 1;
                    old_seen += 1;
                    new_seen += 1;
                }
                Some('+') => {
                    if lines.get(next) != Some(&text) {
                        return None;
                    }
                    next += 1;
                    new_seen += 1;
                }
                Some('-') => {
                    before.push(text);
                    old_seen += 1;
                }
                Some('\\') => {}
                Some(_) => return None,
            }
        }
        if old_seen != old_count || new_seen != new_count {
            return None;
        }
    }
    before.extend_from_slice(&lines[next..]);
    Some(if before.is_empty() { String::new() } else { format!("{}\n", before.join("\n")) })
}

fn run_result(status: &str, conclusion: Option<&str>) -> Checks {
    match (status, conclusion) {
        ("completed", Some("success" | "neutral" | "skipped")) => Checks::Success,
        ("completed", Some("action_required")) => Checks::Pending,
        ("completed", _) => Checks::Failure,
        _ => Checks::Pending,
    }
}

fn status_result(state: &str) -> Checks {
    match state {
        "success" => Checks::Success,
        "pending" => Checks::Pending,
        _ => Checks::Failure,
    }
}

fn labelled(pull: &PullRequest) -> bool {
    pull.labels.iter().flatten().any(|label| label.name == LABEL)
}

fn combine(results: &[Checks]) -> Checks {
    [Checks::Failure, Checks::Pending, Checks::Success].into_iter().find(|wanted| results.contains(wanted)).unwrap_or(Checks::None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_runs_map_to_results() {
        assert_eq!(run_result("completed", Some("success")), Checks::Success);
        assert_eq!(run_result("completed", Some("skipped")), Checks::Success);
        assert_eq!(run_result("completed", Some("failure")), Checks::Failure);
        assert_eq!(run_result("completed", Some("cancelled")), Checks::Failure);
        assert_eq!(run_result("completed", Some("action_required")), Checks::Pending);
        assert_eq!(run_result("in_progress", None), Checks::Pending);
        assert_eq!(run_result("queued", None), Checks::Pending);
        assert_eq!(status_result("success"), Checks::Success);
        assert_eq!(status_result("pending"), Checks::Pending);
        assert_eq!(status_result("error"), Checks::Failure);
    }

    #[test]
    fn failure_wins_then_pending_then_success() {
        assert_eq!(combine(&[]), Checks::None);
        assert_eq!(combine(&[Checks::Success, Checks::Success]), Checks::Success);
        assert_eq!(combine(&[Checks::Success, Checks::Pending]), Checks::Pending);
        assert_eq!(combine(&[Checks::Pending, Checks::Failure, Checks::Success]), Checks::Failure);
    }

    #[test]
    fn only_operator_branches_of_the_owner_count() {
        assert!(operator_branch(Some("gucio1200:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "Gucio1200", "remediation/"));
        assert!(!operator_branch(Some("someone:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "gucio1200", "remediation/"));
        assert!(!operator_branch(Some("gucio1200:renovate/sonarr"), "renovate/sonarr", "gucio1200", "remediation/"));
        assert!(!operator_branch(None, "remediation/sonarr-0a1b", "gucio1200", "remediation/"));
        assert!(!operator_branch(Some("gucio1200:feature"), "feature", "gucio1200", ""));
    }

    #[tokio::test]
    async fn an_empty_secret_name_reads_anonymously() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let repository = |secret: &str| RepositorySpec { credentials_secret: secret.into(), ..RepositorySpec::default() };
        assert_eq!(secret_name(&repository("")), None);
        assert_eq!(secret_name(&repository("github")), Some("github"));
        assert!(client(Credentials::Anonymous).is_ok());
    }

    #[test]
    fn client_errors_are_refusals_and_limits_are_retried() {
        for status in [401, 404, 422] {
            assert!(permanent(status, "Not Found", false), "{status}");
        }
        assert!(permanent(403, "Resource not accessible by integration", false));
        assert!(!permanent(403, "You have exceeded a secondary rate limit. Please wait a few minutes.", false));
        assert!(!permanent(403, "API rate limit exceeded for installation ID 1.", false));
        assert!(!permanent(403, "Forbidden", true));
        for status in [409, 429, 500, 502, 503] {
            assert!(!permanent(status, "Server Error", false), "{status}");
        }
    }

    #[test]
    fn limits_wait_for_their_reset_and_failures_back_off() {
        let none = Limits::default();
        assert_eq!(backoff(1), Some(Duration::from_secs(1)));
        assert_eq!(backoff(3), Some(Duration::from_secs(4)));
        assert_eq!(backoff(ATTEMPTS), None);
        assert_eq!(answer_wait(502, "Bad Gateway", none, 0, Duration::from_secs(2)), Some(Duration::from_secs(2)));
        assert_eq!(answer_wait(404, "Not Found", none, 0, BACKOFF), None);
        assert_eq!(answer_wait(422, "Validation Failed", none, 0, BACKOFF), None);
        assert_eq!(answer_wait(403, "Resource not accessible by integration", none, 0, BACKOFF), None);
        let later = Limits { retry_after: Some(5), ..none };
        assert_eq!(answer_wait(429, "Too Many Requests", later, 0, BACKOFF), Some(Duration::from_secs(5)));
        assert_eq!(answer_wait(403, "Forbidden", later, 0, BACKOFF), Some(Duration::from_secs(5)));
        let exhausted = Limits { remaining: Some(0), reset: Some(1_010), ..none };
        assert_eq!(answer_wait(403, "API rate limit exceeded", exhausted, 1_000, BACKOFF), Some(Duration::from_secs(11)));
        let far = Limits { remaining: Some(0), reset: Some(4_600), ..none };
        assert_eq!(answer_wait(403, "API rate limit exceeded", far, 1_000, BACKOFF), None);
        assert_eq!(answer_wait(429, "Too Many Requests", none, 0, BACKOFF), None);
        assert_eq!(answer_wait(403, "You have exceeded a secondary rate limit", Limits { retry_after: Some(120), ..none }, 0, BACKOFF), None);
    }

    #[test]
    fn a_used_up_limit_names_the_next_try() {
        let now = DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc);
        let reset = |seconds: i64| Limits { remaining: Some(0), reset: Some((now.timestamp() + seconds) as u64), ..Limits::default() };
        let cases = [
            (reset(2_699), 2_700, "2026-12-11T10:45:00Z"),
            (reset(-30), 60, "2026-12-11T10:01:00Z"),
            (reset(90_000), 3_600, "2026-12-11T11:00:00Z"),
            (Limits { retry_after: Some(120), ..Limits::default() }, 120, "2026-12-11T10:02:00Z"),
            (Limits::default(), 60, "2026-12-11T10:01:00Z"),
        ];
        for (limits, seconds, next) in cases {
            let cause = used_up("read branch main", limits, now);
            assert_eq!(cause.wait, Some(Duration::from_secs(seconds)), "{next}");
            assert_eq!(cause.to_string(), format!("Waiting for GitHub: read branch main: the request limit is used up, the next try is at {next}"));
        }
    }

    #[tokio::test]
    async fn a_used_up_limit_is_a_reason_to_wait_and_a_missing_right_is_not() {
        use crate::tools::endpoint::tests::reply;
        use crate::tools::unavailable::unavailable;
        let reset = (Utc::now().timestamp() + 1_800).to_string();
        let used = [("content-type", "application/json"), ("x-ratelimit-remaining", "0"), ("x-ratelimit-reset", reset.as_str())];
        let limit = r#"{"message":"API rate limit exceeded for 192.0.2.7."}"#;
        let (github, requests) = recording(vec![reply("403 Forbidden", &used, limit)]).await;
        let error = github.head().await.unwrap_err().context("read the repository");
        let wait = unavailable(&error).and_then(|cause| cause.wait).expect("the limit is recognised").as_secs();
        assert!((1_700..=1_801).contains(&wait), "{wait}");
        assert!(!format!("{error:#}").contains("192.0.2.7"), "{error:#}");
        assert_eq!(requests.lock().unwrap().len(), 1);

        let refused = r#"{"message":"Resource not accessible by integration"}"#;
        let error = forge(vec![reply("403 Forbidden", &used, refused)]).await.head().await.unwrap_err();
        assert!(unavailable(&error).is_none(), "{error:#}");
        assert!(error.downcast_ref::<Refused>().is_some(), "{error:#}");
    }

    fn pull_json(number: u64) -> String {
        json!({"url": format!("https://api.github.com/repos/o/n/pulls/{number}"), "id": number, "number": number, "locked": false, "html_url": format!("https://github.com/o/n/pull/{number}"), "head": {"ref": "remediation/app", "sha": "abc"}, "base": {"ref": "main", "sha": "def"}, "labels": [{"id": 1, "node_id": "l1", "url": "https://api.github.com/repos/o/n/labels/remediator", "name": LABEL, "color": "5319e7", "default": false}]}).to_string()
    }

    async fn forge(responses: Vec<String>) -> GitHub {
        recording(responses).await.0
    }

    async fn recording(responses: Vec<String>) -> (GitHub, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (address, requests) = crate::tools::endpoint::tests::recorded(responses).await;
        let github = GitHub {
            client: client_at(Credentials::Anonymous, Some(&format!("http://{address}"))).unwrap(),
            owner: "o".into(),
            name: "n".into(),
            base: "main".into(),
            prefix: String::new(),
            branch_prefix: "remediation/".into(),
        };
        (github, requests)
    }

    fn draft() -> Draft {
        Draft { branch: "remediation/app".into(), base: "abc".into(), title: "Bump app".into(), body: "Body".into(), ..Draft::default() }
    }

    #[tokio::test]
    async fn operator_pull_requests_get_its_label() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let added = || reply("200 OK", &json, "[]");
        let pull = |labels: Value| {
            let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
            pull["title"] = json!("Bump app");
            pull["body"] = json!("Body");
            pull["node_id"] = json!("p7");
            pull["labels"] = labels;
            pull
        };
        let found = |pull: Value| Some(serde_json::from_value::<PullRequest>(pull).unwrap());

        let (github, requests) = recording(vec![reply("201 Created", &json, &pull(json!([])).to_string()), added()]).await;
        assert_eq!(github.upsert_pull(&draft(), None).await.unwrap().number, 7);
        assert_eq!(*requests.lock().unwrap(), ["POST /repos/o/n/pulls", "POST /repos/o/n/issues/7/labels"]);

        let (github, requests) = recording(vec![added()]).await;
        github.upsert_pull(&draft(), found(pull(json!([])))).await.unwrap();
        assert_eq!(*requests.lock().unwrap(), ["POST /repos/o/n/issues/7/labels"]);

        let labels = serde_json::from_str::<Value>(&pull_json(7)).unwrap()["labels"].clone();
        let (github, requests) = recording(Vec::new()).await;
        github.upsert_pull(&draft(), found(pull(labels))).await.unwrap();
        assert!(requests.lock().unwrap().is_empty());

        let refused = reply("403 Forbidden", &json, r#"{"message":"Resource not accessible by integration"}"#);
        let (github, _) = recording(vec![refused]).await;
        assert_eq!(github.upsert_pull(&draft(), found(pull(json!([])))).await.unwrap().number, 7);

        let reverted = json!({"data": {"revertPullRequest": {"revertPullRequest": {"number": 9, "url": "https://github.com/o/n/pull/9", "headRefOid": "abc"}}}});
        let (github, requests) = recording(vec![reply("200 OK", &json, &pull(json!([])).to_string()), reply("200 OK", &json, &reverted.to_string()), added()]).await;
        assert_eq!(github.revert(7, "Revert it", "Body").await.unwrap().number, 9);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/n/pulls/7", "POST /graphql", "POST /repos/o/n/issues/9/labels"]);
    }

    #[tokio::test]
    async fn a_failed_create_finds_the_pull_request_it_opened() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let failed = reply("502 Bad Gateway", &json, r#"{"message":"Server Error"}"#);
        let github = forge(vec![failed, reply("200 OK", &json, &format!("[{}]", pull_json(7)))]).await;
        assert_eq!(github.upsert_pull(&draft(), None).await.unwrap().number, 7);
        let refused = reply("422 Unprocessable Entity", &json, r#"{"message":"Validation Failed"}"#);
        let github = forge(vec![refused, reply("200 OK", &json, "[]")]).await;
        let error = github.upsert_pull(&draft(), None).await.unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_some());
        assert_eq!(format!("{error:#}"), "GitHub refused to open the pull request: 422 Validation Failed");
    }

    #[tokio::test]
    async fn a_change_the_pull_request_already_has_makes_no_commit() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let draft = Draft { files: [("app.yaml".to_string(), Some("a: 1\n".to_string()))].into(), ..draft() };
        let open = |title: &str| {
            let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
            pull["head"]["sha"] = json!("head1");
            pull["title"] = json!(title);
            pull["body"] = json!("Body");
            pull["user"] = account(OPERATOR, "Bot");
            reply("200 OK", &json, &json!([pull]).to_string())
        };
        let commits = || reply("200 OK", &json, &json!([written("head1", OPERATOR, WEB_FLOW, "Bump app")]).to_string());
        let blob = || reply("201 Created", &json, r#"{"url":"https://api.github.com/repos/o/n/git/blobs/b1","sha":"b1"}"#);
        let commit = |sha: &str, tree: &str, parents: &[&str]| {
            let parents: Vec<Value> = parents.iter().map(|parent| json!({"sha": parent})).collect();
            reply("200 OK", &json, &json!({"sha": sha, "tree": {"sha": tree}, "parents": parents}).to_string())
        };
        let tree = |sha: &str| reply("201 Created", &json, &json!({"sha": sha}).to_string());
        let compared = [
            "GET /repos/o/n/pulls",
            "GET /repos/o/n/pulls/7/commits",
            "POST /repos/o/n/git/blobs",
            "GET /repos/o/n/git/commits/head1",
            "GET /repos/o/n/git/commits/base0",
            "POST /repos/o/n/git/trees",
        ];

        let (github, requests) = recording(vec![open("Bump app"), commits(), blob(), commit("head1", "t1", &["base0"]), commit("base0", "t0", &[]), tree("t1")]).await;
        let pull = github.propose(&draft).await.unwrap();
        assert_eq!((pull.number, pull.head_sha.as_str()), (7, "head1"));
        assert_eq!(*requests.lock().unwrap(), compared);

        let reference = |sha: &str| {
            let url = format!("https://api.github.com/repos/o/n/git/commits/{sha}");
            json!({"ref": "refs/heads/remediation/app", "node_id": "r1", "url": "https://api.github.com/repos/o/n/git/refs/heads/remediation/app", "object": {"type": "commit", "sha": sha, "url": url}})
        };
        let responses = vec![
            open("Old title"),
            commits(),
            blob(),
            commit("head1", "t1", &["base0"]),
            commit("base0", "t0", &[]),
            tree("t2"),
            commit("abc", "t3", &["base0"]),
            tree("t4"),
            reply("201 Created", &json, r#"{"sha":"c5"}"#),
            reply("200 OK", &json, &json!([reference("head1")]).to_string()),
            reply("200 OK", &json, &reference("c5").to_string()),
            reply("200 OK", &json, &pull_json(7)),
        ];
        let (github, requests) = recording(responses).await;
        let pull = github.propose(&draft).await.unwrap();
        assert_eq!((pull.number, pull.head_sha.as_str()), (7, "c5"));
        let requests = requests.lock().unwrap().clone();
        let moved = [
            "GET /repos/o/n/git/commits/abc",
            "POST /repos/o/n/git/trees",
            "POST /repos/o/n/git/commits",
            "GET /repos/o/n/git/matching-refs/heads/remediation/app",
            "PATCH /repos/o/n/git/refs/heads/remediation/app",
            "PATCH /repos/o/n/pulls/7",
        ];
        assert_eq!(requests, compared.iter().chain(&moved).map(|request| request.to_string()).collect::<Vec<_>>());
    }

    #[tokio::test]
    async fn a_branch_someone_else_committed_to_is_not_overwritten() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let draft = Draft { files: [("app.yaml".to_string(), Some("a: 1\n".to_string()))].into(), ..draft() };
        let by = |sha: &str, author: &str, committer: &str| written(sha, author, committer, "Bump app");
        let merge = || {
            let mut commit = by("c9", "owner", WEB_FLOW);
            commit["parents"] = json!([{"sha": "c1"}, {"sha": "c8"}]);
            commit
        };
        let unknown = || json!({"sha": "c1", "commit": {"message": "Bump app"}, "author": null, "committer": null});
        let cases = [
            (vec![by("c1", OPERATOR, WEB_FLOW)], false),
            (vec![by("c1", OPERATOR, "owner")], false),
            (vec![by("c1", OPERATOR, WEB_FLOW), merge()], false),
            (Vec::new(), false),
            (vec![by("c1", OPERATOR, WEB_FLOW), by("c2", "owner", "owner")], true),
            (vec![by("c1", OPERATOR, WEB_FLOW), merge(), by("c2", "owner", "owner")], true),
            (vec![by("c1", OPERATOR, WEB_FLOW), by("c2", OPERATOR, WEB_FLOW)], true),
            (vec![by("c2", "owner", "owner")], true),
            (vec![unknown()], true),
        ];
        for (commits, left) in cases {
            let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
            pull["user"] = account(OPERATOR, "Bot");
            let unavailable = reply("502 Bad Gateway", &json, r#"{"message":"Server Error"}"#);
            let (github, requests) = recording(vec![reply("200 OK", &json, &json!([pull]).to_string()), reply("200 OK", &json, &json!(commits).to_string()), unavailable]).await;
            let error = github.propose(&draft).await.unwrap_err();
            assert_eq!(error.downcast_ref::<Refused>().is_some(), left, "{commits:?}: {error:#}");
            assert_eq!(requests.lock().unwrap().iter().any(|request| request.starts_with("POST")), !left, "{commits:?}");
            if left {
                assert_eq!(error.to_string(), "someone else committed to the branch of PR #7, so the operator no longer changes it");
            }
        }
    }

    #[tokio::test]
    async fn reads_are_retried_after_server_errors() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let failed = reply("503 Service Unavailable", &json, r#"{"message":"Unavailable"}"#);
        let github = forge(vec![failed, reply("200 OK", &json, &format!("[{}]", pull_json(9)))]).await;
        assert_eq!(github.find_pull("remediation/app").await.unwrap().map(|pull| pull.number), Some(9));
    }

    #[tokio::test]
    async fn comparisons_are_retried_and_unknown_commits_are_not_contained() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let failed = reply("503 Service Unavailable", &json, r#"{"message":"Unavailable"}"#);
        let github = forge(vec![failed, reply("200 OK", &json, r#"{"behind_by":0,"ahead_by":3}"#)]).await;
        assert!(github.contains("bbb", "aaa").await.unwrap());
        let github = forge(vec![reply("200 OK", &json, r#"{"behind_by":2,"ahead_by":3}"#)]).await;
        assert!(!github.contains("bbb", "aaa").await.unwrap());
        let github = forge(vec![reply("404 Not Found", &json, r#"{"message":"Not Found"}"#)]).await;
        assert!(!github.contains("bbb", "aaa").await.unwrap());
    }

    #[tokio::test]
    async fn only_open_operator_pull_requests_are_closed_with_a_comment() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let pull = |label: &str, state: &str| {
            let mut pull: Value = serde_json::from_str(&pull_json(7)).unwrap();
            pull["head"]["label"] = json!(label);
            pull["state"] = json!(state);
            pull.to_string()
        };
        let (open, closed) = (pull("o:remediation/app", "open"), pull("o:remediation/app", "closed"));
        let mut merged: Value = serde_json::from_str(&closed).unwrap();
        merged["merged_at"] = json!("2026-12-15T23:03:02Z");
        let merged = merged.to_string();
        let closing = ["GET /repos/o/n/pulls/7", "POST /repos/o/n/issues/7/comments", "PATCH /repos/o/n/pulls/7"];
        let cases = [
            (&open, Some(&closed), PullState::Open),
            (&open, Some(&merged), PullState::Merged),
            (&closed, None, PullState::Closed),
            (&merged, None, PullState::Merged),
        ];
        for (before, after, found) in cases {
            let mut replies = vec![reply("200 OK", &json, before)];
            replies.extend(after.into_iter().flat_map(|after| [reply("201 Created", &json, r#"{"id":1}"#), reply("200 OK", &json, after)]));
            let sent = replies.len();
            let (github, requests) = recording(replies).await;
            assert_eq!(github.close(7, "Closing").await.unwrap(), found);
            assert_eq!(*requests.lock().unwrap(), closing[..sent]);
        }
        let github = forge(vec![reply("200 OK", &json, &pull("someone:feature", "open"))]).await;
        let error = github.close(7, "Closing").await.unwrap_err();
        assert_eq!(error.to_string(), "PR #7 is not on an operator branch under remediation/");
    }

    #[test]
    fn graphql_refusals_name_the_action() {
        let forbidden = [json!({"type": "FORBIDDEN", "message": "Resource not accessible by integration"})];
        let error = graphql_error("revert PR #5", &forbidden);
        assert!(error.downcast_ref::<Refused>().is_some());
        assert_eq!(format!("{error:#}"), "GitHub refused to revert PR #5: FORBIDDEN Resource not accessible by integration");
        let limited = [json!({"type": "RATE_LIMITED", "message": "API rate limit exceeded"}), json!({"message": "Something went wrong"})];
        let error = graphql_error("revert PR #5", &limited);
        assert!(error.downcast_ref::<Refused>().is_none());
        assert_eq!(format!("{error:#}"), "revert PR #5: GitHub GraphQL answered API rate limit exceeded; Something went wrong");
    }

    #[test]
    fn reverts_of_the_owner_are_found_by_branch() {
        assert!(reverts(Some("gucio1200:revert-5-remediation/sonarr-0a1b"), "revert-5-remediation/sonarr-0a1b", "Gucio1200", 5));
        assert!(!reverts(Some("gucio1200:revert-55-remediation/sonarr-0a1b"), "revert-55-remediation/sonarr-0a1b", "gucio1200", 5));
        assert!(!reverts(Some("someone:revert-5-remediation/sonarr-0a1b"), "revert-5-remediation/sonarr-0a1b", "gucio1200", 5));
        assert!(!reverts(Some("gucio1200:remediation/sonarr-0a1b"), "remediation/sonarr-0a1b", "gucio1200", 5));
    }

    const BEFORE: &str = "kind: HelmRelease\nspec:\n  values:\n    webhook:\n      replicaCount: 1\n    cainjector:\n      replicaCount: 1\n    prometheus:\n      enabled: false\n";
    const AFTER: &str = "kind: HelmRelease\nspec:\n  values:\n    webhook:\n      replicaCount: 1\n      containerSecurityContext:\n        runAsGroup: 1000\n    cainjector:\n      replicaCount: 1\n    prometheus:\n      enabled: true\n";
    const PATCH: &str = "@@ -3,4 +3,6 @@ spec:\n   values:\n     webhook:\n       replicaCount: 1\n+      containerSecurityContext:\n+        runAsGroup: 1000\n     cainjector:\n@@ -8,2 +10,2 @@ spec:\n     prometheus:\n-      enabled: false\n+      enabled: true";

    #[test]
    fn diffs_are_undone_on_the_file_they_produced() {
        assert_eq!(unpatch(AFTER, PATCH).as_deref(), Some(BEFORE));
        assert_eq!(unpatch("a: 1\nb: 2\n", "@@ -0,0 +1,2 @@\n+a: 1\n+b: 2").as_deref(), Some(""));
        assert_eq!(unpatch("", "@@ -1,2 +0,0 @@\n-a: 1\n-b: 2\n\\ No newline at end of file").as_deref(), Some("a: 1\nb: 2\n"));
        assert_eq!(unpatch("a: 1\n\nc: 3\n", "@@ -1,3 +1,3 @@\n a: 1\n\n-c: 2\n+c: 3").as_deref(), Some("a: 1\n\nc: 2\n"));
        assert_eq!(unpatch(&AFTER.replace("runAsGroup: 1000", "runAsGroup: 2000"), PATCH), None);
        assert_eq!(unpatch(AFTER, &PATCH.replace("+3,6", "+3,7")), None);
        assert_eq!(unpatch(AFTER, &PATCH.replace("-8,2", "-9,2")), None);
        assert_eq!(unpatch(AFTER, "diff --git a/x b/x"), None);
        assert_eq!(unpatch(AFTER, &PATCH.replace("@@ -8,2 +10,2 @@", "@@ -1,2 +1,2 @@")), None);
    }

    #[test]
    fn only_merges_from_the_own_branch_count() {
        assert!(own_branch(Some("gucio1200:remediation/app-0a1b"), "remediation/app-0a1b", "Gucio1200", "remediation/app-0a1b"));
        assert!(!own_branch(Some("someone:remediation/app-0a1b"), "remediation/app-0a1b", "gucio1200", "remediation/app-0a1b"));
        assert!(!own_branch(Some("gucio1200:remediation/app-0a1b-other"), "remediation/app-0a1b-other", "gucio1200", "remediation/app-0a1b"));
        assert!(!own_branch(Some("gucio1200:revert-5-remediation/app-0a1b"), "revert-5-remediation/app-0a1b", "gucio1200", "revert-5-remediation/app-0a1b"));
        assert!(!own_branch(Some("gucio1200:remediation/app-0a1b-revert"), "remediation/app-0a1b-revert", "gucio1200", "remediation/app-0a1b-revert"));
        assert_eq!(escaped("k8s/apps/a b/values.yaml"), "k8s/apps/a%20b/values.yaml");
    }

    const OPERATOR: &str = "remediator[bot]";

    fn account(login: &str, kind: &str) -> Value {
        let url = format!("https://api.github.com/users/{login}");
        json!({
            "login": login, "id": 1, "node_id": "u1", "gravatar_id": "", "type": kind, "site_admin": false,
            "avatar_url": url, "url": url, "html_url": url, "followers_url": url, "following_url": url, "gists_url": url, "starred_url": url,
            "subscriptions_url": url, "organizations_url": url, "repos_url": url, "events_url": url, "received_events_url": url
        })
    }

    fn written(sha: &str, author: &str, committer: &str, message: &str) -> Value {
        json!({"sha": sha, "commit": {"message": message}, "author": account(author, "User"), "committer": account(committer, "User")})
    }

    fn closed(number: u64, label: &str, merged: Option<&str>) -> Value {
        let mut pull: Value = serde_json::from_str(&pull_json(number)).unwrap();
        pull["user"] = account(OPERATOR, "Bot");
        let branch = label.split_once(':').map_or(label, |(_, branch)| branch);
        pull["head"] = json!({"label": label, "ref": branch, "sha": format!("head{number}")});
        pull["state"] = json!("closed");
        pull["merged_at"] = json!(merged);
        pull
    }

    #[test]
    fn only_commits_the_operator_wrote_count_as_its_own() {
        let pull = |author: Option<Value>| -> PullRequest {
            let mut pull = closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z"));
            pull["title"] = json!("Set runAsGroup");
            pull["body"] = json!("Issue:\n- No group is set\n");
            pull["user"] = json!(author);
            serde_json::from_value(pull).unwrap()
        };
        let commit = |author: &str, committer: &str, message: &str| -> Commit { serde_json::from_value(written("c1", author, committer, message)).unwrap() };
        let message = "Set runAsGroup\n\nIssue:\n- No group is set\n";
        let app = pull(Some(account(OPERATOR, "Bot")));
        assert!(commit(OPERATOR, WEB_FLOW, message).written_for(&app));
        assert!(commit(OPERATOR, OPERATOR, "An older title").written_for(&app));
        assert!(!commit("owner", WEB_FLOW, message).written_for(&app));
        assert!(!commit(OPERATOR, "owner", message).written_for(&app));
        let user = pull(Some(account("owner", "User")));
        assert!(commit("owner", "owner", message).written_for(&user));
        assert!(!commit("owner", "owner", "Fix the group by hand").written_for(&user));
        assert!(!commit(OPERATOR, WEB_FLOW, message).written_for(&pull(None)));
        let unknown: Commit = serde_json::from_value(json!({"sha": "c1", "commit": {"message": message}, "author": null, "committer": null})).unwrap();
        assert!(!unknown.written_for(&app));
    }

    #[tokio::test]
    async fn merged_pull_requests_bring_the_files_of_the_commit_the_operator_pushed() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let pulls = json!([
            closed(9, "o:remediation/app", Some("2026-12-15T00:40:00Z")),
            closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")),
            closed(8, "o:remediation/app", None),
            closed(6, "someone:remediation/app", Some("2026-12-15T00:20:00Z")),
            closed(5, "o:revert-7-remediation/app", Some("2026-12-15T00:50:00Z")),
        ]);
        let first = written("c1", OPERATOR, WEB_FLOW, "Set runAsGroup");
        let mut pushed = first.clone();
        pushed["files"] = json!([
            {"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH},
            {"filename": "k8s/app/kustomization.yaml", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
        ]);
        let (github, requests) = recording(vec![
            reply("200 OK", &json, &pulls.to_string()),
            reply("200 OK", &json, &json!([first]).to_string()),
            reply("200 OK", &json, &pushed.to_string()),
            reply("200 OK", &[("content-type", "text/plain")], AFTER),
            reply("200 OK", &json, &json!([written("c2", "owner", "owner", "Change it by hand")]).to_string()),
        ])
        .await;
        let merged = github.merged("remediation/app", &["k8s/app/helmrelease.yaml".to_string()]).await.unwrap();
        let file = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
        assert_eq!(merged, vec![Merged { number: 7, merged_at: "2026-12-15T00:30:00Z".into(), files: vec![file] }]);
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                "GET /repos/o/n/pulls",
                "GET /repos/o/n/pulls/7/commits",
                "GET /repos/o/n/commits/c1",
                "GET /repos/o/n/contents/k8s/app/helmrelease.yaml",
                "GET /repos/o/n/pulls/9/commits"
            ]
        );

        let changed = AFTER.replace("runAsGroup: 1000", "runAsGroup: 2000");
        let github = forge(vec![
            reply("200 OK", &json, &json!([closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z"))]).to_string()),
            reply("200 OK", &json, &json!([first]).to_string()),
            reply("200 OK", &json, &pushed.to_string()),
            reply("200 OK", &[("content-type", "text/plain")], &changed),
        ])
        .await;
        let error = github.merged("remediation/app", &["k8s/app/helmrelease.yaml".to_string()]).await.unwrap_err();
        assert_eq!(format!("{error:#}"), "the diff of k8s/app/helmrelease.yaml in PR #7 does not match the file");
    }

    #[tokio::test]
    async fn the_state_of_a_pull_request_takes_one_request() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let open: Value = serde_json::from_str(&pull_json(7)).unwrap();
        for (pull, state) in [(open, PullState::Open), (closed(7, "o:remediation/app", None), PullState::Closed), (closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")), PullState::Merged)] {
            let (github, requests) = recording(vec![reply("200 OK", &json, &pull.to_string())]).await;
            assert_eq!(github.state(7).await.unwrap(), state);
            assert_eq!(*requests.lock().unwrap(), vec!["GET /repos/o/n/pulls/7"]);
        }
    }

    fn timeline(items: &[Value]) -> String {
        json!({"data": {"repository": {"pullRequest": {"timelineItems": {"nodes": items}}}}}).to_string()
    }

    fn commented(body: &str) -> Value {
        json!({"__typename": "IssueComment", "body": body})
    }

    fn closed_by(actor: Value) -> Value {
        json!({"__typename": "ClosedEvent", "actor": actor})
    }

    #[tokio::test]
    async fn pull_requests_a_person_closed_bring_their_files_before_and_after() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let person = || closed_by(json!({"__typename": "User"}));
        let files = json!([
            {"filename": "README.md", "status": "modified", "patch": "@@ -1 +1 @@\n-a\n+b"},
            {"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH},
            {"filename": "k8s/app/new.yaml", "status": "added", "patch": "@@ -0,0 +1 @@\n+a: 1"},
        ]);
        let (mut github, requests) = recording(vec![
            reply("200 OK", &json, &closed(7, "o:remediation/app", None).to_string()),
            reply("200 OK", &json, &timeline(&[person()])),
            reply("200 OK", &json, &files.to_string()),
            reply("200 OK", &[("content-type", "text/plain")], AFTER),
            reply("200 OK", &[("content-type", "text/plain")], "a: 1\n"),
        ])
        .await;
        github.prefix = "k8s/".into();
        let changed = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
        let added = MergedFile { path: "k8s/app/new.yaml".into(), before: None, after: Some("a: 1\n".into()) };
        assert_eq!(github.closed("remediation/app", 7, &[]).await.unwrap(), Some(Closed { declined: true, files: vec![changed, added] }));
        let read = ["GET /repos/o/n/pulls/7", "POST /graphql", "GET /repos/o/n/pulls/7/files", "GET /repos/o/n/contents/k8s/app/helmrelease.yaml", "GET /repos/o/n/contents/k8s/app/new.yaml"];
        assert_eq!(*requests.lock().unwrap(), read);

        let mut reopened = closed(7, "o:remediation/app", None);
        reopened["state"] = json!("open");
        let changed = json!([{"filename": "k8s/app/helmrelease.yaml", "status": "modified", "patch": PATCH}]);
        let (github, requests) = recording(vec![reply("200 OK", &json, &reopened.to_string()), reply("200 OK", &json, &changed.to_string()), reply("200 OK", &[("content-type", "text/plain")], AFTER)]).await;
        let file = MergedFile { path: "k8s/app/helmrelease.yaml".into(), before: Some(BEFORE.into()), after: Some(AFTER.into()) };
        assert_eq!(github.changes(7).await.unwrap(), vec![file]);
        assert_eq!(*requests.lock().unwrap(), ["GET /repos/o/n/pulls/7", "GET /repos/o/n/pulls/7/files", "GET /repos/o/n/contents/k8s/app/helmrelease.yaml"]);
        for other in [reopened, closed(7, "o:remediation/app", Some("2026-12-15T00:30:00Z")), closed(7, "o:remediation/other", None), closed(7, "someone:remediation/app", None)] {
            let github = forge(vec![reply("200 OK", &json, &other.to_string())]).await;
            assert_eq!(github.closed("remediation/app", 7, &[]).await.unwrap(), None, "{other}");
        }

        let hidden = json!([{"filename": "app.yaml", "status": "modified"}]);
        let replies = vec![reply("200 OK", &json, &closed(7, "o:remediation/app", None).to_string()), reply("200 OK", &json, &timeline(&[person()])), reply("200 OK", &json, &hidden.to_string())];
        let error = forge(replies).await.closed("remediation/app", 7, &[]).await.unwrap_err();
        assert!(error.downcast_ref::<Refused>().is_some(), "{error:#}");
        assert_eq!(format!("{error:#}"), "PR #7 shows no diff of app.yaml");
    }

    #[tokio::test]
    async fn only_a_person_declines_a_pull_request() {
        use crate::tools::endpoint::tests::reply;
        let json = [("content-type", "application/json")];
        let (person, bot) = (|| closed_by(json!({"__typename": "User"})), || closed_by(json!({"__typename": "Bot"})));
        let (preview, withdrawal, reason) = (commented("### Preview"), commented("Nothing is left to change. Bye"), commented("Closing: the app needs this capability"));
        let cases = [
            (vec![preview.clone(), person()], true),
            (vec![preview.clone(), reason, person(), preview.clone()], true),
            (vec![withdrawal.clone(), bot(), person()], true),
            (vec![person(), withdrawal.clone()], true),
            (vec![closed_by(Value::Null)], true),
            (Vec::new(), true),
            (vec![withdrawal.clone(), bot(), preview.clone()], false),
            (vec![person(), preview.clone(), bot()], false),
            (vec![withdrawal, preview, person()], false),
        ];
        for (items, declined) in cases {
            let replies = [closed(7, "o:remediation/app", None).to_string(), timeline(&items), "[]".into()].map(|body| reply("200 OK", &json, &body));
            let read = forge(replies.to_vec()).await.closed("remediation/app", 7, &["Nothing is left to change"]).await.unwrap();
            assert_eq!(read, Some(Closed { declined, files: Vec::new() }), "{items:?}");
        }
    }

    #[tokio::test]
    async fn closed_pull_requests_of_the_branch_are_listed_without_the_merged_ones() {
        use crate::tools::endpoint::tests::reply;
        let pulls = json!([
            closed(9, "o:remediation/app", None),
            closed(8, "o:remediation/app", Some("2026-12-15T00:30:00Z")),
            closed(7, "o:remediation/app", None),
            closed(6, "someone:remediation/app", None),
            closed(5, "o:revert-8-remediation/app", None),
        ]);
        let github = forge(vec![reply("200 OK", &[("content-type", "application/json")], &pulls.to_string())]).await;
        assert_eq!(github.unmerged("remediation/app").await.unwrap(), [7, 9]);
    }
}
