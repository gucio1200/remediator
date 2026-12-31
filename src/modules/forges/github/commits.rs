use anyhow::{Result, bail};
use octocrab::models::pulls::PullRequest;
use serde::Deserialize;
use tracing::info;

use super::GitHub;
use super::client::retried;
use super::files::ChangedFile;
use super::pulls::PULLS_PER_PAGE;
use super::push::{Created, commit_message};

const MAX_COMMIT_FILES: usize = 300;
pub const WEB_FLOW: &str = "web-flow";
const BOT: &str = "Bot";

impl GitHub {
    pub async fn taken_over(&self, pull: &PullRequest) -> Result<bool> {
        let number = pull.number;
        let query = [("per_page", PULLS_PER_PAGE.to_string())];
        let commits: Vec<Commit> = retried!(format!("list the commits of PR #{number}"), self.client.get(self.route(&format!("pulls/{number}/commits")), Some(&query[..])))?;
        let mut changes = commits.iter().filter(|commit| commit.parents.len() < 2);
        Ok(changes.next().is_some_and(|first| !first.authored_for(pull)) || changes.next().is_some())
    }

    pub async fn pushed(&self, pull: &PullRequest) -> Result<Option<Commit>> {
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
}

#[derive(Deserialize)]
pub struct Commit {
    pub sha: String,
    commit: CommitText,
    author: Option<Account>,
    committer: Option<Account>,
    #[serde(default)]
    parents: Vec<Created>,
    #[serde(default)]
    pub files: Vec<ChangedFile>,
}

impl Commit {
    fn authored_for(&self, pull: &PullRequest) -> bool {
        matches!((&self.author, pull.user.as_deref()), (Some(author), Some(operator)) if author.login == operator.login)
    }

    pub fn written_for(&self, pull: &PullRequest) -> bool {
        let Some(operator) = pull.user.as_deref() else {
            return false;
        };
        let committed = self.committer.as_ref().is_some_and(|account| [operator.login.as_str(), WEB_FLOW].contains(&account.login.as_str()));
        let signed = committed && self.authored_for(pull);
        let message = commit_message(pull.title.as_deref().unwrap_or_default(), pull.body.as_deref().unwrap_or_default());
        signed && (operator.r#type == BOT || opening(&self.commit.message) == opening(&message))
    }
}

fn opening(message: &str) -> Vec<&str> {
    message.trim().split("\n\n").take(2).collect()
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
