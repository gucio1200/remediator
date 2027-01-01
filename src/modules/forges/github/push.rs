use anyhow::Result;
use octocrab::models::pulls::PullRequest;
use octocrab::params::repos::Reference;
use serde::Deserialize;
use serde_json::{Value, json};

use super::GitHub;
use super::client::{explain, retried};
use super::pulls::conflicting;
use crate::modules::forges::Draft;

impl GitHub {
    pub async fn push(&self, draft: &Draft, found: Option<&PullRequest>) -> Result<String> {
        let entries = self.entries(draft).await?;
        if let Some(pull) = found
            && let Some(base) = self.unchanged(&pull.head.sha, &entries).await?
            && (base == draft.base_sha || !conflicting(&self.read_pull(pull.number).await?))
        {
            return Ok(pull.head.sha.clone());
        }
        let commit = self.commit(&draft.base_sha, draft, &entries).await?;
        self.point_branch(&draft.branch, &commit).await?;
        Ok(commit)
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

    async fn unchanged(&self, head: &str, entries: &[Value]) -> Result<Option<String>> {
        let commit = self.git_commit(head).await?;
        let [base] = commit.parents.as_slice() else {
            return Ok(None);
        };
        let parent = self.git_commit(&base.sha).await?;
        let same = self.tree(&parent.tree.sha, entries).await? == commit.tree.sha;
        Ok(same.then(|| base.sha.clone()))
    }

    async fn commit(&self, base: &str, draft: &Draft, entries: &[Value]) -> Result<String> {
        let parent = self.git_commit(base).await?;
        let tree = self.tree(&parent.tree.sha, entries).await?;
        let message = commit_message(&draft.title, &draft.commit);
        let commit: Created = self
            .client
            .post(self.route("git/commits"), Some(&json!({"message": message, "tree": tree, "parents": [base]})))
            .await
            .map_err(explain("create the commit"))?;
        Ok(commit.sha)
    }

    async fn tree(&self, base: &str, entries: &[Value]) -> Result<String> {
        let tree: Created = self.client.post(self.route("git/trees"), Some(&json!({"base_tree": base, "tree": entries}))).await.map_err(explain("create the tree"))?;
        Ok(tree.sha)
    }

    async fn git_commit(&self, sha: &str) -> Result<GitCommit> {
        retried!(format!("read commit {sha}"), self.client.get(self.route(&format!("git/commits/{sha}")), None::<&()>))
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
}

pub fn commit_message(title: &str, body: &str) -> String {
    format!("{}\n\n{}\n", title.trim(), body.trim())
}

#[derive(Deserialize)]
pub struct Created {
    pub sha: String,
}

#[derive(Deserialize)]
struct GitCommit {
    tree: Created,
    #[serde(default)]
    parents: Vec<Created>,
}
