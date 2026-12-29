use anyhow::{Result, anyhow, bail};
use axum::http::header::ACCEPT;
use axum::http::{HeaderMap, HeaderValue};
use octocrab::models::pulls::PullRequest;
use serde::Deserialize;

use super::GitHub;
use super::client::retried;
use super::diff::unpatch;
use super::pulls::PULLS_PER_PAGE;
use crate::modules::forges::{MergedFile, Refused};
use crate::tools::repo;

const FILE_PAGES: u32 = 30;
const MAX_FILE: usize = 2 * 1024 * 1024;
const RAW: &str = "application/vnd.github.raw";

impl GitHub {
    pub async fn files_of(&self, pull: &PullRequest) -> Result<Vec<MergedFile>> {
        let mut files = Vec::new();
        for changed in self.changed_files(pull.number).await?.iter().filter(|changed| repo::relevant(&changed.filename, &self.prefix)) {
            files.push(self.merged_file(pull.number, &pull.head.sha, changed).await?);
        }
        Ok(files)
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

    pub async fn merged_file(&self, number: u64, sha: &str, changed: &ChangedFile) -> Result<MergedFile> {
        let path = &changed.filename;
        let patch = changed.patch.as_deref().ok_or_else(|| Refused(format!("PR #{number} shows no diff of {path}")))?;
        let after = match changed.status.as_str() {
            "removed" => None,
            _ => Some(self.file_at(path, sha).await?),
        };
        let before = unpatch(after.as_deref().unwrap_or_default(), patch).ok_or_else(|| Refused(format!("the diff of {path} in PR #{number} does not match the file")))?;
        Ok(MergedFile { path: path.clone(), before: (changed.status != "added").then_some(before), after })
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
}

#[derive(Deserialize)]
pub struct ChangedFile {
    pub filename: String,
    #[serde(default)]
    status: String,
    patch: Option<String>,
}

pub fn escaped(text: &str) -> String {
    text.bytes()
        .map(|byte| if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') { char::from(byte).to_string() } else { format!("%{byte:02X}") })
        .collect()
}
