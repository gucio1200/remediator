use std::collections::{BTreeMap, HashMap};

use anyhow::{Context as _, Result};
use chrono::{DateTime, TimeDelta, Utc};
use octocrab::models::apps::CreateInstallationAccessToken;
use serde_json::{Value, json};
use tracing::warn;

use super::GitHub;
use super::checks::run_result;
use super::client::{App, explain, retried};
use crate::modules::forges::{Checks, Refused, Ticket};

const SITE: &str = "https://github.com/";
const SHELF: &str = "handover";
const SHELF_NOTE: &str = "Files that the remediator hands over to a workflow of this repository. It removes them after a day.";
const KEPT: TimeDelta = TimeDelta::days(1);

impl GitHub {
    pub async fn start(&self, repository: &str, workflow: &str, inputs: &[(&str, &str)]) -> Result<String> {
        let action = format!("run the workflow {workflow} of {repository}");
        let home = home(repository, workflow, &action)?;
        let found: Value = retried!(&action, self.client.get(&home, None::<&()>))?;
        let branch = found["default_branch"].as_str().with_context(|| format!("{action}: GitHub named no default branch"))?;
        let body = json!({"ref": branch, "inputs": inputs.iter().copied().collect::<BTreeMap<_, _>>(), "return_run_details": true});
        let started = async {
            let response = octocrab::map_github_error(self.client._post(format!("{home}/actions/workflows/{workflow}/dispatches"), Some(&body)).await?).await?;
            self.client.body_to_string(response).await
        };
        let answer: Value = serde_json::from_str(&started.await.map_err(explain(action))?).unwrap_or_default();
        let page = || format!("{}/actions/workflows/{workflow}", repository.trim_end_matches('/'));
        Ok(answer["html_url"].as_str().map_or_else(page, String::from))
    }

    pub async fn run(&self, run: &str) -> Result<Checks> {
        let Some(route) = run_route(run) else {
            return Ok(Checks::None);
        };
        let found: Value = retried!(format!("read the workflow run {run}"), self.client.get(&route, None::<&()>))?;
        Ok(run_result(found["status"].as_str().unwrap_or_default(), found["conclusion"].as_str()))
    }

    pub async fn hand_over(&self, repository: &str, workflow: &str, file: &str) -> Result<Ticket> {
        let action = format!("hand a file over to the workflow {workflow} of {repository}");
        let home = home(repository, workflow, &action)?;
        let app = self.app.as_ref().ok_or_else(|| Refused(format!("cannot {action}: only the key of a GitHub App can be limited to that repository")))?;
        let _: Value = retried!(&action, self.client.get(format!("{home}/actions/workflows/{workflow}"), None::<&()>))?;
        let shelf = self.shelf(&home, &action).await?;
        self.tidy(&home, &shelf).await;
        let upload = shelf["upload_url"].as_str().and_then(|address| address.split('{').next()).with_context(|| format!("{action}: GitHub named no address for the upload"))?;
        let authorization = format!("Bearer {}", limited(app, home.rsplit('/').next().unwrap_or_default(), &action).await?);
        Ok(Ticket { method: "POST".into(), url: format!("{upload}?name={file}"), authorization })
    }

    async fn shelf(&self, home: &str, action: &str) -> Result<Value> {
        let found: Option<Value> = retried!(action, async {
            match self.client.get(format!("{home}/releases/tags/{SHELF}"), None::<&()>).await {
                Err(octocrab::Error::GitHub { source, .. }) if source.status_code.as_u16() == 404 => Ok(None),
                other => other.map(Some),
            }
        })?;
        if let Some(found) = found {
            return Ok(found);
        }
        let release = json!({"tag_name": SHELF, "name": SHELF, "body": SHELF_NOTE, "prerelease": true, "make_latest": "false"});
        self.client.post(format!("{home}/releases"), Some(&release)).await.map_err(explain(action))
    }

    async fn tidy(&self, home: &str, shelf: &Value) {
        for asset in shelf["assets"].as_array().into_iter().flatten() {
            let made = asset["created_at"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
            let (Some(made), Some(id)) = (made, asset["id"].as_u64()) else {
                continue;
            };
            if Utc::now().signed_duration_since(made) < KEPT {
                continue;
            }
            let removed = async { octocrab::map_github_error(self.client._delete(format!("{home}/releases/assets/{id}"), None::<&()>).await?).await };
            if let Err(error) = removed.await {
                warn!(id, error = %format!("{:#}", explain("remove a file that was handed over")(error)), "an old file was not removed");
            }
        }
    }
}

async fn limited(app: &App, repository: &str, action: &str) -> Result<String> {
    let mut limits = CreateInstallationAccessToken::default();
    limits.repositories = Some(vec![repository.into()]);
    limits.permissions = Some(HashMap::from([("contents".into(), "write".into())]));
    let issued = retried!(action, app.client.apps().create_installation_access_token(app.installation, &limits))?;
    Ok(issued.token)
}

fn home(repository: &str, workflow: &str, action: &str) -> Result<String> {
    let known = repository.strip_prefix(SITE).and_then(|path| path.trim_end_matches('/').split_once('/'));
    match known.filter(|(owner, name)| plain(owner) && plain(name) && plain(workflow)) {
        Some((owner, name)) => Ok(format!("/repos/{owner}/{name}")),
        None => Err(Refused(format!("cannot {action}: it is not a workflow file of a GitHub repository")).into()),
    }
}

fn run_route(run: &str) -> Option<String> {
    let parts: Vec<&str> = run.strip_prefix(SITE)?.split('/').collect();
    let [owner, name, "actions", "runs", id] = parts[..] else {
        return None;
    };
    (plain(owner) && plain(name) && id.parse::<u64>().is_ok()).then(|| format!("/repos/{owner}/{name}/actions/runs/{id}"))
}

fn plain(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('.') && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}
