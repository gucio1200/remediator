use anyhow::Result;
use serde::Deserialize;

use super::GitHub;
use super::client::retried;
use crate::modules::forges::Checks;

impl GitHub {
    pub async fn checks(&self, sha: &str) -> Result<Checks> {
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

pub fn run_result(status: &str, conclusion: Option<&str>) -> Checks {
    match (status, conclusion) {
        ("completed", Some("success" | "neutral" | "skipped")) => Checks::Success,
        ("completed", Some("action_required")) => Checks::Pending,
        ("completed", _) => Checks::Failure,
        _ => Checks::Pending,
    }
}

pub fn status_result(state: &str) -> Checks {
    match state {
        "success" => Checks::Success,
        "pending" => Checks::Pending,
        _ => Checks::Failure,
    }
}

pub fn combine(results: &[Checks]) -> Checks {
    [Checks::Failure, Checks::Pending, Checks::Success].into_iter().find(|wanted| results.contains(wanted)).unwrap_or(Checks::None)
}
