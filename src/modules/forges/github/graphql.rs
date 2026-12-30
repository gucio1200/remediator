use std::collections::BTreeSet;

use anyhow::{Result, anyhow};
use serde_json::{Value, json};

use super::GitHub;
use super::client::explain;
use crate::modules::forges::Refused;

pub const READY: &str = "mutation($id: ID!) { markPullRequestReadyForReview(input: {pullRequestId: $id}) { pullRequest { isDraft } } }";
const CLOSING: &str = "query($owner: String!, $name: String!, $number: Int!) { repository(owner: $owner, name: $name) { pullRequest(number: $number) { timelineItems(last: 50, itemTypes: [ISSUE_COMMENT, CLOSED_EVENT]) { nodes { __typename ... on IssueComment { body } ... on ClosedEvent { actor { __typename } } } } } } }";
const MERGED: &str = "query($search: String!, $after: String) { search(query: $search, type: ISSUE, first: 100, after: $after) { pageInfo { hasNextPage endCursor } nodes { ... on PullRequest { headRefName isCrossRepository } } } }";
pub const REVERT: &str = "mutation($id: ID!, $title: String!, $body: String!) { revertPullRequest(input: {pullRequestId: $id, title: $title, body: $body}) { revertPullRequest { number url headRefOid } } }";
const REFUSING_GRAPHQL_ERRORS: [&str; 3] = ["FORBIDDEN", "NOT_FOUND", "UNPROCESSABLE"];
const SEARCH_PAGES: usize = 10;

impl GitHub {
    pub async fn declined(&self, number: u64, withdrawals: &[&str]) -> Result<bool> {
        let variables = json!({"owner": self.owner, "name": self.name, "number": number});
        let data = self.graphql(&format!("read who closed PR #{number}"), CLOSING, variables).await?;
        let items = data.pointer("/repository/pullRequest/timelineItems/nodes").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        let closing = items.iter().rposition(|item| item["__typename"] == "ClosedEvent").unwrap_or(items.len());
        let by_bot = items.get(closing).is_some_and(|event| event["actor"]["__typename"] == "Bot");
        let mut comments = items[..closing].iter().rev().take_while(|item| item["__typename"] == "IssueComment").filter_map(|comment| comment["body"].as_str());
        Ok(!by_bot && !comments.any(|comment| withdrawals.iter().any(|text| comment.starts_with(text))))
    }

    pub async fn merged_heads(&self, prefix: &str, mention: &str) -> Result<BTreeSet<String>> {
        let search = format!("repo:{}/{} is:pr is:merged head:{prefix} in:body {mention}", self.owner, self.name);
        let (mut heads, mut after) = (BTreeSet::new(), Value::Null);
        for _ in 0..SEARCH_PAGES {
            let data = self.graphql("list the merged pull requests of the operator", MERGED, json!({"search": search, "after": after})).await?;
            let own = data.pointer("/search/nodes").and_then(Value::as_array).into_iter().flatten().filter(|pull| pull["isCrossRepository"] == false);
            heads.extend(own.filter_map(|pull| pull["headRefName"].as_str()).filter(|head| head.starts_with(prefix)).map(String::from));
            let page = &data["search"]["pageInfo"];
            if page["hasNextPage"] != true {
                break;
            }
            after = page["endCursor"].clone();
        }
        Ok(heads)
    }

    pub async fn graphql(&self, action: &str, query: &str, variables: Value) -> Result<Value> {
        let response: Value = self.client.post("/graphql", Some(&json!({"query": query, "variables": variables}))).await.map_err(explain(action))?;
        let errors = response.get("errors").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
        if !errors.is_empty() {
            return Err(graphql_error(action, errors));
        }
        Ok(response.get("data").cloned().unwrap_or(Value::Null))
    }
}

pub fn graphql_error(action: &str, errors: &[Value]) -> anyhow::Error {
    let messages: Vec<&str> = errors.iter().filter_map(|error| error.get("message").and_then(Value::as_str)).collect();
    let refusal = errors.iter().filter_map(|error| error.get("type").and_then(Value::as_str)).find(|kind| REFUSING_GRAPHQL_ERRORS.contains(kind));
    match refusal {
        Some(kind) => Refused(format!("GitHub refused to {action}: {kind} {}", messages.join("; "))).into(),
        None => anyhow!("{action}: GitHub GraphQL answered {}", messages.join("; ")),
    }
}
