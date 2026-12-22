use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use super::prompt;
use crate::api::AnalystSpec;
use crate::tools::endpoint;

pub(super) const EXCERPT: usize = 300;
const MAX_ANSWER: usize = 4 << 20;

pub(super) fn client() -> anyhow::Result<reqwest::Client> {
    reqwest::Client::builder().redirect(endpoint::redirects()).build().context("creating the HTTP client")
}

pub(super) fn endpoint_url(spec: &AnalystSpec, address: &str) -> anyhow::Result<reqwest::Url> {
    let url = reqwest::Url::parse(address).with_context(|| format!("analyst {} has an invalid endpoint", spec.name))?;
    endpoint::require_secure(&url).with_context(|| format!("analyst {} has an insecure endpoint", spec.name))?;
    Ok(url)
}

pub(super) fn credential(key: Option<SecretString>) -> Option<SecretString> {
    key.map(|key| SecretString::from(key.expose_secret().trim())).filter(|key| !key.expose_secret().is_empty())
}

pub(super) fn timeout(spec: &AnalystSpec) -> Duration {
    Duration::from_secs(u64::from(spec.timeout_seconds.max(1)))
}

pub(super) async fn fetch(http: &reqwest::Client, request: reqwest::Request) -> anyhow::Result<String> {
    let seconds = request.timeout().map(Duration::as_secs).unwrap_or_default();
    let response = http.execute(request).await.map_err(|error| failure(error, seconds, "the endpoint is unreachable"))?;
    let status = response.status();
    let body = endpoint::read_limited(response, MAX_ANSWER).await.map_err(|error| match error.downcast::<reqwest::Error>() {
        Ok(error) => failure(error, seconds, "the answer could not be read"),
        Err(error) => error,
    })?;
    let body = String::from_utf8_lossy(&body).into_owned();
    if !status.is_success() {
        bail!("the endpoint answered HTTP {status}: {}", excerpt(&body));
    }
    Ok(body)
}

fn failure(error: reqwest::Error, seconds: u64, context: &'static str) -> anyhow::Error {
    if error.is_timeout() {
        return anyhow!("no answer within {seconds} seconds");
    }
    anyhow::Error::new(error).context(context)
}

fn excerpt(body: &str) -> String {
    let message = serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|value| value.pointer("/error/message").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| body.to_string());
    prompt::clip(&message.split_whitespace().collect::<Vec<_>>().join(" "), EXCERPT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn answers_are_read_up_to_a_limit() {
        use crate::tools::endpoint::tests::{reply, serve};
        let http = client().unwrap();
        let huge = "x".repeat(MAX_ANSWER + 1);
        let address = serve(vec![reply("200 OK", &[], &huge), reply("502 Bad Gateway", &[], r#"{"error":{"message":"upstream down"}}"#)]).await;
        let request = http.post(format!("http://{address}/")).build().unwrap();
        assert_eq!(format!("{:#}", fetch(&http, request).await.unwrap_err()), "the response is larger than 4 MiB");
        let request = http.post(format!("http://{address}/")).build().unwrap();
        assert_eq!(format!("{:#}", fetch(&http, request).await.unwrap_err()), "the endpoint answered HTTP 502 Bad Gateway: upstream down");
    }

    #[test]
    fn error_excerpts_prefer_the_api_message() {
        let body = r#"{"error":{"message":"proxy.AuthenticationError: invalid key","type":"auth_error","code":"401"}}"#;
        assert_eq!(excerpt(body), "proxy.AuthenticationError: invalid key");
        assert_eq!(excerpt("Agent kagent/cve-analyst not found\n"), "Agent kagent/cve-analyst not found");
        assert_eq!(excerpt(&"x".repeat(1000)).chars().count(), EXCERPT);
    }
}
