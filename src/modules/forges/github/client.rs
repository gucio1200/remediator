use std::fmt::Display;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use chrono::{DateTime, SecondsFormat, Utc};
use octocrab::models::{AppId, InstallationId};
use octocrab::service::middleware::retry::RetryConfig;
use octocrab::{EncodingKey, GitHubError, Octocrab};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;

use crate::api::RepositorySpec;
use crate::base::Cluster;
use crate::modules::forges::Refused;
use crate::tools::unavailable::Unavailable;

const ATTEMPTS: u32 = 4;
const BACKOFF: Duration = Duration::from_secs(1);
const LONGEST_WAIT: Duration = Duration::from_secs(30);
const SHORTEST_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(60 * 60);
const TOKEN: &str = "GITHUB_TOKEN";

macro_rules! retried {
    ($action:expr, $call:expr) => {{
        let mut attempt = 1;
        loop {
            match $call.await {
                Ok(value) => break Ok(value),
                Err(error) => match $crate::modules::forges::github::client::retry_delay(&error, attempt, chrono::Utc::now().timestamp().max(0) as u64) {
                    Some(wait) => {
                        attempt += 1;
                        tokio::time::sleep(wait).await;
                    }
                    None => break Err($crate::modules::forges::github::client::explain($action)(error)),
                },
            }
        }
    }};
}

pub(crate) use retried;

pub enum Credentials {
    Anonymous,
    Token(SecretString),
    App { app_id: u64, installation_id: u64, key: EncodingKey },
}

pub struct App {
    pub client: Octocrab,
    pub installation: InstallationId,
}

pub fn secret_name(repository: &RepositorySpec) -> Option<&str> {
    Some(repository.credentials_secret.as_str()).filter(|name| !name.is_empty())
}

pub async fn credentials(cluster: &Cluster, secret: &str) -> Result<Credentials> {
    let token = cluster.secret_value(secret, "token").await.ok().map(|token| SecretString::from(token.expose_secret().trim()));
    if let Some(token) = token.filter(|token| !token.expose_secret().is_empty()) {
        return Ok(Credentials::Token(token));
    }
    let missing = || format!("secret {secret} has neither a token nor app-id, installation-id and private-key");
    let app_id = number(cluster.secret_value(secret, "app-id").await.with_context(missing)?.expose_secret(), secret, "app-id")?;
    let installation_id = number(cluster.secret_value(secret, "installation-id").await.with_context(missing)?.expose_secret(), secret, "installation-id")?;
    let pem = cluster.secret_value(secret, "private-key").await.with_context(missing)?;
    let key = EncodingKey::from_rsa_pem(pem.expose_secret().as_bytes()).map_err(|_| anyhow!("secret {secret} key private-key is not an RSA private key in PEM form"))?;
    Ok(Credentials::App { app_id, installation_id, key })
}

pub fn environment(variable: impl Fn(&str) -> Option<String>) -> Credentials {
    match variable(TOKEN).as_deref().map(str::trim).filter(|token| !token.is_empty()) {
        Some(token) => Credentials::Token(SecretString::from(token)),
        None => Credentials::Anonymous,
    }
}

pub fn build(credentials: Credentials) -> Result<Octocrab> {
    build_at(credentials, None)
}

pub fn build_at(credentials: Credentials, address: Option<&str>) -> Result<Octocrab> {
    Ok(connect(credentials, address)?.0)
}

pub fn connect(credentials: Credentials, address: Option<&str>) -> Result<(Octocrab, Option<App>)> {
    let mut builder = Octocrab::builder()
        .add_retry_config(RetryConfig::None)
        .set_connect_timeout(Some(Duration::from_secs(10)))
        .set_read_timeout(Some(Duration::from_secs(60)));
    if let Some(address) = address {
        builder = builder.base_uri(address).map_err(explain("use the GitHub address"))?;
    }
    match credentials {
        Credentials::Anonymous => Ok((builder.build().map_err(explain("build the anonymous GitHub client"))?, None)),
        Credentials::Token(token) => Ok((builder.personal_token(token).build().map_err(explain("build the GitHub client"))?, None)),
        Credentials::App { app_id, installation_id, key } => {
            let installation = InstallationId(installation_id);
            let app = builder.app(AppId(app_id), key).build().map_err(explain("build the GitHub App client"))?;
            let client = app.installation(installation).map_err(explain("use the GitHub App installation"))?;
            Ok((client, Some(App { client: app, installation })))
        }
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

pub fn retry_delay(error: &octocrab::Error, attempt: u32, now: u64) -> Option<Duration> {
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

pub fn explain(action: impl Display) -> impl FnOnce(octocrab::Error) -> anyhow::Error {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_empty_secret_name_reads_anonymously() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let repository = |secret: &str| RepositorySpec { credentials_secret: secret.into(), ..RepositorySpec::default() };
        assert_eq!(secret_name(&repository("")), None);
        assert_eq!(secret_name(&repository("github")), Some("github"));
        assert!(build(Credentials::Anonymous).is_ok());
    }

    #[test]
    fn the_token_of_the_environment_is_trimmed_and_optional() {
        let cases = [(None, None), (Some(""), None), (Some(" \n"), None), (Some(" secret\n"), Some("secret"))];
        for (value, expected) in cases {
            let found = match environment(|name| value.filter(|_| name == "GITHUB_TOKEN").map(String::from)) {
                Credentials::Token(token) => Some(token.expose_secret().to_string()),
                Credentials::Anonymous | Credentials::App { .. } => None,
            };
            assert_eq!(found.as_deref(), expected, "{value:?}");
        }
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
}
