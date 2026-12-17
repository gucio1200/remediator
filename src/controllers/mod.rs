pub mod analysis;
pub mod patch;
pub mod policy;
pub mod proposal;
mod rejections;
pub mod remediation;
pub mod research;
pub mod sources;
pub mod trial;
pub mod verification;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::bail;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use kube::ResourceExt;
use kube::runtime::controller::Action;
use tracing::{info, warn};

use crate::api::Remediation;
use crate::context::{Context, Error};
use crate::tools::unavailable::unavailable;

pub const ALL: [&str; 9] = ["sources", "policy", "remediation", "research", "analysis", "patch", "proposal", "trial", "verification"];

const ERROR_RETRY: Duration = Duration::from_secs(120);
const ERROR_RETRY_LIMIT: Duration = Duration::from_secs(1800);

static FAILURES: LazyLock<Mutex<HashMap<String, Failure>>> = LazyLock::new(Mutex::default);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Failure {
    count: u32,
    expires: Instant,
}

pub fn error_policy<K: ResourceExt>(object: Arc<K>, error: &Error, _ctx: Arc<Context>) -> Action {
    let wait = record(&mut failures(), key(object.as_ref()), Instant::now()).max(needed(error));
    warn!(name = %object.name_any(), error = %error, retry_seconds = wait.as_secs(), "reconcile failed");
    Action::requeue(wait)
}

fn needed(error: &Error) -> Duration {
    unavailable(&error.0).and_then(|cause| cause.wait).unwrap_or_default()
}

pub fn recovered<K: ResourceExt>(object: &K) {
    failures().remove(&key(object));
}

fn failures() -> MutexGuard<'static, HashMap<String, Failure>> {
    FAILURES.lock().unwrap_or_else(PoisonError::into_inner)
}

fn key<K: ResourceExt>(object: &K) -> String {
    object.uid().unwrap_or_else(|| format!("{}/{}/{}", std::any::type_name::<K>(), object.namespace().unwrap_or_default(), object.name_any()))
}

fn record(failures: &mut HashMap<String, Failure>, key: String, now: Instant) -> Duration {
    failures.retain(|_, failure| now < failure.expires);
    let count = failures.get(&key).map_or(1, |failure| failure.count.saturating_add(1));
    let wait = error_backoff(count);
    failures.insert(key, Failure { count, expires: now + wait.saturating_mul(2) });
    wait
}

fn error_backoff(count: u32) -> Duration {
    ERROR_RETRY.saturating_mul(2u32.saturating_pow(count.saturating_sub(1))).min(ERROR_RETRY_LIMIT)
}

pub async fn target_of(ctx: &Context, remediation: &str) -> String {
    match ctx.api::<Remediation>().get_opt(remediation).await {
        Ok(Some(found)) => found.spec.target.to_string(),
        _ => String::new(),
    }
}

pub fn after(now: DateTime<Utc>, wait: Duration) -> Option<String> {
    let at = now.checked_add_signed(TimeDelta::from_std(wait).ok()?)?;
    Some(stamp(at))
}

pub fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

pub fn remaining(retry_at: Option<&str>, now: DateTime<Utc>) -> Option<Duration> {
    let at = DateTime::parse_from_rfc3339(retry_at?).ok()?.with_timezone(&Utc);
    (at - now).to_std().ok().filter(|left| !left.is_zero())
}

pub async fn run(ctx: Arc<Context>) -> anyhow::Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    for name in ALL.into_iter().filter(|name| ctx.settings.enabled(name)) {
        info!(controller = name, "starting");
        let ctx = ctx.clone();
        tasks.spawn(async move {
            match name {
                "sources" => sources::run(ctx).await,
                "policy" => policy::run(ctx).await,
                "remediation" => remediation::run(ctx).await,
                "research" => research::run(ctx).await,
                "analysis" => analysis::run(ctx).await,
                "patch" => patch::run(ctx).await,
                "proposal" => proposal::run(ctx).await,
                "trial" => trial::run(ctx).await,
                _ => verification::run(ctx).await,
            }
            name
        });
    }
    match tasks.join_next().await {
        Some(Ok(name)) => bail!("the {name} controller stopped"),
        Some(Err(error)) => bail!("a controller stopped: {error}"),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Proposal, ProposalSpec};
    use crate::tools::unavailable::Unavailable;

    fn at(seconds: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-11T10:00:00Z").unwrap().with_timezone(&Utc) + TimeDelta::seconds(seconds)
    }

    #[test]
    fn failures_back_off_per_object_up_to_a_limit() {
        let start = Instant::now();
        let mut failures = HashMap::new();
        let mut now = start;
        let mut waits = Vec::new();
        for _ in 0..6 {
            let wait = record(&mut failures, "a".into(), now);
            waits.push(wait.as_secs());
            now += wait;
        }
        assert_eq!(waits, [120, 240, 480, 960, 1800, 1800]);
        assert_eq!(record(&mut failures, "b".into(), now), ERROR_RETRY);
        assert_eq!(error_backoff(0), ERROR_RETRY);
        assert_eq!(error_backoff(u32::MAX), ERROR_RETRY_LIMIT);
    }

    #[test]
    fn a_known_wait_is_respected() {
        let limited = Error(anyhow::Error::new(Unavailable::new("the code host", "the request limit is used up", Some(Duration::from_secs(2700)))).context("read the repository"));
        assert_eq!(needed(&limited), Duration::from_secs(2700));
        assert_eq!(needed(&Error(Unavailable::database("network down").into())), Duration::ZERO);
        assert_eq!(needed(&Error(anyhow::anyhow!("connection refused"))), Duration::ZERO);
    }

    #[test]
    fn a_quiet_object_starts_over() {
        let start = Instant::now();
        let mut failures = HashMap::new();
        assert_eq!(record(&mut failures, "a".into(), start), Duration::from_secs(120));
        assert_eq!(record(&mut failures, "a".into(), start + Duration::from_secs(230)), Duration::from_secs(240));
        assert_eq!(record(&mut failures, "b".into(), start + Duration::from_secs(300)), Duration::from_secs(120));
        assert_eq!(record(&mut failures, "a".into(), start + Duration::from_secs(710)), Duration::from_secs(120));
        assert_eq!(failures.len(), 1);
    }

    #[test]
    fn a_success_resets_the_backoff() {
        let mut object = Proposal::new("sonarr", ProposalSpec::default());
        object.metadata.uid = Some("a-success-resets-the-backoff".into());
        let now = Instant::now();
        assert_eq!(record(&mut failures(), key(&object), now), ERROR_RETRY);
        assert_eq!(record(&mut failures(), key(&object), now), Duration::from_secs(240));
        recovered(&object);
        assert_eq!(record(&mut failures(), key(&object), now), ERROR_RETRY);
        recovered(&object);
        let unnamed = Proposal::new("radarr", ProposalSpec::default());
        assert!(key(&unnamed).ends_with("Proposal//radarr"), "{}", key(&unnamed));
    }

    #[test]
    fn retry_times_round_trip() {
        let retry = after(at(0), Duration::from_secs(300));
        assert_eq!(retry.as_deref(), Some("2026-12-11T10:05:00Z"));
        assert_eq!(remaining(retry.as_deref(), at(1)), Some(Duration::from_secs(299)));
        assert_eq!(remaining(retry.as_deref(), at(300)), None);
        assert_eq!(remaining(retry.as_deref(), at(900)), None);
        assert_eq!(remaining(Some("soon"), at(0)), None);
        assert_eq!(remaining(None, at(0)), None);
    }
}
