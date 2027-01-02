use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use kube::ResourceExt;
use kube::api::ListParams;
use tracing::warn;

use crate::api::{Phase, Reason, Remediation, RemediationPolicy, RemediationPolicyStatus, RemediationStatus};
use crate::base::{now, retry};
use crate::base::metrics::{OldestLabels, StateLabels};
use crate::context::Context;

pub async fn run(ctx: Arc<Context>) {
    let mut last: Option<RemediationPolicyStatus> = None;
    loop {
        match refresh(&ctx, last.as_ref()).await {
            Ok(status) => last = Some(status),
            Err(error) => {
                ctx.metrics.policy_ready.set(0);
                warn!(error = %format!("{error:#}"), "policy status was not refreshed");
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

pub fn summarize(statuses: &[RemediationStatus]) -> RemediationPolicyStatus {
    let count = |wanted: fn(Reason) -> bool| statuses.iter().filter(|status| wanted(status.state())).count() as u32;
    let mut status = RemediationPolicyStatus {
        remediations: statuses.len() as u32,
        open_pull_requests: statuses.iter().filter(|status| status.has_open_pull_request()).count() as u32,
        waiting: count(|reason| reason.phase() == Phase::Waiting),
        verified: count(|reason| matches!(reason, Reason::Verified | Reason::Excepted)),
        failed: count(|reason| reason == Reason::Reverting || reason.phase() == Phase::Failed),
        ..RemediationPolicyStatus::default()
    };
    for reason in statuses.iter().map(RemediationStatus::state) {
        *status.phases.entry(format!("{:?}", reason.phase())).or_default() += 1;
        *status.reasons.entry(format!("{reason:?}")).or_default() += 1;
    }
    status
}

fn oldest(remediations: &[Remediation]) -> Vec<(OldestLabels, i64)> {
    let mut oldest: BTreeMap<String, (OldestLabels, i64)> = BTreeMap::new();
    for remediation in remediations {
        let Some(status) = &remediation.status else {
            continue;
        };
        let (reason, since) = (status.standing(), status.since.as_deref().and_then(retry::parsed));
        let Some(since) = since.filter(|_| !matches!(reason.phase(), Phase::Done | Phase::Waiting)).map(|since| since.timestamp()) else {
            continue;
        };
        let labels = OldestLabels { phase: format!("{:?}", reason.phase()), reason: format!("{reason:?}"), remediation: remediation.name_any() };
        let kept = oldest.entry(labels.reason.clone()).or_insert_with(|| (labels.clone(), since));
        if since < kept.1 {
            *kept = (labels, since);
        }
    }
    oldest.into_values().collect()
}

async fn problems(ctx: &Context, policy: &RemediationPolicy) -> Vec<String> {
    let mut secrets = vec![policy.spec.repository.credentials_secret.clone()];
    secrets.extend(policy.spec.analysts.iter().filter_map(|analyst| analyst.credentials.as_ref().map(|reference| reference.name.clone())));
    secrets.extend(policy.spec.notifications.iter().map(|notification| notification.secret.name.clone()));
    secrets.retain(|name| !name.is_empty());
    secrets.sort();
    secrets.dedup();
    let mut problems = Vec::new();
    if policy.spec.repository.credentials_secret.is_empty() && !policy.spec.dry_run {
        problems.push("repository.credentialsSecret is empty, so the repository is read-only and no pull request can be opened".into());
    }
    for name in secrets {
        problems.extend(secret_problem(&name, ctx.secret_exists(&name).await));
    }
    for name in [&policy.spec.routing.default_analyst, &policy.spec.routing.deep_analyst].into_iter().flatten() {
        if !policy.spec.analysts.iter().any(|analyst| &analyst.name == name) {
            problems.push(format!("analyst {name} is not defined"));
        }
    }
    problems
}

fn secret_problem(name: &str, found: anyhow::Result<bool>) -> Option<String> {
    match found {
        Ok(true) => None,
        Ok(false) => Some(format!("secret {name} is missing")),
        Err(error) => Some(format!("{error:#}")),
    }
}

async fn refresh(ctx: &Context, last: Option<&RemediationPolicyStatus>) -> anyhow::Result<RemediationPolicyStatus> {
    let policy = ctx.policy().await?;
    let remediations = ctx.api::<Remediation>().list(&ListParams::default()).await?.items;
    ctx.metrics.oldest_targets.clear();
    for (labels, since) in oldest(&remediations) {
        ctx.metrics.oldest_targets.get_or_create(&labels).set(since);
    }
    let statuses: Vec<RemediationStatus> = remediations.into_iter().map(|item| item.status.unwrap_or_default()).collect();
    let mut status = summarize(&statuses);
    ctx.metrics.remediations.clear();
    for reason in statuses.iter().map(RemediationStatus::state) {
        ctx.metrics.remediations.get_or_create(&StateLabels { phase: format!("{:?}", reason.phase()), reason: format!("{reason:?}") }).inc();
    }
    ctx.metrics.open_pull_requests.set(i64::from(status.open_pull_requests));
    let problems = problems(ctx, &policy).await;
    status.ready = problems.is_empty();
    ctx.metrics.policy_ready.set(i64::from(status.ready));
    status.message = Some(if problems.is_empty() {
        if policy.spec.dry_run { "Ready, dry run: no pull requests are opened".into() } else { "Ready".into() }
    } else {
        problems.join("; ")
    });
    let unchanged = last.is_some_and(|last| RemediationPolicyStatus { updated_at: None, ..last.clone() } == status);
    if !unchanged {
        status.updated_at = Some(now());
        ctx.apply_status::<RemediationPolicy, _>(&ctx.settings.policy, &status).await?;
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_counts_each_phase_and_reason() {
        let reasons = [Reason::Open, Reason::NoFix, Reason::NoFix, Reason::DryRun, Reason::Verified, Reason::Clean, Reason::Reverting, Reason::ResearchFailed];
        let status = summarize(&reasons.map(|reason| RemediationStatus { reason: Some(reason), ..RemediationStatus::default() }));
        assert_eq!(status.remediations, 8);
        assert_eq!(status.open_pull_requests, 1);
        assert_eq!(status.waiting, 3);
        assert_eq!(status.verified, 1);
        assert_eq!(status.failed, 2);
        assert_eq!((status.phases.get("Waiting"), status.phases.get("Done"), status.phases.get("Checking")), (Some(&3), Some(&2), Some(&1)));
        assert_eq!((status.reasons.get("NoFix"), status.reasons.get("DryRun"), status.reasons.get("Blocked")), (Some(&2), Some(&1), None));
    }

    #[test]
    fn a_pull_request_that_is_checked_again_or_takes_a_change_back_counts_as_open() {
        let with = |reason: Reason, change: fn(&mut RemediationStatus)| {
            let mut status = RemediationStatus { reason: Some(reason), pull_request: Some(7), ..RemediationStatus::default() };
            change(&mut status);
            summarize(&[status]).open_pull_requests
        };
        let again = [Reason::Researching, Reason::Analyzing, Reason::Testing].map(|reason| with(reason, |status| status.refreshing = true));
        assert_eq!(again, [1, 1, 1]);
        assert_eq!((with(Reason::Reverting, |status| status.revert_pull_request = Some(8)), with(Reason::Reverting, |_| {})), (1, 0));
        assert_eq!([Reason::Verifying, Reason::Verified, Reason::Rejected].map(|reason| with(reason, |_| {})), [0, 0, 0]);
    }

    #[test]
    fn the_oldest_target_of_each_reason_is_named_while_it_has_to_move_on() {
        let target = |name: &str, reason: Reason, since: Option<&str>, refreshing: bool| {
            let mut remediation = Remediation::new(name, Default::default());
            remediation.status = Some(RemediationStatus { reason: Some(reason), since: since.map(Into::into), refreshing, ..RemediationStatus::default() });
            remediation
        };
        let found = oldest(&[
            target("web", Reason::Patching, Some("2026-12-11T12:00:00Z"), false),
            target("shop", Reason::Patching, Some("2026-12-11T10:00:00Z"), false),
            target("cache", Reason::Patching, None, false),
            target("report", Reason::Researching, Some("2026-12-10T10:00:00Z"), true),
            target("worker", Reason::NoFix, Some("2026-12-01T10:00:00Z"), false),
            target("catalog", Reason::Verified, Some("2026-12-01T10:00:00Z"), false),
            target("store", Reason::RevertFailed, Some("2026-12-11T10:00:30Z"), false),
        ]);
        let shown: Vec<(&str, &str, &str, i64)> = found.iter().map(|(labels, since)| (labels.phase.as_str(), labels.reason.as_str(), labels.remediation.as_str(), since - 1_796_983_200)).collect();
        assert_eq!(shown, [("PullRequest", "Open", "report", -86_400), ("Trying", "Patching", "shop", 0), ("Failed", "RevertFailed", "store", 30)]);
    }

    #[test]
    fn only_a_missing_secret_reads_as_missing() {
        assert_eq!(secret_problem("github", Ok(true)), None);
        assert_eq!(secret_problem("github", Ok(false)).as_deref(), Some("secret github is missing"));
        let denied = Err(anyhow::anyhow!("forbidden").context("secret github is not readable"));
        assert_eq!(secret_problem("github", denied).as_deref(), Some("secret github is not readable: forbidden"));
    }
}
