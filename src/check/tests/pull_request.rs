use super::*;

#[tokio::test]
async fn a_refresh_after_an_unnoticed_merge_keeps_the_earlier_baseline() {
    let recorded = async |objects: Vec<(String, Value)>, state: Option<PullState>, earlier: Option<&Baseline>| {
        let (ctx, policy, _root) = stage(objects, state).await;
        record(&ctx, &policy, &pending(), earlier, at(0)).await
    };
    let before = search_objects(OLD_POD, &search_pod(977, "search:1"), false);
    let first = recorded(before.clone(), Some(PullState::Open), None).await;
    assert_eq!((first.before, first.whole_logs.len(), first.pods.as_slice()), (true, 1, [format!("office/{OLD_POD}")].as_slice()));
    assert_eq!((first.leaves.len(), first.leaves[0].workload.as_str(), first.leaves[0].rendered), (1, SEARCH, false));
    assert!(first.leaves[0].leaves.iter().any(|entry| entry.starts_with("/containers/app/image=")), "{:?}", first.leaves);

    let after = search_objects(NEW_POD, &search_pod(1000, "search:1"), true);
    for state in [Some(PullState::Merged), Some(PullState::Closed), None] {
        assert_eq!(recorded(after.clone(), state, Some(&first)).await, first);
    }
    let refreshed = recorded(after.clone(), Some(PullState::Open), Some(&first)).await;
    assert_eq!(refreshed.pods, [format!("office/{NEW_POD}")]);
    assert_eq!(refreshed.problems, [format!("{SEARCH}: pod {NEW_POD} is not ready"), format!("{SEARCH}: {NEW_POD} app: CrashLoopBackOff")]);
    let late = recorded(after, Some(PullState::Merged), None).await;
    assert!(!late.before && late.problems.is_empty() && late.whole_logs.is_empty(), "{late:?}");
}

#[tokio::test]
async fn a_baseline_is_recorded_only_while_the_proposal_follows_the_pull_request() {
    let pull = |number: u64, sha: Option<&str>| Some(PullRequestRef { number, merged_sha: sha.map(String::from), ..PullRequestRef::default() });
    let unfollowed = || Fate::Ended("the proposal no longer follows this pull request");
    let followed = [
        (ProposalPhase::Open, pull(5050, None), Fate::Open),
        (ProposalPhase::Trialing, pull(5050, None), Fate::Open),
        (ProposalPhase::Merged, pull(5050, Some("feed")), Fate::Merged(Some("feed".into()), Some(minutes(3)))),
        (ProposalPhase::Merged, pull(5050, Some("")), Fate::Merged(None, Some(minutes(3)))),
        (ProposalPhase::Closed, pull(5050, None), Fate::Ended("the pull request was closed")),
        (ProposalPhase::Draft, pull(5051, None), unfollowed()),
        (ProposalPhase::Unneeded, None, unfollowed()),
        (ProposalPhase::DryRun, None, unfollowed()),
    ];
    let path = format!("{}/search", Proposal::url_path(&(), Some("remediator")));
    for (phase, pull_request, expected) in followed {
        let mut proposal = Proposal::new("search", ProposalSpec::default());
        proposal.status = Some(ProposalStatus { phase, pull_request, updated_at: Some(stamp(minutes(3))), ..ProposalStatus::default() });
        let (ctx, _policy, _root) = stage(vec![(path.clone(), serde_json::to_value(&proposal).unwrap())], None).await;
        assert_eq!(fate(&ctx, &pending().spec).await, expected, "{phase:?}");
    }
    let (ctx, _policy, _root) = stage(Vec::new(), None).await;
    assert_eq!(fate(&ctx, &pending().spec).await, Fate::Ended("the proposal is gone"));
    let unreadable = stage(vec![(path.clone(), json!({"status": "not a proposal"}))], None).await;
    assert_eq!(fate(&unreadable.0, &pending().spec).await, Fate::Open);
}

#[test]
fn a_pending_check_follows_what_became_of_its_pull_request() {
    let spec = pending().spec;
    let now = minutes(60);
    let merged = |sha: Option<&str>, seen: Option<i64>| Fate::Merged(sha.map(String::from), seen.map(minutes));
    let late = |seen: &str| Step::Settle(format!("the merge of the pull request was noticed {seen} and reached this check only at 2026-12-13T23:50:00Z, too late to judge its rollout"));
    let cases = [
        (Fate::Open, Step::Record),
        (Fate::Ended("the pull request was closed"), Step::Forget("the pull request was closed")),
        (merged(Some("feed"), Some(59)), Step::Wait(Duration::from_secs(240))),
        (merged(Some("feed"), Some(62)), Step::Wait(Duration::from_secs(300))),
        (merged(None, Some(58)), Step::Wait(Duration::from_secs(180))),
        (merged(Some("feed"), Some(55)), Step::Take("feed".into())),
        (merged(Some("feed"), Some(31)), Step::Take("feed".into())),
        (merged(Some("feed"), Some(30)), late("at 2026-12-13T23:20:00Z")),
        (merged(Some("feed"), Some(-2880)), late("at 2026-12-11T22:50:00Z")),
        (merged(Some("feed"), None), late("at an unknown time")),
        (merged(None, Some(40)), Step::Settle("the pull request was merged, but its merge commit is not known, so its rollout was not checked".into())),
        (merged(None, None), Step::Settle("the pull request was merged, but its merge commit is not known, so its rollout was not checked".into())),
    ];
    for (fate, expected) in cases {
        assert_eq!(step_for(fate, &spec, now), expected);
    }
    let longer = VerificationSpec { deadline_minutes: 90, ..spec };
    assert_eq!(step_for(merged(Some("feed"), Some(0)), &longer, now), Step::Take("feed".into()));
}

#[tokio::test]
async fn leftovers_are_removed_taken_over_or_settled_without_a_new_baseline() {
    let now = Utc::now();
    let pull = |sha: Option<&str>| Some(PullRequestRef { number: 5050, merged_sha: sha.map(String::from), ..PullRequestRef::default() });
    let proposal = |phase: ProposalPhase, pull_request: Option<PullRequestRef>, ago: TimeDelta| {
        let mut proposal = Proposal::new("web", ProposalSpec::default());
        proposal.status = Some(ProposalStatus { phase, pull_request, updated_at: Some(stamp(now - ago)), ..ProposalStatus::default() });
        Some(proposal)
    };
    let checked = format!("{}/web", Verification::url_path(&(), Some("remediator")));
    let removed = vec![("DELETE".to_string(), checked.clone(), json!({"resourceVersion": "41", "uid": "c0ffee-uid"}))];
    let taken = vec![("PATCH".to_string(), checked.clone(), json!({"metadata": {"resourceVersion": "41"}, "spec": {"mergedSha": "feed"}}))];
    let shown = |writes: Vec<Write>| -> Vec<(String, String, Value)> {
        writes.into_iter().map(|(method, path, kind, body)| (format!("{method} {kind}"), path, body.get("preconditions").cloned().unwrap_or(body))).collect()
    };
    let removed = removed.into_iter().map(|(method, path, body)| (format!("{method} application/json"), path, body)).collect::<Vec<_>>();
    let taken = taken.into_iter().map(|(method, path, body)| (format!("{method} application/merge-patch+json"), path, body)).collect::<Vec<_>>();
    let hour = TimeDelta::hours(1);
    let cases = [
        ("closed", proposal(ProposalPhase::Closed, pull(None), hour), None, removed.clone()),
        ("unneeded", proposal(ProposalPhase::Unneeded, None, hour), None, removed.clone()),
        ("dry run", proposal(ProposalPhase::DryRun, None, hour), None, removed.clone()),
        ("gone", None, None, removed.clone()),
        ("changed meanwhile", proposal(ProposalPhase::Closed, pull(None), hour), Some(StatusCode::CONFLICT), removed.clone()),
        ("recent merge", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(10)), None, taken.clone()),
        ("taken meanwhile", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(10)), Some(StatusCode::CONFLICT), taken),
        ("fresh merge", proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::minutes(1)), None, Vec::new()),
    ];
    for (name, proposal, refused, expected) in cases {
        let (action, reads, writes) = settled_leftover(proposal, refused).await;
        assert_eq!(shown(writes), expected, "{name}");
        assert!(reads.iter().all(|read| read.contains("/remediationpolicies/") || read.contains("/proposals/")), "{name}: {reads:?}");
        let waits = name == "fresh merge";
        assert_eq!(action == Action::await_change(), !waits, "{name}: {action:?}");
    }

    let (action, reads, writes) = settled_leftover(proposal(ProposalPhase::Merged, pull(Some("feed")), TimeDelta::days(2)), None).await;
    assert_eq!(action, Action::await_change());
    assert!(reads.iter().all(|read| !read.contains("/deployments/") && !read.contains("/pods")), "{reads:?}");
    let [(method, path, _, body)] = writes.as_slice() else { panic!("{writes:?}") };
    assert_eq!((method.as_str(), path.as_str(), &body["status"]["phase"]), ("PATCH", format!("{checked}/status").as_str(), &json!("Inconclusive")));
    let told = body["status"]["message"].as_str().unwrap();
    assert!(told.starts_with("the merge of the pull request was noticed at ") && told.ends_with(", too late to judge its rollout"), "{told}");
    assert_eq!(body["status"]["baseline"]["pullRequest"], json!(5050));
}

#[test]
fn verifications_keep_the_baseline_of_their_pull_request_across_the_merge() {
    let pending = VerificationStatus { observed_generation: Some(1), message: Some("waiting for the merge".into()), baseline: Some(baseline()), ..VerificationStatus::default() };
    assert_eq!(resume(&verification(1, "", Some(5050), Some(pending.clone())), at(0)), Some(pending.clone()));
    let fresh = resume(&verification(1, "", Some(5050), None), at(0)).unwrap();
    assert_eq!((fresh.phase, fresh.started_at.as_deref(), fresh.baseline.as_ref()), (VerificationPhase::Pending, None, None));
    let merged = resume(&verification(2, "0748786", Some(5050), Some(pending.clone())), at(0)).unwrap();
    assert_eq!((merged.phase, merged.started_at.as_deref()), (VerificationPhase::Running, Some("2026-12-13T22:50:00Z")));
    assert_eq!(merged.baseline, Some(baseline()));
    assert_eq!(merged.message, None);
    let other = resume(&verification(2, "0748786", Some(5051), Some(pending)), at(0)).unwrap();
    assert_eq!(other.baseline, None);
    let running = VerificationStatus { observed_generation: Some(2), ..merged.clone() };
    assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(running.clone())), at(60)), Some(running.clone()));
    let restarted = resume(&verification(3, "0748786", Some(5050), Some(running.clone())), at(60)).unwrap();
    assert_eq!((restarted.started_at.as_deref(), restarted.baseline), (Some("2026-12-13T22:51:00Z"), Some(baseline())));
    let finished = VerificationStatus { phase: VerificationPhase::Inconclusive, ..running };
    assert_eq!(resume(&verification(2, "0748786", Some(5050), Some(finished)), at(60)), None);
}

#[test]
fn statuses_are_written_only_when_they_change() {
    let status = started(baseline());
    assert_eq!(scheduled(Some(&status), status.clone(), Some(POLL), at(0)), None);
    let changed = VerificationStatus { message: Some("soaking".into()), ..status.clone() };
    let written = scheduled(Some(&status), changed, Some(POLL), at(0)).unwrap();
    assert_eq!(written.retry_at.as_deref(), Some("2026-12-13T22:51:00Z"));
    assert_eq!(scheduled(None, status, None, at(0)).unwrap().retry_at, None);
}
