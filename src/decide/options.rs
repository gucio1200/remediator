use std::collections::HashSet;

use anyhow::Result;

use crate::api::{ActionKind, Mode, RemediationOption, rejected};
use crate::decide::actions::{self, Input};
use crate::tools::unavailable::unavailable;

pub async fn collect(input: &Input<'_>, notes: &mut Vec<String>) -> Result<Vec<RemediationOption>> {
    offered(input, |_| true, notes).await
}

pub async fn back_to_upstream(input: &Input<'_>, notes: &mut Vec<String>) -> Result<Vec<RemediationOption>> {
    let options = offered(input, |kind| matches!(kind, ActionKind::ImageBump | ActionKind::Wait), notes).await?;
    let caught_up = options.iter().any(|option| option.action == ActionKind::ImageBump);
    Ok(if caught_up { options } else { Vec::new() })
}

async fn offered(input: &Input<'_>, wanted: impl Fn(ActionKind) -> bool, notes: &mut Vec<String>) -> Result<Vec<RemediationOption>> {
    let mut found = Vec::new();
    for (order, module) in actions::all().into_iter().enumerate().filter(|(_, module)| wanted(module.kind())) {
        let kind = module.kind();
        if kind != ActionKind::Wait && input.policy.spec.mode(kind) == Mode::Disabled {
            continue;
        }
        match module.options(input).await {
            Ok(options) => found.extend(options.into_iter().map(|option| (order, option))),
            Err(error) if unavailable(&error).is_some() => return Err(error),
            Err(error) => notes.push(format!("{kind:?} options failed: {error:#}")),
        }
    }
    Ok(rank(found, input.rejected))
}

pub fn rank(found: Vec<(usize, RemediationOption)>, by: &[String]) -> Vec<RemediationOption> {
    let mut kept: Vec<(usize, RemediationOption)> = found.into_iter().filter(|(_, option)| !rejected(&option.id, by)).collect();
    kept.sort_by_key(|(order, option)| (option.rank, *order));
    let mut seen = HashSet::new();
    kept.into_iter().map(|(_, option)| option).filter(|option| seen.insert(option.id.clone())).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Evidence, Finding, ImageTarget, PatchingSpec, RemediationPolicy, Target};
    use crate::context::tests::{OFFLINE, calls, context};
    use crate::tools::repo::Snapshot;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    fn option(id: &str, action: ActionKind, rank: u32) -> RemediationOption {
        RemediationOption { id: id.into(), action, rank, ..RemediationOption::default() }
    }

    fn ids(options: &[RemediationOption]) -> Vec<&str> {
        options.iter().map(|option| option.id.as_str()).collect()
    }

    #[test]
    fn ranks_by_rank_then_module_order() {
        let found = vec![
            (7, option("wait", ActionKind::Wait, u32::MAX)),
            (0, option("bump:3.2.0", ActionKind::ImageBump, 2)),
            (0, option("bump:3.1.1", ActionKind::ImageBump, 1)),
            (1, option("patch:3.1.0", ActionKind::ImagePatch, 1)),
            (6, option("exception:30d", ActionKind::Exception, 5)),
            (2, option("chart:2.0.0", ActionKind::ChartBump, 2)),
        ];
        assert_eq!(ids(&rank(found, &[])), vec!["bump:3.1.1", "patch:3.1.0", "bump:3.2.0", "chart:2.0.0", "exception:30d", "wait"]);
    }

    #[test]
    fn keeps_module_order_for_equal_ranks() {
        let found = vec![(3, option("values:b", ActionKind::ValuesImageOverride, 1)), (3, option("values:a", ActionKind::ValuesImageOverride, 1)), (0, option("bump:1", ActionKind::ImageBump, 1))];
        assert_eq!(ids(&rank(found, &[])), vec!["bump:1", "values:b", "values:a"]);
    }

    #[test]
    fn drops_rejected_and_duplicate_options() {
        let found = vec![
            (0, option("bump:3.1.1", ActionKind::ImageBump, 1)),
            (0, option("bump:3.2.0", ActionKind::ImageBump, 2)),
            (1, option("bump:3.2.0", ActionKind::ImagePatch, 3)),
            (7, option("wait", ActionKind::Wait, u32::MAX)),
        ];
        let ranked = rank(found, &["bump:3.1.1".to_string()]);
        assert_eq!(ids(&ranked), vec!["bump:3.2.0", "wait"]);
        assert_eq!(ranked[0].action, ActionKind::ImageBump);
        assert!(rank(Vec::new(), &[]).is_empty());
    }

    #[test]
    fn a_reason_to_wait_replaces_the_plain_wait() {
        let wait = |reason: &str| RemediationOption { notes: vec!["Keep".into(), reason.into()], ..option("wait", ActionKind::Wait, u32::MAX) };
        let found = vec![(7, option("wait", ActionKind::Wait, u32::MAX)), (3, wait("override")), (0, wait("bump")), (1, option("patch:3.1.0", ActionKind::ImagePatch, 1))];
        let ranked = rank(found, &[]);
        assert_eq!(ids(&ranked), vec!["patch:3.1.0", "wait"]);
        assert_eq!(actions::waiting(&ranked[1]), "Waiting for a better version: bump");
    }

    #[tokio::test]
    async fn a_missing_database_stops_the_options_and_other_failures_become_notes() {
        let snapshot = |text: String| Snapshot { sha: "abc".into(), files: [("k8s/apps/depot/catalog/app/helmrelease.yaml".to_string(), text)].into() };
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), OFFLINE);
        let policy = RemediationPolicy::new("default", Default::default());
        let target = Target::image("ghcr.io/example/catalog");
        let image = ImageTarget { name: "ghcr.io/example/catalog".into(), tag: Some("3.1.0.5799".into()), digest: Some(DIGEST.into()) };
        let findings = vec![Finding { name: "catalog".into(), source: "kubescape".into(), image: Some(image), ..Finding::default() }];
        let evidence = Evidence::default();
        let pinned = snapshot(format!("image: ghcr.io/example/catalog:3.1.0.5799@{DIGEST}\n"));
        let input = Input { ctx: &ctx, policy: &policy, name: "catalog-0a1b2c3d4e", target: &target, findings: &findings, snapshot: &pinned, locations: &[], evidence: &evidence, rejected: &[], patch: None };
        let mut notes = Vec::new();
        let error = collect(&input, &mut notes).await.unwrap_err();
        assert!(unavailable(&error).is_some(), "{error:#}");
        assert!(notes.is_empty());
        assert_eq!(calls(root.path()), vec!["db update"]);
        let split = snapshot(format!("a: ghcr.io/example/catalog:3.1.0.5799@{DIGEST}\nb: ghcr.io/example/catalog:3.1@{DIGEST}\n"));
        let options = collect(&Input { snapshot: &split, ..input }, &mut notes).await.unwrap();
        assert_eq!(ids(&options), vec!["wait"]);
        assert_eq!(notes, vec!["ImageBump options failed: ghcr.io/example/catalog is pinned with different tags: 3.1, 3.1.0.5799"]);
    }

    #[tokio::test]
    async fn a_gone_digest_without_a_kubescape_scan_leaves_notes() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("stderr"), crate::modules::scanners::tests::GONE).unwrap();
        let ctx = context(root.path(), "[ \"$1\" = db ] && exit 0\ncat \"$(dirname \"$0\")/stderr\" >&2\nexit 1");
        let mut policy = RemediationPolicy::new("default", Default::default());
        policy.spec.patching = Some(PatchingSpec { registry_prefix: "ghcr.io/gucio1200/patched".into(), ..PatchingSpec::default() });
        let target = Target::image("ghcr.io/nginxinc/nginx-unprivileged");
        let running = "sha256:c0b9a4ee62daf4e8b59c39215d0d5184859a0e0e169dd73bd1f057e3e70d0f73";
        let image = ImageTarget { name: "ghcr.io/nginxinc/nginx-unprivileged".into(), tag: Some("1.27.4-alpine".into()), digest: Some(running.into()) };
        let findings = vec![Finding { name: "nginx".into(), source: "kubescape".into(), image: Some(image), ..Finding::default() }];
        let values = "spec:\n  values:\n    gateway:\n      image:\n        registry: ghcr.io\n        repository: nginxinc/nginx-unprivileged\n        tag: 1.27.4-alpine\n";
        let snapshot = Snapshot { sha: "abc".into(), files: [("k8s/apps/monitoring/logstore/app/helmrelease.yaml".to_string(), values.to_string())].into() };
        let evidence = Evidence::default();
        let input = Input { ctx: &ctx, policy: &policy, name: "nginx-unprivileged-307c1cee1e", target: &target, findings: &findings, snapshot: &snapshot, locations: &[], evidence: &evidence, rejected: &[], patch: None };
        let mut notes = Vec::new();
        let options = collect(&input, &mut notes).await.unwrap();
        assert_eq!(ids(&options), vec!["wait"]);
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].starts_with(&format!("ImageBump options failed: The running digest sha256:c0b9a4ee62da of nginx-unprivileged 1.27.4-alpine is gone upstream and Kubescape holds no scan of it: grype failed on ghcr.io/nginxinc/nginx-unprivileged@{running}: ")),
            "{}",
            notes[0]
        );
        assert_eq!(notes[1], "ImagePatch options failed: the digest of nginx-unprivileged 1.27.4-alpine is gone upstream, so there is no base to patch");
        let mut only_bump = Vec::new();
        assert!(back_to_upstream(&input, &mut only_bump).await.unwrap().is_empty());
        assert_eq!(only_bump, notes[..1]);
    }
}
