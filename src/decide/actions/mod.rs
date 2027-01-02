mod chart_bump;
mod exception;
pub mod hardening;
mod image_bump;
mod image_patch;
mod values_image_override;
mod wait;

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;

pub use exception::withdraw as withdraw_exception;
pub use wait::message as waiting;

use crate::api::{
    ActionKind, Candidate, ClosedFindings, Decision, Evidence, Finding, Location, PackageUpdates, PatchStatus, RemediationOption, RemediationPolicy, Replacement, Target, ValueChange,
};
use crate::context::Context;
use crate::decide::evidence::baseline;
use crate::decide::log;
use crate::tools::image::ImageRef;
use crate::tools::repo::Snapshot;
use crate::tools::sanitize;
use crate::tools::scan::Report;

pub struct Input<'a> {
    pub ctx: &'a Context,
    pub policy: &'a RemediationPolicy,
    pub name: &'a str,
    pub target: &'a Target,
    pub findings: &'a [Finding],
    pub snapshot: &'a Snapshot,
    pub locations: &'a [Location],
    pub evidence: &'a Evidence,
    pub rejected: &'a [String],
    pub patch: Option<&'a PatchStatus>,
}

impl Input<'_> {
    pub async fn scan(&self, role: &str, reference: &str, tag: Option<&str>) -> anyhow::Result<Arc<Report>> {
        log::scan(self.ctx, self.policy, self.name, self.target, role, reference, tag).await
    }

    pub async fn baseline(&self, image: &ImageRef) -> anyhow::Result<Arc<Report>> {
        baseline::current(self.ctx, self.policy, self.name, self.target, self.findings, image).await.map(|found| found.report)
    }
}

#[derive(Clone, Debug, Default)]
pub struct Rendered {
    pub title: String,
    pub body: String,
    pub packages: Option<PackageUpdates>,
    pub findings: Option<ClosedFindings>,
    pub replacements: Vec<Replacement>,
    pub changes: Vec<ValueChange>,
    pub candidate: String,
    pub fallbacks: Vec<Candidate>,
}

#[async_trait]
pub trait ActionModule: Send + Sync {
    fn kind(&self) -> ActionKind;
    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>>;
    async fn render(&self, input: &Input<'_>, option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<Rendered>;

    fn in_cluster(&self) -> bool {
        false
    }

    async fn apply(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<String> {
        anyhow::bail!("{:?} is delivered through a pull request", self.kind())
    }
}

fn counted(input: &Input<'_>, option: &RemediationOption) -> Option<ClosedFindings> {
    let (before, after) = input.evidence.baseline.as_ref().zip(option.scan.as_ref()).filter(|_| input.policy.spec.pull_requests.vulnerabilities)?;
    let counts = ClosedFindings { before: before.serious, after: after.serious, new: option.brings, closes: None };
    (counts.before != counts.after || counts.new > 0).then_some(counts)
}

pub fn all() -> Vec<Box<dyn ActionModule>> {
    vec![
        Box::new(image_bump::ImageBump),
        Box::new(image_patch::ImagePatch),
        Box::new(chart_bump::ChartBump),
        Box::new(values_image_override::ValuesImageOverride),
        Box::new(hardening::Hardening),
        Box::new(exception::Exception),
        Box::new(wait::Wait),
    ]
}

pub fn names(option: &RemediationOption) -> Vec<String> {
    let images = [&option.base, &option.target].into_iter().flatten().map(|image| image.name.clone());
    let groups = option.changes.iter().flat_map(|change| sanitize::qualifiers(&change.value));
    images.chain(groups).collect::<BTreeSet<_>>().into_iter().collect()
}

pub fn find(kind: ActionKind) -> Option<Box<dyn ActionModule>> {
    all().into_iter().find(|module| module.kind() == kind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ImageTarget, ScanSummary};
    use crate::context::tests::{OFFLINE, context};
    use crate::tools::repo::Files;

    #[tokio::test]
    async fn findings_are_counted_only_when_the_policy_shows_them_and_something_changes() {
        let root = tempfile::tempdir().unwrap();
        let ctx = context(root.path(), OFFLINE);
        let scan = |serious: u32| Some(ScanSummary { serious, ..ScanSummary::default() });
        let (target, snapshot) = (Target::default(), Snapshot { sha: "abc".into(), files: Files::new() });
        let counts = |shown: bool, baseline: Option<ScanSummary>, option: RemediationOption| {
            let mut policy = RemediationPolicy::new("default", Default::default());
            policy.spec.pull_requests.vulnerabilities = shown;
            let evidence = Evidence { baseline, ..Evidence::default() };
            counted(&Input { ctx: &ctx, policy: &policy, name: "web-0a1b2c3d4e", target: &target, findings: &[], snapshot: &snapshot, locations: &[], evidence: &evidence, rejected: &[], patch: None }, &option)
        };
        let option = |serious: u32, brings: u32| RemediationOption { scan: scan(serious), brings, ..RemediationOption::default() };
        assert_eq!(counts(true, scan(9), option(3, 1)), Some(ClosedFindings { before: 9, after: 3, new: 1, closes: None }));
        assert_eq!(counts(true, scan(2), option(2, 0)), None);
        assert_eq!(counts(true, scan(9), RemediationOption::default()), None);
        assert_eq!(counts(true, None, option(3, 1)), None);
        assert_eq!(counts(false, scan(9), option(3, 1)), None);
    }

    #[test]
    fn the_names_of_a_change_are_its_images_and_the_groups_and_key_prefixes_it_writes() {
        let image = |name: &str| Some(ImageTarget { name: name.into(), tag: Some("1.2.3".into()), digest: None });
        let change = |value: &str| ValueChange { key: "spec.values.url".into(), value: value.into(), ..ValueChange::default() };
        let option = RemediationOption {
            base: image("ghcr.io/example/web"),
            target: image("registry.example/patched/ghcr.io/example/web"),
            changes: vec![change("shop.example.org"), change("{apiVersion: operator.example/v1, metadata: {name: web.shop}}"), change("{example.net/team: web.shop/a}")],
            notes: vec!["web talks to web.shop/a".into()],
            ..RemediationOption::default()
        };
        assert_eq!(names(&option), ["example.net", "ghcr.io/example/web", "operator.example", "registry.example/patched/ghcr.io/example/web"]);
        assert!(names(&RemediationOption::default()).is_empty());
    }
}
