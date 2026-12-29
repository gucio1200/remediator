use std::collections::BTreeSet;
use std::fmt::{Display, Formatter};

use sha2::{Digest, Sha256};

use crate::api::{FailedControl, Finding, FindingSpec, FixPath, Known, Serious};
use crate::tools::text::list;

const PASSING: [&str; 2] = ["Job", "Pod"];
const CONTAINER_LISTS: [&str; 3] = ["containers[", "initContainers[", "ephemeralContainers["];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round {
    pub known: Known,
    pub seed: String,
}

impl Round {
    pub fn new(known: Known, rejected: &[String]) -> Round {
        let bytes = serde_json::to_vec(&(&known, rejected)).unwrap_or_default();
        Round { seed: hex::encode(&Sha256::digest(&bytes)[..8]), known }
    }

    pub fn next(known: Option<&Known>, findings: &[Finding], rejected: &[String]) -> Round {
        let seen = Known::of(findings);
        let known = match known {
            Some(known) if seen.news(known).is_empty() => known.clone(),
            Some(known) => seen.with(known),
            None => seen,
        };
        Round::new(known, rejected)
    }
}

impl Known {
    pub fn of(findings: &[Finding]) -> Known {
        let mut known = Known::default();
        for spec in findings.iter().map(|finding| &finding.spec) {
            if let Some(image) = &spec.image {
                known.count(image.to_string(), Serious { critical: spec.severities.critical, high: spec.severities.high });
            }
            known.workloads.extend(spec.workloads.iter().filter(|workload| !PASSING.contains(&workload.kind.as_str())).map(ToString::to_string));
            known.controls.extend(spec.controls.iter().map(|control| failed(spec, control)));
        }
        known
    }

    pub fn news(&self, before: &Known) -> Vec<String> {
        let images = self.images.iter().filter_map(|(image, now)| match before.images.get(image) {
            None => Some(format!("new image {image}")),
            Some(then) if now.critical > then.critical || now.high > then.high => Some(format!("{image} went from {then} to {now}")),
            Some(_) => None,
        });
        let workloads = beyond("new workloads", &self.workloads, &before.workloads);
        images.chain(workloads).chain(beyond("new failed controls", &self.controls, &before.controls)).collect()
    }

    pub fn changes(&self, before: &Known) -> Vec<String> {
        let images = before.images.iter().filter_map(|(image, then)| match self.images.get(image) {
            None => Some(format!("{image} is gone")),
            Some(now) if now.critical <= then.critical && now.high <= then.high && now != then => Some(format!("{image} went from {then} to {now}")),
            Some(_) => None,
        });
        let workloads = beyond("workloads that are gone", &before.workloads, &self.workloads);
        let controls = beyond("controls that no longer fail", &before.controls, &self.controls);
        self.news(before).into_iter().chain(images).chain(workloads).chain(controls).collect()
    }

    fn with(mut self, before: &Known) -> Known {
        for (image, then) in &before.images {
            self.count(image.clone(), *then);
        }
        self.workloads.extend(before.workloads.iter().cloned());
        self.controls.extend(before.controls.iter().cloned());
        self
    }

    fn count(&mut self, image: String, found: Serious) {
        let most = self.images.entry(image).or_default();
        *most = Serious { critical: most.critical.max(found.critical), high: most.high.max(found.high) };
    }
}

impl Display for Serious {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} critical and {} high", self.critical, self.high)
    }
}

fn failed(spec: &FindingSpec, control: &FailedControl) -> String {
    let containers = control.container.as_deref().map_or_else(|| containers(&control.fixes), |name| vec![name]);
    let place = if containers.is_empty() { String::new() } else { format!(" ({})", containers.join(", ")) };
    match spec.workloads.first() {
        Some(workload) => format!("{} {} {}/{}{place}", control.id, workload.kind, workload.namespace, workload.name),
        None => format!("{}{place}", control.id),
    }
}

fn containers(fixes: &[FixPath]) -> Vec<&str> {
    let listed = |segment: &&str| CONTAINER_LISTS.iter().any(|list| segment.starts_with(list));
    let found: BTreeSet<&str> = fixes.iter().filter_map(|fix| fix.path.split('.').find(listed)).collect();
    found.into_iter().collect()
}

fn beyond(what: &str, these: &BTreeSet<String>, those: &BTreeSet<String>) -> Option<String> {
    let only: Vec<&String> = these.difference(those).collect();
    (!only.is_empty()).then(|| format!("{what}: {}", list(only)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ImageTarget, Severities, WorkloadRef};

    fn workload(kind: &str, name: &str, container: &str) -> WorkloadRef {
        WorkloadRef { api_version: "apps/v1".into(), kind: kind.into(), namespace: "store".into(), name: name.into(), container: Some(container.into()) }
    }

    fn scanned(tag: &str, critical: u32, high: u32, workloads: &[WorkloadRef]) -> Finding {
        let image = ImageTarget { name: "ghcr.io/example/shop".into(), tag: Some(tag.into()), digest: None };
        let severities = Severities { critical, high, ..Severities::default() };
        Finding::new(&format!("shop-{tag}"), FindingSpec { image: Some(image), workloads: workloads.to_vec(), severities, ..FindingSpec::default() })
    }

    fn posture(controls: &[(&str, &str)]) -> Finding {
        let controls = controls.iter().map(|(id, container)| FailedControl { id: id.to_string(), container: Some(container.to_string()), ..FailedControl::default() }).collect();
        Finding::new("posture-shop", FindingSpec { workloads: vec![WorkloadRef { container: None, ..workload("Deployment", "shop", "") }], controls, ..FindingSpec::default() })
    }

    #[test]
    fn numbers_that_shift_without_a_new_serious_finding_are_no_news() {
        let web = workload("Deployment", "web", "app");
        let known = Known::of(&[scanned("1.2.3", 2, 10, std::slice::from_ref(&web))]);
        let mut quiet = scanned("1.2.3", 2, 9, std::slice::from_ref(&web));
        quiet.spec.severities = Severities { medium: 40, low: 90, relevant_critical: Some(1), relevant_high: Some(4), ..quiet.spec.severities };
        quiet.spec.workloads.extend([workload("Job", "backup-29716310", "mover"), workload("Pod", "web-1-candidate", "app")]);
        assert_eq!(Known::of(&[quiet]).news(&known), Vec::<String>::new());
        assert_eq!(Known::of(&[scanned("1.2.3", 1, 0, &[])]).news(&known), Vec::<String>::new());
    }

    #[test]
    fn new_images_vulnerabilities_workloads_and_controls_are_news() {
        let (web, worker) = (workload("Deployment", "web", "app"), workload("StatefulSet", "worker", "app"));
        let known = Known::of(&[scanned("1.2.3", 2, 10, std::slice::from_ref(&web)), posture(&[("C-0001", "app")])]);
        let news = |findings: &[Finding]| Known::of(findings).news(&known);
        assert_eq!(news(&[scanned("1.2.3", 3, 10, &[])]), ["ghcr.io/example/shop:1.2.3 went from 2 critical and 10 high to 3 critical and 10 high"]);
        assert_eq!(news(&[scanned("1.2.3", 1, 11, &[])]), ["ghcr.io/example/shop:1.2.3 went from 2 critical and 10 high to 1 critical and 11 high"]);
        assert_eq!(news(&[scanned("1.2.4", 0, 1, &[])]), ["new image ghcr.io/example/shop:1.2.4"]);
        assert_eq!(news(&[scanned("1.2.3", 2, 10, &[web, worker])]), ["new workloads: StatefulSet store/worker (app)"]);
        assert_eq!(news(&[posture(&[("C-0001", "app"), ("C-0001", "sidecar"), ("C-0002", "app")])]), ["new failed controls: C-0001 Deployment store/shop (sidecar); C-0002 Deployment store/shop (app)"]);
    }

    #[test]
    fn one_more_failing_container_is_news() {
        let failing = |indexes: &[&str]| {
            let fixes = indexes.iter().map(|index| FixPath { path: format!("spec.template.spec.{index}.securityContext.privileged"), value: "false".into() }).collect();
            let control = FailedControl { id: "C-0001".into(), fixes, ..FailedControl::default() };
            Known::of(&[Finding::new("posture-shop", FindingSpec { workloads: vec![workload("Deployment", "shop", "app")], controls: vec![control], ..FindingSpec::default() })])
        };
        let known = failing(&["containers[1]", "containers[0]"]);
        assert_eq!(known.controls, BTreeSet::from(["C-0001 Deployment store/shop (containers[0], containers[1])".to_string()]));
        assert_eq!(failing(&["containers[0]", "containers[1]"]).news(&known), Vec::<String>::new());
        assert_eq!(failing(&["containers[0]", "containers[1]", "initContainers[0]"]).news(&known), ["new failed controls: C-0001 Deployment store/shop (containers[0], containers[1], initContainers[0])"]);
        assert_eq!(failing(&[]).controls, BTreeSet::from(["C-0001 Deployment store/shop".to_string()]));
    }

    #[test]
    fn changes_name_what_came_and_what_went() {
        let (web, worker) = (workload("Deployment", "web", "app"), workload("StatefulSet", "worker", "app"));
        let known = Known::of(&[scanned("1.2.3", 2, 10, &[web.clone(), worker]), posture(&[("C-0001", "app"), ("C-0002", "app")])]);
        let changes = |findings: &[Finding]| Known::of(findings).changes(&known);
        assert_eq!(changes(&[scanned("1.2.3", 2, 9, std::slice::from_ref(&web)), posture(&[("C-0001", "app")])]), [
            "ghcr.io/example/shop:1.2.3 went from 2 critical and 10 high to 2 critical and 9 high",
            "workloads that are gone: StatefulSet store/worker (app)",
            "controls that no longer fail: C-0002 Deployment store/shop (app)",
        ]);
        assert_eq!(changes(&[scanned("1.2.3", 1, 11, std::slice::from_ref(&web))])[0], "ghcr.io/example/shop:1.2.3 went from 2 critical and 10 high to 1 critical and 11 high");
        assert_eq!(changes(&[scanned("1.2.4", 0, 1, &[web])])[..2], ["new image ghcr.io/example/shop:1.2.4", "ghcr.io/example/shop:1.2.3 is gone"]);
    }

    #[test]
    fn the_seed_changes_with_news_and_rejections_only() {
        let (web, worker) = (workload("Deployment", "web", "app"), workload("Deployment", "worker", "app"));
        let first = Round::next(None, &[scanned("1.2.3", 2, 10, &[web.clone(), worker.clone()])], &[]);
        let again = |findings: &[Finding], rejected: &[String]| Round::next(Some(&first.known), findings, rejected);
        assert_eq!(again(&[scanned("1.2.3", 1, 4, std::slice::from_ref(&web))], &[]), first);
        assert_eq!(again(&[], &[]), first);
        assert_ne!(again(&[scanned("1.2.3", 2, 10, &[])], &["bump:1.2.4".into()]).seed, first.seed);
        assert_ne!(again(&[scanned("1.2.4", 0, 0, &[])], &[]).seed, first.seed);
    }

    #[test]
    fn what_comes_back_after_it_was_gone_is_no_news_until_the_next_scheduled_check() {
        let (web, worker) = (workload("Deployment", "web", "app"), workload("Deployment", "worker", "app"));
        let (both, one) = ([scanned("1.2.3", 2, 10, &[web.clone(), worker])], [scanned("1.2.3", 1, 9, std::slice::from_ref(&web))]);
        let first = Round::next(None, &both, &[]);
        let moved = Round::next(Some(&first.known), &[scanned("1.2.4", 0, 3, &[web])], &[]);
        assert_ne!(moved.seed, first.seed);
        assert_eq!(moved.known.images.len(), 2);
        assert_eq!(Round::next(Some(&moved.known), &both, &[]), moved);
        let scheduled = Round::new(Known::of(&one), &[]);
        assert_ne!(Round::next(Some(&scheduled.known), &both, &[]).seed, scheduled.seed);
    }
}
