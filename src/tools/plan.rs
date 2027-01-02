use std::fmt::{Display, Formatter};
use std::sync::Arc;

use crate::api::ActionKind;
use crate::tools::scan::{Report, count};
use crate::tools::version::{self, Jump};

const CLEARLY: u32 = 2;

#[derive(Clone, Debug)]
pub struct Scanned {
    pub tag: String,
    pub digest: String,
    pub jump: Jump,
    pub report: Arc<Report>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub closes: u32,
    pub brings: u32,
    pub exploited: u32,
    pub more_critical: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Clean,
    Bump { index: usize },
    Patch { base: Option<usize> },
    NoFix,
}

impl Scanned {
    pub fn named(&self) -> (&str, &Report) {
        (&self.tag, &self.report)
    }
}

impl Change {
    pub fn between(current: &Report, candidate: &Report) -> Change {
        let exploited = candidate.exploited();
        let before = &(&current.serious() | &current.exploited()) | &(&exploited & &current.all());
        let after = &candidate.serious() | &exploited;
        let new = &after - &before;
        Change {
            closes: count((&before - &after).len()),
            brings: count(new.len()),
            exploited: count((&new & &exploited).len()),
            more_critical: candidate.critical() > current.critical(),
        }
    }

    pub fn clearly_better(&self) -> bool {
        self.closes > 0 && self.closes >= self.brings.saturating_mul(CLEARLY) && self.exploited == 0 && !self.more_critical
    }

    pub fn acceptable(&self, upstream: bool) -> bool {
        self.clearly_better() || (upstream && self.brings == 0)
    }

    pub fn note(&self) -> Option<String> {
        (self.brings > 0).then(|| self.to_string())
    }
}

impl Display for Change {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let plural = |count: u32| if count == 1 { "" } else { "s" };
        write!(formatter, "closes {} serious finding{} and brings {} new one{}", self.closes, plural(self.closes), self.brings, plural(self.brings))?;
        if self.exploited > 0 {
            write!(formatter, ", {} of them exploited", self.exploited)?;
        }
        if self.more_critical { formatter.write_str(", with more critical ones in all") } else { Ok(()) }
    }
}

pub fn preferred(current: &Report, candidates: Vec<Scanned>, upstream: bool) -> Vec<(Scanned, Change)> {
    let compared = candidates.into_iter().map(|candidate| (Change::between(current, &candidate.report), candidate));
    let mut kept: Vec<(Scanned, Change)> = compared.filter(|(change, _)| change.acceptable(upstream)).map(|(change, candidate)| (candidate, change)).collect();
    sort_by_preference(&mut kept, |(candidate, _)| (candidate.report.as_ref(), candidate.jump, candidate.tag.as_str()));
    kept
}

pub fn passed_over<'a>(current: &Report, candidates: impl IntoIterator<Item = (&'a str, &'a Report)>) -> Option<String> {
    let compared = candidates.into_iter().map(|(version, report)| (version, report, Change::between(current, report)));
    let (version, _, change) = compared.filter(|(_, _, change)| change.closes > 0).min_by_key(|(_, report, _)| report.serious().len())?;
    (!change.clearly_better()).then(|| format!("{version} {change}"))
}

pub fn sort_by_preference<T>(items: &mut [T], key: impl Fn(&T) -> (&Report, Jump, &str)) {
    items.sort_by(|a, b| {
        let (left, right) = (key(a), key(b));
        left.0
            .serious()
            .len()
            .cmp(&right.0.serious().len())
            .then(left.1.cmp(&right.1))
            .then_with(|| version::compare(left.2, right.2))
    });
}

pub fn rank(action: ActionKind, position: usize) -> u32 {
    let base = match action {
        ActionKind::ImageBump => 1000,
        ActionKind::ImagePatch => 2000,
        ActionKind::ValuesImageOverride => 3000,
        ActionKind::ChartBump => 4000,
        _ => 5000,
    };
    base + u32::try_from(position.min(999)).unwrap_or(999)
}

pub fn decide(current: &Report, candidates: &[Scanned], patching: bool, rejected: &[String], upstream: bool) -> Decision {
    let before = current.serious().len();
    if before == 0 && !upstream {
        return Decision::Clean;
    }
    let best = candidates
        .iter()
        .enumerate()
        .filter(|(_, candidate)| !rejected.contains(&candidate.tag) && Change::between(current, &candidate.report).acceptable(upstream))
        .min_by_key(|(index, candidate)| (candidate.report.serious().len(), *index))
        .map(|(index, _)| index);
    match best {
        Some(index) if candidates[index].report.serious().is_empty() => Decision::Bump { index },
        Some(index) if patching && candidates[index].report.serious_os_fixable() > 0 => Decision::Patch { base: Some(index) },
        Some(index) => Decision::Bump { index },
        None if before == 0 => Decision::Clean,
        None if patching && current.serious_os_fixable() > 0 => Decision::Patch { base: None },
        None => Decision::NoFix,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tools::scan::tests::found;
    use crate::tools::scan::{Detail, Finding};

    pub fn report(entries: &[(&str, &str, bool)]) -> Report {
        crate::tools::scan::tests::report(entries.iter().map(|(id, kind, fixed)| found(id, &format!("p-{id}"), kind, "High", if *fixed { &["2"] } else { &[] })))
    }

    pub fn scanned(tag: &str, jump: Jump, report: Report) -> Scanned {
        Scanned { tag: tag.to_string(), digest: format!("sha256:{tag}"), jump, report: Arc::new(report) }
    }

    fn candidate(tag: &str, report: Report) -> Scanned {
        scanned(tag, Jump::Minor, report)
    }

    #[test]
    fn clean_bump_wins() {
        let current = report(&[("A", "apk", true), ("B", "go-module", true)]);
        let candidates = vec![candidate("1.0.1", report(&[("A", "apk", true)])), candidate("1.1.0", report(&[]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Bump { index: 1 });
    }

    #[test]
    fn partial_bump_then_patch() {
        let current = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![candidate("3.2.0", report(&[("A", "apk", true)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: Some(0) });
        assert_eq!(decide(&current, &candidates, false, &[], false), Decision::Bump { index: 0 });
    }

    #[test]
    fn regressions_are_rejected() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![candidate("2.0.0", report(&[("Z", "go-module", false)]))];
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::Patch { base: None });
        let current = report(&[("A", "go-module", false)]);
        assert_eq!(decide(&current, &candidates, true, &[], false), Decision::NoFix);
    }

    #[test]
    fn rejected_targets_are_skipped() {
        let current = report(&[("A", "apk", true)]);
        let candidates = vec![candidate("1.0.1", report(&[]))];
        assert_eq!(decide(&current, &candidates, false, &["1.0.1".to_string()], false), Decision::NoFix);
        assert_eq!(decide(&report(&[]), &candidates, true, &[], false), Decision::Clean);
    }

    #[test]
    fn patched_image_returns_to_equal_upstream() {
        let patched = report(&[("G", "go-module", false)]);
        let candidates = vec![candidate("3.3.0", report(&[("G", "go-module", false)])), candidate("3.4.0", report(&[("Z", "apk", true)]))];
        assert_eq!(decide(&patched, &candidates, true, &[], true), Decision::Bump { index: 0 });
        let clean = report(&[]);
        assert_eq!(decide(&clean, &candidates, true, &[], true), Decision::Clean);
        assert_eq!(decide(&clean, &[candidate("3.5.0", report(&[]))], true, &[], true), Decision::Bump { index: 0 });
    }

    #[test]
    fn preferred_orders_by_fewest_serious_then_smallest_jump() {
        let current = report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)]);
        let candidates = vec![
            scanned("4.0.0", Jump::Major, report(&[])),
            scanned("3.1.4", Jump::Patch, report(&[("C", "go-module", true)])),
            scanned("3.2.1", Jump::Minor, report(&[])),
            scanned("3.3.0", Jump::Minor, report(&[])),
            scanned("3.1.0", Jump::Rebuild, report(&[("A", "apk", true), ("B", "apk", true), ("C", "go-module", true)])),
            scanned("3.4.0", Jump::Minor, report(&[("Y", "apk", true), ("Z", "apk", true)])),
        ];
        let tags: Vec<String> = preferred(&current, candidates, false).into_iter().map(|(candidate, _)| candidate.tag).collect();
        assert_eq!(tags, vec!["3.2.1", "3.3.0", "4.0.0", "3.1.4"]);
    }

    fn changed(current: &[(Finding, Detail)], candidate: &[(Finding, Detail)]) -> Change {
        let report = |entries: &[(Finding, Detail)]| crate::tools::scan::tests::report(entries.iter().cloned());
        Change::between(&report(current), &report(candidate))
    }

    fn several(names: &str, severity: &str) -> Vec<(Finding, Detail)> {
        names.chars().map(|name| found(&format!("VULN-{name}"), "lib", "apk", severity, &[])).collect()
    }

    #[test]
    fn a_version_may_bring_new_findings_when_it_closes_twice_as_many() {
        let current = several("ABCD", "High");
        let cases = [("", 4, 0, true), ("ABC", 1, 0, true), ("ABCD", 0, 0, false), ("YZ", 4, 2, true), ("XYZ", 4, 3, false), ("CDZ", 2, 1, true), ("BCDZ", 1, 1, false), ("ABCDZ", 0, 1, false)];
        for (candidate, closes, brings, better) in cases {
            let change = changed(&current, &several(candidate, "High"));
            assert_eq!((change.closes, change.brings, change.clearly_better()), (closes, brings, better), "{candidate}");
        }
    }

    #[test]
    fn a_new_exploited_finding_or_more_critical_ones_rule_a_version_out() {
        let current = several("ABCDEF", "High");
        let exploited = |severity: &str| -> Vec<(Finding, Detail)> { several("Z", severity).into_iter().map(|(finding, detail)| (finding, Detail { kev: true, ..detail })).collect() };
        for severity in ["Critical", "High", "Medium"] {
            let change = changed(&current, &exploited(severity));
            assert_eq!((change.closes, change.brings, change.exploited, change.clearly_better()), (6, 1, 1, false), "{severity}");
        }
        let known = [current.clone(), exploited("Medium")].concat();
        assert!(changed(&known, &exploited("Medium")).clearly_better());
        assert_eq!(changed(&known, &current).closes, 1);
        let unmarked = [current.clone(), several("Z", "Medium")].concat();
        assert_eq!(changed(&unmarked, &exploited("Medium")), Change { closes: 6, ..Change::default() });
        let change = changed(&current, &several("Z", "Critical"));
        assert!(change.more_critical && !change.clearly_better());
        let critical = [current, several("G", "Critical")].concat();
        assert!(changed(&critical, &several("Z", "Critical")).clearly_better());
    }

    #[test]
    fn the_best_version_that_was_passed_over_is_named() {
        let current = report(&[("A", "apk", true), ("B", "apk", true)]);
        let worse = scanned("2.0.0", Jump::Major, report(&[("B", "apk", true), ("X", "apk", true), ("Y", "apk", true)]));
        let equal = scanned("1.1.0", Jump::Minor, report(&[("Z", "apk", true), ("B", "apk", true)]));
        let useless = scanned("1.0.1", Jump::Patch, report(&[("A", "apk", true), ("B", "apk", true)]));
        let named = |candidates: &[&Scanned]| passed_over(&current, candidates.iter().map(|candidate| candidate.named()));
        assert_eq!(named(&[&worse, &equal, &useless]), Some("1.1.0 closes 1 serious finding and brings 1 new one".into()));
        assert_eq!(named(&[&worse, &useless]), Some("2.0.0 closes 1 serious finding and brings 2 new ones".into()));
        assert_eq!(named(&[&useless]), None);
        assert_eq!(named(&[]), None);
    }

    #[test]
    fn a_change_says_what_rules_it_out() {
        let change = Change { closes: 40, brings: 3, exploited: 1, more_critical: true };
        assert_eq!(change.to_string(), "closes 40 serious findings and brings 3 new ones, 1 of them exploited, with more critical ones in all");
        assert_eq!(Change { closes: 40, brings: 0, ..Change::default() }.note(), None);
        assert_eq!(Change { closes: 2, brings: 1, ..Change::default() }.note(), Some("closes 2 serious findings and brings 1 new one".into()));
    }

    #[test]
    fn preferred_allows_equal_findings_only_back_to_upstream() {
        let current = report(&[("G", "go-module", false)]);
        let candidates = vec![scanned("3.2.0", Jump::Rebuild, report(&[("G", "go-module", false)]))];
        assert!(preferred(&current, candidates.clone(), false).is_empty());
        assert_eq!(preferred(&current, candidates, true).len(), 1);
    }

    #[test]
    fn ranks_put_bumps_before_patch_override_and_chart() {
        let order = [
            rank(ActionKind::ImageBump, 3),
            rank(ActionKind::ImagePatch, 0),
            rank(ActionKind::ValuesImageOverride, 0),
            rank(ActionKind::ChartBump, 0),
        ];
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(rank(ActionKind::ImageBump, 0) < rank(ActionKind::ImageBump, 1));
        assert!(rank(ActionKind::ImageBump, 5000) < rank(ActionKind::ImagePatch, 0));
        assert!(rank(ActionKind::ImagePatch, usize::MAX) < u32::MAX);
    }
}
