use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};

use super::signals::NOTE_LIMIT;
use super::signals::{SETTLED, parse_time};
use super::{LAG, stamp};
use crate::api::{Baseline, VerificationStatus};

use crate::tools::dependents::{Dependent, kind_of};
use crate::tools::text::clean;

const PASS: TimeDelta = TimeDelta::minutes(4);

#[derive(Clone, Debug, PartialEq)]
pub struct Broken {
    pub label: String,
    pub message: String,
    pub since: DateTime<Utc>,
    pub doubt: Option<String>,
}

#[derive(Debug, Default)]
pub struct Findings {
    pub broken: Vec<Broken>,
    pub unready: BTreeMap<String, String>,
    pub reported: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
enum Reason {
    Unsteady(String),
    Early,
    Changed(String, DateTime<Utc>),
    Reported(String, DateTime<Utc>),
    Lasted(i64),
}

impl Reason {
    fn tell(&self, subject: &str) -> String {
        match self {
            Reason::Unsteady(at) => format!("{subject} was not ready at {at} either, before the change"),
            Reason::Early => format!("{subject} stopped being ready before the change was applied"),
            Reason::Changed(manager, at) => format!("{manager} changed {subject} at {}", stamp(*at)),
            Reason::Reported(label, at) => format!("the new pods reported {label} ready at {}", stamp(*at)),
            Reason::Lasted(minutes) => format!("{subject} stayed ready for {minutes} minutes after the change went live"),
        }
    }

    fn is_of_one_object(&self) -> bool {
        matches!(self, Reason::Unsteady(_) | Reason::Changed(..))
    }

    fn starts(&self, broke: DateTime<Utc>) -> DateTime<Utc> {
        if let Reason::Changed(_, at) = self { *at - LAG } else { broke - PASS }
    }
}

#[derive(Clone, Debug)]
struct Doubt {
    reason: Reason,
    origin: Option<String>,
}

#[derive(Debug)]
struct Case<'a> {
    item: &'a Dependent,
    broke: DateTime<Utc>,
    reasons: Vec<Reason>,
}

#[derive(Debug)]
struct Proof<'a> {
    item: &'a Dependent,
    at: DateTime<Utc>,
}

#[derive(Debug)]
struct Scene<'a> {
    states: &'a [Dependent],
    status: &'a VerificationStatus,
    baseline: &'a Baseline,
    recorded: DateTime<Utc>,
    live: DateTime<Utc>,
    now: DateTime<Utc>,
    users: BTreeMap<(&'a str, &'a str), usize>,
    links: BTreeSet<(&'a str, &'a str)>,
}

impl<'a> Scene<'a> {
    fn of(states: &'a [Dependent], status: &'a VerificationStatus, now: DateTime<Utc>) -> Option<Scene<'a>> {
        let baseline = status.baseline.as_ref()?;
        let uses = || states.iter().flat_map(|item| item.uses.iter().map(|used| (item.kind(), used.as_str())));
        let mut users = BTreeMap::new();
        uses().for_each(|used| *users.entry(used).or_default() += 1);
        let links = uses().map(|(kind, used)| (kind, kind_of(used))).collect();
        Some(Scene { states, status, baseline, recorded: parse_time(&baseline.at)?, live: parse_time(status.live_since.as_deref()?)?, now, users, links })
    }

    fn records_checks(&self, item: &Dependent) -> bool {
        self.baseline.records_checks.iter().any(|kind| kind == item.kind())
    }

    fn broke(&self, item: &Dependent) -> DateTime<Utc> {
        let seen = self.status.unready.get(&item.label).or(self.status.retry_at.as_ref()).and_then(|at| parse_time(at)).map_or(self.now, |at| at.min(self.now));
        item.turned.filter(|turned| *turned >= self.recorded).map_or(seen, |turned| turned.min(seen))
    }

    fn counts_from(&self, proof: &Proof) -> DateTime<Utc> {
        if self.records_checks(proof.item) { proof.at } else { proof.at + SETTLED }
    }

    fn shared(&self, item: &'a Dependent) -> BTreeSet<&'a str> {
        let shared = |used: &&str| kind_of(used) != item.kind() && self.users.get(&(item.kind(), *used)).is_some_and(|users| *users > 1);
        item.uses.iter().map(String::as_str).filter(shared).collect()
    }

    fn proofs(&self) -> Vec<Proof<'a>> {
        let known = self.states.iter().filter_map(|item| Some(Proof { item, at: parse_time(self.status.reported.get(&item.label)?)? }));
        let told = |item: &&Dependent| item.ready && (item.dated || !self.records_checks(item));
        let fresh = self.states.iter().filter(told).filter_map(|item| Some(Proof { item, at: item.written?.min(self.now) })).filter(|proof| proof.at >= self.live + LAG);
        let mut found: Vec<Proof> = known.chain(fresh).filter(|proof| proof.item.ready || self.broke(proof.item) >= self.counts_from(proof)).collect();
        found.sort_by_key(|proof| proof.at);
        let mut groups = BTreeSet::new();
        found.retain(|proof| groups.insert((proof.item.kind(), self.shared(proof.item))));
        found
    }

    fn reported(&self, item: &'a Dependent, proofs: &[Proof]) -> Option<Reason> {
        let shared = self.shared(item);
        let covers = |proof: &&Proof| proof.item.kind() == item.kind() && shared.iter().all(|used| proof.item.uses.contains(*used)) && self.now >= self.counts_from(proof);
        proofs.iter().find(covers).map(|proof| Reason::Reported(proof.item.label.clone(), proof.at))
    }

    fn case(&self, item: &'a Dependent, proofs: &[Proof]) -> Option<Case<'a>> {
        let unsteady = self.baseline.unsteady.get(&item.label);
        if !self.baseline.ready.contains(&item.label) {
            let at = unsteady?;
            return Some(Case { item, broke: parse_time(at)?, reasons: vec![Reason::Unsteady(at.clone())] });
        }
        let broke = self.broke(item);
        let applied = self.status.applied_at.as_deref().and_then(parse_time);
        let early = item.turned.filter(|turned| *turned >= self.recorded && applied.is_some_and(|at| *turned < at - LAG * 2));
        let changed = item.changed.clone().filter(|(_, at)| *at > self.recorded);
        let lasted = Some(broke - self.live).filter(|ran| *ran >= PASS && !self.records_checks(item));
        let reasons = [
            unsteady.map(|at| Reason::Unsteady(at.clone())),
            early.map(|_| Reason::Early),
            changed.map(|(manager, at)| Reason::Changed(manager, at)),
            self.reported(item, proofs),
            lasted.map(|ran| Reason::Lasted(ran.num_minutes())),
        ];
        Some(Case { item, broke, reasons: reasons.into_iter().flatten().collect() })
    }

    fn inherited(&self, cases: &[Case], doubts: &[Option<Doubt>], other: &Case) -> Option<Doubt> {
        let causes = || cases.iter().zip(doubts).filter_map(|(cause, doubt)| Some((cause, doubt.as_ref()?)));
        let used = causes().filter(|(cause, _)| other.item.uses.contains(&cause.item.label)).find_map(|(cause, doubt)| {
            let reason = cause.reasons.iter().chain([&doubt.reason]).find(|reason| other.broke >= reason.starts(cause.broke))?;
            Some(Doubt { reason: reason.clone(), origin: doubt.origin.clone().or_else(|| Some(cause.item.label.clone())) })
        });
        let together = || {
            causes().filter(|(cause, _)| (other.broke - cause.broke).abs() <= LAG).find_map(|(cause, _)| {
                let (one, two) = (cause.item.kind(), other.item.kind());
                let unrelated = one != two && !self.links.contains(&(one, two)) && !self.links.contains(&(two, one));
                let reason = cause.reasons.iter().find(|reason| other.broke >= reason.starts(cause.broke) && (unrelated || !reason.is_of_one_object()))?;
                Some(Doubt { reason: reason.clone(), origin: Some(cause.item.label.clone()) })
            })
        };
        used.or_else(together)
    }

    fn doubts(&self, cases: &[Case]) -> Vec<Option<Doubt>> {
        let mut doubts: Vec<Option<Doubt>> = cases.iter().map(|case| Some(Doubt { reason: case.reasons.first()?.clone(), origin: None })).collect();
        loop {
            let open = cases.iter().enumerate().filter(|(index, _)| doubts[*index].is_none());
            let found: Vec<(usize, Doubt)> = open.filter_map(|(index, case)| Some((index, self.inherited(cases, &doubts, case)?))).collect();
            if found.is_empty() {
                return doubts;
            }
            found.into_iter().for_each(|(index, doubt)| doubts[index] = Some(doubt));
        }
    }

    fn unseen<'b>(&self, times: &'b BTreeMap<String, String>) -> impl Iterator<Item = (String, String)> + use<'a, 'b> {
        let seen: BTreeSet<&str> = self.states.iter().map(|item| item.label.as_str()).collect();
        times.iter().filter(move |(label, _)| !seen.contains(label.as_str())).map(|(label, at)| (label.clone(), at.clone()))
    }
}

fn told(item: &Dependent, broke: DateTime<Utc>, doubt: Option<&Doubt>, alone: bool) -> Broken {
    let label = item.label.clone();
    let reported = clean(&item.message, NOTE_LIMIT);
    let message = if reported.is_empty() { format!("{label} is no longer ready") } else { format!("{label} is no longer ready: {reported}") };
    let doubt = doubt.map(|doubt| match &doubt.origin {
        Some(origin) => format!("{origin} is not ready as well, and {}", doubt.reason.tell("it")),
        None => doubt.reason.tell(if alone { "it" } else { &label }),
    });
    Broken { label, message, since: broke, doubt }
}

pub fn weigh(states: &[Dependent], status: &VerificationStatus, now: DateTime<Utc>) -> Findings {
    let Some(scene) = Scene::of(states, status, now) else {
        return Findings::default();
    };
    let proofs = scene.proofs();
    let cases: Vec<Case> = states.iter().filter(|item| !item.ready).filter_map(|item| scene.case(item, &proofs)).collect();
    let doubts = scene.doubts(&cases);
    let blamed: Vec<(&Case, Option<&Doubt>)> = cases.iter().zip(&doubts).filter(|(case, _)| scene.baseline.ready.contains(&case.item.label)).map(|(case, doubt)| (case, doubt.as_ref())).collect();
    let mut broken: Vec<Broken> = blamed.iter().map(|(case, doubt)| told(case.item, case.broke, *doubt, blamed.len() == 1)).collect();
    broken.sort_by_key(|item| (item.doubt.is_some(), item.since));
    let unready = scene.unseen(&status.unready).chain(broken.iter().map(|item| (item.label.clone(), stamp(item.since)))).collect();
    let reported = scene.unseen(&status.reported).chain(proofs.iter().map(|proof| (proof.item.label.clone(), stamp(proof.at)))).collect();
    Findings { broken, unready, reported }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORE: &str = "Store main";
    const WEB: &str = "Worker shop/web";
    const API: &str = "Worker shop/api";
    const REPORTED: &str = "the new pods reported Worker shop/api ready at 2026-12-13T22:53:00Z";

    fn at(minute: i64) -> DateTime<Utc> {
        parse_time("2026-12-13T22:50:00Z").unwrap() + TimeDelta::minutes(minute)
    }

    fn object(label: &str, ready: bool) -> Dependent {
        Dependent { label: label.into(), ready, message: "Failed: no answer".into(), ..Dependent::default() }
    }

    fn using(label: &str, ready: bool, used: &[&str]) -> Dependent {
        Dependent { uses: used.iter().map(ToString::to_string).collect(), ..object(label, ready) }
    }

    fn written(item: Dependent, at_minute: i64, minute: i64) -> Dependent {
        if minute < at_minute { item } else { Dependent { written: Some(at(at_minute)), dated: true, ..item } }
    }

    fn baseline(ready: &[&str]) -> Baseline {
        Baseline { at: stamp(at(-5)), ready: ready.iter().map(ToString::to_string).collect(), ..Baseline::default() }
    }

    fn recording(kind: &str, ready: &[&str]) -> Baseline {
        Baseline { records_checks: vec![kind.into()], ..baseline(ready) }
    }

    fn watch(baseline: Baseline, until: i64, states: impl Fn(i64) -> Vec<Dependent>) -> Findings {
        let mut status = VerificationStatus { baseline: Some(baseline), applied_at: Some(stamp(at(0))), live_since: Some(stamp(at(1))), ..VerificationStatus::default() };
        let mut found = Findings::default();
        for minute in 2..=until {
            found = weigh(&states(minute), &status, at(minute));
            (status.unready, status.reported) = (found.unready.clone(), found.reported.clone());
            status.retry_at = Some(stamp(at(minute + 1)));
        }
        found
    }

    fn doubts(found: &Findings) -> Vec<(&str, Option<&str>)> {
        found.broken.iter().map(|item| (item.label.as_str(), item.doubt.as_deref())).collect()
    }

    fn doubt<'a>(found: &'a Findings, label: &str) -> Option<&'a str> {
        found.broken.iter().find(|item| item.label == label).unwrap().doubt.as_deref()
    }

    #[test]
    fn an_object_that_breaks_right_after_the_new_pods_took_over_is_blamed_unlike_one_that_stayed_ready_for_a_pass() {
        for (breaks, told) in [(2, None), (4, None), (5, Some("it stayed ready for 4 minutes after the change went live")), (9, Some("it stayed ready for 8 minutes after the change went live"))] {
            let found = watch(baseline(&[WEB, API]), 14, |minute| vec![object(WEB, minute < breaks), object(API, true)]);
            assert_eq!(doubts(&found), [(WEB, told)], "{breaks}");
            assert_eq!(found.broken[0].since, at(breaks));
            assert_eq!(found.broken[0].message, "Worker shop/web is no longer ready: Failed: no answer");
        }
        let turned = watch(baseline(&[WEB]), 14, |minute| vec![Dependent { turned: (minute >= 9).then(|| at(4)), ..object(WEB, minute < 9) }]);
        assert_eq!((doubts(&turned), turned.broken[0].since), (vec![(WEB, None)], at(4)));
        let stale = watch(baseline(&[WEB]), 14, |minute| vec![Dependent { turned: Some(at(-60)), ..object(WEB, minute < 9) }]);
        assert_eq!(stale.broken[0].since, at(9));
        let silent = watch(baseline(&[WEB]), 3, |_| vec![Dependent { message: String::new(), ..object(WEB, false) }]);
        assert_eq!(silent.broken[0].message, "Worker shop/web is no longer ready");
    }

    #[test]
    fn a_late_look_takes_the_break_from_the_look_that_was_due() {
        let status = VerificationStatus {
            baseline: Some(baseline(&[WEB])),
            live_since: Some(stamp(at(1))),
            retry_at: Some(stamp(at(3))),
            unready: BTreeMap::from([("Worker shop/gone".into(), stamp(at(2)))]),
            ..VerificationStatus::default()
        };
        let found = weigh(&[object(WEB, false)], &status, at(40));
        assert_eq!((doubts(&found), found.broken[0].since), (vec![(WEB, None)], at(3)));
        assert_eq!(found.unready, BTreeMap::from([("Worker shop/gone".to_string(), stamp(at(2))), (WEB.to_string(), stamp(at(3)))]));
        assert!(weigh(&[object(WEB, false)], &VerificationStatus { live_since: None, ..status.clone() }, at(40)).broken.is_empty());
        assert!(weigh(&[object(API, false)], &status, at(40)).broken.is_empty());
    }

    #[test]
    fn kinds_that_record_their_checks_are_not_doubted_for_staying_ready() {
        let found = watch(recording("Worker", &[WEB, API]), 14, |minute| vec![object(WEB, minute < 9), object(API, true)]);
        assert_eq!(doubts(&found), [(WEB, None)]);
        let reported = watch(recording("Worker", &[WEB, API]), 14, |minute| vec![object(WEB, minute < 9), written(object(API, true), 3, minute)]);
        assert_eq!(doubts(&reported), [(WEB, Some(REPORTED))]);
    }

    #[test]
    fn a_report_of_the_new_pods_counts_once_it_was_a_finished_check() {
        let dated = |at_minute: i64, told: bool, until: i64| {
            watch(recording("Worker", &[WEB, API]), until, |minute| vec![object(WEB, false), Dependent { dated: told, ..written(object(API, true), at_minute, minute) }])
        };
        assert_eq!(doubts(&dated(3, true, 3)), [(WEB, Some(REPORTED))]);
        assert_eq!(doubts(&dated(3, false, 14)), [(WEB, None)]);
        assert_eq!(doubts(&dated(1, true, 14)), [(WEB, None)]);
        let undated = |until: i64| watch(baseline(&[WEB, API]), until, |minute| vec![object(WEB, false), written(object(API, true), 3, minute)]);
        assert_eq!(doubts(&undated(5)), [(WEB, None)]);
        assert_eq!(doubts(&undated(6)), [(WEB, Some(REPORTED))]);
        assert_eq!(undated(6).reported, BTreeMap::from([(API.to_string(), stamp(at(3)))]));
    }

    #[test]
    fn a_report_is_kept_when_a_later_write_hides_it_but_not_when_its_object_broke_before_it_counted() {
        let states = |breaks: i64| {
            move |minute: i64| {
                let api = if minute < breaks { written(object(API, true), 3, minute) } else { written(object(API, false), minute, minute) };
                vec![object(WEB, false), api]
            }
        };
        let kept = watch(baseline(&[WEB, API]), 14, states(7));
        assert_eq!(doubts(&kept), [(WEB, Some(REPORTED)), (API, Some(REPORTED))]);
        let refuted = watch(baseline(&[WEB, API]), 14, states(5));
        assert_eq!(doubts(&refuted), [(WEB, None), (API, Some("Worker shop/api stayed ready for 4 minutes after the change went live"))]);
        assert!(refuted.reported.is_empty());
    }

    #[test]
    fn a_working_provider_does_not_excuse_objects_that_share_another() {
        let ready = [WEB, API, "Worker shop/cart", "Worker shop/mail", "Store one", "Store two"];
        let states = |store: &'static str| {
            move |minute: i64| {
                vec![
                    using(WEB, false, &["Store one"]),
                    using("Worker shop/cart", true, &["Store one"]),
                    written(using(API, true, &[store]), 3, minute),
                    using("Worker shop/mail", true, &["Store two"]),
                    object("Store one", true),
                    object("Store two", true),
                ]
            }
        };
        assert_eq!(doubts(&watch(baseline(&ready), 14, states("Store two"))), [(WEB, None)]);
        assert_eq!(doubts(&watch(baseline(&ready), 14, states("Store one"))), [(WEB, Some(REPORTED))]);
        let own = |minute: i64| vec![using(WEB, false, &["Source shop/web"]), written(using(API, true, &["Source shop/api"]), 3, minute), object("Source shop/web", true), object("Source shop/api", true)];
        assert_eq!(doubts(&watch(baseline(&[WEB, API, "Source shop/web", "Source shop/api"]), 14, own)), [(WEB, Some(REPORTED))]);
    }

    #[test]
    fn an_object_that_uses_a_doubted_one_shares_its_doubt() {
        let edited = |minute: i64| Dependent { changed: Some(("person".into(), at(minute))), ..object(STORE, false) };
        let states = |edit: i64, web: i64| move |minute: i64| vec![edited(edit), using(WEB, minute < web, &[STORE]), using(API, true, &[STORE]), using("Report shop/web", minute < web, &[WEB])];
        let ready = [STORE, WEB, API, "Report shop/web"];
        let found = watch(baseline(&ready), 14, states(2, 3));
        let told = Some("Store main is not ready as well, and person changed it at 2026-12-13T22:52:00Z");
        assert_eq!(doubts(&found), [(STORE, Some("person changed Store main at 2026-12-13T22:52:00Z")), (WEB, told), ("Report shop/web", told)]);
        let before = watch(baseline(&ready), 14, states(6, 2));
        assert_eq!(doubts(&before)[..2], [(WEB, None), ("Report shop/web", None)]);
        let alone = watch(baseline(&[STORE, WEB]), 14, |_| vec![edited(2), object(WEB, true)]);
        assert_eq!(doubts(&alone), [(STORE, Some("person changed it at 2026-12-13T22:52:00Z"))]);
        let late = watch(recording("Worker", &[STORE, WEB]), 14, |minute| vec![object(STORE, minute < 6), using(WEB, minute < 9, &[STORE])]);
        assert_eq!(doubt(&late, WEB), Some("Store main is not ready as well, and it stayed ready for 5 minutes after the change went live"));
        let first = watch(recording("Worker", &[STORE, WEB]), 14, |minute| vec![object(STORE, minute < 9), using(WEB, minute < 3, &[STORE])]);
        assert_eq!(doubt(&first, WEB), None);
    }

    #[test]
    fn an_object_that_was_not_ready_before_the_change_explains_its_users_without_being_blamed() {
        let unsteady = Baseline { unsteady: BTreeMap::from([(STORE.into(), stamp(at(-20)))]), ..baseline(&[WEB, API]) };
        let found = watch(unsteady.clone(), 14, |_| vec![object(STORE, false), using(WEB, false, &[STORE]), object(API, false)]);
        let told = format!("Store main is not ready as well, and it was not ready at {} either, before the change", stamp(at(-20)));
        assert_eq!(doubts(&found), [(API, None), (WEB, Some(told.as_str()))]);
        assert_eq!(doubts(&watch(unsteady, 14, |_| vec![object(STORE, true), using(WEB, false, &[STORE])])), [(WEB, None)]);
    }

    #[test]
    fn an_object_missing_from_the_baseline_is_neither_blamed_nor_explains_its_users() {
        let found = watch(baseline(&[WEB]), 14, |_| vec![object(STORE, false), using(WEB, false, &[STORE])]);
        assert_eq!(doubts(&found), [(WEB, None)]);
        let unseen = watch(baseline(&[WEB, API]), 14, |minute| vec![object(STORE, false), using(WEB, minute < 9, &[STORE]), object(API, true)]);
        assert_eq!(doubts(&unseen), [(WEB, Some("it stayed ready for 8 minutes after the change went live"))]);
    }

    #[test]
    fn objects_that_break_together_share_a_doubt_unless_it_concerns_only_one_object_of_their_kind() {
        let ready = [STORE, WEB, API, "Report shop/web", "Report shop/api"];
        let edited = Dependent { changed: Some(("person".into(), at(2))), ..object(STORE, false) };
        let unrelated = watch(baseline(&ready), 14, |_| vec![edited.clone(), object(WEB, false), object(API, true)]);
        assert_eq!(doubt(&unrelated, WEB), Some("Store main is not ready as well, and person changed it at 2026-12-13T22:52:00Z"));
        let linked = watch(baseline(&ready), 14, |_| vec![edited.clone(), object(WEB, false), using(API, true, &["Store other"]), object("Store other", true)]);
        assert_eq!(doubt(&linked, WEB), None);
        let users = watch(baseline(&ready), 14, |_| vec![object(STORE, false), Dependent { changed: Some(("person".into(), at(2))), ..using(WEB, false, &[STORE]) }, using(API, false, &[STORE])]);
        assert_eq!((doubt(&users, STORE), doubt(&users, API)), (None, None));
        let same_kind = watch(baseline(&ready), 14, |_| vec![Dependent { changed: Some(("person".into(), at(2))), ..object(API, false) }, object(WEB, false)]);
        assert_eq!(doubt(&same_kind, WEB), None);
        let apart = watch(baseline(&ready), 14, |minute| vec![edited.clone(), object(WEB, minute < 4), object(API, true)]);
        assert_eq!(doubt(&apart, WEB), None);
        let early = |minute: i64| Dependent { turned: Some(at(minute)), ..object("Report shop/web", false) };
        let together = watch(baseline(&ready), 14, |minute| vec![early(-3), Dependent { turned: Some(at(-2)), ..object(WEB, false) }, object(API, minute < 4)]);
        assert_eq!(doubt(&together, "Report shop/web"), Some("Report shop/web stopped being ready before the change was applied"));
        assert_eq!(doubt(&together, WEB), Some("Report shop/web is not ready as well, and it stopped being ready before the change was applied"));
        assert_eq!(doubt(&together, API), None);
        let lasting = watch(baseline(&ready), 14, |minute| vec![object(WEB, minute < 5), object(API, minute < 6)]);
        assert_eq!(doubts(&lasting), [(WEB, Some("Worker shop/web stayed ready for 4 minutes after the change went live")), (API, Some("Worker shop/api stayed ready for 5 minutes after the change went live"))]);
        let outage = watch(recording("Report", &ready), 14, |minute| vec![object(WEB, minute < 6), object("Report shop/web", minute < 6), object("Report shop/api", minute < 9)]);
        assert_eq!(doubt(&outage, "Report shop/web"), Some("Worker shop/web is not ready as well, and it stayed ready for 5 minutes after the change went live"));
        assert_eq!(doubt(&outage, "Report shop/api"), None);
    }

    #[test]
    fn a_total_failure_stays_blamed_with_one_edited_object_among_many() {
        for count in [2, 40, 600] {
            let labels: Vec<String> = (0..count).map(|index| format!("Worker shop/w{index:04}")).collect();
            let ready: Vec<&str> = labels.iter().map(String::as_str).chain([STORE]).collect();
            let states = |minute: i64| {
                let breaks = |index: usize| 2 + i64::try_from(index % 3).unwrap();
                let mut found: Vec<Dependent> = labels.iter().enumerate().map(|(index, label)| using(label, minute < breaks(index), &[STORE])).collect();
                found[0].changed = Some(("person".into(), at(1)));
                found.push(object(STORE, minute < 2));
                found
            };
            let found = watch(baseline(&ready), 14, states);
            let blamed = found.broken.iter().filter(|item| item.doubt.is_none()).count();
            assert_eq!((found.broken.len(), blamed), (count + 1, count), "{count}");
            assert!(found.broken[0].doubt.is_none());
        }
    }

    #[test]
    fn reports_of_the_new_pods_before_an_outage_doubt_it_and_none_leave_a_failure_blamed() {
        for count in [2, 40, 600] {
            let labels: Vec<String> = (0..count).map(|index| format!("Copy shop/c{index:04}")).collect();
            let ready: Vec<&str> = labels.iter().map(String::as_str).chain([STORE]).collect();
            let states = |outage: i64| {
                let labels = labels.clone();
                move |minute: i64| {
                    let mut found: Vec<Dependent> = labels.iter().enumerate().map(|(index, label)| {
                        let due = if index % 4 == 0 { 3 } else { 5 + i64::try_from(index % 7).unwrap() };
                        written(using(label, minute < due.max(outage), &[STORE]), due, minute)
                    }).collect();
                    found.push(object(STORE, minute < outage + 1));
                    found
                }
            };
            let outage = watch(recording("Copy", &ready), 16, states(6));
            assert!(outage.broken.len() > 1 && outage.broken.iter().all(|item| item.doubt.is_some()), "{count}: {:?}", doubts(&outage));
            let failure = watch(recording("Copy", &ready), 16, states(2));
            assert_eq!(failure.broken.iter().filter(|item| item.doubt.is_none()).count(), count + 1, "{count}: {:?}", doubts(&failure));
        }
    }
}
