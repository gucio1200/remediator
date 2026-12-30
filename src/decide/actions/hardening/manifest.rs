use std::collections::BTreeSet;

use serde_json::Value;

use super::audit;
use super::controls::{Control, PLACEHOLDER};
use super::review::{Review, Reviewer};
use super::site::Site;
use super::yaml::parse_documents;
use crate::api::{ActionKind, Evidence, FixPath, Location, LocationForm, RemediationOption, ValueChange, WorkloadRef};
use crate::tools::repo::Files;

pub struct Facts<'a> {
    pub workload: &'a WorkloadRef,
    pub locations: &'a [Location],
    pub files: &'a Files,
    pub evidence: &'a Evidence,
    pub live: Option<&'a Value>,
    pub containers: &'a audit::RuntimeEvidence,
    pub provable: Option<BTreeSet<String>>,
}

pub fn plan(controls: &[Control], facts: &Facts) -> Vec<RemediationOption> {
    if controls.is_empty() {
        return Vec::new();
    }
    let Some(location) = facts.locations.iter().find(|location| location.form == LocationForm::Manifest) else {
        return Vec::new();
    };
    let Some(text) = facts.files.get(&location.path) else {
        return Vec::new();
    };
    let documents = match parse_documents(text) {
        Ok(documents) => documents,
        Err(error) => return vec![analyst_only(controls, format!("{} could not be read: {error:#}", location.path))],
    };
    let Some(site) = Site::new(location, &documents, facts.workload) else {
        return vec![analyst_only(controls, format!("The settings of {} were not found in {}", facts.workload.name, location.path))];
    };
    let reviewer = Reviewer {
        site,
        runtime: facts.evidence.runtime.as_ref().filter(|runtime| runtime.profile_complete),
        privileged: facts.evidence.workload.as_ref().is_some_and(|workload| workload.privileged),
        live: facts.live,
        containers: facts.containers,
        provable: facts.provable.as_ref(),
    };
    let reviews: Vec<Review> = controls.iter().map(|entry| reviewer.review(entry)).collect();
    options(&facts.workload.name, &reviews, reviewer.site.guidance())
}

fn analyst_only(controls: &[Control], note: String) -> RemediationOption {
    let mut notes = vec![note];
    notes.extend(controls.iter().map(|entry| fix_note(entry.source, &entry.control.id, &entry.control.fixes)));
    RemediationOption {
        id: option_id(controls.iter().map(|entry| entry.control.id.as_str())),
        action: ActionKind::Hardening,
        requires_analyst: true,
        notes,
        rank: 15,
        ..RemediationOption::default()
    }
}

pub fn options(workload: &str, reviews: &[Review], guidance: String) -> Vec<RemediationOption> {
    let deterministic: Vec<&Review> = reviews.iter().filter(|review| review.deterministic()).collect();
    let analyst: Vec<&Review> = reviews.iter().filter(|review| !review.concerns.is_empty()).collect();
    let mut options = Vec::new();
    if !deterministic.is_empty() {
        let labels: Vec<String> = deterministic.iter().map(|review| review.label()).collect();
        options.push(RemediationOption {
            id: option_id(deterministic.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            changes: merged_changes(&deterministic),
            notes: vec![format!("Fixes {} for {workload} without an analyst", labels.join(", "))],
            rank: 10,
            ..RemediationOption::default()
        });
    }
    if !analyst.is_empty() {
        let all: Vec<&Review> = deterministic.iter().chain(&analyst).copied().collect();
        let mut notes = vec![guidance];
        for review in &analyst {
            notes.push(format!("{}: {}", review.label(), review.concerns.join("; ")));
            notes.push(fix_note(&review.source, &review.id, &review.fixes));
        }
        options.push(RemediationOption {
            id: option_id(all.iter().map(|review| review.id.as_str())),
            action: ActionKind::Hardening,
            requires_analyst: true,
            changes: merged_changes(&all),
            notes,
            rank: 15,
            ..RemediationOption::default()
        });
    }
    options
}

fn option_id<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    let ids: BTreeSet<&str> = ids.collect();
    format!("harden:{}", ids.into_iter().collect::<Vec<_>>().join("+"))
}

fn merged_changes(reviews: &[&Review]) -> Vec<ValueChange> {
    let mut merged: Vec<ValueChange> = Vec::new();
    for change in reviews.iter().flat_map(|review| &review.changes) {
        if !merged.iter().any(|known| known.file == change.file && known.document == change.document && known.key == change.key) {
            merged.push(change.clone());
        }
    }
    merged
}

fn fix_note(source: &str, id: &str, fixes: &[FixPath]) -> String {
    let paths: Vec<String> = fixes
        .iter()
        .map(|fix| match fix.value.as_str() {
            "" => format!("{} is flagged", fix.path),
            PLACEHOLDER => format!("{} needs a value", fix.path),
            value => format!("{} = {value}", fix.path),
        })
        .collect();
    format!("{id} {source} paths: {}", paths.join(", "))
}
