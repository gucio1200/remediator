use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde_json::Value;

use super::candidates::Shape;
use super::place::{Spot, spot};
use super::plan::Plan;
use super::probe::Probed;
use super::render::Rendered;
use super::{Fixed, Slot, Subject};
use crate::api::ValueChange;
use crate::modules::platforms::release::pointer;
use crate::tools::posture::{self, Check, RUNTIME_DEFAULT};

const APPEND: &str = "[+]";

#[derive(Clone, Debug, Default)]
pub struct Bundle {
    pub changes: Vec<ValueChange>,
    pub fixed: Vec<Fixed>,
}

impl Bundle {
    pub fn push(&mut self, change: ValueChange) {
        let known = self.changes.iter().any(|known| known.file == change.file && known.document == change.document && known.key == change.key && !known.key.ends_with(APPEND));
        if !known {
            self.changes.push(change);
        }
    }

    pub fn merged(&self, other: &Bundle) -> Bundle {
        let mut merged = self.clone();
        for change in &other.changes {
            merged.push(change.clone());
        }
        for fixed in &other.fixed {
            if !merged.fixed.contains(fixed) {
                merged.fixed.push(fixed.clone());
            }
        }
        merged
    }
}

pub struct Context<'a> {
    pub subject: &'a Subject<'a>,
    pub plan: &'a Plan,
    pub probes: &'a [Probed],
    pub baseline: &'a Rendered,
    pub merged: &'a Value,
    pub corrected: &'a BTreeMap<(String, String), String>,
}

impl Context<'_> {
    fn in_scope(&self, slot: &Slot) -> bool {
        self.subject.scope.is_none_or(|scope| scope == slot.0)
    }

    fn usable(&self, probed: &Probed, check: Check, uncovered: &BTreeSet<Slot>) -> Option<BTreeSet<Slot>> {
        let effect = probed.effect.as_ref()?;
        let shape = if check == Check::ServiceAccountToken { Shape::PodField } else { Shape::Context };
        if effect.extra || probed.candidate.toggled || probed.candidate.shape != shape {
            return None;
        }
        if shape == Shape::Context && !check.pod_capable() && effect.pod {
            return None;
        }
        let changed = effect.changed(check);
        if changed.is_empty() || !changed.iter().all(|slot| self.plan.accepts(check, slot) && self.in_scope(slot)) {
            return None;
        }
        let needs_tmp = changed.iter().any(|slot| self.plan.tmp.contains(slot) && !effect.tmp_mounts.contains(slot));
        if check == Check::ReadOnlyRoot && needs_tmp {
            return None;
        }
        changed.iter().any(|slot| uncovered.contains(slot)).then_some(changed)
    }

    pub fn steps(&self, check: Check, targets: &BTreeSet<Slot>) -> (Vec<Bundle>, BTreeSet<Slot>, BTreeMap<Slot, Vec<String>>) {
        let mut uncovered: BTreeSet<Slot> = targets.iter().filter(|slot| self.in_scope(slot)).cloned().collect();
        let mut steps = Vec::new();
        let mut blocked: BTreeMap<Slot, Vec<String>> = BTreeMap::new();
        loop {
            let mut usable: Vec<(&Probed, BTreeSet<Slot>)> = self.probes.iter().filter_map(|probed| self.usable(probed, check, &uncovered).map(|changed| (probed, changed))).collect();
            usable.sort_by_key(|(probed, changed)| {
                let pod_level = probed.effect.as_ref().is_some_and(|effect| effect.pod && !effect.container);
                let covered = changed.intersection(&uncovered).count();
                (check.pod_capable() && !pod_level, probed.shared, probed.candidate.origin, Reverse(covered), probed.candidate.path.len(), probed.candidate.path.clone())
            });
            let mut chosen = None;
            for (probed, changed) in usable {
                let mut step = Bundle::default();
                match self.key_changes(&mut step, probed, check, &changed) {
                    Ok(()) => {
                        chosen = Some((step, changed));
                        break;
                    }
                    Err(reason) => {
                        for slot in &changed {
                            let reasons = blocked.entry(slot.clone()).or_default();
                            if !reasons.contains(&reason) {
                                reasons.push(reason.clone());
                            }
                        }
                    }
                }
            }
            let Some((mut step, changed)) = chosen else {
                break;
            };
            for slot in &changed {
                uncovered.remove(slot);
                step.fixed.push(Fixed { workload: slot.0.clone(), container: slot.1.clone(), check });
            }
            steps.push(step);
        }
        blocked.retain(|slot, _| uncovered.contains(slot));
        (steps, uncovered, blocked)
    }

    fn change(&self, spot: Spot, value: String, check: Check) -> ValueChange {
        ValueChange { file: spot.file, document: spot.document, key: spot.key, value, reason: format!("{} in the values audit", check.title()) }
    }

    fn key_changes(&self, step: &mut Bundle, probed: &Probed, check: Check, changed: &BTreeSet<Slot>) -> Result<(), String> {
        let path = &probed.candidate.path;
        let at = |leaf: &[&str]| -> Result<Spot, String> {
            let full: Vec<String> = path.iter().cloned().chain(leaf.iter().map(|part| part.to_string())).collect();
            spot(self.subject, &full)
        };
        match check {
            Check::Seccomp => step.push(self.change(at(&["seccompProfile", "type"])?, RUNTIME_DEFAULT.into(), check)),
            Check::RunAsNonRoot => step.push(self.change(at(&["runAsNonRoot"])?, "true".into(), check)),
            Check::PrivilegeEscalation => step.push(self.change(at(&["allowPrivilegeEscalation"])?, "false".into(), check)),
            Check::ReadOnlyRoot => step.push(self.change(at(&["readOnlyRootFilesystem"])?, "true".into(), check)),
            Check::Capabilities => {
                step.push(self.change(at(&["capabilities", "drop"])?, "[ALL]".into(), check));
                let needed: BTreeSet<String> = changed.iter().filter_map(|slot| self.plan.add_back.get(slot)).flatten().cloned().collect();
                if !needed.is_empty() {
                    let existing: Vec<String> = self
                        .merged
                        .pointer(&format!("{}/capabilities/add", pointer(path)))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(posture::normalize_capability)
                        .collect();
                    let mut all = existing.clone();
                    all.extend(needed.into_iter().filter(|capability| !existing.contains(capability)));
                    step.push(self.change(at(&["capabilities", "add"])?, format!("[{}]", all.join(", ")), check));
                }
            }
            Check::AddedCapabilities => step.push(self.change(at(&["capabilities", "add"])?, "[]".into(), check)),
            Check::ServiceAccountToken => step.push(self.change(spot(self.subject, path)?, "false".into(), check)),
            _ => {}
        }
        Ok(())
    }
}
