use std::collections::{BTreeMap, BTreeSet};

use super::changes::{Bundle, Context, Steps};
use super::corrections::Corrected;
use super::leftovers::Leftovers;
use super::render::{Rendered, Renderer};
use super::verify::verify;
use super::{Audit, FIXABLE, Fixed, Slot};
use crate::modules::platforms::Patching;
use crate::tools::posture::Check;

pub struct Proof<'a> {
    renderer: &'a Renderer<'a>,
    context: &'a Context<'a>,
    audit: &'a mut Audit,
    accepted: Bundle,
    current: Option<Rendered>,
}

impl<'a> Proof<'a> {
    pub fn new(renderer: &'a Renderer<'a>, context: &'a Context<'a>, audit: &'a mut Audit) -> Proof<'a> {
        Proof { renderer, context, audit, accepted: Bundle::default(), current: None }
    }
}

impl Proof<'_> {
    pub async fn values(&mut self) -> Leftovers {
        let targets = self.targets();
        let mut leftovers = Leftovers::new();
        for check in FIXABLE {
            if let Some(slots) = targets.get(&check) {
                let Steps { bundles, mut uncovered, blocked } = self.context.steps(check, slots);
                for step in bundles {
                    if !self.accept(&step).await {
                        uncovered.extend(step.fixed.iter().filter(|fixed| fixed.check == check).map(|fixed| (fixed.workload.clone(), fixed.container.clone())));
                    }
                }
                self.settle(check, uncovered, &blocked, &mut leftovers);
            }
        }
        leftovers
    }

    pub async fn patches(&mut self, leftovers: Leftovers) {
        let (patches, uncovered) = self.context.patches(leftovers);
        for concern in uncovered {
            self.audit.concern(concern);
        }
        if !patches.changes.is_empty() {
            self.accept(&patches).await;
        }
    }

    pub async fn corrections(&mut self, corrected: &Corrected) {
        if !corrected.bundle.changes.is_empty() && self.accept(&corrected.bundle).await {
            self.audit.corrections = corrected.found.clone();
        }
    }

    pub fn finish(self) {
        let Bundle { changes, mut fixed } = self.accepted;
        fixed.sort();
        fixed.dedup();
        self.audit.changes = changes;
        self.audit.fixed = fixed;
    }

    fn targets(&self) -> BTreeMap<Check, BTreeSet<Slot>> {
        let mut targets: BTreeMap<Check, BTreeSet<Slot>> = BTreeMap::new();
        for found in self.audit.gaps.iter().filter(|found| FIXABLE.contains(&found.gap.check)) {
            let slot = (found.workload.clone(), found.gap.container.clone());
            if self.context.plan.accepts(found.gap.check, &slot) {
                targets.entry(found.gap.check).or_default().insert(slot);
            }
        }
        targets
    }

    async fn accept(&mut self, step: &Bundle) -> bool {
        let trial = self.accepted.merged(step);
        match verify(self.renderer, self.context, &trial).await {
            Ok(after) => {
                self.accepted = trial;
                self.current = Some(after);
                true
            }
            Err(violations) => {
                for violation in violations {
                    self.audit.concern(violation);
                }
                false
            }
        }
    }

    fn settle(&mut self, check: Check, uncovered: BTreeSet<Slot>, blocked: &BTreeMap<Slot, Vec<String>>, leftovers: &mut Leftovers) {
        let refused = matches!(self.context.subject.deployed.patching, Patching::Refused(_));
        for slot in uncovered {
            let fixed = Fixed { workload: slot.0.clone(), container: slot.1.clone(), check };
            if self.current.as_ref().is_some_and(|after| after.holds(&fixed, self.context.plan)) {
                self.accepted.fixed.push(fixed);
            } else if let Some(reasons) = blocked.get(&slot).filter(|_| refused) {
                for reason in reasons {
                    self.audit.concern(reason.clone());
                }
            } else {
                leftovers.entry(slot.0).or_default().entry(slot.1).or_default().insert(check);
            }
        }
    }
}
