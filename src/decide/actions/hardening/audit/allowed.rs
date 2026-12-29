use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::candidates::{Candidate, Shape};
use super::effect::Effect;
use super::ids::{Ids, common_id};
use super::probe::Probed;
use super::render::Rendered;
use super::{Slot, Subject};
use crate::api::{AllowedKey, KeyScope};

pub fn allowed_keys(subject: &Subject<'_>, probes: &[Probed], baseline: &Rendered, ids: &BTreeMap<Slot, Ids>) -> Vec<AllowedKey> {
    let touches = |effect: &Effect| subject.scope.is_none_or(|scope| effect.workloads.contains(scope));
    let mut scoped = Vec::new();
    for probed in probes.iter().filter(|probed| probed.spot.is_ok()) {
        let Some(effect) = probed.effect.as_ref().filter(|effect| touches(effect)) else {
            continue;
        };
        if let Some(scope) = key_scope(&probed.candidate, effect) {
            scoped.push((probed, effect, scope));
        }
    }
    let facet = |scope: KeyScope, wanted: KeyScope| scope == wanted || (scope == KeyScope::CommonSecurityContext && matches!(wanted, KeyScope::PodSecurityContext | KeyScope::ContainerSecurityContext));
    let pod_user = |slot: &Slot| {
        matches!(ids.get(slot), Some(Ids::User(_))) || baseline.workload(&slot.0).is_some_and(|workload| workload.pod.pointer("/securityContext/runAsUser").is_some_and(Value::is_number))
    };
    let mut allowed = BTreeSet::new();
    for (probed, effect, scope) in &scoped {
        let Ok(spot) = &probed.spot else {
            continue;
        };
        let wanted = match scope {
            KeyScope::CommonSecurityContext => vec![KeyScope::PodSecurityContext, KeyScope::ContainerSecurityContext],
            other => vec![*other],
        };
        let replaced = probed.shared
            && wanted.iter().all(|want| scoped.iter().any(|(other, others, theirs)| !other.shared && facet(*theirs, *want) && effect.workloads.is_subset(&others.workloads)));
        if !replaced {
            let contexts = matches!(scope, KeyScope::PodSecurityContext | KeyScope::ContainerSecurityContext | KeyScope::CommonSecurityContext);
            let run_as_id = common_id(ids, &effect.contexts).filter(|_| contexts && (!effect.pod || effect.contexts.iter().all(pod_user)));
            allowed.insert(AllowedKey { file: spot.file.clone(), document: spot.document.clone(), key: spot.key.clone(), scope: *scope, run_as_id });
        }
    }
    allowed.into_iter().collect()
}

fn key_scope(candidate: &Candidate, effect: &Effect) -> Option<KeyScope> {
    match candidate.shape {
        Shape::Context if effect.extra && !candidate.toggled => None,
        Shape::Context if effect.pod && effect.container => Some(KeyScope::CommonSecurityContext),
        Shape::Context if effect.pod => Some(KeyScope::PodSecurityContext),
        Shape::Context if effect.container => Some(KeyScope::ContainerSecurityContext),
        Shape::PodField if effect.field && !effect.extra => Some(KeyScope::PodField),
        _ => None,
    }
}
