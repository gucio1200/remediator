use serde_json::{Map, Value};

use super::audit::{self, POST_RENDERERS};
use super::{CONTAINER_LISTS, CORRECTION_TITLE, RELEASE_TITLE, WORKLOAD_TITLE, body, release_body};
use crate::api::{Candidate, ProposalSpec, ValueChange};

const SECCOMP: &str = "seccompProfile";
const SECURITY_CONTEXT: &str = "securityContext";

pub fn without_seccomp(spec: &ProposalSpec) -> Option<ProposalSpec> {
    let candidates = spec.candidates();
    let trimmed: Vec<Candidate> = candidates.iter().map(|candidate| trimmed(&spec.title, candidate)).collect();
    if trimmed == candidates {
        return Some(spec.clone());
    }
    let mut kept: Vec<Candidate> = Vec::new();
    for candidate in trimmed {
        let empty = candidate.changes.is_empty() && candidate.replacements.is_empty() && candidate.files.is_empty();
        if !empty && !kept.iter().any(|known| same(known, &candidate)) {
            kept.push(candidate);
        }
    }
    let mut kept = kept.into_iter();
    let top = kept.next()?;
    Some(ProposalSpec { fallbacks: kept.collect(), ..spec.with_candidate(&top) })
}

fn trimmed(title: &str, candidate: &Candidate) -> Candidate {
    let changes: Vec<ValueChange> = candidate.changes.iter().filter_map(unprofiled).collect();
    if changes == candidate.changes {
        return candidate.clone();
    }
    let body = described(title, &changes).unwrap_or_else(|| candidate.body.clone());
    Candidate { body, changes, ..candidate.clone() }
}

pub fn profiled(spec: &ProposalSpec) -> bool {
    without_seccomp(spec).is_none_or(|policed| policed.candidates() != spec.candidates())
}

fn unprofiled(change: &ValueChange) -> Option<ValueChange> {
    if change.key.split(['.', '[']).any(|segment| segment == SECCOMP) {
        return None;
    }
    if !change.value.contains(SECCOMP) {
        return Some(change.clone());
    }
    if change.key != POST_RENDERERS {
        return None;
    }
    audit::rewrite_patch(&change.value, unprofile).map(|value| ValueChange { value, ..change.clone() })
}

fn unprofile(pod: &mut Map<String, Value>) -> bool {
    strip(pod);
    for list in CONTAINER_LISTS {
        let Some(containers) = pod.get_mut(list).and_then(Value::as_array_mut) else {
            continue;
        };
        containers.iter_mut().filter_map(Value::as_object_mut).for_each(strip);
        containers.retain(|container| container.as_object().is_some_and(|fields| fields.keys().any(|key| key != "name")));
        if containers.is_empty() {
            pod.remove(list);
        }
    }
    !pod.is_empty()
}

fn strip(object: &mut Map<String, Value>) {
    let Some(context) = object.get_mut(SECURITY_CONTEXT).and_then(Value::as_object_mut) else {
        return;
    };
    context.remove(SECCOMP);
    if context.is_empty() {
        object.remove(SECURITY_CONTEXT);
    }
}

fn described(title: &str, changes: &[ValueChange]) -> Option<String> {
    if changes.is_empty() {
        return None;
    }
    match title.strip_prefix(RELEASE_TITLE).or_else(|| title.strip_prefix(CORRECTION_TITLE)) {
        Some(name) => release_body(name, changes, changes).ok(),
        None => body(title.strip_prefix(WORKLOAD_TITLE)?, changes).ok(),
    }
}

fn same(left: &Candidate, right: &Candidate) -> bool {
    left.changes == right.changes && left.replacements == right.replacements && left.files == right.files
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "k8s/apps/monitoring/loki/app/helmrelease.yaml";
    const SIDECAR: &str = "spec.values.sidecar.securityContext";

    fn set(key: &str, value: &str) -> ValueChange {
        ValueChange { file: FILE.into(), document: None, key: key.into(), value: value.into(), reason: "test".into() }
    }

    fn renderer(pod: &str) -> ValueChange {
        let patch = format!(r#"{{"apiVersion":"apps/v1","kind":"StatefulSet","metadata":{{"name":"loki-backend"}},"spec":{{"template":{{"spec":{pod}}}}}}}"#);
        set(POST_RENDERERS, &format!(r#"{{kustomize: {{patches: [{{target: {{"kind":"StatefulSet","name":"loki-backend"}}, patch: '{patch}'}}]}}}}"#))
    }

    fn candidate(name: &str, changes: Vec<ValueChange>) -> Candidate {
        Candidate { name: name.into(), body: release_body("loki", &changes, &changes).unwrap(), changes, ..Candidate::default() }
    }

    fn spec(strict: Vec<ValueChange>, fallbacks: Vec<Candidate>) -> ProposalSpec {
        let top = candidate("strict", strict);
        let base = ProposalSpec { title: format!("{RELEASE_TITLE}loki"), branch: "remediation/monitoring-loki".into(), fallbacks, ..ProposalSpec::default() };
        ProposalSpec { fallbacks: base.fallbacks.clone(), ..base.with_candidate(&top) }
    }

    #[test]
    fn a_change_that_only_sets_seccomp_profiles_leaves_nothing() {
        let seccomp = set(&format!("{SIDECAR}.seccompProfile.type"), "RuntimeDefault");
        let raw = ValueChange { document: Some("Deployment/web".into()), key: "spec.template.spec.containers[name=app].securityContext.seccompProfile.type".into(), ..seccomp.clone() };
        let patched = renderer(r#"{"containers":[{"name":"loki","securityContext":{"seccompProfile":{"type":"RuntimeDefault"}}}]}"#);
        assert!(without_seccomp(&spec(vec![seccomp, raw, patched], Vec::new())).is_none());
    }

    #[test]
    fn mixed_changes_keep_everything_but_their_seccomp_profiles() {
        let escalation = set(&format!("{SIDECAR}.allowPrivilegeEscalation"), "false");
        let seccomp = set(&format!("{SIDECAR}.seccompProfile.type"), "RuntimeDefault");
        let profile_only = renderer(r#"{"containers":[{"name":"loki","securityContext":{"seccompProfile":{"type":"RuntimeDefault"}}}]}"#);
        let mixed = renderer(
            r#"{"automountServiceAccountToken":false,"containers":[{"name":"loki","securityContext":{"allowPrivilegeEscalation":false,"seccompProfile":{"type":"RuntimeDefault"}}}],"securityContext":{"seccompProfile":{"type":"RuntimeDefault"}}}"#,
        );
        let narrowed = renderer(r#"{"automountServiceAccountToken":false,"containers":[{"name":"loki","securityContext":{"allowPrivilegeEscalation":false}}]}"#);
        let added = set(&format!("{SIDECAR}.capabilities.add"), "[CHOWN, SETUID]");
        let fallbacks = vec![
            candidate("keep-startup-caps", vec![escalation.clone(), added.clone(), seccomp.clone()]),
            candidate("minimal", vec![seccomp.clone(), profile_only.clone()]),
            candidate("again", vec![escalation.clone(), seccomp.clone(), mixed.clone()]),
        ];
        let planned = spec(vec![seccomp, escalation.clone(), mixed, profile_only], fallbacks);

        let policed = without_seccomp(&planned).unwrap();
        let strict = vec![escalation.clone(), narrowed];
        assert_eq!((policed.candidate.as_str(), &policed.changes), ("strict", &strict));
        assert_eq!(policed.body, release_body("loki", &strict, &strict).unwrap());
        assert_eq!(policed.fallbacks, vec![candidate("keep-startup-caps", vec![escalation, added])]);
        assert_eq!((policed.title.as_str(), policed.branch.as_str()), (planned.title.as_str(), planned.branch.as_str()));
        for candidate in policed.candidates() {
            assert!(!candidate.body.contains("seccomp") && candidate.changes.iter().all(|change| !change.key.contains(SECCOMP) && !change.value.contains(SECCOMP)), "{candidate:?}");
        }
    }

    #[test]
    fn changes_without_seccomp_profiles_stay_as_planned() {
        let workload = ProposalSpec {
            title: format!("{WORKLOAD_TITLE}sonarr"),
            body: "Issue:\n- sonarr has security context settings to update\n".into(),
            changes: vec![set("spec.values.controllers.sonarr.containers.app.securityContext.readOnlyRootFilesystem", "true")],
            ..ProposalSpec::default()
        };
        let policed = without_seccomp(&workload).unwrap();
        assert_eq!((policed.candidates(), policed.candidate.as_str()), (workload.candidates(), ""));
        let first = set(&format!("{SIDECAR}.readOnlyRootFilesystem"), "true");
        let ladder = spec(vec![first.clone()], vec![candidate("minimal", vec![set(&format!("{SIDECAR}.capabilities.drop[+]"), "NET_RAW")])]);
        assert_eq!(without_seccomp(&ladder).unwrap().candidates(), ladder.candidates());
        let revert = ProposalSpec { title: "Revert \"Harden the Helm values of loki\"".into(), revert_of: Some(7), ..ProposalSpec::default() };
        assert_eq!(without_seccomp(&revert).unwrap().candidates(), revert.candidates());
        assert!(!profiled(&revert) && !profiled(&workload) && !profiled(&ladder));
        assert!(profiled(&spec(vec![set(&format!("{SIDECAR}.seccompProfile.type"), "RuntimeDefault"), first], Vec::new())));
    }
}
