use serde_json::{Map, Value, json};

use super::audit;
use crate::api::ValueChange;
use crate::tools::posture::normalize_capability;
use crate::tools::repo::Files;
use crate::tools::trial::STARTUP_CAPABILITIES;
use crate::tools::yamledit;

pub const STRICT: &str = "strict";
pub const KEEP_WRITABLE_ROOT: &str = "keep-writable-root";
pub const KEEP_STARTUP_CAPABILITIES: &str = "keep-startup-caps";
pub const MINIMAL: &str = "minimal";
const DROP: &str = "capabilities.drop";
const ADD: &str = "capabilities.add";
const SECCOMP: &str = "seccompProfile.type";
const READ_ONLY_ROOT: &str = "readOnlyRootFilesystem";
const ALL: &str = "ALL";
const NET_RAW: &str = "NET_RAW";
const CONTAINER_LISTS: [&str; 2] = ["initContainers", "containers"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rung {
    pub name: &'static str,
    pub changes: Vec<ValueChange>,
}

pub fn rungs(changes: &[ValueChange], files: &Files) -> Vec<Rung> {
    let mut rungs = vec![Rung { name: STRICT, changes: changes.to_vec() }];
    let writable = keep_writable(changes);
    let (startup, minimal) = (keep_startup(&writable, files), minimal(&writable, files));
    for (name, changes) in [(KEEP_WRITABLE_ROOT, writable), (KEEP_STARTUP_CAPABILITIES, startup), (MINIMAL, minimal)] {
        if !changes.is_empty() && rungs.iter().all(|rung| rung.changes != changes) {
            rungs.push(Rung { name, changes });
        }
    }
    rungs
}

fn items(text: &str) -> Vec<String> {
    serde_saphyr::from_str::<Vec<String>>(text).unwrap_or_default().iter().map(|item| normalize_capability(item)).collect()
}

fn flow(items: &[String]) -> String {
    format!("[{}]", items.join(", "))
}

fn current(files: &Files, change: &ValueChange, key: &str) -> Vec<String> {
    files.get(&change.file).and_then(|content| yamledit::get(content, change.document.as_deref(), key)).map(|text| items(&text)).unwrap_or_default()
}

fn drops_all(change: &ValueChange) -> bool {
    change.key.ends_with(DROP) && items(&change.value).iter().any(|item| item == ALL)
}

fn sibling(drop: &ValueChange, add: &ValueChange) -> bool {
    drop.file == add.file && drop.document == add.document && drop.key.strip_suffix(DROP).is_some_and(|base| add.key.strip_suffix(ADD) == Some(base))
}

fn startup(existing: &[String]) -> Vec<String> {
    let mut added = existing.to_vec();
    added.extend(STARTUP_CAPABILITIES.iter().map(|capability| capability.to_string()).filter(|capability| !existing.contains(capability)));
    added
}

fn keep_writable(changes: &[ValueChange]) -> Vec<ValueChange> {
    let mut kept = Vec::new();
    for change in changes {
        if !audit::is_patch(change) {
            kept.extend((!change.key.ends_with(READ_ONLY_ROOT)).then(|| change.clone()));
            continue;
        }
        let mut emptied = false;
        let rewritten = audit::rewrite_patch(&change.value, |pod| {
            let released = release(pod);
            emptied = pod.is_empty();
            released
        });
        if !emptied {
            kept.push(ValueChange { value: rewritten.unwrap_or_else(|| change.value.clone()), ..change.clone() });
        }
    }
    kept
}

fn keep_startup(changes: &[ValueChange], files: &Files) -> Vec<ValueChange> {
    let mut kept = Vec::new();
    let mut widened = false;
    for change in changes {
        if audit::is_patch(change) {
            match audit::rewrite_patch(&change.value, widen) {
                Some(value) => {
                    kept.push(ValueChange { value, ..change.clone() });
                    widened = true;
                }
                None => kept.push(change.clone()),
            }
            continue;
        }
        if changes.iter().any(|drop| drops_all(drop) && sibling(drop, change)) {
            continue;
        }
        kept.push(change.clone());
        if !drops_all(change) {
            continue;
        }
        let Some(base) = change.key.strip_suffix(DROP) else {
            continue;
        };
        let key = format!("{base}{ADD}");
        let existing = match changes.iter().find(|add| sibling(change, add)) {
            Some(add) => items(&add.value),
            None => current(files, change, &key),
        };
        kept.push(ValueChange { file: change.file.clone(), document: change.document.clone(), key, value: flow(&startup(&existing)), reason: change.reason.clone() });
        widened = true;
    }
    if widened { kept } else { Vec::new() }
}

fn minimal(changes: &[ValueChange], files: &Files) -> Vec<ValueChange> {
    let mut kept = Vec::new();
    for change in changes {
        if audit::is_patch(change) {
            if let Some(value) = audit::rewrite_patch(&change.value, narrow) {
                kept.push(ValueChange { value, ..change.clone() });
            }
        } else if change.key.ends_with(SECCOMP) {
            kept.push(change.clone());
        } else if change.key.ends_with(DROP) && !current(files, change, &change.key).iter().any(|item| item == NET_RAW || item == ALL) {
            kept.push(ValueChange { key: format!("{}[+]", change.key), value: NET_RAW.into(), ..change.clone() });
        }
    }
    kept
}

fn listed(value: Option<&Value>) -> Vec<String> {
    value.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(normalize_capability).collect()
}

fn widen(pod: &mut Map<String, Value>) -> bool {
    let mut widened = false;
    for list in CONTAINER_LISTS {
        for container in pod.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
            let Some(capabilities) = container.pointer_mut("/securityContext/capabilities").and_then(Value::as_object_mut) else {
                continue;
            };
            if !listed(capabilities.get("drop")).iter().any(|item| item == ALL) {
                continue;
            }
            let existing = listed(capabilities.get("add"));
            let added = startup(&existing);
            if added.len() > existing.len() {
                capabilities.insert("add".into(), json!(added));
                widened = true;
            }
        }
    }
    widened
}

fn release(pod: &mut Map<String, Value>) -> bool {
    let mut released = false;
    for list in CONTAINER_LISTS {
        let Some(containers) = pod.get_mut(list).and_then(Value::as_array_mut) else {
            continue;
        };
        containers.retain_mut(|container| {
            let Some(context) = container.get_mut("securityContext").and_then(Value::as_object_mut) else {
                return true;
            };
            released |= context.remove(READ_ONLY_ROOT).is_some();
            !context.is_empty()
        });
        if containers.is_empty() {
            pod.remove(list);
        }
    }
    released
}

fn narrow(pod: &mut Map<String, Value>) -> bool {
    let mut narrowed = Map::new();
    if let Some(seccomp) = pod.get("securityContext").and_then(|context| context.get("seccompProfile")) {
        narrowed.insert("securityContext".into(), json!({"seccompProfile": seccomp}));
    }
    for list in CONTAINER_LISTS {
        let mut kept = Vec::new();
        for container in pod.get(list).and_then(Value::as_array).into_iter().flatten() {
            let mut context = Map::new();
            if let Some(seccomp) = container.pointer("/securityContext/seccompProfile") {
                context.insert("seccompProfile".into(), seccomp.clone());
            }
            if container.pointer("/securityContext/capabilities/drop").is_some() {
                context.insert("capabilities".into(), json!({"drop": [NET_RAW]}));
            }
            if let Some(name) = container.get("name").filter(|_| !context.is_empty()) {
                kept.push(json!({"name": name, "securityContext": context}));
            }
        }
        if !kept.is_empty() {
            narrowed.insert(list.into(), Value::Array(kept));
        }
    }
    if narrowed.is_empty() {
        return false;
    }
    *pod = narrowed;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "k8s/apps/store/shop/app/helmrelease.yaml";
    const CONTAINER: &str = "spec.values.controllers.shop.containers.app.securityContext";

    fn change(key: &str, value: &str) -> ValueChange {
        ValueChange { file: FILE.into(), document: None, key: format!("{CONTAINER}.{key}"), value: value.into(), reason: "test".into() }
    }

    fn files(security: &str) -> Files {
        let content = format!(
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            securityContext:\n{security}"
        );
        Files::from([(FILE.to_string(), content)])
    }

    fn named(rungs: &[Rung]) -> Vec<(&'static str, Vec<(String, String)>)> {
        rungs
            .iter()
            .map(|rung| (rung.name, rung.changes.iter().map(|change| (change.key.trim_start_matches(CONTAINER).trim_start_matches('.').to_string(), change.value.clone())).collect()))
            .collect()
    }

    fn pairs(items: &[(&str, &str)]) -> Vec<(String, String)> {
        items.iter().map(|(key, value)| (key.to_string(), value.to_string())).collect()
    }

    #[test]
    fn dropping_all_capabilities_climbs_down_to_startup_capabilities_and_then_to_net_raw() {
        let strict = vec![change("allowPrivilegeEscalation", "false"), change("capabilities.drop", "[ALL]"), change("seccompProfile.type", "RuntimeDefault")];
        let rungs = rungs(&strict, &files("              runAsUser: 0\n"));
        assert_eq!(
            named(&rungs),
            vec![
                (STRICT, pairs(&[("allowPrivilegeEscalation", "false"), ("capabilities.drop", "[ALL]"), ("seccompProfile.type", "RuntimeDefault")])),
                (
                    KEEP_STARTUP_CAPABILITIES,
                    pairs(&[
                        ("allowPrivilegeEscalation", "false"),
                        ("capabilities.drop", "[ALL]"),
                        ("capabilities.add", "[CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]"),
                        ("seccompProfile.type", "RuntimeDefault"),
                    ])
                ),
                (MINIMAL, pairs(&[("capabilities.drop[+]", "NET_RAW"), ("seccompProfile.type", "RuntimeDefault")])),
            ]
        );
    }

    #[test]
    fn capabilities_already_added_stay_and_existing_drops_are_respected() {
        let strict = vec![change("capabilities.drop", "[ALL]"), change("capabilities.add", "[NET_BIND_SERVICE]")];
        let laddered = rungs(&strict, &files("              capabilities:\n                drop: [NET_RAW]\n"));
        assert_eq!(
            named(&laddered),
            vec![
                (STRICT, pairs(&[("capabilities.drop", "[ALL]"), ("capabilities.add", "[NET_BIND_SERVICE]")])),
                (KEEP_STARTUP_CAPABILITIES, pairs(&[("capabilities.drop", "[ALL]"), ("capabilities.add", "[NET_BIND_SERVICE, CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]")])),
            ]
        );
        let existing = rungs(&[change("capabilities.drop", "[ALL]")], &files("              capabilities:\n                add:\n                  - NET_ADMIN\n"));
        assert_eq!(existing[1].changes[1].value, "[NET_ADMIN, CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]");
    }

    #[test]
    fn changes_without_capabilities_or_seccomp_have_a_single_rung() {
        let strict = vec![change("readOnlyRootFilesystem", "true")];
        assert_eq!(named(&rungs(&strict, &files("              runAsUser: 568\n"))), vec![(STRICT, pairs(&[("readOnlyRootFilesystem", "true")]))]);
        let seccomp = vec![change("seccompProfile.type", "RuntimeDefault")];
        assert_eq!(rungs(&seccomp, &files("              runAsUser: 568\n")).len(), 1);
    }

    #[test]
    fn a_root_that_cannot_become_read_only_leaves_the_other_settings_in_place() {
        let strict = vec![change("readOnlyRootFilesystem", "true"), change("capabilities.drop", "[ALL]")];
        let rungs = rungs(&strict, &files("              runAsUser: 0\n"));
        assert_eq!(
            named(&rungs),
            vec![
                (STRICT, pairs(&[("readOnlyRootFilesystem", "true"), ("capabilities.drop", "[ALL]")])),
                (KEEP_WRITABLE_ROOT, pairs(&[("capabilities.drop", "[ALL]")])),
                (KEEP_STARTUP_CAPABILITIES, pairs(&[("capabilities.drop", "[ALL]"), ("capabilities.add", "[CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID]")])),
                (MINIMAL, pairs(&[("capabilities.drop[+]", "NET_RAW")])),
            ]
        );
    }

    #[test]
    fn a_patch_loses_only_its_read_only_root() {
        let patch = |containers: &str| {
            let body = format!(r#"{{"apiVersion":"apps/v1","kind":"Deployment","metadata":{{"name":"web"}},"spec":{{"template":{{"spec":{{"containers":[{containers}]}}}}}}}}"#);
            let value = format!("{{kustomize: {{patches: [{{target: {{\"kind\":\"Deployment\",\"name\":\"web\"}}, patch: '{body}'}}]}}}}");
            ValueChange { file: FILE.into(), document: None, key: "spec.postRenderers[+]".into(), value, reason: "test".into() }
        };
        let mixed = patch(r#"{"name":"app","securityContext":{"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true}},{"name":"helper","securityContext":{"readOnlyRootFilesystem":true}}"#);
        let laddered = rungs(&[mixed], &files("              runAsUser: 568\n"));
        assert_eq!(laddered.iter().map(|rung| rung.name).collect::<Vec<_>>(), [STRICT, KEEP_WRITABLE_ROOT]);
        assert_eq!(audit::describe_patch(&laddered[1].changes[0].value).unwrap().2, ["allowPrivilegeEscalation to false for app"]);
        let only = patch(r#"{"name":"app","securityContext":{"readOnlyRootFilesystem":true}}"#);
        assert_eq!(rungs(&[only], &files("              runAsUser: 568\n")).len(), 1);
    }

    #[test]
    fn post_renderer_patches_are_widened_and_narrowed() {
        let patch = r#"{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"web"},"spec":{"template":{"spec":{"automountServiceAccountToken":false,"containers":[{"name":"app","securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}}}]}}}}"#;
        let value = format!("{{kustomize: {{patches: [{{target: {{\"kind\":\"Deployment\",\"name\":\"web\"}}, patch: '{patch}'}}]}}}}");
        let strict = vec![ValueChange { file: FILE.into(), document: None, key: "spec.postRenderers[+]".into(), value, reason: "test".into() }];
        let rungs = rungs(&strict, &files("              runAsUser: 568\n"));
        let names: Vec<&str> = rungs.iter().map(|rung| rung.name).collect();
        assert_eq!(names, vec![STRICT, KEEP_STARTUP_CAPABILITIES, MINIMAL]);
        let described = |rung: &Rung| audit::describe_patch(&rung.changes[0].value).unwrap().2;
        assert!(described(&rungs[1]).contains(&"capabilities.add to [CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID] for app".to_string()));
        assert_eq!(described(&rungs[2]), vec!["capabilities.drop to [NET_RAW] for app".to_string(), "seccompProfile.type to RuntimeDefault for app".to_string()]);
    }
}
