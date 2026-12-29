use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use kube::ResourceExt;
use kube::api::ListParams;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tracing::warn;

use crate::api::{RejectedChange, Rejection, Remediation, RemediationStatus, Transition};
use crate::context::Context;
use crate::modules::forges::{Forge, MergedFile, Refused};
use crate::modules::platforms::release;
use crate::tools::repo::Files;

pub const REFRESHED: &str = "The operator checked this change again and has nothing left to propose here, so it closes this pull request.";
pub const WITHDRAWN: &str = "The operator tried this change in the cluster next to the current version and could not confirm that the workload keeps running with it, so it withdraws this pull request.";
pub const INVALID: &str = "The operator rendered this change and found manifests that Kubernetes would reject, so it withdraws this pull request.";
pub const UNNEEDED: &str = "The nodes already apply the default seccomp profile, so nothing is left to change";
pub const APPLIED: &str = "The repository already has this change, so nothing is left to change";
pub const DROPPED: &str = "The remediation no longer proposes this change";
const VALUE_LIMIT: usize = 200;
const WITHDRAWALS: [&str; 6] = [WITHDRAWN, INVALID, UNNEEDED, APPLIED, DROPPED, REFRESHED];
const CLOSED: (&str, &str) = (" was closed, option ", " will not be proposed again");
const DIGEST: &str = "sha256:";

type Place = (Option<String>, String);
type Settings = BTreeMap<Place, BTreeSet<String>>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Closing {
    Unread,
    Withdrawn,
    Rejected(Rejection),
}

impl Closing {
    pub fn covers(&self, option: &str) -> bool {
        match self {
            Closing::Unread => true,
            Closing::Withdrawn => false,
            Closing::Rejected(rejection) => made(option, &rejection.changes),
        }
    }
}

pub fn owed(status: &RemediationStatus) -> bool {
    status.rejections.is_none() && !status.rejected.is_empty()
}

pub async fn read(forge: &dyn Forge, branch: &str, number: u64) -> Result<Closing> {
    let closed = match forge.closed(branch, number, &WITHDRAWALS).await {
        Ok(closed) => closed,
        Err(error) if error.downcast_ref::<Refused>().is_some() => {
            warn!(branch, "what closed PR #{number} changed cannot be read: {error:#}");
            None
        }
        Err(error) => return Err(error.context(format!("read what closed PR #{number} changed"))),
    };
    let Some(closed) = closed else {
        return Ok(Closing::Unread);
    };
    if !closed.declined {
        return Ok(Closing::Withdrawn);
    }
    Ok(Closing::Rejected(Rejection { pull_request: number, changes: made_in(&closed.files) }))
}

fn made_in(files: &[MergedFile]) -> Vec<RejectedChange> {
    files.iter().flat_map(|file| changes(&file.path, file.before.as_deref().unwrap_or_default(), file.after.as_deref().unwrap_or_default())).collect()
}

pub fn applied(files: &[MergedFile], base: &Files) -> bool {
    let changes = made_in(files);
    let now = changes.iter().map(|change| (&change.file, base.get(&change.file).map(|text| settings(text)).unwrap_or_default())).collect();
    !changes.is_empty() && changes.iter().all(|change| holds(&now, change))
}

pub async fn look_up(forge: &dyn Forge, branch: &str) -> Result<BTreeMap<u64, Closing>> {
    let mut found = BTreeMap::new();
    for number in forge.unmerged(branch).await? {
        found.insert(number, read(forge, branch, number).await?);
    }
    Ok(found)
}

pub fn recorded(closings: BTreeMap<u64, Closing>) -> Vec<Rejection> {
    closings
        .into_values()
        .filter_map(|closing| match closing {
            Closing::Rejected(rejection) => Some(rejection),
            Closing::Unread | Closing::Withdrawn => None,
        })
        .collect()
}

pub fn mistaken(history: &[Transition], closings: &BTreeMap<u64, Closing>) -> Vec<(u64, String)> {
    let named: Vec<(u64, &str)> = history.iter().filter_map(|entry| named(&entry.message)).collect();
    let covered = |option: &str| named.iter().any(|(number, other)| *other == option && closings.get(number).is_none_or(|closing| closing.covers(option)));
    named.iter().filter(|(_, option)| !covered(option)).map(|(number, option)| (*number, option.to_string())).collect()
}

fn named(message: &str) -> Option<(u64, &str)> {
    let (pull, rest) = message.split_once(CLOSED.0)?;
    Some((pull.rsplit_once("PR #")?.1.parse().ok()?, rest.strip_suffix(CLOSED.1)?))
}

fn made(option: &str, changes: &[RejectedChange]) -> bool {
    let (kind, version) = option.split_once(':').unwrap_or((option, ""));
    let mut values = changes.iter().flat_map(|change| &change.values);
    match kind {
        _ if changes.is_empty() => true,
        "bump" | "patch" | "override" | "chart" => values.any(|value| value.contains(version) || value.contains(DIGEST)),
        _ => true,
    }
}

pub async fn repeated(ctx: &Context, forge: &dyn Forge, branch_prefix: &str, base: &Files, changed: &Files) -> Result<Option<u64>> {
    let remediations = ctx.api::<Remediation>().list(&ListParams::default()).await.context("list the remediations with closed pull requests")?;
    let mut rejections = Vec::new();
    for remediation in remediations.items {
        let name = remediation.name_any();
        let status = remediation.status.unwrap_or_default();
        if !owed(&status) {
            rejections.extend(status.rejections.unwrap_or_default());
            continue;
        }
        match look_up(forge, &format!("{branch_prefix}{name}")).await {
            Ok(closings) => rejections.extend(recorded(closings)),
            Err(error) if error.downcast_ref::<Refused>().is_some() => warn!(remediation = %name, "its closed pull requests cannot be compared with the change: {error:#}"),
            Err(error) => return Err(error.context(format!("compare the change with the closed pull requests of {name}"))),
        }
    }
    Ok(matching(&rejections, base, changed))
}

fn matching(rejections: &[Rejection], base: &Files, changed: &Files) -> Option<u64> {
    let touched: Vec<&Rejection> = rejections.iter().filter(|rejection| rejection.changes.iter().any(|change| changed.contains_key(&change.file))).collect();
    let (mut before, mut after) = (BTreeMap::new(), BTreeMap::new());
    for path in touched.iter().flat_map(|rejection| &rejection.changes).map(|change| &change.file) {
        before.entry(path).or_insert_with(|| base.get(path).map(|text| settings(text)).unwrap_or_default());
        after.entry(path).or_insert_with(|| changed.get(path).or_else(|| base.get(path)).map(|text| settings(text)).unwrap_or_default());
    }
    touched
        .into_iter()
        .filter(|rejection| rejection.changes.iter().all(|change| holds(&after, change)) && rejection.changes.iter().any(|change| !holds(&before, change)))
        .map(|rejection| rejection.pull_request)
        .max()
}

fn holds(files: &BTreeMap<&String, Settings>, change: &RejectedChange) -> bool {
    let place = (change.document.clone(), change.key.clone());
    let set = files.get(&change.file).and_then(|settings| settings.get(&place));
    let has = |value: &String| set.is_some_and(|values| values.contains(value));
    change.values.iter().all(has) && !change.removed.iter().any(has)
}

fn changes(file: &str, before: &str, after: &str) -> Vec<RejectedChange> {
    let (before, after) = (settings(before), settings(after));
    let places: BTreeSet<&Place> = before.keys().chain(after.keys()).collect();
    let mut found = Vec::new();
    for place in places {
        let (old, new) = (before.get(place).cloned().unwrap_or_default(), after.get(place).cloned().unwrap_or_default());
        let values: Vec<String> = new.difference(&old).cloned().collect();
        let removed: Vec<String> = if values.is_empty() { old.difference(&new).filter(|value| !blank(value)).cloned().collect() } else { Vec::new() };
        if !(values.is_empty() && removed.is_empty()) {
            let (document, key) = place.clone();
            found.push(RejectedChange { file: file.to_string(), document, key, values, removed });
        }
    }
    found
}

fn blank(value: &str) -> bool {
    matches!(value, "{}" | "null")
}

fn settings(text: &str) -> Settings {
    let documents = release::documents(text);
    let alone = documents.len() == 1;
    let mut found = Settings::new();
    for (index, document) in documents.iter().enumerate() {
        let name = match (release::text(document, "/kind"), release::text(document, "/metadata/name")) {
            (Some(kind), Some(name)) => Some(format!("{kind}/{name}")),
            _ => (!alone).then(|| format!("#{}", index + 1)),
        };
        let mut values = BTreeMap::new();
        collect(document, "", &mut values);
        found.extend(values.into_iter().map(|(key, values)| ((name.clone(), key), values)));
    }
    found
}

fn collect(value: &Value, key: &str, found: &mut BTreeMap<String, BTreeSet<String>>) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (name, child) in map {
                let step = release::dotted(&[name]);
                let path = if key.is_empty() { step } else { format!("{key}.{step}") };
                collect(child, &path, found);
            }
        }
        Value::Array(items) => {
            if items.is_empty() {
                found.entry(key.to_string()).or_default();
            }
            for item in items {
                match identity(item) {
                    Some(identity) => {
                        let mut own = BTreeMap::new();
                        collect(item, &format!("{key}[{identity}]"), &mut own);
                        found.extend(own);
                    }
                    None if item.is_object() => collect(item, &format!("{key}[]"), found),
                    None => collect(item, key, found),
                }
            }
        }
        Value::String(text) => match patch(key, text) {
            Some(patch) => collect(&patch, key, found),
            None => note(key, text.clone(), found),
        },
        other => note(key, other.to_string(), found),
    }
}

fn note(key: &str, text: String, found: &mut BTreeMap<String, BTreeSet<String>>) {
    let value = if text.chars().count() <= VALUE_LIMIT { text } else { format!("sha256:{}", hex::encode(Sha256::digest(text.as_bytes()))) };
    found.entry(key.to_string()).or_default().insert(value);
}

fn identity(item: &Value) -> Option<String> {
    match (release::text(item, "/name"), release::text(item, "/target/kind"), release::text(item, "/target/name")) {
        (Some(name), _, _) => Some(format!("name={name}")),
        (None, Some(kind), Some(name)) => Some(format!("target={kind}/{name}")),
        _ => None,
    }
}

fn patch(key: &str, text: &str) -> Option<Value> {
    if key != "patch" && !key.ends_with(".patch") {
        return None;
    }
    serde_saphyr::from_str::<Value>(text).ok().filter(|patch| patch.is_object() || patch.is_array())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "k8s/apps/store/shop/app/helmrelease.yaml";
    const CONTAINER: &str = "spec.values.controllers.shop.containers.app.securityContext";

    fn release(security: &str) -> String {
        let indented: String = security.lines().map(|line| format!("              {line}\n")).collect();
        format!(
            "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: shop\nspec:\n  values:\n    controllers:\n      shop:\n        containers:\n          app:\n            image:\n              tag: 4.0.11\n            securityContext:\n{indented}"
        )
    }

    fn change(field: &str, values: &[&str]) -> RejectedChange {
        let values = values.iter().map(|value| value.to_string()).collect();
        RejectedChange { file: FILE.into(), document: Some("HelmRelease/shop".into()), key: format!("{CONTAINER}.{field}"), values, removed: Vec::new() }
    }

    fn without(field: &str, removed: &[&str]) -> RejectedChange {
        RejectedChange { removed: removed.iter().map(|value| value.to_string()).collect(), ..change(field, &[]) }
    }

    fn files(text: &str) -> Files {
        [(FILE.to_string(), text.to_string())].into()
    }

    fn rejection(number: u64, changes: Vec<RejectedChange>) -> Rejection {
        Rejection { pull_request: number, changes }
    }

    #[test]
    fn a_change_reads_the_same_in_every_yaml_form() {
        let before = release("capabilities:\n  add:\n    - NET_BIND_SERVICE");
        let expected = vec![change("allowPrivilegeEscalation", &["false"]), change("capabilities.drop", &["ALL"])];
        for drop in ["drop: ALL", "drop: [ALL]", "drop: [\"ALL\"]", "drop:\n  - ALL", "drop:\n  - 'ALL'\n  - ALL"] {
            let drop = drop.replace('\n', "\n  ");
            for escalation in ["false", "\"false\""] {
                let after = release(&format!("capabilities:\n  add: [NET_BIND_SERVICE]\n  {drop}\nallowPrivilegeEscalation: {escalation}"));
                assert_eq!(changes(FILE, &before, &after), expected, "{after}");
            }
        }
        let sorted = release("capabilities:\n  add: [SETUID, CHOWN, NET_BIND_SERVICE]");
        assert_eq!(changes(FILE, &before, &sorted), vec![change("capabilities.add", &["CHOWN", "SETUID"])]);
        assert_eq!(changes(FILE, &before, &release("capabilities:\n  add: [CHOWN]")), vec![change("capabilities.add", &["CHOWN"])]);
        assert_eq!(changes(FILE, &before, &release("capabilities:\n  add: []")), vec![without("capabilities.add", &["NET_BIND_SERVICE"])]);
        assert_eq!(changes(FILE, &before, &release("capabilities: {}")), vec![change("capabilities", &["{}"]), without("capabilities.add", &["NET_BIND_SERVICE"])]);
        assert_eq!(changes(FILE, &before, &before), Vec::new());
        for empty in ["capabilities: {}", "capabilities:"] {
            assert_eq!(changes(FILE, &release(empty), &release("capabilities:\n  drop: ALL")), vec![change("capabilities.drop", &["ALL"])]);
        }
    }

    #[test]
    fn lists_count_by_the_values_the_closed_pull_request_added_or_removed() {
        let repeats = |before: &str, closed: &str, base: &str, proposed: &str| {
            let [before, closed, base, proposed] = [before, closed, base, proposed].map(|capabilities| release(&format!("capabilities: {capabilities}\nprivileged: false")));
            matching(&[rejection(5, changes(FILE, &before, &closed))], &files(&base), &files(&proposed)).is_some()
        };
        assert!(repeats("{}", "{drop: [ALL]}", "{}", "{drop: [NET_RAW, ALL]}"));
        assert!(repeats("{}", "{drop: [ALL]}", "{drop: [MKNOD]}", "{drop: [MKNOD, ALL]}"));
        assert!(repeats("{drop: [MKNOD]}", "{drop: [ALL]}", "{drop: [MKNOD]}", "{drop: [MKNOD, ALL]}"));
        assert!(repeats("{drop: [MKNOD]}", "{drop: [MKNOD, NET_RAW]}", "{}", "{drop: NET_RAW}"));
        assert!(!repeats("{}", "{drop: [ALL]}", "{}", "{drop: [NET_RAW]}"));
        assert!(!repeats("{}", "{drop: [NET_RAW]}", "{}", "{drop: [ALL]}"));
        assert!(!repeats("{}", "{drop: [NET_RAW, MKNOD]}", "{}", "{drop: [NET_RAW]}"));
        assert!(!repeats("{}", "{drop: [ALL]}", "{drop: [ALL]}", "{drop: [ALL, NET_RAW]}"));

        assert!(repeats("{add: [SYS_ADMIN]}", "{add: []}", "{add: [SYS_ADMIN]}", "{add: [], drop: [ALL]}"));
        assert!(repeats("{add: [SYS_ADMIN, CHOWN]}", "{add: [CHOWN]}", "{add: [SYS_ADMIN, CHOWN]}", "{drop: [ALL]}"));
        assert!(!repeats("{add: [SYS_ADMIN]}", "{add: [], drop: [ALL]}", "{add: [SYS_ADMIN]}", "{add: [SYS_ADMIN], drop: [ALL]}"));
        assert!(!repeats("{add: [SYS_ADMIN]}", "{add: []}", "{}", "{drop: [ALL]}"));

        let resources = |items: &str| format!("kind: Kustomization\nresources: [{items}]\n");
        let closed = [rejection(5, changes(FILE, &resources("a.yaml"), &resources("a.yaml, c.yaml")))];
        assert_eq!(matching(&closed, &files(&resources("a.yaml, b.yaml")), &files(&resources("a.yaml, b.yaml, c.yaml"))), Some(5));
        assert_eq!(matching(&closed, &files(&resources("a.yaml")), &files(&resources("a.yaml, b.yaml"))), None);
    }

    #[test]
    fn items_are_told_apart_by_their_name_or_target() {
        let manifest = |containers: &str, volumes: &str| format!("kind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n      containers:{containers}\n      volumes:{volumes}\n");
        let before = manifest(" [{name: app, securityContext: {privileged: true}}, {name: proxy}]", " []");
        let after = manifest(" [{name: proxy, securityContext: {privileged: false}}, {name: app, securityContext: {privileged: true}}]", " [{name: tmp, emptyDir: {}}]");
        let found: Vec<(String, Vec<String>)> = changes(FILE, &before, &after).into_iter().map(|change| (change.key, change.values)).collect();
        let set = |key: &str, value: &str| (format!("spec.template.spec.{key}"), vec![value.to_string()]);
        assert_eq!(found, [set("containers[name=proxy].securityContext.privileged", "false"), set("volumes[name=tmp].emptyDir", "{}"), set("volumes[name=tmp].name", "tmp")]);

        let patch = |context: &str| format!("    - kustomize:\n        patches:\n          - target: {{kind: Deployment, name: web}}\n            patch: '{{\"spec\":{{\"template\":{{\"spec\":{{\"containers\":[{{\"name\":\"app\",\"securityContext\":{context}}}]}}}}}}}}'\n");
        let release = |patches: &str| format!("kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  postRenderers:\n{patches}");
        let bare = "kind: HelmRelease\nmetadata:\n  name: web\nspec:\n  interval: 1h\n";
        let rejected = changes(FILE, bare, &release(&patch("{\"capabilities\":{\"drop\":[\"ALL\"]}}")));
        let drop = rejected.iter().find(|change| change.key.ends_with("capabilities.drop")).map(|change| (change.key.as_str(), change.values.clone()));
        let key = "spec.postRenderers[].kustomize.patches[target=Deployment/web].patch.spec.template.spec.containers[name=app].securityContext.capabilities.drop";
        assert_eq!(drop, Some((key, vec!["ALL".to_string()])));
        let closed = [rejection(5, rejected)];
        let wider = patch("{\"capabilities\":{\"drop\":[\"ALL\"]},\"privileged\":false}");
        assert_eq!(matching(&closed, &files(bare), &files(&release(&wider))), Some(5));
        let narrower = patch("{\"capabilities\":{\"drop\":[\"NET_RAW\"]},\"privileged\":false}");
        assert_eq!(matching(&closed, &files(bare), &files(&release(&narrower))), None);
        assert_eq!(matching(&closed, &files(&release(&narrower)), &files(&release(&format!("{narrower}{wider}")))), Some(5));
    }

    #[test]
    fn a_change_is_applied_once_the_base_branch_has_all_of_it() {
        let bare = release("allowPrivilegeEscalation: false");
        let dropped = release("allowPrivilegeEscalation: false\ncapabilities:\n  drop:\n    - ALL");
        let by_hand = release("allowPrivilegeEscalation: false\ncapabilities: {drop: ALL, add: [NET_RAW]}");
        let partly = release("allowPrivilegeEscalation: false\ncapabilities:\n  drop: [NET_RAW]");
        let file = |before: Option<&str>, after: Option<&str>| MergedFile { path: FILE.into(), before: before.map(Into::into), after: after.map(Into::into) };
        let change = [file(Some(&bare), Some(&dropped))];
        assert!(applied(&change, &files(&dropped)));
        assert!(applied(&change, &files(&by_hand)));
        for base in [files(&bare), files(&partly), Files::new()] {
            assert!(!applied(&change, &base), "{base:?}");
        }
        let added = MergedFile { path: "configmap.yaml".into(), before: None, after: Some("kind: ConfigMap\nmetadata:\n  name: shop\n".into()) };
        assert!(!applied(&[change[0].clone(), added], &files(&dropped)));
        assert!(applied(&[file(Some(&bare), None)], &Files::new()));
        assert!(!applied(&[file(Some(&bare), None)], &files(&bare)));
        assert!(!applied(&[file(Some(&bare), Some(&format!("{bare}# a note\n")))], &files(&bare)));
        assert!(!applied(&[], &files(&bare)));
    }

    #[test]
    fn documents_and_long_values_stay_apart() {
        let after = "kind: Service\nmetadata:\n  name: web\n  annotations:\n    reload.example.com/auto: true\n---\nport: 80\n";
        let before = "kind: Service\nmetadata:\n  name: web\n---\nport: 443\n";
        let found: Vec<(Option<String>, String)> = changes(FILE, before, after).into_iter().map(|change| (change.document, change.key)).collect();
        assert_eq!(found, [(Some("#2".to_string()), "port".to_string()), (Some("Service/web".to_string()), "metadata.annotations.\"reload.example.com/auto\"".to_string())]);
        let script = changes(FILE, "", &format!("run: {}\n", "a".repeat(VALUE_LIMIT + 1)));
        assert_eq!(script.len(), 1);
        assert!(script[0].values[0].starts_with("sha256:") && script[0].values[0].len() == 71, "{script:?}");
        assert_eq!(changes(FILE, "", &format!("run: {}\n", "a".repeat(VALUE_LIMIT)))[0].values, ["a".repeat(VALUE_LIMIT)]);
        assert!(changes(FILE, "", "a: [unclosed\n").is_empty());
    }

    #[test]
    fn only_a_change_with_every_rejected_setting_repeats_a_closed_pull_request() {
        let bare = release("capabilities:\n  add: [NET_BIND_SERVICE]");
        let escalation = release("capabilities:\n  add: [NET_BIND_SERVICE]\nallowPrivilegeEscalation: false");
        let both = release("capabilities:\n  add: [NET_BIND_SERVICE]\n  drop: [ALL]\nallowPrivilegeEscalation: false");
        let more = release("capabilities:\n  add: [NET_BIND_SERVICE]\n  drop: ALL\nallowPrivilegeEscalation: false\nprivileged: false");
        let other = release("capabilities:\n  add: [NET_BIND_SERVICE]\n  drop: [NET_RAW]\nallowPrivilegeEscalation: false");
        let closed = [rejection(5, changes(FILE, &bare, &both))];
        let repeats = |before: &str, after: &str| matching(&closed, &files(before), &files(after));
        assert_eq!(repeats(&bare, &both), Some(5));
        assert_eq!(repeats(&bare, &more), Some(5));
        assert_eq!(repeats(&bare, &escalation), None);
        assert_eq!(repeats(&bare, &other), None);
        assert_eq!(repeats(&escalation, &both), Some(5));
        assert_eq!(repeats(&both, &more), None);
        assert_eq!(matching(&closed, &files(&bare), &[("k8s/apps/store/orders/app/helmrelease.yaml".to_string(), both.clone())].into()), None);

        let narrow = [rejection(5, changes(FILE, &bare, &other))];
        assert_eq!(matching(&narrow, &files(&bare), &files(&both)), None);
        assert_eq!(matching(&[rejection(5, Vec::new())], &files(&bare), &files(&both)), None);
        let several = [rejection(8, changes(FILE, &bare, &both)), rejection(5, changes(FILE, &bare, &escalation)), rejection(9, changes(FILE, &bare, &other))];
        assert_eq!(matching(&several, &files(&bare), &files(&more)), Some(8));
    }

    #[test]
    fn a_rejected_option_must_be_in_its_closed_pull_request() {
        let set = |document: &str, value: &str| RejectedChange { document: Some(document.into()), values: vec![value.into()], ..change("tag", &[]) };
        let hardened = vec![change("capabilities.drop", &["ALL"])];
        let pinned = vec![set("HelmRelease/web", "1.2.3@sha256:0123")];
        let digest = vec![set("HelmRelease/web", "sha256:0123")];
        let cases = [
            ("bump:1.2.3", &Vec::new(), true),
            ("bump:1.2.3", &hardened, false),
            ("bump:1.2.3", &pinned, true),
            ("bump:1.2.3", &digest, true),
            ("bump:1.2.4", &vec![set("HelmRelease/web", "1.2.3")], false),
            ("patch:1.2.3", &vec![set("HelmRelease/web", "1.2.3-patched")], true),
            ("chart:4.5.6", &vec![set("OCIRepository/web", "4.5.6")], true),
            ("override:1.2.3", &hardened, false),
            ("harden:C-0211", &hardened, true),
            ("harden-review:seccomp", &pinned, true),
        ];
        for (option, changes, expected) in cases {
            assert_eq!(made(option, changes), expected, "{option} {changes:?}");
            assert_eq!(Closing::Rejected(rejection(5, changes.clone())).covers(option), expected);
            assert!(Closing::Unread.covers(option) && !Closing::Withdrawn.covers(option));
        }
    }

    #[test]
    fn only_rejections_no_named_pull_request_contains_are_mistaken() {
        let history = |messages: &[&str]| messages.iter().map(|message| Transition { message: message.to_string(), ..Transition::default() }).collect::<Vec<_>>();
        let hardened = Closing::Rejected(rejection(5, vec![change("capabilities.drop", &["ALL"])]));
        let closings: BTreeMap<u64, Closing> = [(5, hardened), (6, Closing::Withdrawn), (7, Closing::Unread)].into();
        let wrong = [
            ("PR #5 was closed, option bump:1.2.3 will not be proposed again", (5, "bump:1.2.3")),
            ("PR #5 was closed; PR #5 was closed, option bump:1.2.3 will not be proposed again", (5, "bump:1.2.3")),
            ("Policy now allows Hardening pull requests; PR #6 was closed, option harden:seccomp will not be proposed again", (6, "harden:seccomp")),
        ];
        for (message, (number, option)) in wrong {
            assert_eq!(mistaken(&history(&[message]), &closings), [(number, option.to_string())]);
            assert_eq!(mistaken(&history(&[message]), &BTreeMap::new()), []);
        }
        let right = [
            "PR #5 was closed, option harden:drop-capabilities will not be proposed again",
            "PR #5 was closed, its change will not be proposed again",
            "PR #7 was closed, option bump:1.2.3 will not be proposed again",
            "PR #8 was closed, option bump:1.2.3 will not be proposed again",
            "PR was closed, option bump:1.2.3 will not be proposed again",
            "PR #5 with an earlier change was closed, checking the findings again",
            "PR #5 was closed; No serious findings remain",
            "Revert PR #5 was closed, the change stays",
        ];
        assert_eq!(mistaken(&history(&right), &closings), []);
        let both = ["PR #5 was closed, option bump:1.2.3 will not be proposed again", "PR #7 was closed, option bump:1.2.3 will not be proposed again"];
        assert_eq!(mistaken(&history(&both), &closings), []);
    }
}
