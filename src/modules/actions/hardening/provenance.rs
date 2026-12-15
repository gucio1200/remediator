use std::collections::BTreeMap;

use serde_json::Value;

use crate::modules::forges::Merged;
use crate::modules::platforms::flux::{self, Release};

#[derive(Clone, Debug, PartialEq)]
pub struct Owned {
    pub pull: u64,
    pub file: String,
    pub path: Vec<String>,
    pub value: Value,
    pub before: Option<Value>,
}

pub fn owned(release: &Release, merged: &[Merged]) -> Vec<Owned> {
    let mut pulls: Vec<&Merged> = merged.iter().collect();
    pulls.sort_by(|left, right| (left.merged_at.as_str(), left.number).cmp(&(right.merged_at.as_str(), right.number)));
    let sources: Vec<&str> = release.sources.iter().map(|source| source.path.as_str()).collect();
    let mut found: BTreeMap<(String, Vec<String>), Owned> = BTreeMap::new();
    for pull in pulls {
        for file in pull.files.iter().filter(|file| sources.contains(&file.path.as_str())) {
            let old = leaves(&file.before.as_deref().map(|text| values(release, &file.path, text)).unwrap_or(Value::Null));
            let new = leaves(&file.after.as_deref().map(|text| values(release, &file.path, text)).unwrap_or(Value::Null));
            for path in old.keys().filter(|path| !new.contains_key(*path)) {
                found.remove(&(file.path.clone(), path.clone()));
            }
            for (path, value) in new {
                let previous = old.get(&path);
                if previous == Some(&value) {
                    continue;
                }
                let key = (file.path.clone(), path.clone());
                let before = match found.get(&key) {
                    Some(earlier) if previous == Some(&earlier.value) => earlier.before.clone(),
                    _ => previous.cloned(),
                };
                found.insert(key, Owned { pull: pull.number, file: file.path.clone(), path, value, before });
            }
        }
    }
    found.into_values().collect()
}

fn values(release: &Release, path: &str, text: &str) -> Value {
    if path != release.overrides {
        return serde_saphyr::from_str::<Value>(text).unwrap_or(Value::Null);
    }
    let named = |document: &&Value| {
        flux::text(document, "/kind").is_some_and(|kind| kind.eq_ignore_ascii_case("HelmRelease")) && flux::text(document, "/metadata/name") == Some(release.owner.name.as_str())
    };
    flux::documents(text).iter().find(named).and_then(|document| document.pointer("/spec/values")).cloned().unwrap_or(Value::Null)
}

fn leaves(value: &Value) -> BTreeMap<Vec<String>, Value> {
    let mut found = BTreeMap::new();
    collect(value, &mut Vec::new(), &mut found);
    found
}

fn collect(value: &Value, path: &mut Vec<String>, found: &mut BTreeMap<Vec<String>, Value>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                path.push(key.clone());
                collect(child, path, found);
                path.pop();
            }
        }
        Value::Null => {}
        other if !path.is_empty() => {
            found.insert(path.clone(), other.clone());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::modules::forges::MergedFile;
    use crate::modules::platforms::flux::flux_release;
    use crate::tools::repo::Files;

    const RELEASE: &str = "k8s/apps/cert-manager/app/helmrelease.yaml";
    const VALUES: &str = "k8s/apps/cert-manager/app/values.yaml";

    fn document(values: &str) -> String {
        format!("apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata:\n  name: cert-manager\nspec:\n  interval: 15m\n  values:\n{values}")
    }

    fn release() -> Release {
        let kustomization = "configMapGenerator:\n  - name: cert-manager-values\n    files:\n      - values.yaml\n";
        let current = document("    webhook:\n      containerSecurityContext:\n        runAsGroup: 1000\n").replace("spec:\n", "spec:\n  valuesFrom:\n    - kind: ConfigMap\n      name: cert-manager-values\n");
        let files = Files::from([
            (RELEASE.to_string(), current),
            (VALUES.to_string(), "replicaCount: 1\n".to_string()),
            ("k8s/apps/cert-manager/app/kustomization.yaml".to_string(), kustomization.to_string()),
        ]);
        let live = json!({"metadata": {"name": "cert-manager", "namespace": "cert-manager"}});
        let found = flux_release(&files, None, &live).expect("the release resolves").release;
        assert_eq!(found.sources.iter().map(|source| source.path.as_str()).collect::<Vec<_>>(), [VALUES, RELEASE]);
        found
    }

    fn pull(number: u64, merged_at: &str, files: Vec<MergedFile>) -> Merged {
        Merged { number, merged_at: merged_at.into(), files }
    }

    fn changed(path: &str, before: Option<String>, after: Option<String>) -> MergedFile {
        MergedFile { path: path.into(), before, after }
    }

    fn path(text: &str) -> Vec<String> {
        text.split('.').map(String::from).collect()
    }

    #[test]
    fn keys_a_merged_pull_request_set_are_owned_with_what_was_there_before() {
        let before = document("    webhook:\n      replicaCount: 1\n    containerSecurityContext:\n      runAsGroup: 2000\n");
        let after = document("    webhook:\n      replicaCount: 1\n      containerSecurityContext:\n        runAsGroup: 1000\n    containerSecurityContext:\n      runAsGroup: 1000\n");
        let found = owned(&release(), &[pull(5077, "2026-12-15T00:34:28+00:00", vec![changed(RELEASE, Some(before), Some(after)), changed("k8s/apps/other/helmrelease.yaml", None, Some(document("    a: 1\n")))])]);
        assert_eq!(
            found,
            vec![
                Owned { pull: 5077, file: RELEASE.into(), path: path("containerSecurityContext.runAsGroup"), value: json!(1000), before: Some(json!(2000)) },
                Owned { pull: 5077, file: RELEASE.into(), path: path("webhook.containerSecurityContext.runAsGroup"), value: json!(1000), before: None },
            ]
        );
    }

    #[test]
    fn later_pull_requests_take_over_and_removals_drop_ownership() {
        let first = document("    replicaCount: 1\n    webhook:\n      containerSecurityContext:\n        runAsGroup: 1000\n");
        let second = document("    webhook:\n      containerSecurityContext:\n        runAsGroup: 3000\n");
        let found = owned(
            &release(),
            &[
                pull(9, "2026-12-15T02:00:00+00:00", vec![changed(RELEASE, Some(document("    webhook:\n      containerSecurityContext:\n        runAsGroup: 2000\n")), Some(second.clone()))]),
                pull(7, "2026-12-15T01:00:00+00:00", vec![changed(RELEASE, Some(document("    replicaCount: 1\n")), Some(first.clone()))]),
            ],
        );
        assert_eq!(found, vec![Owned { pull: 9, file: RELEASE.into(), path: path("webhook.containerSecurityContext.runAsGroup"), value: json!(3000), before: Some(json!(2000)) }]);
        let found = owned(
            &release(),
            &[
                pull(7, "2026-12-15T01:00:00+00:00", vec![changed(RELEASE, Some(document("    replicaCount: 1\n")), Some(first.clone()))]),
                pull(9, "2026-12-15T02:00:00+00:00", vec![changed(RELEASE, Some(first.clone()), Some(second))]),
            ],
        );
        assert_eq!(found, vec![Owned { pull: 9, file: RELEASE.into(), path: path("webhook.containerSecurityContext.runAsGroup"), value: json!(3000), before: None }]);
        let found = owned(
            &release(),
            &[
                pull(7, "2026-12-15T01:00:00+00:00", vec![changed(RELEASE, Some(document("    replicaCount: 1\n")), Some(first.clone()))]),
                pull(9, "2026-12-15T02:00:00+00:00", vec![changed(RELEASE, Some(first), Some(document("    replicaCount: 1\n")))]),
            ],
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn values_files_are_read_whole_and_unreadable_files_set_nothing() {
        let found = owned(&release(), &[pull(3, "2026-12-15T01:00:00+00:00", vec![changed(VALUES, Some("replicaCount: 1\n".into()), Some("replicaCount: 1\npodSecurityContext:\n  fsGroup: 568\n".into()))])]);
        assert_eq!(found, vec![Owned { pull: 3, file: VALUES.into(), path: path("podSecurityContext.fsGroup"), value: json!(568), before: None }]);
        let found = owned(&release(), &[pull(4, "2026-12-15T01:00:00+00:00", vec![changed(RELEASE, Some(document("    a: 1\n")), Some("kind: [unclosed".into()))])]);
        assert!(found.is_empty(), "{found:?}");
    }
}
