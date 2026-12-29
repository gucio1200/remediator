use serde_json::Value;

use super::*;
use super::verify::contained;

const RELEASE: &str = "---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: remote
spec:
  values:
    controllers:
      remote:
        initContainers:
          download:
            image:
              repository: docker.io/library/alpine
              tag: 3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
            securityContext: &securityContext
              allowPrivilegeEscalation: false
              capabilities: { drop: [\"ALL\"] }
        containers:
          app:
            # the runtime image
            image:
              repository: mcr.microsoft.com/dotnet/runtime-deps
              tag: 10.0-noble-chiseled-extra # pinned by renovate

            probes:
              liveness:
                spec:
                  httpGet:
                    port: &port 5720
            securityContext: *securityContext
    service:
      app:
        ports:
          http:
            port: *port
";

fn changed_lines(before: &str, after: &str) -> Vec<(String, String)> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    assert_eq!(old.len(), new.len(), "line count changed:\n{after}");
    old.iter().zip(&new).filter(|(a, b)| a != b).map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

#[test]
fn replaces_a_nested_scalar_and_keeps_everything_else() {
    let key = "spec.values.controllers.remote.containers.app.image.tag";
    let updated = set(RELEASE, None, key, "10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36").unwrap();
    assert_eq!(
        changed_lines(RELEASE, &updated),
        vec![(
            "              tag: 10.0-noble-chiseled-extra # pinned by renovate".into(),
            "              tag: 10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36 # pinned by renovate".into()
        )]
    );
    assert_eq!(get(&updated, Some("HelmRelease/remote"), key).as_deref(), Some("10.1-noble@sha256:6ea61654283daf48dbdbcc36cc88b69083a35a995d23ccb315c2e8239bb66e36"));
}

#[test]
fn strings_stay_strings() {
    let text = "image:\n  tag: v1.19\n  single: 'abc'\n  double: \"x\"\n  replicas: 1\n  enabled: true\n";
    let cases = [
        ("image.tag", "1.20", "  tag: \"1.20\""),
        ("image.tag", "yes", "  tag: \"yes\""),
        ("image.tag", "on", "  tag: \"on\""),
        ("image.tag", "null", "  tag: \"null\""),
        ("image.tag", "~", "  tag: \"~\""),
        ("image.tag", "0123", "  tag: \"0123\""),
        ("image.tag", "1e3", "  tag: \"1e3\""),
        ("image.tag", "v1.21", "  tag: v1.21"),
        ("image.single", "it's", "  single: 'it''s'"),
        ("image.single", "1.20", "  single: '1.20'"),
        ("image.double", "a \"b\"", "  double: \"a \\\"b\\\"\""),
        ("image.replicas", "3", "  replicas: 3"),
        ("image.replicas", "\"3\"", "  replicas: \"3\""),
        ("image.enabled", "false", "  enabled: false"),
        ("image.tag", "a: b c", "  tag: \"a: b c\""),
    ];
    for (key, value, line) in cases {
        let value = if value == "a: b c" { "\"a: b c\"" } else { value };
        let updated = set(text, None, key, value).unwrap();
        assert!(updated.lines().any(|candidate| candidate == line), "{key}={value} gave:\n{updated}");
    }
}

#[test]
fn new_keys_follow_the_value_text() {
    let text = "spec:\n  values: {}\n";
    let updated = set(text, None, "spec.values.image.tag", "\"1.20\"").unwrap();
    assert_eq!(updated, "spec:\n  values:\n    image:\n      tag: \"1.20\"\n");
    let updated = set(&updated, None, "spec.values.image.pullPolicy", "IfNotPresent").unwrap();
    assert_eq!(updated, "spec:\n  values:\n    image:\n      tag: \"1.20\"\n      pullPolicy: IfNotPresent\n");
}

#[test]
fn creates_missing_maps_with_the_file_indentation() {
    let text = "apiVersion: apps/v1\nkind: Deployment\nspec:\n    template:\n        spec:\n            containers:\n            -   name: app\n                image: nginx\n";
    let updated = set(text, None, "spec.template.spec.containers[name=app].securityContext.readOnlyRootFilesystem", "true").unwrap();
    assert_eq!(
        updated,
        "apiVersion: apps/v1\nkind: Deployment\nspec:\n    template:\n        spec:\n            containers:\n            -   name: app\n                image: nginx\n                securityContext:\n                    readOnlyRootFilesystem: true\n"
    );
}

#[test]
fn selects_list_items_by_name_and_index() {
    let text = "spec:\n  containers:\n    - name: app\n      image: nginx:1.0 # main\n    - name: sidecar\n      image: busybox:1.0\n";
    let updated = set(text, None, "spec.containers[name=sidecar].image", "busybox:1.1").unwrap();
    assert_eq!(changed_lines(text, &updated), vec![("      image: busybox:1.0".into(), "      image: busybox:1.1".into())]);
    let updated = set(text, None, "spec.containers[0].image", "nginx:1.1").unwrap();
    assert_eq!(changed_lines(text, &updated), vec![("      image: nginx:1.0 # main".into(), "      image: nginx:1.1 # main".into())]);
    let error = set(text, None, "spec.containers[name=other].image", "x").unwrap_err();
    assert!(error.to_string().contains("no item with name=other"), "{error}");
    assert_eq!(get(text, None, "spec.containers[name=app].image").as_deref(), Some("nginx:1.0"));
    assert_eq!(get(text, None, "spec.containers[1].name").as_deref(), Some("sidecar"));
}

#[test]
fn selects_list_items_by_any_field() {
    let text = "containers:\n  - name: app\n    ports:\n      - containerPort: 8080\n        name: http\n      - containerPort: \"9090\"\n        name: metrics\n    volumeMounts:\n      - mountPath: /tmp\n        name: tmp\n      - mountPath: /var/cache.d\n        name: cache\n";
    let updated = set(text, None, "containers[name=app].volumeMounts[mountPath=/tmp].readOnly", "true").unwrap();
    assert!(updated.contains("      - mountPath: /tmp\n        name: tmp\n        readOnly: true\n      - mountPath: /var/cache.d\n"), "{updated}");
    let updated = set(text, None, "containers[name=app].ports[containerPort=8080].name", "web").unwrap();
    assert_eq!(changed_lines(text, &updated), vec![("        name: http".into(), "        name: web".into())]);
    assert_eq!(get(text, None, "containers[name=app].ports[containerPort=9090].name").as_deref(), Some("metrics"));
    assert_eq!(get(text, None, "containers[name=app].ports[containerPort=\"8080\"].name").as_deref(), Some("http"));
    assert_eq!(get(text, None, "containers[name=app].volumeMounts[mountPath=/var/cache.d].name").as_deref(), Some("cache"));
    let error = set(text, None, "containers[name=app].ports[containerPort=1].name", "x").unwrap_err();
    assert!(error.to_string().contains("no item with containerPort=1"), "{error}");
}

#[test]
fn appends_to_lists() {
    let text = "args:\n  - one\nflow: [a, b]\nempty: []\n";
    let updated = set(text, None, "args[+]", "two").unwrap();
    assert_eq!(updated, "args:\n  - one\n  - two\nflow: [a, b]\nempty: []\n");
    let updated = set(&updated, None, "flow[+]", "c d").unwrap();
    assert!(updated.contains("flow: [a, b, c d]\n"), "{updated}");
    let updated = set(&updated, None, "empty[+]", "x,y").unwrap();
    assert!(updated.contains("empty: [\"x,y\"]\n"), "{updated}");
    let updated = set(&updated, None, "args[+]", "{name: FOO, value: bar}").unwrap();
    assert!(updated.contains("  - two\n  - name: FOO\n    value: bar\n"), "{updated}");
    let updated = set(&updated, None, "missing.list[+]", "first").unwrap();
    assert!(updated.ends_with("missing:\n  list:\n    - first\n"), "{updated}");
    assert!(set(text, None, "args[+].name", "x").is_err());
}

#[test]
fn writes_collections_in_block_style() {
    let text = "spec:\n  securityContext: {}\n  resources:\n    limits:\n      memory: 1Gi\n  # keep this\n  replicas: 1\n";
    let updated = set(text, None, "spec.securityContext", "{capabilities: {drop: [ALL]}, runAsNonRoot: true}").unwrap();
    assert_eq!(
        updated,
        "spec:\n  securityContext:\n    capabilities:\n      drop:\n        - ALL\n    runAsNonRoot: true\n  resources:\n    limits:\n      memory: 1Gi\n  # keep this\n  replicas: 1\n"
    );
    let updated = set(text, None, "spec.resources", "requests:\n  cpu: 10m\n").unwrap();
    assert_eq!(updated, "spec:\n  securityContext: {}\n  resources:\n    requests:\n      cpu: 10m\n  # keep this\n  replicas: 1\n");
    let updated = set(text, None, "spec.resources", "none").unwrap();
    assert_eq!(updated, "spec:\n  securityContext: {}\n  resources: none\n  # keep this\n  replicas: 1\n");
    let updated = set(text, None, "spec.replicas", "[1, 2]").unwrap();
    assert!(updated.ends_with("  # keep this\n  replicas:\n    - 1\n    - 2\n"), "{updated}");
}

#[test]
fn expands_flow_collections_for_structural_changes() {
    let text = "securityContext:\n  capabilities: { drop: [\"ALL\"] } # strict\n";
    let updated = set(text, None, "securityContext.capabilities.drop[0]", "NET_RAW").unwrap();
    assert_eq!(updated, "securityContext:\n  capabilities: { drop: [\"NET_RAW\"] } # strict\n");
    let updated = set(text, None, "securityContext.capabilities.add", "[NET_BIND_SERVICE]").unwrap();
    assert_eq!(updated, "securityContext:\n  capabilities: # strict\n    drop:\n      - \"ALL\"\n    add:\n      - NET_BIND_SERVICE\n");
    assert_eq!(get(&updated, None, "securityContext.capabilities.drop[0]").as_deref(), Some("ALL"));
}

#[test]
fn picks_documents_by_kind_and_name() {
    let text = "--- # first\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\ndata:\n  key: one\n---\t# second\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b\ndata:\n  key: one\n...\n";
    let updated = set(text, Some("ConfigMap/b"), "data.key", "two").unwrap();
    assert_eq!(updated, text.replacen("name: b\ndata:\n  key: one", "name: b\ndata:\n  key: two", 1));
    assert!(set(text, None, "data.key", "two").unwrap_err().to_string().contains("2 YAML documents"));
    assert!(set(text, Some("ConfigMap/c"), "data.key", "two").unwrap_err().to_string().contains("no ConfigMap/c"));
    assert_eq!(get(text, Some("ConfigMap/a"), "data.key").as_deref(), Some("one"));
    assert_eq!(documents(text).len(), 2);
    assert!(set("a: 1\n---#b\nc: 2\n", None, "a", "2").is_err());
}

const JANITOR: &str = "---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata:
  name: janitor
spec:
  interval: 30m
  values:
    defaultPodOptions:
      securityContext:
        runAsNonRoot: true
        runAsUser: 2000
    controllers:
      janitor:
        type: cronjob
        cronjob: &cronJobSpec
          backoffLimit: 0
          concurrencyPolicy: Forbid
          schedule: \"@hourly\"
          ttlSecondsAfterFinished: 3600
        initContainers:
          retag: &container
            image:
              repository: ghcr.io/example/janitor
              tag: 1.20.0
            args:
              - retag
              - qb
            resources:
              limits:
                memory: 64Mi
            securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              capabilities:
                drop:
                  - ALL
        containers:
          clean:
            <<: *container
            args:
              - clean
              - qb
      orphaned:
        type: cronjob
        cronjob:
          <<: *cronJobSpec
          schedule: 0 0 * * 0
          suspend: true
        containers:
          app:
            <<: *container
            args:
              - orphan
              - qb
    persistence:
      config:
        type: emptyDir
        globalMounts:
          - path: /.config/janitor
";

const MERGED: &str = "base: &base\n  image: a\n  tag: '1'\nservice:\n  <<: *base\n  tag: '2'\nother:\n  !!merge <<: *base\n";

const FLOW: &str = "defaults: &defaults {image: a, tag: '1', ports: [80, 443]}
probe: &probe
  path: /health
  port: &port 8080
list:
  - *defaults
  - name: second
    <<: *defaults
    tag: '2'
inline: {base: *defaults, size: 3, check: *probe}
ports: [*port, 9090]
scalars:
  - &first one
  - *first
";

const COPIED: &str = "            securityContext:
              allowPrivilegeEscalation: false
              readOnlyRootFilesystem: true
              capabilities:
                drop:
                  - ALL
";

fn effective(text: &str) -> Value {
    serde_saphyr::from_str(text).unwrap_or_else(|error| panic!("{error}\n{text}"))
}

fn only(text: &str, key: &str, value: &str, change: impl FnOnce(&mut Value)) -> Edited {
    let mut wanted = effective(text);
    change(&mut wanted);
    let edited = edit(text, None, key, value).unwrap_or_else(|error| panic!("{key}: {error:#}\n{text}"));
    assert_eq!(effective(&edited.text), wanted, "{key} changed more than its own value:\n{}", edited.text);
    edited
}

fn walk(value: &Value, key: &str, pointer: &str, found: &mut Vec<(String, String, Value)>) {
    let children: Vec<(String, String, &Value)> = match value {
        Value::Object(map) => map
            .iter()
            .map(|(name, child)| {
                let plain = name.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_'));
                let segment = if plain { name.clone() } else { format!("\"{name}\"") };
                let key = if key.is_empty() { segment } else { format!("{key}.{segment}") };
                (key, format!("{pointer}/{}", name.replace('~', "~0").replace('/', "~1")), child)
            })
            .collect(),
        Value::Array(items) => items.iter().enumerate().map(|(index, child)| (format!("{key}[{index}]"), format!("{pointer}/{index}"), child)).collect(),
        _ => Vec::new(),
    };
    for (key, pointer, child) in children {
        found.push((key.clone(), pointer.clone(), child.clone()));
        walk(child, &key, &pointer, found);
    }
}

fn every_change_stays_on_its_target(text: &str) -> usize {
    let mut found = Vec::new();
    walk(&effective(text), "", "", &mut found);
    only(text, "added-key", "added", |document| {
        document.as_object_mut().unwrap().insert("added-key".into(), Value::String("added".into()));
    });
    for (key, pointer, value) in &found {
        only(text, key, "changed-value", |document| *document.pointer_mut(pointer).unwrap() = Value::String("changed-value".into()));
        match value {
            Value::Object(_) => {
                only(text, &format!("{key}.added-key"), "added", |document| {
                    document.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert("added-key".into(), Value::String("added".into()));
                });
            }
            Value::Array(_) => {
                only(text, &format!("{key}[+]"), "added", |document| document.pointer_mut(pointer).unwrap().as_array_mut().unwrap().push(Value::String("added".into())));
            }
            _ => {}
        }
    }
    found.len()
}

#[test]
fn merged_values_get_a_local_override_and_keep_the_merge_key() {
    let key = "spec.values.controllers.orphaned.containers.app.securityContext.seccompProfile.type";
    let edited = only(JANITOR, key, "RuntimeDefault", |document| {
        let app = document.pointer_mut("/spec/values/controllers/orphaned/containers/app/securityContext").unwrap();
        app.as_object_mut().unwrap().insert("seccompProfile".into(), serde_json::json!({"type": "RuntimeDefault"}));
    });
    let expected = JANITOR.replace(
        "              - orphan\n              - qb\n",
        &format!("              - orphan\n              - qb\n{COPIED}              seccompProfile:\n                type: RuntimeDefault\n"),
    );
    assert_eq!(edited.text, expected);
    assert_eq!(edited.overrides, vec!["spec.values.controllers.orphaned.containers.app.securityContext".to_string()]);
    let before = effective(JANITOR);
    let after = effective(&edited.text);
    for user in ["/spec/values/controllers/janitor/initContainers/retag", "/spec/values/controllers/janitor/containers/clean"] {
        assert_eq!(after.pointer(user), before.pointer(user), "{user}");
    }
    assert_eq!(after.pointer("/spec/values/controllers/orphaned/containers/app/args/0"), Some(&Value::String("orphan".into())));
    assert_eq!(after.pointer("/spec/values/controllers/orphaned/containers/app/image"), before.pointer("/spec/values/controllers/janitor/initContainers/retag/image"));
}

#[test]
fn anchored_values_keep_what_every_alias_sees() {
    let key = "spec.values.controllers.janitor.initContainers.retag.securityContext.seccompProfile.type";
    let edited = only(JANITOR, key, "RuntimeDefault", |document| {
        let retag = document.pointer_mut("/spec/values/controllers/janitor/initContainers/retag/securityContext").unwrap();
        retag.as_object_mut().unwrap().insert("seccompProfile".into(), serde_json::json!({"type": "RuntimeDefault"}));
    });
    let expected = JANITOR
        .replace(
            "                  - ALL\n        containers:",
            "                  - ALL\n              seccompProfile:\n                type: RuntimeDefault\n        containers:",
        )
        .replace("              - clean\n              - qb\n", &format!("              - clean\n              - qb\n{COPIED}"))
        .replace("              - orphan\n              - qb\n", &format!("              - orphan\n              - qb\n{COPIED}"));
    assert_eq!(edited.text, expected);
    assert_eq!(
        edited.overrides,
        vec![
            "spec.values.controllers.janitor.containers.clean.securityContext".to_string(),
            "spec.values.controllers.orphaned.containers.app.securityContext".to_string(),
        ]
    );
    let before = effective(JANITOR);
    let after = effective(&edited.text);
    for user in ["/spec/values/controllers/janitor/containers/clean", "/spec/values/controllers/orphaned/containers/app"] {
        assert_eq!(after.pointer(user), before.pointer(user), "{user}");
    }

    let edited = only(JANITOR, "spec.values.controllers.janitor.cronjob.schedule", "\"@daily\"", |document| {
        *document.pointer_mut("/spec/values/controllers/janitor/cronjob/schedule").unwrap() = Value::String("@daily".into());
    });
    assert_eq!(changed_lines(JANITOR, &edited.text), vec![("          schedule: \"@hourly\"".into(), "          schedule: \"@daily\"".into())]);
    assert!(edited.overrides.is_empty());

    let edited = only(JANITOR, "spec.values.controllers.janitor.cronjob.backoffLimit", "1", |document| {
        *document.pointer_mut("/spec/values/controllers/janitor/cronjob/backoffLimit").unwrap() = serde_json::json!(1);
    });
    assert!(edited.text.contains("          <<: *cronJobSpec\n          schedule: 0 0 * * 0\n          suspend: true\n          backoffLimit: 0\n"), "{}", edited.text);
    assert_eq!(edited.overrides, vec!["spec.values.controllers.orphaned.cronjob.backoffLimit".to_string()]);
}

#[test]
fn new_keys_in_an_anchor_stop_the_merge_where_they_do_not_belong() {
    let edited = only(MERGED, "base.added", "x", |document| {
        document["base"].as_object_mut().unwrap().insert("added".into(), Value::String("x".into()));
    });
    assert_eq!(edited.text, "base: &base\n  image: a\n  tag: '1'\n  added: x\nservice:\n  image: a\n  tag: '2'\nother:\n  image: a\n  tag: '1'\n");
    assert_eq!(edited.overrides, vec!["service".to_string(), "other".to_string()]);

    let edited = only(JANITOR, "spec.values.controllers.janitor.cronjob.timeZone", "Etc/UTC", |document| {
        document.pointer_mut("/spec/values/controllers/janitor/cronjob").unwrap().as_object_mut().unwrap().insert("timeZone".into(), Value::String("Etc/UTC".into()));
    });
    assert!(
        edited.text.contains(
            "        cronjob:\n          backoffLimit: 0\n          concurrencyPolicy: Forbid\n          ttlSecondsAfterFinished: 3600\n          schedule: 0 0 * * 0\n          suspend: true\n"
        ),
        "{}",
        edited.text
    );
    assert_eq!(edited.overrides, vec!["spec.values.controllers.orphaned.cronjob".to_string()]);
}

#[test]
fn aliases_become_local_values() {
    let base = "spec.values.controllers.remote";
    let alias = "            securityContext: *securityContext\n";
    let edited = only(RELEASE, &format!("{base}.containers.app.securityContext.readOnlyRootFilesystem"), "true", |document| {
        let app = document.pointer_mut("/spec/values/controllers/remote/containers/app/securityContext").unwrap();
        app.as_object_mut().unwrap().insert("readOnlyRootFilesystem".into(), Value::Bool(true));
    });
    assert_eq!(edited.text, RELEASE.replace(alias, "            securityContext:\n              <<: *securityContext\n              readOnlyRootFilesystem: true\n"));
    assert_eq!(edited.overrides, vec![format!("{base}.containers.app.securityContext")]);

    let edited = only(RELEASE, &format!("{base}.initContainers.download.securityContext.readOnlyRootFilesystem"), "true", |document| {
        let download = document.pointer_mut("/spec/values/controllers/remote/initContainers/download/securityContext").unwrap();
        download.as_object_mut().unwrap().insert("readOnlyRootFilesystem".into(), Value::Bool(true));
    });
    let flow = "              capabilities: { drop: [\"ALL\"] }\n";
    let expected = RELEASE
        .replace(&format!("{flow}        containers:"), &format!("{flow}              readOnlyRootFilesystem: true\n        containers:"))
        .replace(alias, &format!("            securityContext:\n              allowPrivilegeEscalation: false\n{flow}"));
    assert_eq!(edited.text, expected);
    assert_eq!(edited.overrides, vec![format!("{base}.containers.app.securityContext")]);

    let edited = only(RELEASE, &format!("{base}.containers.app.probes.liveness.spec.httpGet.port"), "8080", |document| {
        *document.pointer_mut("/spec/values/controllers/remote/containers/app/probes/liveness/spec/httpGet/port").unwrap() = serde_json::json!(8080);
    });
    assert_eq!(
        changed_lines(RELEASE, &edited.text),
        vec![("                    port: &port 5720".into(), "                    port: &port 8080".into()), ("            port: *port".into(), "            port: 5720".into())]
    );
    assert_eq!(edited.overrides, vec!["spec.values.service.app.ports.http.port".to_string()]);

    let edited = only(RELEASE, "spec.values.service.app.ports.http.port", "8080", |document| {
        *document.pointer_mut("/spec/values/service/app/ports/http/port").unwrap() = serde_json::json!(8080);
    });
    assert_eq!(changed_lines(RELEASE, &edited.text), vec![("            port: *port".into(), "            port: 8080".into())]);

    let edited = only(MERGED, "other.image", "b", |document| document["other"]["image"] = Value::String("b".into()));
    assert_eq!(edited.text, format!("{MERGED}  image: b\n"));
    assert_eq!(edited.overrides, vec!["other.image".to_string()]);
    assert_eq!(get(MERGED, None, "service.image").as_deref(), Some("a"));
    assert_eq!(get(MERGED, None, "service.tag").as_deref(), Some("2"));
    assert_eq!(get(MERGED, None, "other.tag").as_deref(), Some("1"));
}

#[test]
fn aliases_inside_flow_collections_and_lists() {
    let edited = only(FLOW, "defaults.tag", "'3'", |document| document["defaults"]["tag"] = Value::String("3".into()));
    assert!(edited.text.starts_with("defaults: &defaults {image: a, tag: '3', ports: [80, 443]}\n"), "{}", edited.text);
    assert!(edited.text.contains("list:\n  - <<: *defaults\n    tag: '1'\n  - name: second\n    <<: *defaults\n    tag: '2'\ninline:\n  base:\n    <<: *defaults\n    tag: '1'\n  size: 3\n  check: *probe\n"), "{}", edited.text);
    assert_eq!(edited.overrides, vec!["list[0]".to_string(), "inline.base".to_string()]);

    let edited = only(FLOW, "probe.port", "9000", |document| document["probe"]["port"] = serde_json::json!(9000));
    assert!(edited.text.contains("  port: &port 9000\n"), "{}", edited.text);
    assert!(edited.text.contains("ports:\n  - 8080\n  - 9090\n"), "{}", edited.text);

    let edited = only(FLOW, "scalars[0]", "two", |document| document["scalars"][0] = Value::String("two".into()));
    assert!(edited.text.ends_with("scalars:\n  - &first two\n  - one\n"), "{}", edited.text);
}

#[test]
fn crlf_files_keep_their_line_endings_when_a_value_is_copied() {
    let text = "base: &base\r\n  image: a\r\nservice:\r\n  <<: *base\r\n";
    let edited = only(text, "base.image", "b", |document| document["base"]["image"] = Value::String("b".into()));
    assert_eq!(edited.text, "base: &base\r\n  image: b\r\nservice:\r\n  <<: *base\r\n  image: a\r\n");
}

#[test]
fn every_value_can_change_without_touching_the_others() {
    assert!(every_change_stays_on_its_target(JANITOR) > 50);
    assert!(every_change_stays_on_its_target(RELEASE) > 20);
    assert!(every_change_stays_on_its_target(MERGED) > 5);
    assert!(every_change_stays_on_its_target(FLOW) > 20);
}

#[test]
fn refuses_shared_values_it_cannot_keep_apart() {
    let error = set("a: &x !custom value\nc: *x\n", None, "a", "other").unwrap_err();
    assert!(format!("{error:#}").contains("the shared value has an explicit YAML tag"), "{error:#}");
    let listed = "a: &x\n  b: 1\nc: &y\n  d: 2\ne:\n  <<: [*x, *y]\n";
    let error = set(listed, None, "a.new", "1").unwrap_err();
    assert!(format!("{error:#}").contains("a is shared through a YAML anchor: e merges a list of anchors"), "{error:#}");
    let edited = only(listed, "a.b", "2", |document| document["a"]["b"] = serde_json::json!(2));
    assert!(edited.text.ends_with("  <<: [*x, *y]\n  b: 1\n"), "{}", edited.text);
    let redefined = "y0: &y 1\na: &x\n  k: *y\ny1: &y 2\nc: *x\n";
    let error = set(redefined, None, "a.other", "v").unwrap_err();
    assert!(format!("{error:#}").contains("the edit would also change c"), "{error:#}");
}

#[test]
fn verification_finds_changes_outside_the_target() {
    let path = parse_path("a.b").unwrap();
    assert!(contained("a:\n  b: 1\nc: 2\n", "a:\n  b: 3\nc: 2\n", None, &path, true).is_ok());
    let error = contained("a:\n  b: 1\nc: 2\n", "a:\n  b: 3\nc: 4\n", None, &path, true).unwrap_err();
    assert_eq!(error.to_string(), "the edit would also change c");
    let error = contained("a:\n  b: 1\n  d: 2\n", "a:\n  b: 3\n", None, &path, true).unwrap_err();
    assert_eq!(error.to_string(), "the edit would also change a.d");
    let documents = "kind: A\nmetadata:\n  name: one\nv: 1\n---\nkind: A\nmetadata:\n  name: two\nv: 1\n";
    let path = parse_path("v").unwrap();
    assert!(contained(documents, &documents.replacen("v: 1", "v: 2", 1), Some("A/one"), &path, false).is_ok());
    let error = contained(documents, &documents.replace("v: 1", "v: 2"), Some("A/one"), &path, false).unwrap_err();
    assert_eq!(error.to_string(), "the edit would change other documents in the file");
}

#[test]
fn reads_values_of_every_style() {
    let text = "a: \"line\\none\"\nb: 'it''s'\nc: |\n  first\n  second\nd: >-\n  folded\n  text\ne:\nf: ~\ng: [x, {y: z}]\nh:\n  i: 1\n  j:\n    - k\nname: &app demo\nref: *app\n";
    assert_eq!(get(text, None, "a").as_deref(), Some("line\none"));
    assert_eq!(get(text, None, "b").as_deref(), Some("it's"));
    assert_eq!(get(text, None, "c").as_deref(), Some("first\nsecond\n"));
    assert_eq!(get(text, None, "d").as_deref(), Some("folded text"));
    assert_eq!(get(text, None, "e"), None);
    assert_eq!(get(text, None, "f"), None);
    assert_eq!(get(text, None, "g").as_deref(), Some("[x, {y: z}]"));
    assert_eq!(get(text, None, "g[1].y").as_deref(), Some("z"));
    assert_eq!(get(text, None, "h").as_deref(), Some("i: 1\nj:\n  - k"));
    assert_eq!(get(text, None, "ref").as_deref(), Some("demo"));
    assert_eq!(get(text, None, "missing"), None);
    assert_eq!(get(text, None, "h.j[5]"), None);
}

#[test]
fn replaces_block_scalars_and_empty_values() {
    let text = "script: |\n  echo one\n  echo two\nnext: 1\nempty: # nothing yet\n";
    let updated = set(text, None, "script", "echo three").unwrap();
    assert_eq!(updated, "script: echo three\nnext: 1\nempty: # nothing yet\n");
    let updated = set(text, None, "empty", "value").unwrap();
    assert_eq!(updated, "script: |\n  echo one\n  echo two\nnext: 1\nempty: value # nothing yet\n");
    let updated = set(text, None, "empty.nested", "1").unwrap();
    assert_eq!(updated, "script: |\n  echo one\n  echo two\nnext: 1\nempty: # nothing yet\n  nested: 1\n");
}

#[test]
fn keeps_crlf_line_endings_and_quoted_keys() {
    let text = "metadata:\r\n  annotations:\r\n    \"reload.example.com/auto\": \"true\"\r\n";
    let updated = set(text, None, "metadata.annotations.\"reload.example.com/auto\"", "false").unwrap();
    assert_eq!(updated, "metadata:\r\n  annotations:\r\n    \"reload.example.com/auto\": \"false\"\r\n");
    let updated = set(text, None, "metadata.labels.\"app.kubernetes.io/name\"", "demo").unwrap();
    assert_eq!(updated, "metadata:\r\n  annotations:\r\n    \"reload.example.com/auto\": \"true\"\r\n  labels:\r\n    app.kubernetes.io/name: demo\r\n");
}

#[test]
fn indentless_lists_and_compact_items() {
    let text = "items:\n- name: a\n  value: 1\n- name: b\nother: x\n";
    let updated = set(text, None, "items[name=b].value", "2").unwrap();
    assert_eq!(updated, "items:\n- name: a\n  value: 1\n- name: b\n  value: 2\nother: x\n");
    let updated = set(text, None, "items[+]", "{name: c}").unwrap();
    assert_eq!(updated, "items:\n- name: a\n  value: 1\n- name: b\n- name: c\nother: x\n");
    let updated = set(text, None, "items[0]", "plain").unwrap();
    assert_eq!(updated, "items:\n- plain\n- name: b\nother: x\n");
}

#[test]
fn rejects_bad_keys_and_values() {
    assert!(parse_path("").is_err());
    assert!(parse_path("a..b").is_err());
    assert!(parse_path("a.").is_err());
    assert!(parse_path("a[x]").is_err());
    assert_eq!(
        parse_path("a.\"b.c\"[0][name=x][+]").unwrap(),
        vec![Segment::Key("a".into()), Segment::Key("b.c".into()), Segment::Index(0), Segment::Select("name".into(), "x".into()), Segment::Append]
    );
    assert!(set("a: 1\n", None, "a", "").is_err());
    assert!(set("a: 1\n", None, "a", "&x 1").is_err());
    assert!(set("a: 1\n", None, "a", "|\n  text").is_err());
    assert!(set("a: 1\n", None, "a.b", "1").unwrap_err().to_string().contains("a single value"));
    assert!(set("a: [1, 2\n", None, "a", "1").is_err());
}

#[test]
fn validation_catches_broken_yaml() {
    assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: [1, 2\n").is_err());
    assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: 1\n---\nb: *missing\n").is_err());
    assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("--- # c\na: 1\n---\nb: 2\n").is_ok());
    assert!(serde_saphyr::from_multiple::<serde::de::IgnoredAny>("a: 1\n---#b\nc: 2\n").is_err());
}

#[test]
fn lookup_follows_keys_indexes_and_selectors() {
    let values = serde_json::json!({"controller": {"image": {"tag": "1"}}, "sidecars": [{"name": "helper", "image": {"tag": "2"}}], "app.kubernetes.io/part": {"image": {"tag": "3"}}});
    assert_eq!(lookup(&values, "controller.image.tag"), Some(&Value::String("1".into())));
    assert_eq!(lookup(&values, "sidecars[name=helper].image").and_then(|image| image.get("tag")), Some(&Value::String("2".into())));
    assert_eq!(lookup(&values, "sidecars[0].image.tag"), Some(&Value::String("2".into())));
    assert_eq!(lookup(&values, "\"app.kubernetes.io/part\".image.tag"), Some(&Value::String("3".into())));
    assert_eq!(lookup(&values, "sidecars[name=other].image"), None);
    assert_eq!(lookup(&values, "sidecars[+]"), None);
    assert_eq!(lookup(&values, ""), None);
}
