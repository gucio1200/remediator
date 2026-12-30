use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::*;
use super::answer::unfence;
use super::facts::vulnerable_first;
use crate::api::{
    ActionKind, Advisory, AllowedKey, Decision, ImageTarget, KeyScope, Location, LocationForm, ReleaseNote, RemediationPolicySpec, ResearchSpec, ResearchStatus,
    RuntimeFacts, ScanSummary, StepPhase, Target, ValueChange, WorkloadFacts,
};
use crate::decide::keys::tests::check_change;
use crate::decide::keys::{Allowed, MAX_VALUE};
use crate::tools::sanitize::Hosts;
use crate::tools::text::clip;

const VALUES: &str = "k8s/apps/store/catalog/app/helmrelease.yaml";

fn validate(decision: Decision, research: &Research, policy: &RemediationPolicy) -> anyhow::Result<Decision> {
    super::validate(decision, research, policy, &Hosts::default())
}

fn option(id: &str, action: ActionKind, requires_analyst: bool, rank: u32) -> RemediationOption {
    RemediationOption { id: id.into(), action, requires_analyst, rank, ..RemediationOption::default() }
}

fn research(options: Vec<RemediationOption>) -> Research {
    let spec = ResearchSpec {
        remediation: "catalog-0a1b2c3d4e".into(),
        target: Target::image("ghcr.io/example/catalog"),
        seed: "seed".into(),
        rejected: vec!["bump-1.1.0".into()],
        ..ResearchSpec::default()
    };
    let mut research = Research::new("catalog-0a1b2c3d4e", spec);
    research.status = Some(ResearchStatus {
        phase: StepPhase::Completed,
        locations: vec![Location { platform: "flux".into(), form: LocationForm::HelmValues, path: VALUES.into(), ..Location::default() }],
        options,
        ..ResearchStatus::default()
    });
    research
}

fn standard() -> Research {
    let mut bump = option("bump-1.2.3", ActionKind::ImageBump, false, 0);
    bump.target = Some(ImageTarget { name: "ghcr.io/example/catalog".into(), tag: Some("1.2.3".into()), digest: None });
    bump.notes = vec!["Minor update".into()];
    bump.scan = Some(ScanSummary { serious: 0, ..ScanSummary::default() });
    research(vec![
        option("wait", ActionKind::Wait, false, u32::MAX),
        option("hardening", ActionKind::Hardening, true, 2),
        option("bump-1.1.0", ActionKind::ImageBump, false, 1),
        bump,
        option("exception", ActionKind::Exception, false, 3),
    ])
}

fn policy() -> RemediationPolicy {
    RemediationPolicy::new("default", RemediationPolicySpec::default())
}

fn decision(option: &str, action: ActionKind) -> Decision {
    Decision { option: option.into(), action, rationale: "Smallest fix".into(), summary: "Bump to 1.2.3".into(), ..Decision::default() }
}

fn change(key: &str) -> ValueChange {
    ValueChange { file: VALUES.into(), key: key.into(), value: "true".into(), ..ValueChange::default() }
}

fn objects(value: &Value, found: &mut Vec<Value>) {
    match value {
        Value::Object(map) => {
            if map.contains_key("properties") {
                found.push(value.clone());
            }
            map.values().for_each(|child| objects(child, found));
        }
        Value::Array(items) => items.iter().for_each(|child| objects(child, found)),
        _ => {}
    }
}

fn keys(value: &Value) -> BTreeSet<String> {
    value.as_object().map(|map| map.keys().cloned().collect()).unwrap_or_default()
}

#[test]
fn schema_is_strict() {
    let request = request(&standard(), &policy());
    let mut found = Vec::new();
    objects(&request.schema, &mut found);
    assert_eq!(found.len(), 2);
    for object in &found {
        assert_eq!(object["type"], "object");
        assert_eq!(object["additionalProperties"], false);
        let required: BTreeSet<String> = object["required"].as_array().unwrap().iter().map(|key| key.as_str().unwrap().to_string()).collect();
        assert_eq!(required, keys(&object["properties"]));
    }
    let properties = &request.schema["properties"];
    assert_eq!(properties["option"]["enum"], json!(["bump-1.2.3", "hardening", "exception", "wait"]));
    assert_eq!(properties["risk"]["enum"], json!(["Low", "Medium", "High"]));
    assert_eq!(properties["exceptionDays"]["type"], json!(["integer", "null"]));
    assert_eq!(properties["justification"]["type"], json!(["string", "null"]));
    assert_eq!(properties["changes"]["items"]["properties"]["document"]["type"], json!(["string", "null"]));
    let actions = properties["action"]["enum"].as_array().unwrap();
    assert_eq!(actions.len(), 8);
    for action in actions {
        serde_json::from_value::<ActionKind>(action.clone()).unwrap();
    }
    assert!(actions.contains(&json!("ValuesImageOverride")));
}

#[test]
fn schema_matches_the_decision_fields() {
    let schema = request(&standard(), &policy()).schema;
    let full = Decision {
        changes: vec![ValueChange { document: Some("HelmRelease/catalog".into()), reason: "drop root".into(), ..change("a.b") }],
        exception_days: Some(7),
        justification: Some("not loaded".into()),
        ..decision("hardening", ActionKind::Hardening)
    };
    let value = serde_json::to_value(&full).unwrap();
    assert_eq!(keys(&value), keys(&schema["properties"]));
    assert_eq!(keys(&value["changes"][0]), keys(&schema["properties"]["changes"]["items"]["properties"]));
    let answer = json!({
        "option": "wait", "action": "Wait", "risk": "Low", "breakingChanges": [], "changes": [],
        "exceptionDays": null, "justification": null, "rationale": "No fix yet", "summary": "Waiting for a fix",
        "upgradeNotes": [], "evidence": ["no fixed version"],
    });
    let parsed: Decision = serde_json::from_value(answer).unwrap();
    assert_eq!(parsed.action, ActionKind::Wait);
    assert_eq!(parsed.exception_days, None);
}

#[test]
fn prompt_lists_ranked_options_and_evidence() {
    let mut research = standard();
    let status = research.status.as_mut().unwrap();
    status.evidence.advisories = vec![
        Advisory { id: "A-1".into(), severity: "Medium".into(), package: "zlib".into(), ..Advisory::default() },
        Advisory { id: "A-2".into(), severity: "Critical".into(), package: "openssl".into(), ..Advisory::default() },
        Advisory { id: "A-3".into(), severity: "Low".into(), package: "curl".into(), kev: true, ..Advisory::default() },
    ];
    status.evidence.releases = vec![ReleaseNote { tag: "1.2.3".into(), excerpt: "Fixes a crash".into(), ..ReleaseNote::default() }];
    let request = request(&research, &policy());
    let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
    let ids: Vec<&str> = prompt["options"].as_array().unwrap().iter().map(|option| option["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["bump-1.2.3", "hardening", "exception", "wait"]);
    assert_eq!(prompt["options"][0]["target"], "ghcr.io/example/catalog:1.2.3");
    assert_eq!(prompt["options"][1]["requiresAnalyst"], true);
    assert_eq!(prompt["locations"][0]["path"], VALUES);
    assert_eq!(prompt["target"]["image"]["name"], "ghcr.io/example/catalog");
    let advisories: Vec<&str> = prompt["evidence"]["advisories"].as_array().unwrap().iter().map(|advisory| advisory["id"].as_str().unwrap()).collect();
    assert_eq!(advisories, ["A-3", "A-2", "A-1"]);
    assert_eq!(prompt["evidence"]["releases"][0]["excerpt"], "Fixes a crash");
    assert!(prompt["options"][0].get("changes").is_none());
    assert!(request.system.contains("at most 30"));
    assert!(request.system.contains("platform security engineer"));
    assert!(request.system.contains("every change value can appear in a public pull request: never put the words vulnerability, vulnerable or exploit"));
}

#[test]
fn prompt_is_capped() {
    let mut research = standard();
    let status = research.status.as_mut().unwrap();
    status.evidence.advisories = (0..300)
        .map(|index| Advisory {
            id: format!("A-{index}"),
            severity: "High".into(),
            package: format!("package-{index}"),
            fixed_in: vec!["1.0.0".into(); 20],
            summary: "x".repeat(2000),
            workaround: Some("y".repeat(2000)),
            ..Advisory::default()
        })
        .collect();
    status.evidence.releases = (0..30).map(|index| ReleaseNote { tag: format!("1.{index}.0"), excerpt: "z".repeat(20_000), ..ReleaseNote::default() }).collect();
    status.evidence.exposure = vec!["w".repeat(1000); 100];
    status.evidence.runtime = Some(RuntimeFacts {
        profile_complete: true,
        loaded_packages: (0..1000).map(|index| format!("package-{index}")).collect(),
        execs: vec!["/bin/sh".repeat(50); 200],
        ..RuntimeFacts::default()
    });
    for option in &mut status.options {
        option.notes = vec!["n".repeat(3000); 30];
    }
    let request = request(&research, &policy());
    assert!(request.prompt.chars().count() <= PROMPT_LIMIT, "{}", request.prompt.chars().count());
    let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
    assert_eq!(prompt["options"].as_array().unwrap().len(), 4);
    assert!(prompt["evidence"]["omittedAdvisories"].as_u64().unwrap() > 200);
    assert!(prompt["evidence"]["runtime"]["loadedPackages"].as_array().unwrap().last().unwrap().as_str().unwrap().ends_with("more"));
}

#[test]
fn loaded_vulnerable_packages_come_first() {
    let advisories = vec![Advisory { package: "OpenSSL".into(), ..Advisory::default() }];
    let packages = vec!["busybox".to_string(), "libopenssl3".to_string(), "zlib".to_string()];
    assert_eq!(vulnerable_first(&packages, &advisories), ["libopenssl3", "busybox", "zlib"]);
}

#[test]
fn valid_decisions_pass() {
    let research = standard();
    let accepted = validate(decision("bump-1.2.3", ActionKind::ImageBump), &research, &policy()).unwrap();
    assert_eq!(accepted.option, "bump-1.2.3");
    let mut hardening = decision("hardening", ActionKind::Hardening);
    hardening.changes = vec![
        ValueChange { value: "false".into(), ..change("spec.template.spec.containers[name=app].securityContext.allowPrivilegeEscalation") },
        ValueChange { value: "ALL".into(), ..change("spec.template.spec.containers[name=app].securityContext.capabilities.drop[+]") },
        change("spec.template.spec.securityContext.runAsNonRoot"),
    ];
    assert_eq!(validate(hardening, &research, &policy()).unwrap().changes.len(), 3);
    let mut exception = decision("exception", ActionKind::Exception);
    exception.exception_days = Some(30);
    exception.summary = "Line one\n  line   two".into();
    assert_eq!(validate(exception, &research, &policy()).unwrap().summary, "Line one line two");
}

#[test]
fn invalid_decisions_are_rejected() {
    let research = standard();
    let policy = policy();
    let error = |decision: Decision| format!("{:#}", validate(decision, &research, &policy).unwrap_err());
    assert!(error(decision("bump-9.9.9", ActionKind::ImageBump)).contains("not one of the options"));
    assert!(error(decision("bump-1.1.0", ActionKind::ImageBump)).contains("not one of the options"));
    assert!(error(decision("bump-1.2.3", ActionKind::Wait)).contains("gives action Wait"));
    let mut extra = decision("bump-1.2.3", ActionKind::ImageBump);
    extra.changes = vec![change("a.b")];
    assert!(error(extra).contains("takes no changes"));
    let mut many = decision("hardening", ActionKind::Hardening);
    many.changes = vec![change("a.b"); MAX_CHANGES + 1];
    assert!(error(many).contains("at most 10"));
    let mut elsewhere = decision("hardening", ActionKind::Hardening);
    elsewhere.changes = vec![ValueChange { file: "k8s/apps/other/app/helmrelease.yaml".into(), ..change("a.b") }];
    assert!(error(elsewhere).contains("not a location"));
    let mut long = decision("hardening", ActionKind::Hardening);
    long.changes = vec![ValueChange { value: "v".repeat(MAX_VALUE + 1), ..change("a.b") }];
    assert!(error(long).contains("longer than 500"));
    let mut days = decision("exception", ActionKind::Exception);
    days.exception_days = Some(31);
    assert!(error(days).contains("at most 30"));
    for key in ["", ".a", "a.", "a..b", "a[+].b", "a[x]", "[0]", "a[name=]", "a b", "a[0", "a[+][+]", "a[name=b.c]", "a[name=<b>]"] {
        let mut bad = decision("hardening", ActionKind::Hardening);
        bad.changes = vec![change(key)];
        assert!(error(bad).contains("not a valid YAML path"), "{key}");
    }
}

#[test]
fn analyst_changes_keep_to_the_changes_the_option_offers() {
    let key = "spec.values.controllers.app.containers.app.securityContext.readOnlyRootFilesystem";
    let mut offering = option("harden:C-0017", ActionKind::Hardening, true, 2);
    offering.changes = vec![ValueChange { document: Some("HelmRelease/catalog".into()), ..change(key) }];
    let research = research(vec![offering]);
    let policy = policy();
    let answer = |changes: Vec<ValueChange>| Decision { changes, ..decision("harden:C-0017", ActionKind::Hardening) };
    let error = |changes: Vec<ValueChange>| format!("{:#}", validate(answer(changes), &research, &policy).unwrap_err());
    let same = ValueChange { document: Some("HelmRelease/catalog".into()), value: " true ".into(), ..change(key) };
    assert_eq!(validate(answer(vec![same]), &research, &policy).unwrap().changes.len(), 1);
    let other_value = ValueChange { document: Some("HelmRelease/catalog".into()), value: "false".into(), ..change(key) };
    let flipped = error(vec![other_value]);
    assert!(flipped.contains("must keep the value true that option harden:C-0017 offers"), "{flipped}");
    let other_key = ValueChange { document: Some("HelmRelease/catalog".into()), ..change("spec.values.controllers.app.pod.securityContext.runAsUser") };
    let added = error(vec![other_key]);
    assert!(added.contains("is not one of the changes option harden:C-0017 offers"), "{added}");
    let no_document = error(vec![change(key)]);
    assert!(no_document.contains("is not one of the changes"), "{no_document}");
}

#[test]
fn free_analyst_changes_only_tighten_hardening_settings() {
    let research = standard();
    let policy = policy();
    let error = |key: &str, value: &str| {
        let mut answer = decision("hardening", ActionKind::Hardening);
        answer.changes = vec![ValueChange { value: value.into(), ..change(key) }];
        validate(answer, &research, &policy).err().map(|error| format!("{error:#}"))
    };
    for (key, value) in [
        ("spec.template.spec.containers[name=app].securityContext.allowPrivilegeEscalation", "false"),
        ("spec.template.spec.containers[name=app].securityContext.privileged", "false"),
        ("spec.template.spec.securityContext.runAsNonRoot", "true"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.drop", "[ALL]"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.drop", "[NET_RAW, ALL]"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.drop[+]", "NET_RAW"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.drop[0]", "ALL"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.add", "[]"),
        ("spec.template.spec.securityContext.seccompProfile.type", "RuntimeDefault"),
        ("spec.template.spec.automountServiceAccountToken", "false"),
        ("spec.template.spec.hostNetwork", "false"),
    ] {
        assert_eq!(error(key, value), None, "{key} = {value}");
    }
    for key in [
        "spec.type",
        "persistence.tmp.type",
        "spec.values.persistence.tmp.type",
        "spec.values.persistence.tmp.globalMounts[0].readOnly",
        "spec.template.spec.volumes[name=tmp].emptyDir",
        "spec.template.spec.volumes[name=host].hostPath.path",
        "spec.template.spec.containers[name=app].securityContext",
        "spec.template.spec.containers[name=app].securityContext.capabilities",
        "spec.template.spec.containers[name=app].securityContext.capabilities.add[+]",
        "spec.template.spec.containers[name=app].securityContext.seLinuxOptions.type",
        "spec.template.spec.containers[name=app].securityContext.readOnlyRootFilesystem",
        "spec.template.spec.containers[name=app].securityContext.seccompProfile.localhostProfile",
        "spec.template.spec.containers[name=app].args[+]",
        "spec.template.spec.containers[name=app].image",
        "metadata.annotations.add",
    ] {
        assert!(error(key, "false").is_some_and(|text| text.contains("is not a security context setting")), "{key}");
    }
    for (key, value) in [
        ("spec.values.securityContext.allowPrivilegeEscalation", "true"),
        ("spec.values.securityContext.allowPrivilegeEscalation", "\"false\""),
        ("spec.values.securityContext.runAsNonRoot", "false"),
        ("spec.template.spec.securityContext.runAsUser", "568"),
        ("spec.template.spec.securityContext.runAsGroup", "2147483647"),
        ("spec.values.securityContext.runAsUser", "0"),
        ("spec.values.securityContext.runAsUser", "007"),
        ("spec.values.securityContext.runAsUser", "+5"),
        ("spec.values.securityContext.runAsUser", "2147483648"),
        ("spec.values.securityContext.capabilities.drop", "[NET_RAW]"),
        ("spec.values.securityContext.capabilities.drop", "[ALL, sys_admin]"),
        ("spec.values.securityContext.capabilities.drop[0]", "NET_RAW"),
        ("spec.values.securityContext.capabilities.drop[+]", "net_raw"),
        ("spec.values.securityContext.capabilities.add", "[SYS_ADMIN]"),
        ("spec.values.securityContext.seccompProfile.type", "Unconfined"),
        ("spec.values.securityContext.seccompProfile.type", "Localhost"),
        ("spec.values.automountServiceAccountToken", "true"),
        ("spec.values.hostPID", "true"),
    ] {
        assert!(error(key, value).is_some_and(|text| text.contains(" accepts only ")), "{key} = {value}");
    }
    let unsafe_value = error("spec.values.securityContext.capabilities.drop", "[\"CVE-2099-0001\"]");
    assert!(unsafe_value.is_some_and(|text| text.contains("is not safe to publish: it has CVE id CVE-2099-0001")));
    let address = error("spec.values.securityContext.runAsUser", "192.0.2.10");
    assert!(address.is_some_and(|text| text.contains("the IP address 192.0.2.10")));
    let unsafe_key = error("spec.values.CVE-2099-0001.securityContext.runAsNonRoot", "true");
    assert!(unsafe_key.is_some_and(|text| text.contains("is not safe to publish: it has CVE id CVE-2099-0001")));
}

#[test]
fn chart_proven_keys_open_upstream_layouts() {
    let allowed = |key: &str, scope: KeyScope| AllowedKey { file: VALUES.into(), document: Some("HelmRelease/logstore".into()), key: key.into(), scope, run_as_id: None };
    let mut offering = option("harden-review:seccomp", ActionKind::Hardening, true, 15);
    offering.changes = vec![ValueChange { document: Some("HelmRelease/logstore".into()), value: "RuntimeDefault".into(), ..change("spec.values.logstore.podSecurityContext.seccompProfile.type") }];
    offering.allowed_keys = vec![
        allowed("spec.values.logstore.containerSecurityContext", KeyScope::ContainerSecurityContext),
        allowed("spec.values.gateway.containerSecurityContext", KeyScope::ContainerSecurityContext),
        AllowedKey { run_as_id: Some(10001), ..allowed("spec.values.logstore.podSecurityContext", KeyScope::PodSecurityContext) },
        allowed("spec.values.containerSecurityContext", KeyScope::ContainerSecurityContext),
        allowed("spec.values.serviceAccount.automountServiceAccountToken", KeyScope::PodField),
    ];
    let research = research(vec![offering]);
    let policy = policy();
    let check = |key: &str, value: &str| {
        let answer = Decision {
            changes: vec![ValueChange { document: Some("HelmRelease/logstore".into()), value: value.into(), ..change(key) }],
            ..decision("harden-review:seccomp", ActionKind::Hardening)
        };
        validate(answer, &research, &policy).err().map(|error| format!("{error:#}"))
    };
    for (key, value) in [
        ("spec.values.logstore.podSecurityContext.seccompProfile.type", "RuntimeDefault"),
        ("spec.values.logstore.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
        ("spec.values.gateway.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
        ("spec.values.containerSecurityContext.seccompProfile.type", "RuntimeDefault"),
        ("spec.values.containerSecurityContext.allowPrivilegeEscalation", "false"),
        ("spec.values.containerSecurityContext.capabilities.drop", "[ALL]"),
        ("spec.values.containerSecurityContext.capabilities.drop[+]", "ALL"),
        ("spec.values.containerSecurityContext.enabled", "true"),
        ("spec.values.logstore.podSecurityContext.runAsNonRoot", "true"),
        ("spec.values.logstore.podSecurityContext.fsGroup", "10001"),
        ("spec.values.serviceAccount.automountServiceAccountToken", "false"),
    ] {
        assert_eq!(check(key, value), None, "{key} = {value}");
    }
    for (key, value) in [
        ("spec.values.logstore.containerSecurityContext.allowPrivilegeEscalation", "true"),
        ("spec.values.logstore.containerSecurityContext.capabilities.add", "[NET_ADMIN]"),
        ("spec.values.logstore.podSecurityContext.runAsUser", "0"),
        ("spec.values.logstore.podSecurityContext.fsGroup", "root"),
        ("spec.values.logstore.podSecurityContext.fsGroup", "1000"),
        ("spec.values.logstore.podSecurityContext.runAsGroup", "010001"),
        ("spec.values.logstore.containerSecurityContext.runAsGroup", "10001"),
        ("spec.values.serviceAccount.automountServiceAccountToken", "true"),
        ("spec.values.logstore.podSecurityContext.seccompProfile.type", "Unconfined"),
    ] {
        assert!(check(key, value).is_some_and(|text| text.contains(" accepts only ")), "{key} = {value}");
    }
    for key in [
        "spec.values.logstore.containerSecurityContext",
        "spec.values.logstore.containerSecurityContextExtra.privileged",
        "spec.values.logstore.podSecurityContext.allowPrivilegeEscalation",
        "spec.values.logstore.podSecurityContext.sysctls[0].name",
        "spec.values.logstore.containerSecurityContext.readOnlyRootFilesystem",
        "spec.values.logstore.containerSecurityContext.seLinuxOptions.type",
        "spec.values.sidecar.securityContext.seccompProfile.type",
        "spec.values.networkPolicy.enabled",
        "spec.values.serviceAccount.automountServiceAccountToken.extra",
        "spec.values.persistence.tmp.type",
        "spec.values.logstore.image.tag",
    ] {
        assert!(check(key, "false").is_some_and(|text| text.contains("is not a security context setting")), "{key}");
    }
    let other_file = Decision {
        changes: vec![ValueChange { file: "k8s/apps/other/values.yaml".into(), document: Some("HelmRelease/logstore".into()), value: "RuntimeDefault".into(), ..change("spec.values.containerSecurityContext.seccompProfile.type") }],
        ..decision("harden-review:seccomp", ActionKind::Hardening)
    };
    assert!(validate(other_file, &research, &policy).is_err());
    let other_document = Decision {
        changes: vec![ValueChange { document: None, value: "RuntimeDefault".into(), ..change("spec.values.containerSecurityContext.seccompProfile.type") }],
        ..decision("harden-review:seccomp", ActionKind::Hardening)
    };
    assert!(format!("{:#}", validate(other_document, &research, &policy).unwrap_err()).contains("is not a security context setting"));
    let request = request(&research, &policy);
    let prompt: Value = serde_json::from_str(&request.prompt).unwrap();
    assert_eq!(prompt["options"][0]["allowedKeys"][0]["key"], "spec.values.logstore.containerSecurityContext");
    assert_eq!(prompt["options"][0]["allowedKeys"][0]["scope"], "ContainerSecurityContext");
    assert_eq!(prompt["options"][0]["allowedKeys"][2]["runAsId"], 10001);
    assert!(request.system.contains("the key's runAsId") && !request.system.contains("a numeric id from 1"), "{}", request.system);
    assert!(request.system.contains("allowedKeys"));
    assert!(request.system.contains("When every open setting is too risky to change now, choose Wait."));
    assert!(request.system.contains("it returns from the patched image to upstream"));
}

#[test]
fn a_key_with_a_scope_of_another_version_allows_nothing() {
    let key = |key: &str, scope: KeyScope| AllowedKey { file: VALUES.into(), document: None, key: key.into(), scope, run_as_id: Some(1000) };
    let mut offering = option("harden-review:read-only", ActionKind::Hardening, true, 15);
    offering.allowed_keys = vec![key("spec.values.persistence", KeyScope::Unknown), key("spec.values.securityContext", KeyScope::Unknown)];
    let asked = |offering: &RemediationOption| serde_json::from_str::<Value>(&request(&research(vec![offering.clone()]), &policy()).prompt).unwrap()["options"][0]["allowedKeys"].clone();
    for (key, value) in [
        ("spec.values.persistence.tmp.type", "emptyDir"),
        ("spec.values.persistence", "false"),
        ("spec.values.securityContext.runAsNonRoot", "true"),
        ("spec.values.securityContext.runAsUser", "1000"),
    ] {
        let error = check_change(&ValueChange { value: value.into(), ..change(key) }, &offering).unwrap_err().to_string();
        assert!(error.contains("is not a security context setting"), "{key}: {error}");
    }
    assert_eq!(asked(&offering), Value::Null);
    offering.allowed_keys.push(key("spec.values.web.securityContext", KeyScope::PodSecurityContext));
    assert_eq!(asked(&offering).as_array().map(|keys| keys.iter().map(|key| key["key"].clone()).collect::<Vec<_>>()), Some(vec![json!("spec.values.web.securityContext")]));
}

#[test]
fn ids_below_allowed_keys_come_from_evidence() {
    let key = |key: &str, scope: KeyScope, run_as_id: Option<u32>| AllowedKey { file: VALUES.into(), document: None, key: key.into(), scope, run_as_id };
    let mut offering = option("harden-review:root-group", ActionKind::Hardening, true, 15);
    offering.allowed_keys = vec![
        key("spec.values.containerSecurityContext", KeyScope::ContainerSecurityContext, Some(65532)),
        key("spec.values.securityContext", KeyScope::PodSecurityContext, Some(65532)),
        key("spec.values.operator.containerSecurityContext", KeyScope::ContainerSecurityContext, Some(1000)),
        key("spec.values.app.securityContext", KeyScope::ContainerSecurityContext, None),
    ];
    let check = |key: &str, value: &str| check_change(&ValueChange { value: value.into(), ..change(key) }, &offering).err().map(|error| format!("{error:#}"));
    for (key, value) in [
        ("spec.values.containerSecurityContext.runAsUser", "65532"),
        ("spec.values.containerSecurityContext.runAsGroup", "65532"),
        ("spec.values.securityContext.fsGroup", "65532"),
        ("spec.values.operator.containerSecurityContext.runAsGroup", "1000"),
    ] {
        assert_eq!(check(key, value), None, "{key} = {value}");
    }
    assert_eq!(
        check("spec.values.containerSecurityContext.runAsGroup", "1000").as_deref(),
        Some("spec.values.containerSecurityContext.runAsGroup accepts only 65532, the id the evidence gives for this key, not 1000")
    );
    assert_eq!(
        check("spec.values.operator.containerSecurityContext.runAsGroup", "65532").as_deref(),
        Some("spec.values.operator.containerSecurityContext.runAsGroup accepts only 1000, the id the evidence gives for this key, not 65532")
    );
    assert_eq!(
        check("spec.values.app.securityContext.runAsGroup", "65532").as_deref(),
        Some("spec.values.app.securityContext.runAsGroup accepts only an id from evidence, and the evidence gives none for this key, not 65532")
    );
    for (key, value) in [("spec.values.securityContext.fsGroup", "0"), ("spec.values.securityContext.runAsUser", "065532"), ("spec.values.securityContext.runAsUser", "+65532")] {
        assert!(check(key, value).is_some_and(|text| text.contains(" accepts only 65532")), "{key} = {value}");
    }
    let free = option("hardening", ActionKind::Hardening, true, 2);
    let error = check_change(&ValueChange { value: "568".into(), ..change("spec.template.spec.securityContext.runAsUser") }, &free).unwrap_err();
    assert!(format!("{error:#}").contains("the evidence gives none"), "{error:#}");
}

#[test]
fn privileged_false_is_dropped_where_nothing_runs_privileged() {
    let answer = |fields: &[(&str, &str)]| Decision {
        changes: fields.iter().map(|(field, value)| ValueChange { value: (*value).into(), ..change(&format!("spec.template.spec.containers[name=app].securityContext.{field}")) }).collect(),
        ..decision("hardening", ActionKind::Hardening)
    };
    for (privileged, kept) in [(Some(false), false), (Some(true), true), (None, true)] {
        let mut research = standard();
        research.status.get_or_insert_default().evidence.workload = privileged.map(|privileged| WorkloadFacts { privileged, ..WorkloadFacts::default() });
        let mixed = validate(answer(&[("privileged", "false"), ("allowPrivilegeEscalation", "false")]), &research, &policy()).unwrap();
        assert_eq!(mixed.changes.iter().any(|change| change.key.ends_with(".privileged")), kept, "{privileged:?}");
        assert!(mixed.changes.iter().any(|change| change.key.ends_with(".allowPrivilegeEscalation")));
        assert_eq!(validate(answer(&[("privileged", "false")]), &research, &policy()).is_ok(), kept, "{privileged:?}");
        assert!(validate(decision("wait", ActionKind::Wait), &research, &policy()).is_ok());
    }
}

#[test]
fn review_b_free_hardening_changes_cannot_raise_privileges() {
    let research = standard();
    let policy = policy();
    let accepted = |key: &str, value: &str| {
        let mut answer = decision("hardening", ActionKind::Hardening);
        answer.changes = vec![ValueChange { value: value.into(), ..change(key) }];
        validate(answer, &research, &policy).is_ok()
    };
    let raising = [
        ("spec.template.spec.containers[name=app].securityContext.privileged", "true"),
        ("spec.template.spec.containers[name=app].securityContext", "{privileged: true, runAsUser: 0}"),
        ("spec.template.spec.containers[name=app].securityContext.capabilities.add[+]", "SYS_ADMIN"),
        ("spec.template.spec.volumes[name=host].hostPath.path", "/"),
        ("spec.values.persistence.host.type", "hostPath"),
        ("spec.values.persistence.host.hostPath", "/"),
    ];
    let passed: Vec<_> = raising.iter().filter(|(key, value)| accepted(key, value)).collect();
    assert!(passed.is_empty(), "privilege-raising analyst changes pass validation: {passed:?}");
}

#[test]
fn review_b_offered_changes_keep_their_value() {
    let key = "spec.values.controllers.app.containers.app.securityContext.allowPrivilegeEscalation";
    let offered = RemediationOption { changes: vec![ValueChange { value: "false".into(), ..change(key) }], ..option("harden", ActionKind::Hardening, true, 1) };
    let found = research(vec![offered]);
    let mut answer = decision("harden", ActionKind::Hardening);
    answer.changes = vec![ValueChange { value: "true".into(), ..change(key) }];
    assert!(validate(answer, &found, &policy()).is_err(), "the analyst flipped an offered hardening value");
}

#[test]
fn review_b_analyst_values_cannot_carry_markdown_or_mentions() {
    let research = standard();
    let mut answer = decision("hardening", ActionKind::Hardening);
    let value = "\"@octocat see [docs](https://evil.example/x) <img src=x>\"";
    answer.changes = vec![ValueChange { value: value.into(), ..change("spec.values.securityContext.seccompProfile.type") }];
    assert!(validate(answer, &research, &policy()).is_err(), "markdown, links and mentions reach the PR body");
}

#[test]
fn free_container_fields_need_a_container_security_context() {
    let free = option("hardening", ActionKind::Hardening, true, 2);
    let check = |key: &str, value: &str| check_change(&ValueChange { value: value.into(), ..change(key) }, &free).err().map(|error| format!("{error:#}"));
    for (key, value) in [
        ("spec.template.spec.containers[name=app].securityContext.allowPrivilegeEscalation", "false"),
        ("spec.template.spec.initContainers[name=init].securityContext.allowPrivilegeEscalation", "false"),
        ("spec.template.spec.containers[name=app].securityContext.privileged", "false"),
        ("spec.jobTemplate.spec.template.spec.containers[0].securityContext.capabilities.drop", "[ALL]"),
        ("spec.containers[name=app].securityContext.allowPrivilegeEscalation", "false"),
        ("spec.template.spec.securityContext.runAsNonRoot", "true"),
        ("spec.values.securityContext.seccompProfile.type", "RuntimeDefault"),
    ] {
        assert_eq!(check(key, value), None, "{key}");
    }
    for key in [
        "spec.template.spec.securityContext.allowPrivilegeEscalation",
        "spec.jobTemplate.spec.template.spec.securityContext.privileged",
    ] {
        assert_eq!(check(key, "false"), Some(format!("{key} sets a field that only a container security context has, but the key is a pod security context")));
    }
    for (key, value) in [
        ("spec.values.securityContext.allowPrivilegeEscalation", "false"),
        ("spec.values.securityContext.capabilities.drop", "[ALL]"),
        ("spec.values.operator.securityContext.allowPrivilegeEscalation", "false"),
        ("spec.values.controllers.app.containers.app.securityContext.privileged", "false"),
        ("spec.values.controllers.app.containers[name=app].securityContext.privileged", "false"),
        ("spec.template.spec.containers.securityContext.privileged", "false"),
    ] {
        assert_eq!(
            check(key, value),
            Some(format!("{key} sets a field that only a container security context has, under a key not known to render into one; only keys a render of the chart proved may be changed"))
        );
    }
}

#[test]
fn changes_that_name_a_host_of_the_cluster_are_refused() {
    let hosts: Hosts = ["web.shop"].into_iter().collect();
    let cases = [
        ("spec.values.host", "web.shop:8080", "the value for spec.values.host is not safe to publish: it has the internal hostname web.shop"),
        ("spec.values.web.shop", "true", "spec.values.web.shop is not safe to publish: it has the internal hostname spec.values.web.shop"),
    ];
    for (key, value, refusal) in cases {
        let change = ValueChange { value: value.into(), ..change(key) };
        let offering = RemediationOption { changes: vec![change.clone()], ..option("hardening", ActionKind::Hardening, true, 2) };
        assert!(check_change(&change, &offering).is_ok(), "{key}");
        assert_eq!(crate::decide::keys::check_change(&change, &offering, &hosts).unwrap_err().to_string(), refusal);
    }
}

#[test]
fn a_change_may_name_the_images_and_api_groups_its_option_is_about() {
    let hosts: Hosts = ["registry.example", "operator.example", "web.shop"].into_iter().collect();
    let set = |key: &str, value: &str| ValueChange { value: value.into(), ..change(key) };
    let patch = r#"{kustomize: {patches: [{target: {kind: Widget, name: web}, patch: '{"apiVersion":"operator.example/v1","kind":"Widget"}'}]}}"#;
    let own = vec![set("spec.values.image.registry", "registry.example"), set("spec.postRenderers[+]", patch)];
    let image = |name: &str| Some(ImageTarget { name: name.into(), ..ImageTarget::default() });
    let offering = RemediationOption { target: image("registry.example/team/web"), changes: own.clone(), ..option("override-1.2.3", ActionKind::ValuesImageOverride, true, 2) };
    for change in &own {
        assert!(crate::decide::keys::check_change(change, &offering, &hosts).is_ok(), "{}", change.value);
    }
    let refused = |change: &ValueChange, offering: &RemediationOption| crate::decide::keys::check_change(change, offering, &hosts).unwrap_err().to_string();
    let other = RemediationOption { target: image("ghcr.io/example/web"), ..offering.clone() };
    assert_eq!(refused(&own[0], &other), "the value for spec.values.image.registry is not safe to publish: it has the internal hostname registry.example");
    let named = set("spec.values.image.registry", "web.shop/registry.example");
    assert_eq!(refused(&named, &offering), "the value for spec.values.image.registry is not safe to publish: it has the internal hostname web.shop");
    let borrowed = ValueChange { value: patch.replace("operator.example", "web.shop"), ..own[1].clone() };
    assert!(refused(&borrowed, &offering).ends_with("it has the internal hostname web.shop"));
}

#[test]
fn checked_changes_can_be_rechecked_without_research() {
    let free = option("hardening", ActionKind::Hardening, true, 2);
    let good = ValueChange { value: "false".into(), ..change("spec.template.spec.containers[name=app].securityContext.privileged") };
    assert!(check_change(&good, &free).is_ok());
    let raised = ValueChange { value: "true".into(), ..good.clone() };
    assert!(check_change(&raised, &free).is_err());
    let offering = RemediationOption { changes: vec![good.clone()], ..free.clone() };
    assert!(check_change(&good, &offering).is_ok());
    assert!(check_change(&raised, &offering).is_err());
}

#[test]
fn list_values_in_any_form_become_flow_lists() {
    let answer = |value: &str| {
        format!(r#"{{"option":"harden","action":"Hardening","risk":"Low","rationale":"r","changes":[{{"file":"a.yaml","key":"spec.values.app.securityContext.capabilities.drop","value":{value}}}]}}"#)
    };
    for (value, expected) in [
        (r#""- ALL""#, "[ALL]"),
        (r#""- ALL\n- NET_RAW""#, "[ALL, NET_RAW]"),
        (r#"["ALL"]"#, "[ALL]"),
        (r#""['ALL']""#, "[ALL]"),
        (r#""[ALL]""#, "[ALL]"),
        (r#""[]""#, "[]"),
        (r#""false""#, "false"),
        (r#""-1""#, "-1"),
        (r#""- name: a""#, "- name: a"),
    ] {
        assert_eq!(parse(&answer(value)).unwrap().changes[0].value, expected, "{value}");
    }
    assert!(Allowed::DropList.accepts(&parse(&answer(r#""- ALL""#)).unwrap().changes[0].value));
}

#[test]
fn fences_are_stripped() {
    let body = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"No fix"}"#;
    assert_eq!(unfence(&format!("```json\n{body}\n```")), body);
    assert_eq!(unfence(&format!("```\n{body}\n```")), body);
    assert_eq!(unfence(&format!("Here it is:\n```json\n{body}\n```\nDone.")), body);
    assert_eq!(unfence(&format!("```{body}```")), body);
    assert_eq!(unfence(body), body);
    for text in [body.to_string(), format!("```json\n{body}\n```"), format!("Answer: {body} as asked"), format!("```json {body}```")] {
        assert_eq!(parse(&text).unwrap().option, "wait", "{text}");
    }
    let inner = r#"{"option":"wait","action":"Wait","risk":"Low","rationale":"Use ```yaml``` blocks"}"#;
    assert_eq!(parse(inner).unwrap().rationale, "Use ```yaml``` blocks");
    assert!(format!("{:#}", parse("  ").unwrap_err()).contains("empty answer"));
    assert!(format!("{:#}", parse("no json here").unwrap_err()).contains("no JSON object"));
    assert!(format!("{:#}", parse(r#"{"option":"wait"}"#).unwrap_err()).contains("not a valid decision"));
}

#[test]
fn clip_marks_cut_text() {
    assert_eq!(clip("short", 10), "short");
    assert_eq!(clip("abcdefghijkl", 8), "abcde...");
    assert_eq!(clip("zażółćgęśl", 6).chars().count(), 6);
}
