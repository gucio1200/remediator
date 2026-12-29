use std::collections::BTreeSet;

use anyhow::{anyhow, bail};
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, Advisory, Decision, Evidence, Finding, FindingType, RemediationOption};
use crate::context::Context;
use crate::modules::exceptions;
use crate::tools::image::ImageRef;
use crate::tools::scan::OS_PACKAGES;

const VEX_JUSTIFICATIONS: [&str; 5] = [
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
];
const NOT_LOADED: &str = "vulnerable_code_not_in_execute_path";

pub struct Exception;

#[async_trait]
impl ActionModule for Exception {
    fn kind(&self) -> ActionKind {
        ActionKind::Exception
    }

    async fn options(&self, input: &Input<'_>) -> anyhow::Result<Vec<RemediationOption>> {
        let Some(image) = input.target.image.as_ref() else {
            return Ok(Vec::new());
        };
        if !eligible(input.findings, input.evidence) {
            return Ok(Vec::new());
        }
        let Some(store) = exceptions::store(input.findings) else {
            return Ok(Vec::new());
        };
        Ok(vec![option(&image.name, &serious(input.evidence), store.note())])
    }

    async fn render(&self, _input: &Input<'_>, _option: &RemediationOption, _decision: Option<&Decision>) -> anyhow::Result<Rendered> {
        bail!("exceptions are applied in the cluster, not through a pull request")
    }

    fn in_cluster(&self) -> bool {
        true
    }

    async fn apply(&self, input: &Input<'_>, _option: &RemediationOption, decision: Option<&Decision>) -> anyhow::Result<String> {
        let image = input.target.image.as_ref().ok_or_else(|| anyhow!("the remediation has no image target"))?;
        let decision = decision.ok_or_else(|| anyhow!("an exception needs an analyst decision"))?;
        let days = exception_days(decision, input.policy.spec.limits.exception_max_days)?;
        let expires = Utc::now() + Duration::days(i64::from(days));
        let advisories = serious(input.evidence);
        let exception = exception(input.name, &image.name, &advisories, decision, expires)?;
        let store = exceptions::store(input.findings).ok_or_else(|| anyhow!("no source of the findings takes exceptions"))?;
        store.apply(&input.ctx.client, &exception).await?;
        Ok(format!("Exception until {} for {}", expires.format("%Y-%m-%d"), short_name(&image.name)))
    }
}

pub async fn withdraw(ctx: &Context, remediation: &str) -> anyhow::Result<()> {
    exceptions::withdraw(&ctx.client, remediation).await
}

fn option(image: &str, advisories: &[&Advisory], note: &str) -> RemediationOption {
    let packages: BTreeSet<&str> = advisories.iter().map(|advisory| advisory.package.as_str()).collect();
    RemediationOption {
        id: format!("exception:{image}"),
        action: ActionKind::Exception,
        requires_analyst: true,
        notes: vec![
            format!("{} serious advisories have no fix: {}", advisories.len(), advisory_ids(advisories)),
            format!("The runtime profile is complete and never loaded {}", packages.into_iter().collect::<Vec<_>>().join(", ")),
            note.to_string(),
        ],
        rank: 90,
        ..RemediationOption::default()
    }
}

fn advisory_ids(advisories: &[&Advisory]) -> String {
    advisories.iter().map(|advisory| advisory.id.as_str()).collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>().join(", ")
}

fn serious(evidence: &Evidence) -> Vec<&Advisory> {
    evidence.advisories.iter().filter(|advisory| matches!(advisory.severity.to_ascii_lowercase().as_str(), "critical" | "high")).collect()
}

fn eligible(findings: &[Finding], evidence: &Evidence) -> bool {
    let serious = serious(evidence);
    !serious.is_empty()
        && serious.iter().all(|advisory| advisory.fixed_in.is_empty())
        && evidence.baseline.as_ref().is_none_or(|baseline| baseline.fixable == 0)
        && not_relevant(findings)
        && not_loaded(evidence, &serious)
}

fn not_relevant(findings: &[Finding]) -> bool {
    let vulnerabilities: Vec<&Finding> = findings.iter().filter(|finding| finding.spec.kind == FindingType::Vulnerability).collect();
    !vulnerabilities.is_empty()
        && vulnerabilities.iter().all(|finding| finding.spec.severities.relevant_critical == Some(0) && finding.spec.severities.relevant_high == Some(0))
}

fn not_loaded(evidence: &Evidence, serious: &[&Advisory]) -> bool {
    let Some(runtime) = evidence.runtime.as_ref().filter(|runtime| runtime.profile_complete) else {
        return false;
    };
    serious.iter().all(|advisory| OS_PACKAGES.contains(&advisory.package_type.as_str()) && !loaded(&advisory.package, &runtime.loaded_packages))
}

fn loaded(package: &str, libraries: &[String]) -> bool {
    let package = package.trim().to_ascii_lowercase();
    let stem = library_stem(&package);
    libraries.iter().map(|library| library.to_ascii_lowercase()).any(|library| {
        (!package.is_empty() && library.contains(&package)) || (stem.len() >= 3 && library_stem(&library) == stem)
    })
}

fn library_stem(name: &str) -> String {
    let file = name.rsplit('/').next().unwrap_or(name);
    let base = file.split(".so").next().unwrap_or(file);
    let base = base.strip_prefix("lib").unwrap_or(base);
    base.trim_end_matches(|character: char| character.is_ascii_digit() || matches!(character, '.' | '-' | '_')).to_string()
}

fn exception_days(decision: &Decision, max_days: u32) -> anyhow::Result<u32> {
    if max_days == 0 {
        bail!("exceptions are turned off because exceptionMaxDays is 0");
    }
    let days = decision.exception_days.unwrap_or(max_days).min(max_days);
    if days == 0 {
        bail!("the analyst asked for an exception of 0 days");
    }
    Ok(days)
}

fn exception<'a>(remediation: &'a str, image: &'a str, advisories: &[&'a Advisory], decision: &'a Decision, expires: DateTime<Utc>) -> anyhow::Result<exceptions::Exception<'a>> {
    let justification = decision
        .justification
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| anyhow!("the analyst gave no justification for the exception"))?;
    if advisories.is_empty() {
        bail!("no serious advisory without a fix is left to except");
    }
    Ok(exceptions::Exception {
        remediation,
        image,
        advisories: advisories.iter().map(|advisory| advisory.id.as_str()).collect(),
        justification,
        vex_justification: vex_justification(justification),
        expires,
    })
}

fn vex_justification(text: &str) -> &'static str {
    let normalized = text.trim().to_ascii_lowercase().replace([' ', '-'], "_");
    VEX_JUSTIFICATIONS.into_iter().find(|known| *known == normalized).unwrap_or(NOT_LOADED)
}

fn short_name(image: &str) -> String {
    ImageRef::parse(image).map_or_else(|| image.rsplit('/').next().unwrap_or(image).to_string(), |reference| reference.short())
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;
    use crate::api::{FindingSpec, RemediationPolicy, RuntimeFacts, ScanSummary, Severities, Target};
    use crate::context::tests::context;
    use crate::tools::repo::Snapshot;

    const IMAGE: &str = "ghcr.io/example/catalog";

    fn advisory(id: &str, severity: &str, package: &str, fixed: &[&str]) -> Advisory {
        Advisory {
            id: id.into(),
            severity: severity.into(),
            package: package.into(),
            package_type: "deb".into(),
            fixed_in: fixed.iter().map(|version| version.to_string()).collect(),
            ..Advisory::default()
        }
    }

    fn evidence(advisories: Vec<Advisory>, loaded: &[&str]) -> Evidence {
        Evidence {
            advisories,
            baseline: Some(ScanSummary { serious: 2, fixable: 0, ..ScanSummary::default() }),
            runtime: Some(RuntimeFacts {
                profile_complete: true,
                loaded_packages: loaded.iter().map(|entry| entry.to_string()).collect(),
                ..RuntimeFacts::default()
            }),
            ..Evidence::default()
        }
    }

    fn finding(relevant_high: Option<u32>) -> Finding {
        Finding::new(
            "scan",
            FindingSpec {
                source: "kubescape".into(),
                kind: FindingType::Vulnerability,
                severities: Severities { high: 2, relevant_critical: relevant_high.map(|_| 0), relevant_high, ..Severities::default() },
                ..FindingSpec::default()
            },
        )
    }

    fn decision(days: Option<u32>, justification: Option<&str>) -> Decision {
        Decision {
            option: format!("exception:{IMAGE}"),
            action: ActionKind::Exception,
            exception_days: days,
            justification: justification.map(str::to_string),
            rationale: "The vulnerable library is never loaded".into(),
            ..Decision::default()
        }
    }

    #[test]
    fn offered_only_without_fixes_and_without_loaded_packages() {
        let unfixed = vec![advisory("TEST-1", "Critical", "libfoo", &[]), advisory("TEST-2", "Medium", "libbar", &["1.2"])];
        assert!(eligible(&[finding(Some(0))], &evidence(unfixed.clone(), &["libother.so.1"])));
        assert!(!eligible(&[finding(Some(1))], &evidence(unfixed.clone(), &[])));
        assert!(!eligible(&[finding(Some(0))], &evidence(unfixed.clone(), &["libfoo.so.2"])));
        assert!(!eligible(&[], &evidence(unfixed.clone(), &[])));
        let fixed = vec![advisory("TEST-1", "High", "libfoo", &["2.2"])];
        assert!(!eligible(&[finding(Some(0))], &evidence(fixed, &[])));
        let mut incomplete = evidence(unfixed.clone(), &[]);
        incomplete.runtime = Some(RuntimeFacts::default());
        assert!(!eligible(&[finding(Some(0))], &incomplete));
        let mut fixable = evidence(unfixed, &[]);
        fixable.baseline = Some(ScanSummary { fixable: 1, ..ScanSummary::default() });
        assert!(!eligible(&[finding(Some(0))], &fixable));
        assert!(!eligible(&[finding(Some(0))], &evidence(vec![advisory("TEST-3", "Low", "libbaz", &[])], &[])));
    }

    #[tokio::test]
    async fn only_a_source_with_a_store_gets_the_option() {
        let root = tempfile::tempdir().unwrap();
        let (ctx, policy, target) = (context(root.path(), "exit 0"), RemediationPolicy::new("default", Default::default()), Target::image(IMAGE));
        let evidence = evidence(vec![advisory("TEST-1", "Critical", "libfoo", &[])], &["libother.so.1"]);
        let snapshot = Snapshot { sha: "abc".into(), files: Default::default() };
        for (source, note) in [("kubescape", Some("Applies a ClusterSecurityException in the cluster that expires and ends once a fix exists")), ("scanner", None)] {
            let mut findings = [finding(Some(0))];
            findings[0].spec.source = source.into();
            let input = Input { ctx: &ctx, policy: &policy, name: "catalog", target: &target, findings: &findings, snapshot: &snapshot, locations: &[], evidence: &evidence, rejected: &[] };
            let options = Exception.options(&input).await.unwrap();
            assert_eq!(options.iter().map(|option| option.notes[2].as_str()).next(), note, "{source}");
        }
    }

    #[test]
    fn unknown_relevancy_is_not_irrelevant() {
        let unfixed = vec![advisory("TEST-1", "Critical", "libfoo", &[])];
        assert!(!eligible(&[finding(None)], &evidence(unfixed.clone(), &[])));
        assert!(!eligible(&[finding(Some(0)), finding(None)], &evidence(unfixed.clone(), &[])));
        let mut partial = finding(Some(0));
        partial.spec.severities.relevant_critical = None;
        assert!(!eligible(&[partial], &evidence(unfixed, &[])));
    }

    #[test]
    fn packages_outside_the_os_count_as_loaded() {
        for kind in ["go-module", "java-archive", "python", "npm", "binary", ""] {
            let unfixed = vec![Advisory { package_type: kind.into(), ..advisory("TEST-1", "Critical", "golang.org/x/net", &[]) }];
            assert!(!eligible(&[finding(Some(0))], &evidence(unfixed, &["libother.so.1"])), "{kind}");
        }
        for kind in OS_PACKAGES {
            let unfixed = vec![Advisory { package_type: kind.into(), ..advisory("TEST-1", "Critical", "libfoo", &[]) }];
            assert!(eligible(&[finding(Some(0))], &evidence(unfixed, &["libother.so.1"])), "{kind}");
        }
    }

    #[test]
    fn option_needs_an_analyst_and_has_a_stable_id() {
        let evidence = evidence(vec![advisory("TEST-1", "Critical", "libfoo", &[])], &[]);
        let option = option(IMAGE, &serious(&evidence), "Applies an exception that expires");
        assert_eq!(option.id, format!("exception:{IMAGE}"));
        assert_eq!(option.action, ActionKind::Exception);
        assert!(option.requires_analyst);
        assert!(option.changes.is_empty());
        assert!(option.notes[0].contains("TEST-1"));
        assert_eq!(option.notes[2], "Applies an exception that expires");
    }

    #[test]
    fn expiry_is_clamped_to_the_policy() {
        assert_eq!(exception_days(&decision(Some(90), Some("x")), 30).unwrap(), 30);
        assert_eq!(exception_days(&decision(Some(7), Some("x")), 30).unwrap(), 7);
        assert_eq!(exception_days(&decision(None, Some("x")), 30).unwrap(), 30);
        assert!(exception_days(&decision(Some(0), Some("x")), 30).is_err());
        assert!(exception_days(&decision(Some(7), Some("x")), 0).is_err());
    }

    #[test]
    fn an_exception_names_each_advisory_once() {
        let advisories = [advisory("TEST-2", "High", "libfoo", &[]), advisory("TEST-1", "Critical", "libfoo", &[]), advisory("TEST-1", "Critical", "libbar", &[])];
        let advisories: Vec<&Advisory> = advisories.iter().collect();
        let expires = Utc.with_ymd_and_hms(2027, 1, 9, 12, 0, 0).unwrap();
        let decision = decision(Some(30), Some(" Vulnerable code not in execute path "));
        let exception = exception("catalog-0a1b2c3d4e", IMAGE, &advisories, &decision, expires).unwrap();
        assert_eq!((exception.remediation, exception.image, exception.expires), ("catalog-0a1b2c3d4e", IMAGE, expires));
        assert_eq!(exception.advisories, BTreeSet::from(["TEST-1", "TEST-2"]));
        assert_eq!(exception.justification, "Vulnerable code not in execute path");
        assert_eq!(exception.vex_justification, "vulnerable_code_not_in_execute_path");
    }

    #[test]
    fn exception_needs_a_justification_and_advisories() {
        let advisories = [advisory("TEST-1", "Critical", "libfoo", &[])];
        let advisories: Vec<&Advisory> = advisories.iter().collect();
        let expires = Utc.with_ymd_and_hms(2027, 1, 9, 0, 0, 0).unwrap();
        assert!(exception("x", IMAGE, &advisories, &decision(Some(7), None), expires).is_err());
        assert!(exception("x", IMAGE, &advisories, &decision(Some(7), Some("  ")), expires).is_err());
        assert!(exception("x", IMAGE, &[], &decision(Some(7), Some("not loaded")), expires).is_err());
    }

    #[test]
    fn justification_maps_to_vex_values() {
        assert_eq!(vex_justification("component_not_present"), "component_not_present");
        assert_eq!(vex_justification("Inline mitigations already exist"), "inline_mitigations_already_exist");
        assert_eq!(vex_justification("The package is never loaded"), NOT_LOADED);
    }

    #[test]
    fn messages_name_the_image_without_its_registry() {
        assert_eq!(short_name(IMAGE), "catalog");
    }

    #[test]
    fn loaded_libraries_match_their_packages() {
        let libraries = vec!["libssl.so.3".to_string(), "libsqlite3.so".to_string()];
        assert!(loaded("libssl3", &libraries));
        assert!(loaded("sqlite", &libraries));
        assert!(loaded("SQLite", &libraries));
        assert!(!loaded("libxml2", &libraries));
        assert!(!loaded("", &libraries));
    }
}
