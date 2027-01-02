use std::collections::{BTreeMap, BTreeSet};

use crate::api::{Advisory, ScanSummary};

pub const SERIOUS: [&str; 2] = ["Critical", "High"];
pub const OS_PACKAGES: [&str; 5] = ["apk", "deb", "rpm", "alpm", "portage"];
pub const SEVERITY_ORDER: [&str; 5] = ["Critical", "High", "Medium", "Low", "Negligible"];
const SUMMARY_LENGTH: usize = 240;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub kind: String,
    pub severity: String,
    pub fixable: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detail {
    pub fixed_in: Vec<String>,
    pub kev: bool,
    pub epss: Option<f64>,
    pub risk: Option<f64>,
    pub description: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Package {
    pub version: String,
    pub source: String,
    pub source_version: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Installed {
    pub system: String,
    pub packages: BTreeMap<String, Package>,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub findings: BTreeSet<Finding>,
    pub details: BTreeMap<(String, String), Detail>,
    pub installed: Installed,
}

pub fn one_line(text: &str, limit: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= limit {
        return flat;
    }
    let mut short: String = flat.chars().take(limit.saturating_sub(1)).collect();
    short.push('…');
    short
}

fn severity_rank(severity: &str) -> usize {
    SEVERITY_ORDER.iter().position(|known| *known == severity).unwrap_or(SEVERITY_ORDER.len())
}

pub fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

impl Report {
    pub fn add(&mut self, finding: Finding, detail: Detail) {
        self.details.entry((finding.id.clone(), finding.package.clone())).or_insert(detail);
        self.findings.insert(finding);
    }

    pub fn serious(&self) -> BTreeSet<(String, String)> {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()))
            .map(|f| (f.id.clone(), f.package.clone()))
            .collect()
    }

    pub fn all(&self) -> BTreeSet<(String, String)> {
        self.findings.iter().map(|f| (f.id.clone(), f.package.clone())).collect()
    }

    pub fn critical(&self) -> usize {
        self.findings.iter().filter(|f| f.severity == SERIOUS[0]).map(|f| (&f.id, &f.package)).collect::<BTreeSet<_>>().len()
    }

    pub fn exploited(&self) -> BTreeSet<(String, String)> {
        self.details.iter().filter(|(_, detail)| detail.kev).map(|(finding, _)| finding.clone()).collect()
    }

    pub fn serious_fixable(&self) -> usize {
        self.findings.iter().filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable).count()
    }

    pub fn patchable(&self) -> BTreeSet<(String, String)> {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable && OS_PACKAGES.contains(&f.kind.as_str()))
            .map(|f| (f.id.clone(), f.package.clone()))
            .collect()
    }

    pub fn serious_os_fixable(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| SERIOUS.contains(&f.severity.as_str()) && f.fixable && OS_PACKAGES.contains(&f.kind.as_str()))
            .count()
    }

    pub fn summary(&self) -> ScanSummary {
        let exploited: BTreeSet<&str> = self.details.iter().filter(|(_, detail)| detail.kev).map(|((id, _), _)| id.as_str()).collect();
        ScanSummary {
            serious: count(self.serious().len()),
            fixable: count(self.serious_fixable()),
            os_fixable: count(self.serious_os_fixable()),
            kev: count(exploited.len()),
            max_epss: self.details.values().filter_map(|detail| detail.epss).reduce(f64::max),
            max_risk: self.details.values().filter_map(|detail| detail.risk).reduce(f64::max),
        }
    }

    pub fn advisories(&self, limit: usize) -> Vec<Advisory> {
        let mut seen = BTreeSet::new();
        let mut ranked: Vec<(f64, usize, Advisory)> = Vec::new();
        for finding in &self.findings {
            let key = (finding.id.clone(), finding.package.clone());
            if !seen.insert(key.clone()) {
                continue;
            }
            let detail = self.details.get(&key).cloned().unwrap_or_default();
            let advisory = Advisory {
                id: finding.id.clone(),
                severity: finding.severity.clone(),
                package: finding.package.clone(),
                package_type: finding.kind.clone(),
                fixed_in: detail.fixed_in,
                kev: detail.kev,
                epss: detail.epss,
                summary: one_line(&detail.description, SUMMARY_LENGTH),
                workaround: None,
            };
            ranked.push((detail.risk.unwrap_or(0.0), severity_rank(&finding.severity), advisory));
        }
        ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)).then_with(|| (&a.2.id, &a.2.package).cmp(&(&b.2.id, &b.2.package)))
        });
        ranked.into_iter().take(limit).map(|(_, _, advisory)| advisory).collect()
    }
}

#[derive(Debug)]
pub struct Gone(pub String);

impl std::fmt::Display for Gone {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Gone {}

pub fn gone(error: &anyhow::Error) -> Option<&Gone> {
    error.chain().find_map(|cause| cause.downcast_ref::<Gone>())
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn found(id: &str, package: &str, kind: &str, severity: &str, fixed_in: &[&str]) -> (Finding, Detail) {
        let finding = Finding { id: id.into(), package: package.into(), kind: kind.into(), severity: severity.into(), fixable: !fixed_in.is_empty() };
        (finding, Detail { fixed_in: fixed_in.iter().map(ToString::to_string).collect(), ..Detail::default() })
    }

    pub fn report(entries: impl IntoIterator<Item = (Finding, Detail)>) -> Report {
        let mut report = Report::default();
        for (finding, detail) in entries {
            report.add(finding, detail);
        }
        report
    }

    pub fn enriched() -> Report {
        let known = |(finding, detail): (Finding, Detail), epss: f64, risk: f64, description: &str| (finding, Detail { kev: true, epss: Some(epss), risk: Some(risk), description: description.into(), ..detail });
        report([
            known(found("VULN-1", "busybox", "apk", "Critical", &["1.37.0-r32"]), 0.00726, 0.58, "Busybox   reads\nout of bounds"),
            known(found("ALIAS-1", "starlette", "python", "Medium", &["1.0.1"]), 0.74037, 60.375, "Starlette host header bypass"),
            found("VULN-3", "openssl", "apk", "High", &[]),
            found("VULN-4", "zlib", "", "High", &[]),
        ])
    }

    #[test]
    fn counts_serious_and_fixable() {
        let report = report([
            found("CVE-1", "busybox", "apk", "Critical", &["9.9"]),
            found("CVE-1", "busybox-binsh", "apk", "Critical", &["9.9"]),
            found("CVE-2", "openssl", "apk", "High", &[]),
            found("GHSA-x", "golang.org/x/net", "go-module", "High", &["9.9"]),
            found("CVE-3", "zlib", "apk", "Medium", &["9.9"]),
        ]);
        assert_eq!(report.serious().len(), 4);
        assert_eq!(report.serious_fixable(), 3);
        assert_eq!(report.serious_os_fixable(), 2);
    }

    #[test]
    fn summarizes_the_report() {
        let summary = enriched().summary();
        assert_eq!(summary.serious, 3);
        assert_eq!(summary.fixable, 1);
        assert_eq!(summary.os_fixable, 1);
        assert_eq!(summary.kev, 2);
        assert_eq!(summary.max_epss, Some(0.74037));
        assert_eq!(summary.max_risk, Some(60.375));
        let empty = Report::default().summary();
        assert_eq!(empty, ScanSummary::default());
    }

    #[test]
    fn advisories_follow_risk_then_severity() {
        let report = enriched();
        let advisories = report.advisories(25);
        let order: Vec<&str> = advisories.iter().map(|advisory| advisory.id.as_str()).collect();
        assert_eq!(order, vec!["ALIAS-1", "VULN-1", "VULN-3", "VULN-4"]);
        assert_eq!(advisories[0].package_type, "python");
        assert_eq!(advisories[0].summary, "Starlette host header bypass");
        assert_eq!(advisories[1].summary, "Busybox reads out of bounds");
        assert_eq!(advisories[1].fixed_in, vec!["1.37.0-r32"]);
        assert!(advisories[1].kev);
        assert_eq!(advisories[3].package_type, "");
        assert_eq!(report.advisories(2).len(), 2);
    }

    #[test]
    fn long_descriptions_are_shortened() {
        let long = "word ".repeat(200);
        let (finding, detail) = found("VULN-9", "x", "deb", "High", &[]);
        let advisories = report([(finding, Detail { description: long, ..detail })]).advisories(1);
        assert_eq!(advisories[0].summary.chars().count(), SUMMARY_LENGTH);
        assert!(advisories[0].summary.ends_with('…'));
    }
}
