use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use regex::{Match, Regex};
use serde_json::Value;
use unicode_normalization::UnicodeNormalization;

use crate::tools::yaml;

const SEVERITIES: &str = "critical|high|medium|moderate|low|negligible|serious|important|severe";
const COUNTED: &str = "CVEs?|vulnerabilit(?:y|ies)|vulns?|advisor(?:y|ies)";
const NUMBER_WORDS: &str = "one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty";
const FLAWS: &str = r"issues?|bugs?|flaws?|findings?|vulns?|cves?|advisor(?:y|ies)|problems?|weakness(?:es)?|holes?|threats?|exposures?|defects?";
const SECURITY_TOPICS: &str = r"issues?|bugs?|flaws?|fix(?:es)?|patch(?:es)?|updates?|holes?|problems?|advisor(?:y|ies)|releases?|findings?|risks?|vulns?|defects?|bulletins?|notices?|alerts?|incidents?|reports?|scans?|postures?|weakness(?:es)?";
const ATTACKS: &str = r"zero[\s-]?days?|0[\s-]?days?|remote[\s-]+code|arbitrary[\s-]+code|code[\s-]+execution|(?:code|command|sql)[\s-]+injection|privilege[\s-]+escalation|escalation[\s-]+of[\s-]+privileges?|denial[\s-]+of[\s-]+service|(?:buffer|heap)[\s-]+overflow|use[\s-]+after[\s-]+free|(?:path|directory)[\s-]+traversal|information[\s-]+disclosure|memory[\s-]+corruption|attack[\s-]+surface|attackers?|unpatched|(?:more|excess(?:ive)?|extra|unneeded|unnecessary)[\s-]+privileges?|over[\s-]?privileged|fixed[\s-]+versions?|rce|xss|csrf|ssrf|xxe|sqli|cvss\w*|epss\w*|cwe[^A-Za-z0-9]{0,3}\d+";
const ADVISORY_PREFIXES: &str = r"go|rustsec|pysec|alas\d*|alba|alsa|rlsa|rhsa|rhba|rhea|elsa|cesa|oesa|phsa|suse-su|suse-ru|opensuse-su|mgasa|osv|gsd|mal|snyk|bdsa|prisma|euvd|hsec|jlsec|jvndb|cnvd|cnnvd|bdu";
const NOTICE_PREFIXES: &str = "dsa|dla|dtsa|ela|usn";
const INTERNAL_SUFFIXES: [&str; 11] = [".svc", ".cluster.local", ".localdomain", ".localhost", ".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".home.arpa"];
const DASHES: [char; 13] =
    ['\u{02D7}', '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2043}', '\u{2212}', '\u{2796}', '\u{FE58}', '\u{FE63}', '\u{FF0D}'];
const LOOKALIKES: [(char, char); 53] = [
    ('\u{0405}', 'S'),
    ('\u{0406}', 'I'),
    ('\u{0408}', 'J'),
    ('\u{0410}', 'A'),
    ('\u{0412}', 'B'),
    ('\u{0415}', 'E'),
    ('\u{041A}', 'K'),
    ('\u{041C}', 'M'),
    ('\u{041D}', 'H'),
    ('\u{041E}', 'O'),
    ('\u{0420}', 'P'),
    ('\u{0421}', 'C'),
    ('\u{0422}', 'T'),
    ('\u{0423}', 'Y'),
    ('\u{0425}', 'X'),
    ('\u{0430}', 'a'),
    ('\u{0435}', 'e'),
    ('\u{043E}', 'o'),
    ('\u{0440}', 'p'),
    ('\u{0441}', 'c'),
    ('\u{0443}', 'y'),
    ('\u{0445}', 'x'),
    ('\u{0455}', 's'),
    ('\u{0456}', 'i'),
    ('\u{0458}', 'j'),
    ('\u{0475}', 'v'),
    ('\u{04BB}', 'h'),
    ('\u{0501}', 'd'),
    ('\u{051B}', 'q'),
    ('\u{051D}', 'w'),
    ('\u{0391}', 'A'),
    ('\u{0392}', 'B'),
    ('\u{0395}', 'E'),
    ('\u{0396}', 'Z'),
    ('\u{0397}', 'H'),
    ('\u{0399}', 'I'),
    ('\u{039A}', 'K'),
    ('\u{039C}', 'M'),
    ('\u{039D}', 'N'),
    ('\u{039F}', 'O'),
    ('\u{03A1}', 'P'),
    ('\u{03A4}', 'T'),
    ('\u{03A5}', 'Y'),
    ('\u{03A7}', 'X'),
    ('\u{03B1}', 'a'),
    ('\u{03B9}', 'i'),
    ('\u{03BA}', 'k'),
    ('\u{03BD}', 'v'),
    ('\u{03BF}', 'o'),
    ('\u{03C1}', 'p'),
    ('\u{03C4}', 't'),
    ('\u{03C5}', 'u'),
    ('\u{03C7}', 'x'),
];
const NAME_LIMIT: usize = 253;
const VERSION_LIMIT: usize = 128;
const IMAGE_LIMIT: usize = 255;
const URL_LIMIT: usize = 300;
const KEY_LIMIT: usize = 200;
const VALUE_LIMIT: usize = 200;

static CVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(cve)[^A-Za-z0-9]{0,3}(\d{4})[^A-Za-z0-9]{0,3}(\d{4,})").unwrap());
static GHSA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^A-Za-z0-9])(ghsa)[^A-Za-z0-9]{0,3}([0-9a-z]{4})[^A-Za-z0-9]{0,3}([0-9a-z]{4})[^A-Za-z0-9]{0,3}([0-9a-z]{4})").unwrap()
});
static ADVISORY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)(?:^|[^A-Za-z0-9])((?:{ADVISORY_PREFIXES})[^A-Za-z0-9]{{0,3}}(?:19|20)\d{{2}}[^A-Za-z0-9]{{0,3}}\d+)")).unwrap());
static NOTICE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)(?:^|[^A-Za-z0-9])((?:{NOTICE_PREFIXES})[^A-Za-z0-9]{{0,3}}\d{{3,5}}[^A-Za-z0-9]{{1,3}}\d{{1,3}})(?:[^0-9]|$)")).unwrap());
static WORDS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:\w*(?:vulnerab|exploit)\w*|vulns?\b)").unwrap());
static COUNT_FIRST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)(?:^|[^\w.-])((?:\d+|{NUMBER_WORDS})\s*(?:x\s*)?(?:{SEVERITIES}|{COUNTED})\b)")).unwrap()
});
static WORD_FIRST: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"(?i)\b((?:{SEVERITIES})\s*[:=]?\s*\(?\d+)")).unwrap());
static PHRASES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:(?:{SEVERITIES})[\s-]+(?:(?:severity|risk|impact|priority)[\s-]+)?(?:security[\s-]+)?(?:{FLAWS})|security[\s-]+(?:{SECURITY_TOPICS})|{ATTACKS})\b"
    ))
    .unwrap()
});
static IPV4: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}\b").unwrap());
static HOSTNAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+\b").unwrap());
static ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)%(?:25)*[0-9a-f]{2}|\\(?:x[0-9a-f]{2}|u[0-9a-f]{4}|[a-z0])").unwrap());
static TOKENS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}").unwrap(), "a GitHub token"),
        (Regex::new(r"\bgithub_pat_[A-Za-z0-9_]{20,}").unwrap(), "a GitHub token"),
        (Regex::new(r"\bsk-[A-Za-z0-9_-]{20,}").unwrap(), "an API key"),
        (Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(), "an AWS access key"),
        (Regex::new(r"-----BEGIN").unwrap(), "a PEM block"),
        (Regex::new(r"\bxox[abposr]-[A-Za-z0-9-]{10,}").unwrap(), "a Slack token"),
    ]
});
static CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)(?:password|passwd|token|api[_-]?key)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_.-]{16,})"#).unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$").unwrap());
static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$").unwrap());
static IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?(?:/[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)+$").unwrap()
});
static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https://[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+(?:/[A-Za-z0-9._~+-]+)*/?$").unwrap()
});
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.][A-Za-z0-9._+-]*$").unwrap());
static PACKAGE_VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._+~^:-]*$").unwrap());
static ADVISORY_ID: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$").unwrap());
static KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+|\[[0-9]+\]|\[[A-Za-z0-9_-]+=[A-Za-z0-9_-]+\])*(?:\[\+\])?$").unwrap()
});

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    names: HashSet<String>,
    published: HashSet<String>,
}

impl<T: AsRef<str>> FromIterator<T> for Hosts {
    fn from_iter<I: IntoIterator<Item = T>>(names: I) -> Hosts {
        let covered = |name: T| ["*", "*."].map(|wildcard| name.as_ref().trim_start_matches(wildcard).to_ascii_lowercase());
        Hosts { names: names.into_iter().flat_map(covered).filter(|name| name.trim_start_matches('.').contains('.')).collect(), published: HashSet::new() }
    }
}

impl Hosts {
    pub fn published_in<'a>(&self, texts: impl IntoIterator<Item = &'a str>) -> Hosts {
        let published = texts.into_iter().flat_map(|text| HOSTNAME.find_iter(text)).map(|host| host.as_str().to_ascii_lowercase()).collect();
        Hosts { names: self.names.clone(), published }
    }

    fn include(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        let service = host.split_once(".svc.").map_or("", |(service, _)| service);
        endings(&host).any(|ending| INTERNAL_SUFFIXES.contains(&ending))
            || !self.published.contains(&host) && endings(&host).chain(endings(service)).any(|ending| self.names.contains(ending))
    }
}

fn endings(host: &str) -> impl Iterator<Item = &str> {
    std::iter::once(0).chain(host.match_indices('.').flat_map(|(dot, _)| [dot, dot + 1])).map(|start| &host[start..])
}

pub fn qualifiers(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for document in yaml::intact(text).unwrap_or_default() {
        collect_qualifiers(&document, &mut found);
    }
    unique(found)
}

fn collect_qualifiers(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                found.extend(qualifier(key));
                match (key.as_str(), child) {
                    ("apiVersion", Value::String(version)) => found.extend(qualifier(version)),
                    ("patch", Value::String(patch)) => found.extend(qualifiers(patch)),
                    ("matchExpressions", Value::Array(rules)) => found.extend(rules.iter().filter_map(|rule| qualifier(rule.get("key")?.as_str()?))),
                    _ => collect_qualifiers(child, found),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_qualifiers(item, found)),
        _ => {}
    }
}

fn qualifier(text: &str) -> Option<String> {
    let (prefix, rest) = text.split_once('/')?;
    (name(prefix) && !rest.contains('/')).then(|| prefix.to_string())
}

pub fn public_text(text: &str, hosts: &Hosts) -> Vec<String> {
    let text = normalize(text);
    let text = text.as_str();
    let counts = severity_counts(text);
    let mut found = Vec::new();
    found.extend(CVE.captures_iter(text).map(|captures| format!("CVE id {}-{}-{}", &captures[1], &captures[2], &captures[3])));
    found.extend(GHSA.captures_iter(text).map(|captures| format!("GHSA id {}-{}-{}-{}", &captures[1], &captures[2], &captures[3], &captures[4])));
    found.extend(ADVISORY.captures_iter(text).chain(NOTICE.captures_iter(text)).map(|captures| format!("the advisory id {}", &captures[1])));
    found.extend(WORDS.find_iter(text).map(|item| format!("the word \"{}\"", item.as_str())));
    found.extend(counts.iter().map(|count| format!("the severity count \"{}\"", count.as_str())));
    found.extend(phrases(text, &counts));
    found.extend(ipv4(text));
    found.extend(ipv6(text));
    found.extend(hostnames(text, hosts));
    found.extend(secrets(text));
    unique(found)
}

pub fn secrets(text: &str) -> Vec<String> {
    let mut found: Vec<String> =
        TOKENS.iter().filter(|(pattern, _)| pattern.is_match(text)).map(|(_, kind)| kind.to_string()).collect();
    if CREDENTIAL.captures_iter(text).any(|captures| random_looking(&captures[1])) {
        found.push("a credential after password or token".into());
    }
    unique(found)
}

pub fn name(text: &str) -> bool {
    text.len() <= NAME_LIMIT && NAME.is_match(text)
}

pub fn version(text: &str) -> bool {
    text.len() <= VERSION_LIMIT && VERSION.is_match(text)
}

pub fn package(text: &str) -> bool {
    text.len() <= VERSION_LIMIT && PACKAGE.is_match(text) && public_text(text, &Hosts::default()).is_empty()
}

pub fn package_version(text: &str) -> bool {
    text.len() <= VERSION_LIMIT && PACKAGE_VERSION.is_match(text)
}

pub fn advisory(text: &str) -> bool {
    text.len() <= VERSION_LIMIT && ADVISORY_ID.is_match(text)
}

pub fn image(text: &str) -> bool {
    text.len() <= IMAGE_LIMIT && IMAGE.is_match(text)
}

pub fn url(text: &str) -> bool {
    text.len() <= URL_LIMIT && URL.is_match(text)
}

pub fn key(text: &str) -> bool {
    text.len() <= KEY_LIMIT && KEY.is_match(text)
}

pub fn value(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= VALUE_LIMIT
        && text.trim() == text
        && text.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '_' | '.' | '/' | '{' | '}' | '[' | ']' | ':' | ',' | ' ' | '-'))
}

pub fn code(text: &str) -> String {
    let longest = text.split(|character: char| character != '`').map(str::len).max().unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    let padded = text.starts_with('`') || text.ends_with('`') || (text.starts_with(' ') && text.ends_with(' ') && !text.trim().is_empty());
    let padding = if padded { " " } else { "" };
    format!("{fence}{padding}{text}{padding}{fence}")
}

fn normalize(text: &str) -> String {
    text.chars().filter(|character| !invisible(*character)).nfkc().filter(|character| !invisible(*character)).map(fold).collect()
}

fn invisible(character: char) -> bool {
    matches!(
        character,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF0}'..='\u{FFF8}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E0FFF}'
    ) || (character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

fn fold(character: char) -> char {
    if DASHES.contains(&character) {
        return '-';
    }
    LOOKALIKES.iter().find(|(lookalike, _)| *lookalike == character).map_or(character, |(_, plain)| *plain)
}

fn severity_counts(text: &str) -> Vec<Match<'_>> {
    COUNT_FIRST.captures_iter(text).chain(WORD_FIRST.captures_iter(text)).filter_map(|captures| captures.get(1)).collect()
}

fn phrases(text: &str, counts: &[Match<'_>]) -> Vec<String> {
    PHRASES
        .find_iter(text)
        .filter(|phrase| !counts.iter().any(|count| count.start() < phrase.end() && phrase.start() < count.end()))
        .map(|phrase| format!("the phrase \"{}\"", phrase.as_str()))
        .collect()
}

fn ipv4(text: &str) -> Vec<String> {
    IPV4.find_iter(text)
        .filter(|item| !text[..item.start()].ends_with('.') && !continues_with_number(&text[item.end()..]))
        .filter(|item| item.as_str().parse::<Ipv4Addr>().is_ok())
        .map(|item| format!("the IP address {}", item.as_str()))
        .collect()
}

fn continues_with_number(rest: &str) -> bool {
    rest.strip_prefix('.').and_then(|tail| tail.chars().next()).is_some_and(|next| next.is_ascii_digit())
}

fn ipv6(text: &str) -> Vec<String> {
    text.split(|character: char| !(character.is_ascii_hexdigit() || character == ':'))
        .filter(|token| token.matches(':').count() >= 2 && token.split(':').filter(|group| !group.is_empty()).count() >= 2)
        .filter(|token| token.parse::<Ipv6Addr>().is_ok())
        .map(|token| format!("the IP address {token}"))
        .collect()
}

fn hostnames(text: &str, hosts: &Hosts) -> Vec<String> {
    let parted = ESCAPE.replace_all(text, " ");
    [text, parted.as_ref()]
        .into_iter()
        .flat_map(|text| HOSTNAME.find_iter(text).map(move |item| (item, &text[item.end()..])))
        .filter(|(item, rest)| !continues_as_name(rest) && hosts.include(item.as_str()))
        .map(|(item, _)| format!("the internal hostname {}", item.as_str()))
        .collect()
}

fn continues_as_name(rest: &str) -> bool {
    let mut characters = rest.chars();
    match characters.next() {
        Some('-') => true,
        Some('.') => characters.next().is_some_and(|next| next.is_ascii_alphanumeric()),
        _ => false,
    }
}

fn random_looking(value: &str) -> bool {
    value.chars().any(|character| character.is_ascii_digit()) && value.chars().any(|character| character.is_ascii_alphabetic())
}

fn unique(items: Vec<String>) -> Vec<String> {
    let mut seen = Vec::new();
    for item in items {
        if !seen.contains(&item) {
            seen.push(item);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn public_text(text: &str) -> Vec<String> {
        super::public_text(text, &Hosts::default())
    }

    #[test]
    fn clean_pull_request_text_passes() {
        let text = "Bump catalog from 3.1.0.5799 to 3.2.0.5840\n\nIssue:\n- The image is out of date\n\nSolution:\n- Use the newer release with a digest pin\n";
        assert!(public_text(text).is_empty(), "{:?}", public_text(text));
        assert!(public_text("remediation/catalog-0a1b2c3d4e").is_empty());
        assert!(public_text("Update values.local.yaml and the localhost probe").is_empty());
        assert!(public_text("Pin ghcr.io/example/shop:4.0.11@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd").is_empty());
        assert!(public_text("Raise the timeout to 12:30:45 and keep v1.2.3.4 or 1.2.3.4.5").is_empty());
        assert!(public_text("Keep the highly available setup with 3 replicas").is_empty());
    }

    #[test]
    fn neutral_pull_request_text_passes() {
        for text in [
            "Set the security context of web",
            "Issue:\n- web has security context settings to update\n\nSolution:\n- Set `allowPrivilegeEscalation` to `false` and add `NET_RAW` to `capabilities.drop`",
            "- Set `persistence.home.globalMounts[0].readOnly` to `true` and `persistence.tmp` to `{type: emptyDir}`",
            "Update minio to RELEASE.2025-04-22T22-12-26Z",
            "Update the OS packages of ghcr.io/x/golang 1.24.2 and go-task 3.43",
            "Release notes: https://github.com/example/forge/releases/tag/v1.24.0",
            "Update mealie to 2024.12.1 and photos to v1.132.3",
            "Move the common-chart chart from 4.0.1 to 4.1.0",
        ] {
            assert!(public_text(text).is_empty(), "{text}: {:?}", public_text(text));
        }
    }

    #[test]
    fn advisory_ids_and_words_are_found() {
        assert_eq!(public_text("Fixes CVE-2099-0001"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("see ghsa-abcd-2345-wxyz"), vec!["GHSA id ghsa-abcd-2345-wxyz"]);
        assert_eq!(public_text("Removes known vulnerabilities"), vec!["the word \"vulnerabilities\""]);
        assert_eq!(public_text("Not exploitable"), vec!["the word \"exploitable\""]);
        assert_eq!(public_text("the vuln is gone"), vec!["the word \"vuln\""]);
        assert!(public_text("Update kubevuln to v0.3.98").is_empty());
        assert!(public_text("Update quay.io/kubescape/kubevuln from v0.3.97 to v0.3.98").is_empty());
    }

    #[test]
    fn advisory_ids_are_found_behind_any_separator_and_dash() {
        assert_eq!(public_text("fix_CVE-2099-0001_now"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("(cve-2099-0002),CVE-2099-0003"), vec!["CVE id cve-2099-0002", "CVE id CVE-2099-0003"]);
        assert_eq!(public_text("see/GHSA-abcd-2345-wxyz"), vec!["GHSA id GHSA-abcd-2345-wxyz"]);
        for dash in ['\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{FE58}', '\u{FE63}', '\u{FF0D}'] {
            assert_eq!(public_text(&format!("Fixes CVE{dash}2099{dash}0001")), vec!["CVE id CVE-2099-0001"], "{dash:?}");
            assert_eq!(public_text(&format!("ghsa{dash}abcd{dash}2345{dash}wxyz")), vec!["GHSA id ghsa-abcd-2345-wxyz"], "{dash:?}");
        }
        assert!(public_text("XCVE-2099-0001 and aGHSA-abcd-2345-wxyz").is_empty());
    }

    #[test]
    fn hidden_and_lookalike_characters_do_not_hide_ids() {
        assert_eq!(public_text("CVE\u{200D}-2099\u{2060}-0001"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("CVE\u{00A0}2099\u{3000}0001"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("\u{FF23}\u{FF36}\u{FF25}-2099-0001"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("\u{0421}V\u{0415}-2099-0001"), vec!["CVE id CVE-2099-0001"]);
        assert_eq!(public_text("vul\u{00AD}nerable"), vec!["the word \"vulnerable\""]);
        assert_eq!(public_text("nas.h\u{043E}me"), vec!["the internal hostname nas.home"]);
    }

    #[test]
    fn other_advisory_ids_are_found() {
        assert_eq!(public_text("fixes RHSA-2099:0001"), vec!["the advisory id RHSA-2099:0001"]);
        assert_eq!(public_text("fixes SUSE-SU-2099:0001-1"), vec!["the advisory id SUSE-SU-2099:0001"]);
        assert_eq!(public_text("fixes USN-9999-1."), vec!["the advisory id USN-9999-1"]);
        assert_eq!(public_text("fixes go 2099 0001"), vec!["the advisory id go 2099 0001"]);
        assert!(public_text("go1.22.5 and dsa-keys 2048").is_empty());
    }

    #[test]
    fn severity_words_next_to_numbers_are_found() {
        assert_eq!(public_text("Removes 3 critical findings"), vec!["the severity count \"3 critical\""]);
        assert_eq!(public_text("high: 4"), vec!["the severity count \"high: 4\""]);
        assert_eq!(public_text("Critical=2"), vec!["the severity count \"Critical=2\""]);
        assert!(public_text("A high risk change").is_empty());
    }

    #[test]
    fn serious_findings_advisories_and_number_words_are_counted() {
        assert_eq!(public_text("Removes 2 serious findings"), vec!["the severity count \"2 serious\""]);
        assert_eq!(public_text("serious: 5"), vec!["the severity count \"serious: 5\""]);
        assert_eq!(public_text("Fixes 3 CVEs"), vec!["the severity count \"3 CVEs\""]);
        assert_eq!(public_text("Fixes 1 cve"), vec!["the severity count \"1 cve\""]);
        assert!(public_text("Fixes 4 vulnerabilities").contains(&"the severity count \"4 vulnerabilities\"".to_string()));
        assert_eq!(public_text("Removes two critical findings"), vec!["the severity count \"two critical\""]);
        assert_eq!(public_text("Seventeen High and twenty low"), vec!["the severity count \"Seventeen High\"", "the severity count \"twenty low\""]);
        assert_eq!(public_text("Eleven CVEs"), vec!["the severity count \"Eleven CVEs\""]);
        assert_eq!(public_text("Closes 2 advisories"), vec!["the severity count \"2 advisories\""]);
        assert!(public_text("Someone critical, often high and a highly available pair").is_empty());
        assert!(public_text("Update catalog to 3.1.0.5799 and shop to 4.0.11.2680").is_empty());
    }

    #[test]
    fn security_phrases_are_found() {
        assert_eq!(public_text("Fixes a high severity bug"), vec!["the phrase \"high severity bug\""]);
        assert_eq!(public_text("Ships a security fix"), vec!["the phrase \"security fix\""]);
        assert_eq!(public_text("web runs with more privileges than it needs"), vec!["the phrase \"more privileges\""]);
        assert_eq!(public_text("ships OS packages that have newer fixed versions"), vec!["the phrase \"fixed versions\""]);
        assert_eq!(public_text("Stops a remote code execution"), vec!["the phrase \"remote code\""]);
        assert_eq!(public_text("CVSS 9.8"), vec!["the phrase \"CVSS\""]);
        assert!(public_text("Set the security context and the source of the code").is_empty());
    }

    #[test]
    fn addresses_and_internal_hostnames_are_found() {
        assert_eq!(public_text("Reach 192.0.2.10 now"), vec!["the IP address 192.0.2.10"]);
        assert_eq!(public_text("Reach [fd00::1]:8080"), vec!["the IP address fd00::1"]);
        assert_eq!(public_text("fe80::1ff:fe23:4567:890a is local"), vec!["the IP address fe80::1ff:fe23:4567:890a"]);
        assert_eq!(public_text("http://dashboards.monitoring.svc.cluster.local:3000/"), vec!["the internal hostname dashboards.monitoring.svc.cluster.local"]);
        assert_eq!(public_text("Use nas.lan."), vec!["the internal hostname nas.lan"]);
        assert_eq!(public_text("router.home.arpa"), vec!["the internal hostname router.home.arpa"]);
        assert_eq!(public_text("api.corp.internal"), vec!["the internal hostname api.corp.internal"]);
        assert!(public_text("999.1.1.1 and std::net").is_empty());
    }

    #[test]
    fn names_of_the_cluster_are_internal_hostnames() {
        let hosts: Hosts = ["web.shop", "data.Shop", "shop.example.org", "*.apps.example.net", "cart.shopnet"].into_iter().collect();
        let cases = [
            ("talks to web.shop", "web.shop"),
            ("talks to web.shop.", "web.shop"),
            ("http://web.shop:8080/login", "web.shop"),
            ("user@Web.SHOP", "Web.SHOP"),
            ("data-0.data.shop:5432", "data-0.data.shop"),
            ("web.shop.svc.cluster.local", "web.shop.svc.cluster.local"),
            ("web.shop.svc.prod.example", "web.shop.svc.prod.example"),
            ("we\u{200B}b.sh\u{043E}p", "web.shop"),
            ("https://shop.example.org/cart", "shop.example.org"),
            ("api.shop.example.org", "api.shop.example.org"),
            ("one.apps.example.net", "one.apps.example.net"),
            ("a.b.apps.example.net", "a.b.apps.example.net"),
            ("https://apps.example.net/", "apps.example.net"),
            ("cart.shopnet", "cart.shopnet"),
            ("next=https%3A%2F%2Fweb.shop%2Fcart", "web.shop"),
            ("next=https%253A%252F%252Fweb.shop", "web.shop"),
            (r#""hosts:\nweb.shop""#, "web.shop"),
            (r"https:\u002F\u002Fweb.shop", "web.shop"),
            (r"\x2Fdata.shop", "data.shop"),
            ("5%ab.local", "ab.local"),
        ];
        for (text, host) in cases {
            assert_eq!(super::public_text(text, &hosts), vec![format!("the internal hostname {host}")], "{text}");
            let known = host.ends_with(".local");
            assert_eq!(public_text(text).is_empty(), !known, "{text}");
        }
    }

    #[test]
    fn text_next_to_the_names_of_the_cluster_passes() {
        let hosts: Hosts = ["web.shop", "shop.example.org", "*.apps.example.net", "web", "*"].into_iter().collect();
        for text in [
            "Update web to 1.2.3",
            "the web shop",
            "Set `spec.values.web` to `true`",
            "Set `web.shop.port` to `80`",
            "web.shop.yaml and web.shop-front",
            "myweb.shop",
            "example.org and www.example.org",
            "myshop.example.org",
            "myapps.example.net and example.net",
            "next=https%3A%2F%2Fmyweb.shop%2Fcart",
            r"\nmyweb.shop",
        ] {
            assert_eq!(super::public_text(text, &hosts), Vec::<String>::new(), "{text}");
        }
    }

    #[test]
    fn a_wildcard_over_a_bare_top_level_domain_covers_nothing() {
        let hosts: Hosts = ["*.io", "*.shopnet", "*.", "*", "io", ""].into_iter().collect();
        assert_eq!(hosts, Hosts::default());
        for text in ["networking.k8s.io/v1", "docker.io/library/alpine", "cart.shopnet"] {
            assert_eq!(super::public_text(text, &hosts), Vec::<String>::new(), "{text}");
        }
        let hosts: Hosts = ["*.k8s.io"].into_iter().collect();
        assert_eq!(super::public_text("registry.k8s.io/pause:3.10", &hosts), vec!["the internal hostname registry.k8s.io"]);
    }

    #[test]
    fn only_api_groups_and_key_prefixes_count_as_qualifiers() {
        let policy = concat!(
            "apiVersion: networking.k8s.io/v1\n",
            "kind: NetworkPolicy\n",
            "metadata:\n",
            "  name: web.shop\n",
            "  labels:\n",
            "    example.org/team: shop.example.org\n",
            "    app: web.shop/front\n",
            "  annotations:\n",
            "    docs.example.net/home: https://wiki.example.org/web.shop\n",
            "    links: wiki.example.org/web\n",
            "spec:\n",
            "  podSelector:\n",
            "    matchLabels:\n",
            "      tier.example.com/cart.shop: front\n",
            "    matchExpressions:\n",
            "      - {key: zone.example.com/name, operator: In, values: [data.shop/a]}\n",
            "      - {key: plain, operator: Exists}\n",
            "  other: {key: queue.shop/a, apiVersion: [list.shop/v1]}\n",
            "  items:\n",
            "    - key: queue.shop/b\n",
        );
        let sorted = |text: &str| qualifiers(text).into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
        assert_eq!(sorted(policy), ["docs.example.net", "example.org", "networking.k8s.io", "tier.example.com", "zone.example.com"]);
        let patch = r#"{"kustomize":{"patches":[{"target":{"kind":"Widget","name":"web.shop"},"patch":"{\"apiVersion\":\"operator.example/v1\",\"kind\":\"Widget\",\"metadata\":{\"name\":\"web.shop/a\"}}"}]}}"#;
        assert_eq!(qualifiers(patch), ["operator.example"]);
        assert_eq!(sorted("apiVersion: batch.example/v1\n---\napiVersion: apps.example/v1\n"), ["apps.example", "batch.example"]);
        for none in ["", "web.shop/a", "- web.shop/a\n", "apiVersion: v1\n", "a.shop/b/c: 1\n", "https://web.shop/a: 1\n", "web.shop:80/a: 1\n", "Web.shop/a: 1\n", "web.shop/a: [unclosed\n", "patch: web.shop/a\n"] {
            assert_eq!(qualifiers(none), Vec::<String>::new(), "{none}");
        }
    }

    #[test]
    fn names_that_belong_in_the_change_may_be_published() {
        let hosts: Hosts = ["images.example.org", "web.shop", "*.apps.example.net", "nas.local"].into_iter().collect();
        let published = hosts.published_in(["images.example.org:5000/team/one.apps.example.net", "nas.local"]);
        for text in ["images.example.org/team/web:1.2", "https://Images.example.org", "one.apps.example.net"] {
            assert_eq!(super::public_text(text, &published), Vec::<String>::new(), "{text}");
            assert!(!super::public_text(text, &hosts).is_empty(), "{text}");
        }
        for (text, host) in [
            ("web.shop", "web.shop"),
            ("cdn.images.example.org", "cdn.images.example.org"),
            ("two.apps.example.net", "two.apps.example.net"),
            ("nas.local", "nas.local"),
        ] {
            assert_eq!(super::public_text(text, &published), vec![format!("the internal hostname {host}")], "{text}");
        }
    }

    #[test]
    fn a_namespace_named_like_a_public_domain_does_not_make_its_sites_internal() {
        let hosts: Hosts = ["web.io", "api.com", "data.dev"].into_iter().collect();
        for text in ["docker.io/library/alpine", "https://github.com/example/web", "registry.k8s.io/pause:3.10", "https://pkg.dev/x", "www.example.com"] {
            assert_eq!(super::public_text(text, &hosts), Vec::<String>::new(), "{text}");
        }
        assert_eq!(super::public_text("docs.web.io", &hosts), vec!["the internal hostname docs.web.io"]);
    }

    #[test]
    fn review_b_detects_other_advisory_ids_severities_and_internal_names() {
        let missed: Vec<&str> = [
            "fixes GO-2099-0001",
            "fixes RUSTSEC-2099-0001",
            "fixes PYSEC-2099-1",
            "fixes ALAS2-2099-0001",
            "fixes DSA-9999-1",
            "fixes a critical issue",
            "fixes 3 vulns",
            "fixes CVE\u{200B}-2099-0001",
            "fixes CVE 2099 0001",
            "talks to nas.home",
        ]
        .into_iter()
        .filter(|text| public_text(text).is_empty())
        .collect();
        assert!(missed.is_empty(), "not detected: {missed:?}");
    }

    #[test]
    fn published_fields_follow_their_grammar() {
        assert!(name("catalog") && name("common-chart") && name("web.v2"));
        assert!(!name("Web") && !name("-web") && !name("web app") && !name("@octocat") && !name(""));
        assert!(version("3.2.0.5840") && version("v1.2.3-alpine") && version("5.4.0+build.1") && version("RELEASE.2025-04-22T22-12-26Z"));
        assert!(!version("1.0 <b>") && !version("-rc1") && !version("1.0`") && !version(""));
        assert!(image("ghcr.io/example/catalog") && image("docker.io/library/python") && image("registry.example:5000/tools/app"));
        assert!(!image("ghcr.io") && !image("ev<il.example/x") && !image("ghcr.io/@octocat/x") && !image("ghcr.io/x/Y"));
        assert!(url("https://github.com/Catalog/Catalog/releases/tag/v3.2.0.5840"));
        assert!(!url("http://github.com/x") && !url("https://github.com/x/@octocat") && !url("https://github.com/x?a=b") && !url("https://github.com/x#1"));
        assert!(key("spec.values.controllers.app.containers[name=app].securityContext.capabilities.drop[+]"));
        assert!(!key("a[name=b.c]") && !key("a[name=<b>]") && !key(&"a.".repeat(101)));
        assert!(value("false") && value("[MKNOD, NET_RAW]") && value("{type: emptyDir}") && value("/app/config"));
        assert!(!value("") && !value(" true") && !value("@octocat") && !value("a`b") && !value("<img>") && !value("[x](y)"));
    }

    #[test]
    fn code_spans_escape_backticks() {
        assert_eq!(code("runAsUser"), "`runAsUser`");
        assert_eq!(code("a`b"), "``a`b``");
        assert_eq!(code("``x"), "``` ``x ```");
        assert_eq!(code(" a "), "`  a  `");
    }

    #[test]
    fn secrets_are_named_without_their_value() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let found = secrets(&format!("auth: {token}"));
        assert_eq!(found, vec!["a GitHub token"]);
        assert!(!found.concat().contains(&token));
        assert_eq!(secrets(&format!("github_pat_{}", "x9".repeat(15))), vec!["a GitHub token"]);
        assert_eq!(secrets(&format!("key: sk-proj-{}", "Ab3".repeat(8))), vec!["an API key"]);
        assert_eq!(secrets("AKIAABCDEFGHIJKLMNOP"), vec!["an AWS access key"]);
        assert_eq!(secrets("-----BEGIN OPENSSH PRIVATE KEY-----"), vec!["a PEM block"]);
        assert_eq!(secrets("xoxb-1234567890-abcdef"), vec!["a Slack token"]);
        assert_eq!(secrets("password: hunter2hunter2hunter2"), vec!["a credential after password or token"]);
        assert_eq!(secrets("\"accessToken\": \"eyJhbGciOiJIUzI1NiJ9abc\""), vec!["a credential after password or token"]);
        assert_eq!(public_text(&format!("title {token}")), vec!["a GitHub token"]);
    }

    #[test]
    fn references_and_plain_names_are_not_secrets() {
        assert!(secrets("password: ${SECRET_PASSWORD_VALUE}").is_empty());
        assert!(secrets("token: \"{{ .Values.githubToken }}\"").is_empty());
        assert!(secrets("existingSecret: dashboards-admin-credentials").is_empty());
        assert!(secrets("automountServiceAccountToken: false").is_empty());
        assert!(secrets("tokenSecretRef:\n  name: vault-token").is_empty());
        assert!(secrets("a ghp_ token and task-runner-with-a-long-name").is_empty());
    }
}
