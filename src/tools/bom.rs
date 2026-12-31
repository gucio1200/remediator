use anyhow::{Context, Result};
use reqwest::Url;
use serde::Deserialize;

use crate::tools::scan::{Installed, OS_PACKAGES, Package};

const SYSTEM: &str = "operating-system";
const SOURCE_FILE: &str = ".src.rpm";

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    components: Vec<Component>,
}

#[derive(Deserialize)]
struct Component {
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    version: String,
    #[serde(default)]
    purl: String,
}

pub fn read(document: &[u8]) -> Result<Installed> {
    let document: Document = serde_json::from_slice(document).context("the list of packages is not CycloneDX JSON")?;
    let mut found = Installed::default();
    for component in document.components {
        if component.kind == SYSTEM && found.system.is_empty() {
            found.system = system(&component.name, &component.version);
        } else if let Some(package) = package(&component) {
            let known = found.packages.entry(component.name).or_default();
            if package.version > known.version {
                *known = package;
            }
        }
    }
    Ok(found)
}

fn system(name: &str, version: &str) -> String {
    let release = version.split('.').take(2).collect::<Vec<_>>().join(".");
    let mut letters = name.chars();
    let name: String = letters.next().map(|first| first.to_uppercase().chain(letters).collect()).unwrap_or_default();
    format!("{name} {release}").trim().to_string()
}

fn package(component: &Component) -> Option<Package> {
    let url = Url::parse(&component.purl.replace('+', "%2B")).ok()?;
    let kind = url.path().split('/').next()?;
    if !OS_PACKAGES.contains(&kind) || component.version.is_empty() {
        return None;
    }
    let upstream = url.query_pairs().find(|(name, _)| name == "upstream").map(|(_, value)| value.into_owned()).unwrap_or_default();
    let (source, version) = source(&upstream);
    let given = |text: &str, otherwise: &str| if text.is_empty() { otherwise.to_string() } else { text.to_string() };
    Some(Package { source: given(source, &component.name), source_version: given(version, &component.version), version: component.version.clone() })
}

fn source(upstream: &str) -> (&str, &str) {
    match upstream.strip_suffix(SOURCE_FILE) {
        Some(file) => (file.rsplitn(3, '-').nth(2).unwrap_or_default(), ""),
        None => upstream.rsplit_once('@').unwrap_or((upstream, "")),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const LISTING: &str = r#"{"bomFormat":"CycloneDX","components":[
        {"type":"library","name":"busybox","version":"1.37.0-r31","purl":"pkg:apk/alpine/busybox@1.37.0-r31?arch=x86_64&distro=alpine-3.24.4"},
        {"type":"library","name":"busybox-binsh","version":"1.37.0-r31","purl":"pkg:apk/alpine/busybox-binsh@1.37.0-r31?arch=x86_64&distro=alpine-3.24.4&upstream=busybox"},
        {"type":"library","name":"starlette","version":"0.40.0","purl":"pkg:pypi/starlette@0.40.0"},
        {"type":"file","name":"/etc/passwd"},
        {"type":"operating-system","name":"alpine","version":"3.24.4"}
    ]}"#;

    fn listed(components: &str) -> Installed {
        read(format!(r#"{{"components":[{components}]}}"#).as_bytes()).unwrap()
    }

    fn package(version: &str, source: &str, source_version: &str) -> Package {
        Package { version: version.into(), source: source.into(), source_version: source_version.into() }
    }

    #[test]
    fn only_packages_of_the_system_are_listed() {
        let found = read(LISTING.as_bytes()).unwrap();
        assert_eq!(found.system, "Alpine 3.24");
        assert_eq!(found.packages.keys().collect::<Vec<_>>(), ["busybox", "busybox-binsh"]);
        assert_eq!(found.packages["busybox"], package("1.37.0-r31", "busybox", "1.37.0-r31"));
        assert_eq!(found.packages["busybox-binsh"], package("1.37.0-r31", "busybox", "1.37.0-r31"));
    }

    #[test]
    fn packages_name_their_source_and_its_version() {
        let found = listed(
            r#"{"type":"library","name":"bsdutils","version":"1:2.41-5","purl":"pkg:deb/debian/bsdutils@1%3A2.41-5?arch=amd64&distro=debian-13.5&upstream=util-linux%402.41-5"},
            {"type":"library","name":"libstdc++6","version":"14.2.0-19","purl":"pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64&upstream=gcc-14"},
            {"type":"library","name":"libsigc++","version":"2.12.1-3","purl":"pkg:deb/debian/libsigc%2B%2B@2.12.1-3?arch=amd64&upstream=libsigc%2B%2B-2.0"},
            {"type":"library","name":"openssl-libs","version":"1:3.0.7-27.el9","purl":"pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm&distro=rhel-9.5"}"#,
        );
        assert_eq!(found.packages["bsdutils"], package("1:2.41-5", "util-linux", "2.41-5"));
        assert_eq!(found.packages["libstdc++6"], package("14.2.0-19", "gcc-14", "14.2.0-19"));
        assert_eq!(found.packages["libsigc++"].source, "libsigc++-2.0");
        assert_eq!(found.packages["openssl-libs"], package("1:3.0.7-27.el9", "openssl", "1:3.0.7-27.el9"));
    }

    #[test]
    fn a_package_listed_twice_counts_with_its_highest_version() {
        let twice = |first: &str, second: &str| {
            let entry = |version: &str| format!(r#"{{"type":"library","name":"libc6","version":"{version}","purl":"pkg:deb/debian/libc6@{version}?arch=amd64"}}"#);
            listed(&format!("{},{}", entry(first), entry(second))).packages["libc6"].version.clone()
        };
        assert_eq!((twice("2.41-5", "2.41-6"), twice("2.41-6", "2.41-5")), ("2.41-6".to_string(), "2.41-6".to_string()));
    }

    #[test]
    fn systems_are_named_with_their_release() {
        let named = |name: &str, version: &str| system(name, version);
        assert_eq!(named("alpine", "3.24.4"), "Alpine 3.24");
        assert_eq!(named("debian", "13.5"), "Debian 13.5");
        assert_eq!(named("wolfi", "20230201"), "Wolfi 20230201");
        assert_eq!(named("arch", ""), "Arch");
        assert_eq!(named("", ""), "");
    }

    #[test]
    fn other_documents_list_nothing() {
        assert_eq!(read(b"{}").unwrap(), Installed::default());
        assert!(read(b"").is_err() && read(b"not json").is_err());
        assert!(listed(r#"{"type":"library","name":"odd","version":"1","purl":"no url"},{"type":"library","name":"bare","purl":"pkg:apk/alpine/bare"}"#).packages.is_empty());
    }
}
