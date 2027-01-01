use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

const NAME_LENGTH: usize = 255;

static COMPONENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$").unwrap());

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageRef {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

pub fn valid_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

pub fn valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 128
        && tag.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && tag.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn valid_host(host: &str) -> bool {
    match host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(address) => address.parse::<std::net::Ipv6Addr>().is_ok(),
        None => host.len() <= 253 && host.split('.').all(valid_label),
    }
}

fn valid_port(port: &str) -> bool {
    port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port > 0)
}

pub fn valid_registry(registry: &str) -> bool {
    let (host, port) = if registry.starts_with('[') {
        match registry.find(']') {
            Some(end) => registry.split_at(end + 1),
            None => return false,
        }
    } else {
        registry.find(':').map_or((registry, ""), |colon| registry.split_at(colon))
    };
    valid_host(host) && (port.is_empty() || port.strip_prefix(':').is_some_and(valid_port))
}

pub fn valid_repository(repository: &str) -> bool {
    !repository.is_empty() && repository.split('/').all(|part| COMPONENT.is_match(part))
}

impl ImageRef {
    pub fn parse(text: &str) -> Option<ImageRef> {
        let text = text.trim();
        let (rest, digest) = match text.split_once('@') {
            Some((rest, digest)) => (rest, Some(digest.to_string())),
            None => (text, None),
        };
        if digest.as_deref().is_some_and(|d| !valid_digest(d)) {
            return None;
        }
        let slash = rest.rfind('/');
        let colon = rest.rfind(':');
        let (name, tag) = match colon {
            Some(c) if slash.is_none_or(|s| c > s) => (&rest[..c], Some(rest[c + 1..].to_string())),
            _ => (rest, None),
        };
        if tag.as_deref().is_some_and(|t| !valid_tag(t)) {
            return None;
        }
        let (registry, repository) = match name.split_once('/') {
            Some((first, remainder)) if first.contains('.') || first.contains(':') || first == "localhost" => {
                (first.to_string(), remainder.to_string())
            }
            _ => ("docker.io".to_string(), name.to_string()),
        };
        let registry = match registry.as_str() {
            "index.docker.io" | "registry-1.docker.io" => "docker.io".to_string(),
            _ => registry,
        };
        let repository = if registry == "docker.io" && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository
        };
        if !valid_repository(&repository) || !valid_registry(&registry) || registry.len() + 1 + repository.len() > NAME_LENGTH {
            return None;
        }
        Some(ImageRef { registry, repository, tag, digest })
    }

    pub fn name(&self) -> String {
        format!("{}/{}", self.registry, self.repository)
    }

    pub fn spellings(&self) -> Vec<String> {
        let mut found = vec![self.name()];
        if self.registry == "docker.io" {
            found.push(self.repository.clone());
            found.push(format!("index.docker.io/{}", self.repository));
            if let Some(short) = self.repository.strip_prefix("library/") {
                found.push(short.to_string());
                found.push(format!("docker.io/{short}"));
            }
        }
        found
    }

    pub fn with(&self, tag: &str, digest: &str) -> ImageRef {
        ImageRef { tag: Some(tag.to_string()), digest: Some(digest.to_string()), ..self.clone() }
    }

    pub fn same_build(&self, other: &ImageRef) -> bool {
        let same = match (&self.digest, &other.digest) {
            (Some(digest), Some(other)) => digest == other,
            _ => self.tag == other.tag,
        };
        same && self.name() == other.name()
    }

    pub fn short(&self) -> String {
        self.repository.rsplit('/').next().unwrap_or(&self.repository).to_string()
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.name())?;
        if let Some(tag) = &self.tag {
            write!(formatter, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(formatter, "@{digest}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    #[test]
    fn parses_full_reference() {
        let image = ImageRef::parse(&format!("ghcr.io/example/catalog:3.1.0.5799@{DIGEST}")).unwrap();
        assert_eq!(image.registry, "ghcr.io");
        assert_eq!(image.repository, "example/catalog");
        assert_eq!(image.tag.as_deref(), Some("3.1.0.5799"));
        assert_eq!(image.digest.as_deref(), Some(DIGEST));
        assert_eq!(image.short(), "catalog");
    }

    #[test]
    fn normalizes_docker_hub() {
        let image = ImageRef::parse("python:3.15-alpine").unwrap();
        assert_eq!(image.name(), "docker.io/library/python");
        assert!(image.spellings().contains(&"python".to_string()));
        assert!(image.spellings().contains(&"docker.io/library/python".to_string()));
        let image = ImageRef::parse("index.docker.io/anchore/grype:v0.122.1").unwrap();
        assert_eq!(image.name(), "docker.io/anchore/grype");
    }

    #[test]
    fn the_digest_decides_whether_two_images_are_the_same_build() {
        let same = |left: &str, right: &str| ImageRef::parse(left).unwrap().same_build(&ImageRef::parse(right).unwrap());
        let other = DIGEST.replace('0', "1");
        assert!(same(&format!("python:3.15@{DIGEST}"), &format!("docker.io/library/python@{DIGEST}")));
        assert!(same("python:3.15", &format!("python:3.15@{DIGEST}")));
        assert!(!same(&format!("python:3.15@{other}"), &format!("python:3.15@{DIGEST}")));
        assert!(!same("python:3.15", &format!("python@{DIGEST}")));
        assert!(!same("python:3.15", "python:3.16"));
        assert!(!same("python:3.15", "ghcr.io/example/python:3.15"));
    }

    #[test]
    fn keeps_registry_port_and_digest_only() {
        let image = ImageRef::parse(&format!("registry:5000/team/app@{DIGEST}")).unwrap();
        assert_eq!(image.registry, "registry:5000");
        assert_eq!(image.tag, None);
        let image = ImageRef::parse(&format!("docker.io/library/python@{DIGEST}")).unwrap();
        assert_eq!(image.tag, None);
        assert_eq!(image.to_string(), format!("docker.io/library/python@{DIGEST}"));
    }

    #[test]
    fn rejects_bad_input() {
        assert!(ImageRef::parse("ghcr.io/a/b:tag@sha256:xyz").is_none());
        assert!(ImageRef::parse("ghcr.io/A/b:tag").is_none());
        assert!(ImageRef::parse("ghcr.io/a/b:$(id)").is_none());
        assert!(ImageRef::parse("ghcr.io/a//b:1").is_none());
    }

    #[test]
    fn review_b_rejects_bad_registries() {
        let accepted: Vec<&str> = ["evil.example$(id)/app:1", "--config=x.y/app:1", "a;b.example/app:1", "ex ample.com/app:1", "evil.example?x=1/app:1"]
            .into_iter()
            .filter(|text| ImageRef::parse(text).is_some())
            .collect();
        assert!(accepted.is_empty(), "registries with shell or URL syntax are accepted: {accepted:?}");
    }

    #[test]
    fn registries_are_hosts_with_an_optional_port() {
        for text in ["localhost:5000/app:1", "[::1]:5000/team/app:1", "registry.k8s.io/pause:3.10", "my-registry.example.com:443/team/app:1", "192.0.2.10:5000/app:1"] {
            assert!(ImageRef::parse(text).is_some(), "{text} is rejected");
        }
        for text in ["registry.example:0/app:1", "registry.example:65536/app:1", "registry.example:/app:1", "-bad.example/app:1", "bad-.example/app:1", "a..b/app:1", "[zz]:1/app:1", "[::1/app:1", "registry.example:80:80/app:1", "registry.example:+80/app:1"] {
            assert!(ImageRef::parse(text).is_none(), "{text} is accepted");
        }
    }

    #[test]
    fn paths_follow_the_oci_grammar_and_names_stop_at_255() {
        for text in ["ghcr.io/x/y__z:1", "ghcr.io/a-b/c.d:1", "ghcr.io/a---b/c:1", "registry.example/patched/docker.io/library/python:3"] {
            assert!(ImageRef::parse(text).is_some(), "{text} is rejected");
        }
        for text in ["ghcr.io/a-/b:1", "ghcr.io/a..b/c:1", "ghcr.io/a___b:1", "ghcr.io/_a/b:1", "ghcr.io/a._b:1", "ghcr.io/a/.b:1"] {
            assert!(ImageRef::parse(text).is_none(), "{text} is accepted");
        }
        let longest = format!("ghcr.io/{}", "a".repeat(NAME_LENGTH - 8));
        assert_eq!(ImageRef::parse(&format!("{longest}:1")).map(|image| image.name().len()), Some(NAME_LENGTH));
        assert!(ImageRef::parse(&format!("{longest}a:1")).is_none());
    }
}
