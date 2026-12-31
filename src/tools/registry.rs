use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Datelike};
use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use reqwest::{Method, Response, StatusCode, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::tools::endpoint::read_limited;
use crate::tools::image::{self, ImageRef};

mod reach;

const PAGE: usize = 1000;
const MAX_TAGS: usize = 20000;
const MAX_PAGES: usize = 40;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CALL_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_MANIFEST: usize = 4 << 20;
const MAX_CONFIG: usize = 8 << 20;
const MAX_TAG_PAGE: usize = 32 << 20;
const MAX_TOKEN: usize = 256 << 10;
const MAX_ERROR: usize = 64 << 10;
const FIRST_YEAR: i32 = 2000;
const MANIFEST_TYPES: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const ERROR_CODES: [&str; 14] = [
    "BLOB_UNKNOWN",
    "BLOB_UPLOAD_INVALID",
    "BLOB_UPLOAD_UNKNOWN",
    "DENIED",
    "DIGEST_INVALID",
    "MANIFEST_BLOB_UNKNOWN",
    "MANIFEST_INVALID",
    "MANIFEST_UNKNOWN",
    "NAME_INVALID",
    "NAME_UNKNOWN",
    "SIZE_INVALID",
    "TOOMANYREQUESTS",
    "UNAUTHORIZED",
    "UNSUPPORTED",
];

#[derive(Debug)]
struct Closed(String);

impl std::fmt::Display for Closed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for Closed {}

#[derive(Default)]
pub struct Registry {
    clients: Mutex<HashMap<String, reqwest::Client>>,
    tokens: Mutex<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct TagPage {
    #[serde(default)]
    tags: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Token {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Descriptor {
    digest: String,
    #[serde(default)]
    platform: Option<Platform>,
}

#[derive(Deserialize)]
struct Platform {
    #[serde(default)]
    architecture: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    variant: String,
}

impl Registry {
    pub fn new() -> Registry {
        Registry::default()
    }

    fn client(&self, registry: &str) -> Result<reqwest::Client> {
        let known = self.clients.lock().ok().and_then(|clients| clients.get(registry).cloned());
        if let Some(client) = known {
            return Ok(client);
        }
        let builder = reach::client(registry).connect_timeout(CONNECT_TIMEOUT).read_timeout(READ_TIMEOUT).timeout(REQUEST_TIMEOUT);
        let client = builder.build().with_context(|| format!("no client for {registry} could be set up"))?;
        if let Ok(mut clients) = self.clients.lock() {
            clients.insert(registry.to_string(), client.clone());
        }
        Ok(client)
    }

    fn pinned(image: &ImageRef) -> Result<&str> {
        match (&image.digest, &image.tag) {
            (Some(digest), _) => Ok(digest),
            (None, Some(tag)) => Ok(tag),
            (None, None) => bail!("{} has no tag or digest", image.name()),
        }
    }

    async fn request(&self, registry: &str, method: &Method, url: &Url, accept: Option<&str>, token: Option<&str>) -> Result<Response> {
        let mut builder = self.client(registry)?.request(method.clone(), url.clone());
        if let Some(accept) = accept {
            builder = builder.header(ACCEPT, accept);
        }
        if let Some(token) = token {
            builder = builder.bearer_auth(token);
        }
        builder.send().await.map_err(|error| anyhow::Error::new(error.without_url()).context("the registry is unreachable"))
    }

    async fn send(&self, image: &ImageRef, method: Method, url: Url, accept: Option<&str>) -> Result<Response> {
        let key = format!("{}/{}", image.registry, image.repository);
        let cached = self.tokens.lock().ok().and_then(|tokens| tokens.get(&key).cloned());
        let response = self.request(&image.registry, &method, &url, accept, cached.as_deref()).await?;
        if response.status() != StatusCode::UNAUTHORIZED {
            return Ok(response);
        }
        let found = response.headers().get(WWW_AUTHENTICATE).and_then(|value| value.to_str().ok()).and_then(challenge);
        let (realm, service) = found.ok_or_else(|| Closed(format!("{} asks for credentials", image.registry)))?;
        let token = self.token(image, &realm, service.as_deref()).await?;
        if let Ok(mut tokens) = self.tokens.lock() {
            tokens.insert(key, token.clone());
        }
        let response = self.request(&image.registry, &method, &url, accept, Some(&token)).await?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(Closed(format!("{} refused anonymous access to {}", image.registry, image.repository)).into());
        }
        Ok(response)
    }

    async fn token(&self, image: &ImageRef, realm: &str, service: Option<&str>) -> Result<String> {
        let url = token_url(&image.registry, realm, service, &image.repository)?;
        let response = self.request(&image.registry, &Method::GET, &url, None, None).await?;
        let status = response.status();
        if !status.is_success() {
            let answer = format!("the token service of {} answered HTTP {status}", image.registry);
            return Err(if closed(status) { Closed(answer).into() } else { anyhow!(answer) });
        }
        let body = read_limited(response, MAX_TOKEN).await?;
        token_in(&body).ok_or_else(|| anyhow!("the token service of {} sent no token", image.registry))
    }

    pub async fn refusal(&self, image: &ImageRef, login: &str) -> Option<anyhow::Error> {
        let token = token_in(login.as_bytes())?;
        let upload = self.client(&image.registry).ok()?.post(address(image, "blobs/uploads/").ok()?);
        let response = upload.bearer_auth(token).body("").send().await.ok()?;
        if !closed(response.status()) {
            return None;
        }
        Some(failure(response).await)
    }

    async fn manifest(&self, image: &ImageRef, reference: &str) -> Result<Manifest> {
        let response = self.send(image, Method::GET, address(image, &manifest_path(reference)?)?, Some(MANIFEST_TYPES)).await?;
        if !response.status().is_success() {
            return Err(failure(response).await);
        }
        let body = read_limited(response, MAX_MANIFEST).await?;
        if image::valid_digest(reference) && sha256(&body) != reference {
            bail!("the manifest does not match digest {reference}");
        }
        serde_json::from_slice(&body).context("the manifest is not JSON")
    }

    async fn config(&self, image: &ImageRef) -> Result<String> {
        let mut manifest = self.manifest(image, Registry::pinned(image)?).await?;
        if manifest.config.is_none() {
            let digest = platform(&manifest.manifests, architecture()).context("the image index has no image for linux")?;
            manifest = self.manifest(image, &digest).await?;
        }
        let digest = manifest.config.map(|config| config.digest).filter(|digest| image::valid_digest(digest)).context("the manifest names no image config")?;
        let response = self.send(image, Method::GET, address(image, &format!("blobs/{digest}"))?, None).await?;
        if !response.status().is_success() {
            return Err(failure(response).await);
        }
        let body = read_limited(response, MAX_CONFIG).await?;
        if sha256(&body) != digest {
            bail!("the image config does not match digest {digest}");
        }
        Ok(String::from_utf8_lossy(&body).into_owned())
    }

    pub async fn readable(&self, image: &ImageRef) -> Result<bool> {
        let answer = bounded(async {
            let url = address(image, &manifest_path(Registry::pinned(image)?)?)?;
            self.send(image, Method::HEAD, url, Some(MANIFEST_TYPES)).await
        })
        .await;
        let readable = match answer {
            Ok(response) if response.status().is_success() => Ok(true),
            Ok(response) if closed(response.status()) => Ok(false),
            Ok(response) => Err(failure(response).await),
            Err(error) if error.is::<Closed>() => Ok(false),
            Err(error) => Err(error),
        };
        readable.with_context(|| format!("look for {image}"))
    }

    pub async fn tags(&self, image: &ImageRef) -> Result<Vec<String>> {
        bounded(async {
            let mut found: Vec<String> = Vec::new();
            let mut last: Option<String> = None;
            for _ in 0..MAX_PAGES {
                let mut url = address(image, "tags/list")?;
                url.query_pairs_mut().append_pair("n", &PAGE.to_string());
                if let Some(last) = &last {
                    url.query_pairs_mut().append_pair("last", last);
                }
                let response = self.send(image, Method::GET, url, None).await?;
                if !response.status().is_success() {
                    return Err(failure(response).await);
                }
                let page: TagPage = serde_json::from_slice(&read_limited(response, MAX_TAG_PAGE).await?).context("the tag list is not JSON")?;
                let tags = page.tags.unwrap_or_default();
                let count = tags.len();
                let next = tags.last().cloned();
                found.extend(tags.into_iter().filter(|tag| image::valid_tag(tag)));
                if count < PAGE || found.len() >= MAX_TAGS || next.is_none() || next == last {
                    break;
                }
                last = next;
            }
            found.sort();
            found.dedup();
            Ok(found)
        })
        .await
        .with_context(|| format!("list tags of {}", image.name()))
    }

    pub async fn digest(&self, image: &ImageRef, tag: &str) -> Result<Option<String>> {
        bounded(async {
            let url = address(image, &manifest_path(tag)?)?;
            let response = self.send(image, Method::HEAD, url.clone(), Some(MANIFEST_TYPES)).await?;
            if response.status() == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            let named = response.headers().get("docker-content-digest").and_then(|value| value.to_str().ok()).map(str::trim);
            if let Some(digest) = named.filter(|digest| response.status().is_success() && image::valid_digest(digest)) {
                return Ok(Some(digest.to_string()));
            }
            let response = self.send(image, Method::GET, url, Some(MANIFEST_TYPES)).await?;
            if response.status() == StatusCode::NOT_FOUND {
                return Ok(None);
            }
            if !response.status().is_success() {
                return Err(failure(response).await);
            }
            Ok(Some(sha256(&read_limited(response, MAX_MANIFEST).await?)))
        })
        .await
        .with_context(|| format!("resolve {}:{tag}", image.name()))
    }

    pub async fn labels(&self, image: &ImageRef) -> Result<BTreeMap<String, String>> {
        let config = bounded(self.config(image)).await.with_context(|| format!("read the image config of {image}"))?;
        config_labels(&config).with_context(|| format!("the image config of {image} is not JSON"))
    }

    pub async fn user(&self, image: &ImageRef) -> Result<String> {
        let config = bounded(self.config(image)).await.with_context(|| format!("read the image config of {image}"))?;
        config_user(&config).with_context(|| format!("the image config of {image} is not JSON"))
    }

    pub async fn built(&self, image: &ImageRef) -> Result<Option<String>> {
        let config = bounded(self.config(image)).await.with_context(|| format!("read the image config of {image}"))?;
        config_day(&config).with_context(|| format!("the image config of {image} is not JSON"))
    }
}

async fn bounded<T>(work: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(CALL_TIMEOUT, work)
        .await
        .map_err(|elapsed| anyhow::Error::new(elapsed).context(format!("the registry did not answer within {} seconds", CALL_TIMEOUT.as_secs())))?
}

fn token_in(answer: &[u8]) -> Option<String> {
    let token: Token = serde_json::from_slice(answer).ok()?;
    token.token.or(token.access_token).filter(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_graphic()))
}

fn closed(status: StatusCode) -> bool {
    matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND)
}

fn api_host(registry: &str) -> &str {
    if registry == "docker.io" { "registry-1.docker.io" } else { registry }
}

fn address(image: &ImageRef, path: &str) -> Result<Url> {
    if !image::valid_registry(&image.registry) || !image::valid_repository(&image.repository) {
        bail!("the image name is not a valid registry address");
    }
    Url::parse(&format!("https://{}/v2/{}/{path}", api_host(&image.registry), image.repository)).context("the image name is not a valid registry address")
}

fn manifest_path(reference: &str) -> Result<String> {
    if !image::valid_tag(reference) && !image::valid_digest(reference) {
        bail!("the tag is not valid");
    }
    Ok(format!("manifests/{reference}"))
}

fn challenge(header: &str) -> Option<(String, Option<String>)> {
    let (scheme, mut rest) = header.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let mut parameters = HashMap::new();
    while !rest.trim().is_empty() {
        let (key, after) = rest.split_once('=')?;
        let after = after.trim_start();
        let (value, remainder) = match after.strip_prefix('"') {
            Some(quoted) => {
                let end = quoted.find('"')?;
                (&quoted[..end], &quoted[end + 1..])
            }
            None => {
                let end = after.find(',').unwrap_or(after.len());
                (after[..end].trim(), &after[end..])
            }
        };
        parameters.insert(key.trim().to_ascii_lowercase(), value.to_string());
        rest = remainder.trim_start().strip_prefix(',').unwrap_or(remainder);
    }
    Some((parameters.remove("realm")?, parameters.remove("service")))
}

fn token_url(registry: &str, realm: &str, service: Option<&str>, repository: &str) -> Result<Url> {
    let mut url = Url::parse(realm).with_context(|| format!("the token service of {registry} has no valid address"))?;
    if let Some(reason) = reach::refusal(registry, &url) {
        bail!("the token service of {registry} {reason}");
    }
    if let Some(service) = service {
        url.query_pairs_mut().append_pair("service", service);
    }
    url.query_pairs_mut().append_pair("scope", &format!("repository:{repository}:pull"));
    Ok(url)
}

fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn platform(manifests: &[Descriptor], architecture: &str) -> Option<String> {
    let on = |architecture: Option<&str>| widest(manifests, |platform| platform.os == "linux" && architecture.is_none_or(|wanted| platform.architecture == wanted));
    on(Some(architecture)).or_else(|| on(Some("amd64"))).or_else(|| on(None))
}

fn widest(manifests: &[Descriptor], fits: impl Fn(&Platform) -> bool) -> Option<String> {
    let fitting = manifests.iter().filter_map(|descriptor| Some((descriptor.platform.as_ref().filter(|platform| fits(platform))?, &descriptor.digest)));
    fitting.min_by_key(|(platform, _)| &platform.variant).map(|(_, digest)| digest.clone()).filter(|digest| image::valid_digest(digest))
}

pub fn platform_image(manifest: &str, platform: &str) -> Result<Option<String>> {
    let index: Manifest = serde_json::from_str(manifest).context("the manifest is not JSON")?;
    if index.manifests.is_empty() {
        return Ok(None);
    }
    let mut wanted = platform.split('/');
    let (os, architecture, variant) = (wanted.next(), wanted.next(), wanted.next());
    let fits = |found: &Platform| Some(found.os.as_str()) == os && Some(found.architecture.as_str()) == architecture && variant.is_none_or(|variant| found.variant == variant);
    widest(&index.manifests, fits).map(Some).with_context(|| format!("the image index has no image for {platform}"))
}

fn sha256(body: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(body)))
}

fn error_code(body: &[u8]) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let code = value.pointer("/errors/0/code")?.as_str()?;
    ERROR_CODES.iter().find(|known| **known == code).copied()
}

async fn failure(response: Response) -> anyhow::Error {
    let status = response.status();
    match read_limited(response, MAX_ERROR).await.ok().and_then(|body| error_code(&body)) {
        Some(code) => anyhow!("the registry answered HTTP {status} ({code})"),
        None => anyhow!("the registry answered HTTP {status}"),
    }
}

fn config_user(config: &str) -> Result<String> {
    let value: serde_json::Value = serde_json::from_str(config)?;
    Ok(value.pointer("/config/User").and_then(serde_json::Value::as_str).unwrap_or_default().to_string())
}

fn config_day(config: &str) -> Result<Option<String>> {
    let value: serde_json::Value = serde_json::from_str(config)?;
    let created = value.get("created").and_then(serde_json::Value::as_str).and_then(|created| DateTime::parse_from_rfc3339(created).ok());
    Ok(created.map(|at| at.to_utc()).filter(|at| at.year() >= FIRST_YEAR).map(|at| at.format("%Y-%m-%d").to_string()))
}

fn config_labels(config: &str) -> Result<BTreeMap<String, String>> {
    let value: serde_json::Value = serde_json::from_str(config)?;
    let labels = value.pointer("/config/Labels").and_then(serde_json::Value::as_object);
    Ok(labels
        .into_iter()
        .flatten()
        .filter_map(|(key, value)| value.as_str().map(|text| (key.clone(), text.to_string())))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";

    #[test]
    fn reads_the_user_from_the_image_config() {
        assert_eq!(config_user(r#"{"architecture":"amd64","os":"linux","config":{"User":"65532","Env":["PATH=/bin"]}}"#).unwrap(), "65532");
        assert_eq!(config_user(r#"{"config":{"User":"nonroot:nonroot"}}"#).unwrap(), "nonroot:nonroot");
        assert_eq!(config_user(r#"{"config":{"Env":["PATH=/bin"]}}"#).unwrap(), "");
        assert_eq!(config_user(r#"{"config":null}"#).unwrap(), "");
        assert!(config_user("not json").is_err());
    }

    #[test]
    fn reads_the_day_an_image_was_built() {
        let day = |config: &str| config_day(config).unwrap();
        assert_eq!(day(r#"{"created":"2026-11-17T23:59:30.123456789Z","os":"linux"}"#).as_deref(), Some("2026-11-17"));
        assert_eq!(day(r#"{"created":"2026-11-18T00:30:00+02:00"}"#).as_deref(), Some("2026-11-17"));
        for config in [r#"{"created":"1970-01-01T00:00:00Z"}"#, r#"{"created":"0001-01-01T00:00:00Z"}"#, r#"{"created":"soon"}"#, r#"{"created":null}"#, "{}"] {
            assert_eq!(day(config), None, "{config}");
        }
        assert!(config_day("not json").is_err());
    }

    #[test]
    fn reads_labels_from_the_image_config() {
        let config = r#"{"architecture":"amd64","os":"linux","config":{"Env":["PATH=/bin"],"Labels":{"org.opencontainers.image.source":"https://github.com/Catalog/Catalog","build":"7","number":1}},"rootfs":{"type":"layers","diff_ids":[]}}"#;
        let labels = config_labels(config).unwrap();
        assert_eq!(labels.get("org.opencontainers.image.source").map(String::as_str), Some("https://github.com/Catalog/Catalog"));
        assert_eq!(labels.len(), 2);
        assert!(config_labels(r#"{"config":{"Labels":null}}"#).unwrap().is_empty());
        assert!(config_labels(r#"{"os":"linux"}"#).unwrap().is_empty());
        assert!(config_labels("not json").is_err());
    }

    #[test]
    fn pins_by_digest_then_tag() {
        let image = ImageRef::parse(&format!("ghcr.io/example/catalog:3.1.0.5799@{DIGEST}")).unwrap();
        assert_eq!(Registry::pinned(&image).unwrap(), DIGEST);
        let image = ImageRef::parse("ghcr.io/example/catalog:3.1.0.5799").unwrap();
        assert_eq!(Registry::pinned(&image).unwrap(), "3.1.0.5799");
        assert!(Registry::pinned(&ImageRef::parse("ghcr.io/example/catalog").unwrap()).is_err());
    }

    #[test]
    fn addresses_use_the_api_host_and_valid_references() {
        let image = ImageRef::parse("python:3.15").unwrap();
        assert_eq!(address(&image, &manifest_path("3.15").unwrap()).unwrap().as_str(), "https://registry-1.docker.io/v2/library/python/manifests/3.15");
        let image = ImageRef::parse("[::1]:5000/team/app:1").unwrap();
        assert_eq!(address(&image, "tags/list").unwrap().as_str(), "https://[::1]:5000/v2/team/app/tags/list");
        assert!(manifest_path("../../x").is_err());
        assert!(manifest_path(DIGEST).is_ok());
        let forged = ImageRef { registry: "evil.example?x=1".into(), ..ImageRef::parse("ghcr.io/a/b:1").unwrap() };
        assert!(address(&forged, "tags/list").is_err());
    }

    #[tokio::test]
    async fn requests_follow_the_address_rule_of_their_registry() {
        let registry = Registry::new();
        let url = Url::parse("https://localhost:1/token").unwrap();
        for (name, refused) in [("localhost:1", false), ("registry.example", true)] {
            let error = format!("{:#}", registry.request(name, &Method::GET, &url, None, None).await.unwrap_err());
            assert_eq!(error.ends_with("localhost has an address that is not public"), refused, "{name}: {error}");
        }
    }

    #[test]
    fn challenges_name_the_realm_and_service() {
        let docker = r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#;
        assert_eq!(challenge(docker), Some(("https://auth.docker.io/token".into(), Some("registry.docker.io".into()))));
        let scoped = r#"Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:user/image:pull,push""#;
        assert_eq!(challenge(scoped), Some(("https://ghcr.io/token".into(), Some("ghcr.io".into()))));
        assert_eq!(challenge("Bearer realm=\"https://gcr.io/v2/token\",service=gcr.io"), Some(("https://gcr.io/v2/token".into(), Some("gcr.io".into()))));
        assert_eq!(challenge(r#"Basic realm="registry""#), None);
        assert_eq!(challenge(r#"Bearer service="ghcr.io""#), None);
        assert_eq!(challenge(r#"Bearer realm="https://ghcr.io/token"#), None);
    }

    #[test]
    fn token_services_are_https_without_a_user_and_never_a_private_address() {
        let url = token_url("docker.io", "https://auth.docker.io/token", Some("registry.docker.io"), "library/python").unwrap();
        assert_eq!(url.as_str(), "https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Fpython%3Apull");
        let allowed = [
            ("ghcr.io", "https://ghcr.io/token"),
            ("registry.example:5000", "https://registry.example:5001/auth"),
            ("registry.example", "https://auth.example.net/token"),
            ("registry.example", "https://1.0.0.1/token"),
            ("10.0.0.5:5000", "https://10.0.0.5:5001/token"),
            ("[fd00::5]:5000", "https://[fd00:0::5]/token"),
        ];
        for (registry, realm) in allowed {
            assert!(token_url(registry, realm, None, "a/b").is_ok(), "{registry}: {realm}");
        }
        let refused = [
            ("ghcr.io", "http://ghcr.io/token", "is not https"),
            ("ghcr.io", "file:///etc/passwd", "is not https"),
            ("ghcr.io", "/token", "has no valid address"),
            ("ghcr.io", "https://user:pass@ghcr.io/token", "names a user"),
            ("ghcr.io", "https://user@ghcr.io/token", "names a user"),
            ("evil.example", "https://192.0.2.1/latest", "is not public"),
            ("evil.example", "https://169.254.169.254/latest", "is not public"),
            ("evil.example", "https://0x7f.1/token", "is not public"),
            ("evil.example", "https://2130706433/token", "is not public"),
            ("evil.example", "https://[::1]/token", "is not public"),
            ("evil.example", "https://[::ffff:10.0.0.5]/token", "is not public"),
            ("10.0.0.5:5000", "https://10.0.0.6:5000/token", "is not public"),
        ];
        for (registry, realm, reason) in refused {
            assert_eq!(token_url(registry, realm, None, "a/b").unwrap_err().to_string(), format!("the token service of {registry} {reason}"), "{realm}");
        }
    }

    #[test]
    fn indexes_resolve_to_a_linux_image() {
        let index: Manifest = serde_json::from_value(serde_json::json!({
            "manifests": [
                {"digest": DIGEST.replace('0', "1"), "platform": {"os": "unknown", "architecture": "unknown"}},
                {"digest": DIGEST.replace('0', "2"), "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": DIGEST, "platform": {"os": "linux", "architecture": "amd64"}},
            ]
        }))
        .unwrap();
        assert_eq!(platform(&index.manifests, "arm64"), Some(DIGEST.replace('0', "2")));
        assert_eq!(platform(&index.manifests, "amd64").as_deref(), Some(DIGEST));
        assert_eq!(platform(&index.manifests, "riscv64").as_deref(), Some(DIGEST));
        assert_eq!(platform(&index.manifests[..1], "amd64"), None);
    }

    #[test]
    fn the_image_for_every_processor_wins_over_its_faster_variants() {
        let digest = |number: &str| DIGEST.replace('0', number);
        let entry = |number: &str, architecture: &str, variant: &str| {
            let platform = match variant {
                "" => serde_json::json!({"os": "linux", "architecture": architecture}),
                variant => serde_json::json!({"os": "linux", "architecture": architecture, "variant": variant}),
            };
            serde_json::json!({"digest": digest(number), "platform": platform})
        };
        let index = |entries: &[serde_json::Value]| serde_json::json!({"manifests": entries}).to_string();
        let every = index(&[entry("1", "arm", "v7"), entry("2", "amd64", "v3"), entry("3", "amd64", ""), entry("4", "amd64", "v2"), entry("5", "arm", "v6")]);
        let chosen = |manifest: &str, platform: &str| platform_image(manifest, platform).map_err(|error| error.to_string());
        assert_eq!(chosen(&every, "linux/amd64"), Ok(Some(digest("3"))));
        assert_eq!(chosen(&every, "linux/amd64/v3"), Ok(Some(digest("2"))));
        assert_eq!(chosen(&every, "linux/arm"), Ok(Some(digest("5"))));
        assert_eq!(chosen(&every, "linux/arm64"), Err("the image index has no image for linux/arm64".into()));
        assert_eq!(chosen(&index(&[entry("2", "amd64", "v3"), entry("4", "amd64", "v2")]), "linux/amd64"), Ok(Some(digest("4"))));
        assert_eq!(chosen(r#"{"config": {"digest": "sha256:0"}, "layers": []}"#, "linux/amd64"), Ok(None));
        let index: Manifest = serde_json::from_str(&every).unwrap();
        assert_eq!(platform(&index.manifests, "amd64"), Some(digest("3")));
    }

    #[test]
    fn a_login_answer_holds_one_usable_token() {
        for (answer, token) in [
            (r#"{"token":"abc","expires_in":300}"#, Some("abc")),
            (r#"{"access_token":"def","refresh_token":""}"#, Some("def")),
            (r#"{"token":""}"#, None),
            (r#"{"token":"a b"}"#, None),
            ("abc", None),
        ] {
            assert_eq!(token_in(answer.as_bytes()).as_deref(), token, "{answer}");
        }
    }

    #[test]
    fn a_missing_package_and_a_hidden_one_look_the_same() {
        assert!([401, 403, 404].map(|code| StatusCode::from_u16(code).unwrap()).into_iter().all(closed));
        assert!(![200, 429, 500, 503].map(|code| StatusCode::from_u16(code).unwrap()).into_iter().any(closed));
    }

    #[test]
    fn errors_keep_only_known_codes() {
        assert_eq!(error_code(br#"{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown","detail":"<script>"}]}"#), Some("MANIFEST_UNKNOWN"));
        assert_eq!(error_code(br#"{"errors":[{"code":"Bearer realm=http://evil"}]}"#), None);
        assert_eq!(error_code(b"<html>proxy error</html>"), None);
        assert_eq!(sha256(b""), "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
}
