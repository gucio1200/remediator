use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Client, Method, Response, Url};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};

use crate::modules::forges::Ticket;
use crate::tools::endpoint::read_limited;
use crate::tools::image::{self, ImageRef};

pub const STORE: &str = "127.0.0.1:5000";
const MANIFEST: &str = "manifest.json";
const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
const MAX_MANIFEST: usize = 4 << 20;
const MAX_ANSWER: usize = 64 << 10;
const BLOCK: usize = 512;
const START_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(20 * 60);

#[derive(Deserialize)]
struct Manifest {
    config: Option<Blob>,
    #[serde(default)]
    layers: Vec<Blob>,
}

#[derive(Deserialize)]
struct Blob {
    digest: String,
    size: u64,
}

pub async fn serve(scratch: &Path) -> Result<Child> {
    let blobs = scratch.join("registry");
    tokio::fs::create_dir_all(&blobs).await.context("the local registry has no place for its files")?;
    let mut command = Command::new("crane");
    command.args(["registry", "serve", "--address", STORE, "--disk"]).arg(&blobs);
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true).spawn().context("the local registry could not start")?;
    let ready = async {
        while TcpStream::connect(STORE).await.is_err() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::select! {
        () = ready => Ok(child),
        ended = child.wait() => bail!("the local registry stopped with {}", ended.map_or_else(|error| error.to_string(), |status| status.to_string())),
        () = tokio::time::sleep(START_TIMEOUT) => bail!("the local registry did not start within {} seconds", START_TIMEOUT.as_secs()),
    }
}

pub async fn pack(image: &ImageRef, base: &str, scratch: &Path) -> Result<PathBuf> {
    let client = Client::builder().connect_timeout(CONNECT_TIMEOUT).build().context("no client for the local registry could be set up")?;
    let digest = image.digest.as_deref().with_context(|| format!("{image} has no digest"))?;
    let manifest = read_limited(read(&client, image, &format!("manifests/{digest}")).await?, MAX_MANIFEST).await?;
    ensure!(format!("sha256:{}", hex::encode(Sha256::digest(&manifest))) == digest, "the local registry holds another manifest than {digest}");
    let built: Manifest = serde_json::from_slice(&manifest).context("the manifest of the patched image is not JSON")?;
    let base: Manifest = serde_json::from_str(base).context("the manifest of the base image is not JSON")?;
    let mut known: HashSet<String> = base.layers.into_iter().map(|layer| layer.digest).collect();
    let config = built.config.context("the manifest of the patched image names no config")?;
    let path = scratch.join("handover.tar");
    let mut tar = Tar(BufWriter::new(File::create(&path).await.context("create the file with the new layers")?));
    tar.start(MANIFEST, manifest.len() as u64).await?;
    tar.write(&manifest).await?;
    tar.end(manifest.len()).await?;
    for blob in std::iter::once(config).chain(built.layers) {
        ensure!(image::valid_digest(&blob.digest), "the patched image names a layer without a digest");
        if !known.insert(blob.digest.clone()) {
            continue;
        }
        tar.start(blob.digest.trim_start_matches("sha256:"), blob.size).await?;
        let written = tar.copy(read(&client, image, &format!("blobs/{}", blob.digest)).await?).await?;
        ensure!(written as u64 == blob.size, "{} has {written} bytes instead of {}", blob.digest, blob.size);
        tar.end(written).await?;
    }
    tar.finish().await?;
    Ok(path)
}

async fn read(client: &Client, image: &ImageRef, path: &str) -> Result<Response> {
    let url = format!("http://{}/v2/{}/{path}", image.registry, image.repository);
    let response = client.get(url).header(ACCEPT, MANIFEST_TYPES).send().await.with_context(|| format!("read {path} from the local registry"))?;
    ensure!(response.status().is_success(), "the local registry answered HTTP {} for {path}", response.status());
    Ok(response)
}

struct Tar(BufWriter<File>);

impl Tar {
    async fn start(&mut self, name: &str, size: u64) -> Result<()> {
        let mut header = tar::Header::new_ustar();
        header.set_path(name)?;
        header.set_size(size);
        header.set_mode(0o644);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        self.write(header.as_bytes()).await
    }

    async fn copy(&mut self, mut response: Response) -> Result<usize> {
        let mut written = 0;
        while let Some(chunk) = response.chunk().await.context("read a layer of the patched image")? {
            self.write(&chunk).await?;
            written += chunk.len();
        }
        Ok(written)
    }

    async fn end(&mut self, size: usize) -> Result<()> {
        self.write(&[0; BLOCK][..size.next_multiple_of(BLOCK) - size]).await
    }

    async fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.0.write_all(bytes).await.context("write the file with the new layers")
    }

    async fn finish(mut self) -> Result<()> {
        self.write(&[0; 2 * BLOCK]).await?;
        self.0.flush().await.context("write the file with the new layers")
    }
}

pub async fn ticket(file: &Path) -> Result<Ticket> {
    let text = tokio::fs::read(file).await.with_context(|| format!("read the ticket {}", file.display()))?;
    serde_json::from_slice(&text).map_err(|_| anyhow!("the ticket {} is not valid", file.display()))
}

pub async fn upload(ticket: &Ticket, file: &Path) -> Result<()> {
    let url = Url::parse(&ticket.url).context("the ticket has no valid address")?;
    let method = Method::from_bytes(ticket.method.as_bytes()).context("the ticket has no valid method")?;
    let body = File::open(file).await.context("open the file with the new layers")?;
    let size = body.metadata().await.context("read the size of the new layers")?.len();
    let client = Client::builder().connect_timeout(CONNECT_TIMEOUT).timeout(UPLOAD_TIMEOUT).redirect(Policy::none()).build().context("no client for the upload could be set up")?;
    let mut request = client.request(method, url).header(USER_AGENT, "remediator").header(CONTENT_TYPE, "application/x-tar").header(CONTENT_LENGTH, size).body(body);
    if !ticket.authorization.is_empty() {
        request = request.header(AUTHORIZATION, &ticket.authorization);
    }
    let response = request.send().await.map_err(|error| anyhow::Error::new(error.without_url()).context("the upload was cut off"))?;
    let status = response.status();
    if status.is_success() {
        return Ok(());
    }
    let answer = read_limited(response, MAX_ANSWER).await.unwrap_or_default();
    bail!("the upload was answered with HTTP {status}: {}", super::runner::clip(String::from_utf8_lossy(&answer).trim()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::{Body, to_bytes};
    use axum::extract::Request;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use serde_json::json;

    use super::*;

    async fn listen(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move { axum::serve(listener, router).await });
        address
    }

    fn named(content: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(content)))
    }

    async fn registry(files: BTreeMap<String, Vec<u8>>) -> String {
        listen(Router::new().fallback(move |request: Request| {
            let found = files.get(request.uri().path()).cloned();
            async move { found.map_or(StatusCode::NOT_FOUND.into_response(), IntoResponse::into_response) }
        }))
        .await
    }

    fn entries(file: &Path) -> Vec<(String, Vec<u8>)> {
        let mut archive = tar::Archive::new(std::fs::File::open(file).unwrap());
        let read = |entry: std::io::Result<tar::Entry<std::fs::File>>| {
            let mut entry = entry.unwrap();
            let mut content = Vec::new();
            entry.read_to_end(&mut content).unwrap();
            (entry.path().unwrap().display().to_string(), content)
        };
        archive.entries().unwrap().map(read).collect()
    }

    #[tokio::test]
    async fn only_the_new_layers_are_packed() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let scratch = tempfile::tempdir().unwrap();
        let (config, old, new) = (b"{}".to_vec(), b"base".to_vec(), vec![7; 1300]);
        let blob = |content: &[u8]| json!({"digest": named(content), "size": content.len()});
        let manifest = json!({"schemaVersion": 2, "config": blob(&config), "layers": [blob(&old), blob(&new), blob(&new)]}).to_string().into_bytes();
        let path = |kind: &str, content: &[u8]| format!("/v2/patched/app/{kind}/{}", named(content));
        let files = BTreeMap::from([(path("manifests", &manifest), manifest.clone()), (path("blobs", &config), config.clone()), (path("blobs", &new), new.clone())]);
        let image = ImageRef { registry: registry(files).await, repository: "patched/app".into(), tag: Some("1.0-patched".into()), digest: Some(named(&manifest)) };
        let base = json!({"layers": [blob(&old)]}).to_string();
        let packed = pack(&image, &base, scratch.path()).await.unwrap();
        let name = |content: &[u8]| named(content).trim_start_matches("sha256:").to_string();
        assert_eq!(entries(&packed), [("manifest.json".to_string(), manifest.clone()), (name(&config), config), (name(&new), new)]);

        let error = pack(&image, r#"{"layers": []}"#, scratch.path()).await.unwrap_err();
        assert_eq!(format!("{error:#}"), format!("the local registry answered HTTP 404 Not Found for blobs/{}", named(&old)));
    }

    #[tokio::test]
    async fn another_manifest_or_a_short_layer_is_refused() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let scratch = tempfile::tempdir().unwrap();
        let config = b"{}".to_vec();
        let manifest = json!({"config": {"digest": named(&config), "size": 9}, "layers": []}).to_string().into_bytes();
        let other = named(b"other");
        let files = BTreeMap::from([
            (format!("/v2/a/b/manifests/{}", named(&manifest)), manifest.clone()),
            (format!("/v2/a/b/manifests/{other}"), manifest.clone()),
            (format!("/v2/a/b/blobs/{}", named(&config)), config.clone()),
        ]);
        let registry = registry(files).await;
        let cases = [(named(&manifest), format!("{} has 2 bytes instead of 9", named(&config))), (other.clone(), format!("the local registry holds another manifest than {other}"))];
        for (digest, reason) in cases {
            let image = ImageRef { registry: registry.clone(), repository: "a/b".into(), tag: None, digest: Some(digest) };
            assert_eq!(format!("{:#}", pack(&image, r#"{"layers": []}"#, scratch.path()).await.unwrap_err()), reason);
        }
    }

    #[tokio::test]
    async fn the_file_goes_to_the_address_of_the_ticket() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let requests = seen.clone();
        let router = Router::new().fallback(move |request: Request| {
            let requests = requests.clone();
            async move {
                let (parts, body): (_, Body) = request.into_parts();
                let header = |name: &str| parts.headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or_default().to_string();
                let line = format!("{} {} {}", parts.method, parts.uri, ["authorization", "content-type", "content-length", "user-agent", "transfer-encoding"].map(header).join("|"));
                let size = to_bytes(body, usize::MAX).await.unwrap().len();
                requests.lock().unwrap().push(format!("{line} {size}"));
                if parts.uri.path() == "/taken" { (StatusCode::UNPROCESSABLE_ENTITY, r#"{"message":"already_exists"}"#) } else { (StatusCode::CREATED, "{}") }
            }
        });
        let address = listen(router).await;
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("handover.tar");
        std::fs::write(&file, vec![1; 70_000]).unwrap();
        let to = |path: &str, authorization: &str| Ticket { method: "POST".into(), url: format!("http://{address}/{path}"), authorization: authorization.into() };
        upload(&to("files?name=a.tar", "Bearer limited"), &file).await.unwrap();
        upload(&to("files", ""), &file).await.unwrap();
        let error = upload(&to("taken", "Bearer limited"), &file).await.unwrap_err();
        assert_eq!(error.to_string(), r#"the upload was answered with HTTP 422 Unprocessable Entity: {"message":"already_exists"}"#);
        let requests = seen.lock().unwrap().clone();
        assert_eq!(requests[0], "POST /files?name=a.tar Bearer limited|application/x-tar|70000|remediator| 70000");
        assert!(requests[1].starts_with("POST /files |application/x-tar|"), "{}", requests[1]);

        let gone = upload(&Ticket { url: "http://127.0.0.1:1/files?secret=x".into(), ..to("", "") }, &file).await.unwrap_err();
        assert!(gone.to_string() == "the upload was cut off" && !format!("{gone:#}").contains("secret"), "{gone:#}");
    }

    #[tokio::test]
    async fn a_ticket_that_cannot_be_read_never_shows_its_content() {
        let scratch = tempfile::tempdir().unwrap();
        let file = scratch.path().join("ticket");
        let stored = Ticket { method: "PUT".into(), url: "https://files.example/1".into(), authorization: "Bearer limited".into() };
        std::fs::write(&file, serde_json::to_vec(&stored).unwrap()).unwrap();
        assert_eq!(ticket(&file).await.unwrap().url, stored.url);
        std::fs::write(&file, r#"{"authorization": "Bearer limited""#).unwrap();
        let error = ticket(&file).await.err().unwrap();
        assert_eq!(format!("{error:#}"), format!("the ticket {} is not valid", file.display()));
    }
}
