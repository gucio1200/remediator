use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Command;
use tracing::{info, warn};

use super::handover::{self, STORE};
use crate::tools::image::ImageRef;
use crate::tools::registry::{self, Registry};

pub const COMMAND: &str = "patch-image";
pub const SOURCE_LABEL: &str = "org.opencontainers.image.source";
pub const BUILDKIT_ADDRESS: &str = "tcp://127.0.0.1:1234";
pub const PASSWORD_FILE: &str = "cosign.password";
const TERMINATION_LOG: &str = "/dev/termination-log";
const UP_TO_DATE: &str = "No patch was applied";
const MESSAGE_HEAD: usize = 600;
const MESSAGE_TAIL: usize = 2400;
const TAIL_LINES: usize = 40;
const STEP_RULE: &str = "------";
const TOOL_TIMEOUT: Duration = Duration::from_secs(600);

static PLATFORM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9]+/[a-z0-9_]+(?:/[a-z0-9]+)?$").unwrap());
static ERROR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:error|fatal|panic)\b").unwrap());
static REFUSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\b(?:denied|unauthorized|forbidden)\b").unwrap());
static UNSUPPORTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b(unsupported (?:osType|Debian|target architecture)[^"\n]*|external full-status images[^"\n]*|exec: "[^"\n]+": executable file not found)"#).unwrap());
static SOURCE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^https://[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%-]+)*/?$").unwrap());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    Tag,
    Digest,
}

pub fn reference(text: &str, pin: Pin) -> Result<()> {
    let form = match pin {
        Pin::Tag => "host[:port]/path:tag",
        Pin::Digest => "host[:port]/path@sha256:<digest>",
    };
    let valid = ImageRef::parse(text).is_some_and(|image| {
        let pinned = match pin {
            Pin::Tag => image.tag.is_some() && image.digest.is_none(),
            Pin::Digest => image.tag.is_none() && image.digest.is_some(),
        };
        pinned && image.to_string() == text
    });
    ensure!(valid, "{text:?} is not an image reference of the form {form}");
    Ok(())
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub patched: bool,
    pub signed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handed_over: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl Outcome {
    pub fn parse(message: &str) -> Option<Outcome> {
        let message = message.trim();
        if message.is_empty() {
            return None;
        }
        Some(serde_json::from_str(message).unwrap_or_else(|_| Outcome { error: Some(clip(message)), ..Outcome::default() }))
    }

    fn failed(error: &anyhow::Error) -> Outcome {
        let text = format!("{error:#}");
        let (cause, log) = text.split_once('\n').unwrap_or((&text, ""));
        Outcome { error: Some(clip(format!("{cause} {}", gist(log)).trim())), ..Outcome::default() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub image: String,
    pub target: String,
    pub platform: String,
    pub buildkit: String,
    pub timeout_seconds: u64,
    pub source: Option<String>,
    pub key: Option<PathBuf>,
    pub transparency_log: bool,
    pub ticket: Option<PathBuf>,
    pub scratch: PathBuf,
}

impl Request {
    pub fn parse(args: &[String]) -> Result<Request> {
        let option = |name: &str| args.iter().position(|arg| arg == name).and_then(|index| args.get(index + 1)).cloned();
        let required = |name: &str| option(name).with_context(|| format!("{name} is required"));
        let timeout_seconds = match option("--timeout") {
            Some(text) => text.parse().with_context(|| format!("--timeout takes seconds, not {text}"))?,
            None => 1800,
        };
        let request = Request {
            image: required("--image")?,
            target: required("--target")?,
            platform: option("--platform").unwrap_or_else(|| "linux/amd64".into()),
            buildkit: option("--buildkit").unwrap_or_else(|| BUILDKIT_ADDRESS.into()),
            timeout_seconds,
            source: option("--source").filter(|source| !source.is_empty()),
            key: option("--key").map(PathBuf::from),
            transparency_log: args.iter().any(|arg| arg == "--transparency-log"),
            ticket: option("--ticket").map(PathBuf::from),
            scratch: option("--scratch").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp")),
        };
        request.check()?;
        Ok(request)
    }

    pub fn check(&self) -> Result<()> {
        self.images()?;
        self.settings()
    }

    pub fn images(&self) -> Result<()> {
        reference(&self.image, Pin::Digest).context("the base image")?;
        reference(&self.target, Pin::Tag).context("the target")
    }

    pub fn settings(&self) -> Result<()> {
        ensure!(PLATFORM.is_match(&self.platform), "the platform {:?} is not of the form os/arch[/variant]", self.platform);
        if let Some(source) = &self.source {
            ensure!(SOURCE.is_match(source), "the package repository {source:?} is not an https URL");
        }
        Ok(())
    }

    pub fn args(&self) -> Vec<String> {
        let mut args = strings(&[
            "--image",
            &self.image,
            "--target",
            &self.target,
            "--platform",
            &self.platform,
            "--buildkit",
            &self.buildkit,
            "--timeout",
            &self.timeout_seconds.to_string(),
            "--scratch",
            &self.scratch.display().to_string(),
        ]);
        if let Some(source) = &self.source {
            args.extend(strings(&["--source", source]));
        }
        if let Some(key) = &self.key {
            args.extend(strings(&["--key", &key.display().to_string()]));
        }
        if self.transparency_log {
            args.push("--transparency-log".into());
        }
        if let Some(ticket) = &self.ticket {
            args.extend(strings(&["--ticket", &ticket.display().to_string()]));
        }
        args
    }
}

pub struct Output {
    pub stdout: String,
    pub log: String,
}

#[async_trait]
pub trait Tools: Send + Sync {
    async fn run(&self, program: &str, args: &[String]) -> Result<Output>;
    async fn refusal(&self, target: &ImageRef, login: &str) -> Option<anyhow::Error>;
    async fn store(&self, scratch: &Path) -> Result<Box<dyn Send>>;
    async fn hand_over(&self, ticket: &Path, image: &ImageRef, base: &str, scratch: &Path) -> Result<()>;
}

pub struct Processes {
    pub cosign_password: String,
    pub copa_timeout: Duration,
}

#[async_trait]
impl Tools for Processes {
    async fn run(&self, program: &str, args: &[String]) -> Result<Output> {
        info!(program, args = %args.join(" "), "running");
        let mut command = Command::new(program);
        command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
        if program == "cosign" {
            command.env("COSIGN_PASSWORD", &self.cosign_password);
        }
        let mut child = command.spawn().with_context(|| format!("{program} could not start"))?;
        let stdout = child.stdout.take().context("the tool has no stdout")?;
        let stderr = child.stderr.take().context("the tool has no stderr")?;
        let limit = if program == "copa" { self.copa_timeout } else { TOOL_TIMEOUT };
        let finished = tokio::time::timeout(limit, async {
            let (stdout, stderr) = tokio::join!(follow(stdout, None, program != "crane"), follow(stderr, Some(TAIL_LINES), true));
            (stdout, stderr, child.wait().await)
        })
        .await;
        let Ok((stdout, stderr, status)) = finished else {
            bail!("{program} {} did not finish within {} seconds", subcommand(args), limit.as_secs());
        };
        let status = status.with_context(|| format!("{program} did not exit"))?;
        if !status.success() {
            let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
            return Err(failure(program, args, &status.to_string(), detail));
        }
        Ok(Output { stdout, log: stderr })
    }

    async fn refusal(&self, target: &ImageRef, login: &str) -> Option<anyhow::Error> {
        Registry::new().refusal(target, login).await
    }

    async fn store(&self, scratch: &Path) -> Result<Box<dyn Send>> {
        Ok(Box::new(handover::serve(scratch).await?))
    }

    async fn hand_over(&self, ticket: &Path, image: &ImageRef, base: &str, scratch: &Path) -> Result<()> {
        let layers = handover::pack(image, base, scratch).await?;
        info!(image = %image, "handing the new layers over");
        handover::upload(&handover::ticket(ticket).await?, &layers).await
    }
}

async fn follow(stream: impl AsyncRead + Unpin, keep: Option<usize>, echo: bool) -> String {
    let mut reader = BufReader::new(stream);
    let mut lines = VecDeque::new();
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        match reader.read_until(b'\n', &mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                let line = String::from_utf8_lossy(&buffer).trim_end().to_string();
                if echo {
                    eprintln!("{line}");
                }
                if keep.is_some_and(|keep| lines.len() == keep) {
                    lines.pop_front();
                }
                lines.push_back(line);
            }
        }
    }
    lines.into_iter().collect::<Vec<_>>().join("\n")
}

fn failure(program: &str, args: &[String], status: &str, log: &str) -> anyhow::Error {
    anyhow!("{program} {} failed with {status}:\n{log}", subcommand(args))
}

fn subcommand(args: &[String]) -> &str {
    args.first().map(String::as_str).unwrap_or_default()
}

pub async fn run(args: &[String]) -> Result<()> {
    let request = Request::parse(args)?;
    let tools = Processes { cosign_password: password(request.key.as_deref()).await, copa_timeout: Duration::from_secs(request.timeout_seconds + 120) };
    let outcome = patch(&request, &tools).await.unwrap_or_else(|error| Outcome::failed(&error));
    let message = serde_json::to_string(&outcome)?;
    if let Err(error) = tokio::fs::write(TERMINATION_LOG, &message).await {
        warn!(error = %error, "the termination message was not written");
    }
    println!("{message}");
    match outcome.error {
        Some(error) => Err(anyhow!(error)),
        None => Ok(()),
    }
}

async fn password(key: Option<&Path>) -> String {
    if let Some(file) = key.map(|key| key.with_file_name(PASSWORD_FILE))
        && let Ok(password) = tokio::fs::read_to_string(&file).await
    {
        return password.trim_end_matches(['\r', '\n']).to_string();
    }
    std::env::var("COSIGN_PASSWORD").unwrap_or_default()
}

pub async fn patch(request: &Request, tools: &dyn Tools) -> Result<Outcome> {
    request.check()?;
    let base = ImageRef::parse(&request.image)
        .filter(|image| image.digest.is_some())
        .with_context(|| format!("the base image {} has no digest", request.image))?;
    let target = ImageRef::parse(&request.target)
        .filter(|image| image.tag.is_some() && image.digest.is_none())
        .with_context(|| format!("the target {} is not an image with a tag", request.target))?;
    let (place, _store) = match &request.ticket {
        Some(_) => (ImageRef { registry: STORE.into(), ..target }, Some(tools.store(&request.scratch).await?)),
        None => {
            if let Some(error) = refusal(tools, &target).await {
                return Ok(Outcome { refused: true, ..Outcome::failed(&error) });
            }
            (target, None)
        }
    };
    let tag = place.to_string();
    info!(image = %request.image, platform = %request.platform, "resolving the platform image");
    let index = tools.run("crane", &strings(&["manifest", &request.image])).await?.stdout;
    let resolved = registry::platform_image(&index, &request.platform).with_context(|| format!("{} cannot be patched", request.image))?;
    let manifest = ImageRef { tag: None, digest: resolved.or(base.digest.clone()), ..base.clone() }.to_string();
    let config = tools.run("crane", &strings(&["config", &manifest])).await?;
    let config: Value = serde_json::from_str(&config.stdout).with_context(|| format!("the config of {manifest} is not JSON"))?;
    check_platform(&config, &request.platform).with_context(|| format!("{manifest} cannot be patched"))?;
    let previous = tools.run("crane", &strings(&["digest", &tag])).await.ok().and_then(|output| digest_of(&output.stdout).ok());
    info!(image = %manifest, target = %request.target, "patching");
    let copa = match tools.run("copa", &copa_args(request, &manifest, &tag)).await {
        Ok(copa) => copa,
        Err(error) => return stopped(error, &tag),
    };
    if copa.stdout.contains(UP_TO_DATE) || copa.log.contains(UP_TO_DATE) {
        info!(image = %manifest, "Copa found no package updates");
        return Ok(Outcome::default());
    }
    let pushed = tools.run("crane", &strings(&["digest", &tag])).await.context("Copa finished but the patched image cannot be read")?;
    let mut digest = digest_of(&pushed.stdout)?;
    if previous.as_deref() == Some(digest.as_str()) {
        info!(target = %request.target, "Copa pushed no new image");
        return Ok(Outcome::default());
    }
    if let Some(source) = &request.source {
        let label = format!("{SOURCE_LABEL}={source}");
        tools.run("crane", &strings(&["mutate", &format!("{}@{digest}", place.name()), "--label", &label, "--tag", &tag])).await?;
        digest = digest_of(&tools.run("crane", &strings(&["digest", &tag])).await?.stdout)?;
    }
    if let Some(ticket) = &request.ticket {
        let layers = tools.run("crane", &strings(&["manifest", &manifest])).await?.stdout;
        let image = ImageRef { digest: Some(digest.clone()), ..place };
        tools.hand_over(ticket, &image, &layers, &request.scratch).await.context("the new layers could not be handed over")?;
        info!(target = %request.target, %digest, "patched and handed over");
        return Ok(Outcome { patched: true, digest: Some(digest), handed_over: Some(manifest), ..Outcome::default() });
    }
    let signed = match &request.key {
        Some(key) => {
            sign(request, tools, key, &format!("{}@{digest}", place.name())).await?;
            true
        }
        None => false,
    };
    info!(target = %request.target, %digest, signed, "patched");
    Ok(Outcome { patched: true, signed, digest: Some(digest), ..Outcome::default() })
}

async fn refusal(tools: &dyn Tools, target: &ImageRef) -> Option<anyhow::Error> {
    match tools.run("crane", &strings(&["auth", "token", "--push", &target.name()])).await {
        Ok(login) => tools.refusal(target, &login.stdout).await,
        Err(error) => Some(error).filter(|error| REFUSED.is_match(&format!("{error:#}"))),
    }
}

fn stopped(error: anyhow::Error, target: &str) -> Result<Outcome> {
    let text = format!("{error:#}");
    if text.lines().any(|line| line.contains(target) && REFUSED.is_match(line)) {
        return Ok(Outcome { refused: true, ..Outcome::failed(&error) });
    }
    match UNSUPPORTED.captures(&text) {
        Some(found) => Ok(Outcome { reason: Some(clip(found[1].trim())), ..Outcome::default() }),
        None => Err(error),
    }
}

async fn sign(request: &Request, tools: &dyn Tools, key: &Path, reference: &str) -> Result<()> {
    let mut args = strings(&["sign", "--yes", "--key", &key.display().to_string()]);
    if !request.transparency_log {
        let config = request.scratch.join("signing-config.json").display().to_string();
        tools.run("cosign", &strings(&["signing-config", "create", "--out", &config])).await?;
        args.extend(strings(&["--signing-config", &config]));
    }
    args.push(reference.into());
    tools.run("cosign", &args).await?;
    Ok(())
}

pub fn copa_args(request: &Request, manifest: &str, tag: &str) -> Vec<String> {
    strings(&[
        "patch",
        "--image",
        manifest,
        "--tag",
        tag,
        "--addr",
        &request.buildkit,
        "--push",
        "--timeout",
        &format!("{}s", request.timeout_seconds),
        "--progress",
        "plain",
    ])
}

pub fn check_platform(config: &Value, platform: &str) -> Result<()> {
    let mut wanted = platform.split('/');
    let (os, architecture, variant) = (wanted.next().unwrap_or_default(), wanted.next().unwrap_or_default(), wanted.next());
    let field = |name: &str| config.get(name).and_then(Value::as_str).unwrap_or_default();
    let found = [field("os"), field("architecture"), field("variant")].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join("/");
    if field("os") != os || field("architecture") != architecture || variant.is_some_and(|variant| field("variant") != variant) {
        bail!("the image is {}, not {platform}", if found.is_empty() { "of an unknown platform" } else { found.as_str() });
    }
    Ok(())
}

pub fn digest_of(text: &str) -> Result<String> {
    let digest = text.lines().map(str::trim).rfind(|line| !line.is_empty()).unwrap_or_default();
    let digest = digest.rsplit_once('@').map_or(digest, |(_, digest)| digest);
    let valid = digest.strip_prefix("sha256:").is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if valid { Ok(digest.to_string()) } else { Err(anyhow!("{} is not an image digest", clip(text.trim()))) }
}

pub fn gist(log: &str) -> String {
    let lines: Vec<&str> = log.lines().map(str::trim).filter(|line| !line.is_empty()).collect();
    let error = lines.iter().rfind(|line| ERROR.is_match(line)).or(lines.last()).copied().unwrap_or_default();
    let step = lines.split(|line| *line == STEP_RULE).rfind(|block| block.first().is_some_and(|title| title.starts_with("> ")));
    match step.and_then(|block| block[1..].last()) {
        Some(line) => format!("{error} ({line})"),
        None => error.to_string(),
    }
}

pub fn clip(text: &str) -> String {
    let count = text.chars().count();
    if count <= MESSAGE_HEAD + MESSAGE_TAIL {
        return text.to_string();
    }
    let head: String = text.chars().take(MESSAGE_HEAD).collect();
    let tail: String = text.chars().skip(count - MESSAGE_TAIL).collect();
    format!("{head} ... {tail}")
}

fn strings(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    const INDEX: &str = "sha256:ba63bc8396e5ea334b58b96d925cd173957649935abb88efc9d8ada112cc45f8";
    const AMD64: &str = "sha256:f37e72275846af1d48a14c24d072205a303ffa652f7ba12f9c59360fa319d599";
    const COPA: &str = "sha256:9ed8069404cf7587ad8d79a111467846ae605f028216f87c943608b9dd35ddc3";
    const LABELLED: &str = "sha256:5d1c8f0b9a7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c";
    const OLD: &str = "sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
    const TARGET: &str = "registry.example/patched/docker.io/speed/latest:v2.0.9-patched";
    const REPOSITORY: &str = "registry.example/patched/docker.io/speed/latest";

    struct FakeTools {
        index: String,
        architecture: &'static str,
        previous: Option<&'static str>,
        up_to_date: bool,
        failing: Option<(&'static str, &'static str)>,
        closed: bool,
        lost: bool,
        calls: Mutex<Vec<Vec<String>>>,
        labelled: Mutex<bool>,
        patched: Mutex<bool>,
    }

    impl FakeTools {
        fn new() -> FakeTools {
            FakeTools {
                index: format!(
                    r#"{{"manifests":[
                        {{"digest":"{OLD}","platform":{{"os":"linux","architecture":"amd64","variant":"v3"}}}},
                        {{"digest":"{AMD64}","platform":{{"os":"linux","architecture":"amd64"}}}}
                    ]}}"#
                ),
                architecture: "amd64",
                previous: None,
                up_to_date: false,
                failing: None,
                closed: false,
                lost: false,
                calls: Mutex::new(Vec::new()),
                labelled: Mutex::new(false),
                patched: Mutex::new(false),
            }
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().iter().map(|call| call.join(" ")).collect()
        }
    }

    #[async_trait]
    impl Tools for FakeTools {
        async fn run(&self, program: &str, args: &[String]) -> Result<Output> {
            let mut call = vec![program.to_string()];
            call.extend(args.iter().cloned());
            let call_text = call.join(" ");
            self.calls.lock().unwrap().push(call);
            if let Some((_, reason)) = self.failing.filter(|(failing, _)| call_text.starts_with(failing)) {
                return Err(failure(program, args, "exit status: 1", reason));
            }
            let output = |stdout: &str| Ok(Output { stdout: stdout.to_string(), log: String::new() });
            match (program, args.first().map(String::as_str)) {
                ("crane", Some("auth")) => output("a-token"),
                ("crane", Some("manifest")) if args[1].ends_with(INDEX) => output(&self.index),
                ("crane", Some("manifest")) => output(r#"{"layers":[]}"#),
                ("crane", Some("config")) => output(&format!(r#"{{"architecture":"{}","os":"linux","config":{{}}}}"#, self.architecture)),
                ("crane", Some("digest")) if *self.labelled.lock().unwrap() => output(LABELLED),
                ("crane", Some("digest")) if *self.patched.lock().unwrap() => output(COPA),
                ("crane", Some("digest")) => match self.previous {
                    Some(previous) => output(previous),
                    None => bail!("crane digest failed with exit status: 1: MANIFEST_UNKNOWN"),
                },
                ("crane", Some("mutate")) => {
                    *self.labelled.lock().unwrap() = true;
                    output(&format!("{REPOSITORY}@{LABELLED}"))
                }
                ("copa", _) if self.up_to_date => {
                    Ok(Output { stdout: String::new(), log: "level=info msg=\"Image is already up-to-date. No patch was applied.\"".into() })
                }
                ("copa", _) => {
                    *self.patched.lock().unwrap() = true;
                    output("")
                }
                ("cosign", _) => output(""),
                _ => bail!("unexpected call {program} {args:?}"),
            }
        }

        async fn refusal(&self, target: &ImageRef, login: &str) -> Option<anyhow::Error> {
            assert_eq!((target.name().as_str(), login), (REPOSITORY, "a-token"));
            self.closed.then(|| anyhow!("the registry answered HTTP 403 Forbidden (DENIED)"))
        }

        async fn store(&self, scratch: &Path) -> Result<Box<dyn Send>> {
            self.calls.lock().unwrap().push(strings(&["store", &scratch.display().to_string()]));
            Ok(Box::new(()))
        }

        async fn hand_over(&self, ticket: &Path, image: &ImageRef, base: &str, _scratch: &Path) -> Result<()> {
            self.calls.lock().unwrap().push(strings(&["hand-over", &ticket.display().to_string(), &image.to_string(), base]));
            ensure!(!self.lost, "the upload was cut off");
            Ok(())
        }
    }

    fn request() -> Request {
        Request {
            image: format!("docker.io/speed/latest@{INDEX}"),
            target: TARGET.into(),
            platform: "linux/amd64".into(),
            buildkit: BUILDKIT_ADDRESS.into(),
            timeout_seconds: 1500,
            source: None,
            key: None,
            transparency_log: false,
            ticket: None,
            scratch: PathBuf::from("/tmp"),
        }
    }

    #[test]
    fn requests_survive_the_job_arguments() {
        let plain = request();
        assert_eq!(Request::parse(&plain.args()).unwrap(), plain);
        let full = Request {
            source: Some("https://github.com/example/patched".into()),
            key: Some(PathBuf::from("/cosign/cosign.key")),
            transparency_log: true,
            ticket: Some(PathBuf::from("/handover/ticket")),
            ..request()
        };
        assert_eq!(Request::parse(&full.args()).unwrap(), full);
        assert!(Request::parse(&strings(&["--target", TARGET])).unwrap_err().to_string().contains("--image is required"));
    }

    #[test]
    fn references_need_a_host_a_path_and_their_pin() {
        let pinned = [format!("docker.io/library/alpine@{INDEX}"), format!("localhost:5000/patched/app@{AMD64}"), format!("ghcr.io/example/catalog@{COPA}")];
        for valid in &pinned {
            assert!(reference(valid, Pin::Digest).is_ok(), "{valid}");
        }
        for valid in [TARGET, "localhost:5000/a/b:1.0", "ghcr.io/x/y__z:v1_2.3-rc", "registry.example:443/a-b/c.d:latest", "[::1]:5000/a/b:1.0"] {
            assert!(reference(valid, Pin::Tag).is_ok(), "{valid}");
        }
        let both = format!("ghcr.io/x/y:1@{INDEX}");
        let long = format!("ghcr.io/{}:1", "a".repeat(250));
        let invalid = [
            "",
            "--help",
            "-ghcr.io/x/y:1",
            "--output=x.y/patched/app:1",
            "library/alpine:3",
            "alpine:3",
            "ghcr.io/x/y",
            "ghcr.io/X/y:1",
            "ghcr.io//y:1",
            "ghcr.io/x/y:1 --push",
            "ghcr.io/x/y:1\n--push",
            "ghcr.io/x/y;id:1",
            "$(id).io/x:1",
            "ghcr.io/x/y:-1",
            "ghcr.io/a-/b:1",
            "registry.example:0/a/b:1",
            "registry.example:65536/a/b:1",
            "docker.io/alpine:3",
            "index.docker.io/library/alpine:3",
            " ghcr.io/x/y:1",
            both.as_str(),
            long.as_str(),
        ];
        for text in invalid {
            assert!(reference(text, Pin::Tag).is_err(), "{text:?}");
        }
        assert!(reference(TARGET, Pin::Digest).is_err());
        assert!(reference(&format!("ghcr.io/x/y@sha256:{}", "A".repeat(64)), Pin::Digest).is_err());
        assert_eq!(reference("--help", Pin::Tag).unwrap_err().to_string(), r#""--help" is not an image reference of the form host[:port]/path:tag"#);
    }

    #[tokio::test]
    async fn unsafe_requests_are_refused_before_any_tool_runs() {
        let refused = [
            Request { image: "--help".into(), ..request() },
            Request { image: format!("docker.io/library/alpine:3@{INDEX}"), ..request() },
            Request { target: "--output=x.y/patched/app:1".into(), ..request() },
            Request { platform: "linux/amd64 --insecure".into(), ..request() },
            Request { source: Some("http://github.com/example/patched".into()), ..request() },
            Request { source: Some("https://github.com/example/patched --push".into()), ..request() },
        ];
        for request in refused {
            let tools = FakeTools::new();
            assert!(patch(&request, &tools).await.is_err(), "{request:?}");
            assert!(tools.calls().is_empty(), "{request:?}");
            assert!(Request::parse(&request.args()).is_err(), "{request:?}");
        }
    }

    #[tokio::test]
    async fn patches_the_platform_image_and_reports_the_pushed_digest() {
        let tools = FakeTools::new();
        let outcome = patch(&request(), &tools).await.unwrap();
        assert_eq!(outcome, Outcome { patched: true, digest: Some(COPA.into()), ..Outcome::default() });
        let calls = tools.calls();
        assert_eq!(calls[0], format!("crane auth token --push {REPOSITORY}"));
        assert_eq!(calls[1], format!("crane manifest docker.io/speed/latest@{INDEX}"));
        assert_eq!(calls[2], format!("crane config docker.io/speed/latest@{AMD64}"));
        assert_eq!(
            calls[4],
            format!("copa patch --image docker.io/speed/latest@{AMD64} --tag {TARGET} --addr {BUILDKIT_ADDRESS} --push --timeout 1500s --progress plain")
        );
        assert_eq!(calls.len(), 6);
    }

    #[tokio::test]
    async fn labels_the_package_source_and_signs_the_final_digest() {
        let tools = FakeTools::new();
        let request = Request { source: Some("https://github.com/example/patched".into()), key: Some(PathBuf::from("/cosign/cosign.key")), ..request() };
        let outcome = patch(&request, &tools).await.unwrap();
        assert_eq!(outcome, Outcome { patched: true, signed: true, digest: Some(LABELLED.into()), ..Outcome::default() });
        let calls = tools.calls();
        assert!(calls.contains(&format!(
            "crane mutate {REPOSITORY}@{COPA} --label org.opencontainers.image.source=https://github.com/example/patched --tag {TARGET}"
        )));
        assert!(calls.contains(&"cosign signing-config create --out /tmp/signing-config.json".to_string()));
        assert_eq!(calls.last().unwrap(), &format!("cosign sign --yes --key /cosign/cosign.key --signing-config /tmp/signing-config.json {REPOSITORY}@{LABELLED}"));
    }

    #[tokio::test]
    async fn an_image_that_a_workflow_publishes_never_leaves_the_pod() {
        let request = Request { ticket: Some(PathBuf::from("/handover/ticket")), source: Some("https://github.com/example/patched".into()), ..request() };
        let tools = FakeTools::new();
        let outcome = patch(&request, &tools).await.unwrap();
        let base = format!("docker.io/speed/latest@{AMD64}");
        assert_eq!(outcome, Outcome { patched: true, digest: Some(LABELLED.into()), handed_over: Some(base.clone()), ..Outcome::default() });
        let place = "127.0.0.1:5000/patched/docker.io/speed/latest";
        let expected = [
            "store /tmp".to_string(),
            format!("crane manifest docker.io/speed/latest@{INDEX}"),
            format!("crane config {base}"),
            format!("crane digest {place}:v2.0.9-patched"),
            format!("copa patch --image {base} --tag {place}:v2.0.9-patched --addr {BUILDKIT_ADDRESS} --push --timeout 1500s --progress plain"),
            format!("crane digest {place}:v2.0.9-patched"),
            format!("crane mutate {place}@{COPA} --label org.opencontainers.image.source=https://github.com/example/patched --tag {place}:v2.0.9-patched"),
            format!("crane digest {place}:v2.0.9-patched"),
            format!("crane manifest {base}"),
            format!(r#"hand-over /handover/ticket {place}:v2.0.9-patched@{LABELLED} {{"layers":[]}}"#),
        ];
        assert_eq!(tools.calls(), expected);

        let current = FakeTools { up_to_date: true, ..FakeTools::new() };
        assert_eq!(patch(&request, &current).await.unwrap(), Outcome::default());
        assert!(!current.calls().iter().any(|call| call.starts_with("hand-over")));
        let error = patch(&request, &FakeTools { lost: true, ..FakeTools::new() }).await.unwrap_err();
        assert_eq!(format!("{error:#}"), "the new layers could not be handed over: the upload was cut off");
    }

    #[tokio::test]
    async fn transparency_log_signing_uses_the_default_services() {
        let tools = FakeTools::new();
        let request = Request { key: Some(PathBuf::from("/cosign/cosign.key")), transparency_log: true, ..request() };
        patch(&request, &tools).await.unwrap();
        let calls = tools.calls();
        assert!(!calls.iter().any(|call| call.contains("signing-config")));
        assert_eq!(calls.last().unwrap(), &format!("cosign sign --yes --key /cosign/cosign.key {REPOSITORY}@{COPA}"));
    }

    #[tokio::test]
    async fn up_to_date_images_have_nothing_to_patch() {
        let tools = FakeTools { up_to_date: true, ..FakeTools::new() };
        let request = Request { key: Some(PathBuf::from("/cosign/cosign.key")), ..request() };
        assert_eq!(patch(&request, &tools).await.unwrap(), Outcome::default());
        assert!(!tools.calls().iter().any(|call| call.starts_with("cosign")));
    }

    #[tokio::test]
    async fn an_unchanged_target_has_nothing_to_patch() {
        let unchanged = FakeTools { previous: Some(COPA), ..FakeTools::new() };
        assert_eq!(patch(&request(), &unchanged).await.unwrap(), Outcome::default());
        let replaced = FakeTools { previous: Some(OLD), ..FakeTools::new() };
        assert_eq!(patch(&request(), &replaced).await.unwrap().digest.as_deref(), Some(COPA));
    }

    #[tokio::test]
    async fn other_platforms_are_refused_before_copa_runs() {
        let missing = format!(r#"{{"manifests":[{{"digest":"{AMD64}","platform":{{"os":"linux","architecture":"arm64"}}}}]}}"#);
        let cases = [
            (FakeTools { architecture: "arm64", ..FakeTools::new() }, "the image is linux/arm64, not linux/amd64"),
            (FakeTools { index: missing, ..FakeTools::new() }, "the image index has no image for linux/amd64"),
        ];
        for (tools, reason) in cases {
            let error = patch(&request(), &tools).await.unwrap_err();
            assert!(format!("{error:#}").contains(reason), "{error:#}");
            assert!(!tools.calls().iter().any(|call| call.starts_with("copa")));
        }
    }

    #[tokio::test]
    async fn an_image_for_one_platform_is_patched_as_it_is() {
        let tools = FakeTools { index: r#"{"layers":[]}"#.into(), ..FakeTools::new() };
        assert!(patch(&request(), &tools).await.unwrap().patched);
        assert!(tools.calls().iter().any(|call| call.starts_with(&format!("copa patch --image docker.io/speed/latest@{INDEX} --tag"))));
    }

    #[tokio::test]
    async fn tool_failures_become_the_error() {
        let tools = FakeTools { failing: Some(("copa", "the builder is gone")), ..FakeTools::new() };
        let error = patch(&request(), &tools).await.unwrap_err();
        let outcome = Outcome::failed(&error);
        assert!(outcome.error.unwrap().contains("copa patch failed with exit status: 1: the builder is gone"));
        assert!(!outcome.patched && !outcome.refused);
    }

    #[tokio::test]
    async fn a_refused_login_stops_before_the_build_or_at_the_push() {
        let early = FakeTools { failing: Some(("crane auth", "GET https://registry.example/token: DENIED: denied")), ..FakeTools::new() };
        let outcome = patch(&request(), &early).await.unwrap();
        assert!(outcome.refused && outcome.error.unwrap().contains("DENIED: denied"));
        assert_eq!(early.calls().len(), 1);

        let closed = FakeTools { closed: true, ..FakeTools::new() };
        let outcome = patch(&request(), &closed).await.unwrap();
        assert!(outcome.refused && outcome.error.unwrap().contains("HTTP 403 Forbidden (DENIED)"));
        assert_eq!(closed.calls().len(), 1);

        let push = "#9 0.1 done\n#9 ERROR: failed to push registry.example/patched/docker.io/speed/latest:v2.0.9-patched: failed to authorize: denied: denied";
        let late = FakeTools { failing: Some(("copa", push)), ..FakeTools::new() };
        assert!(patch(&request(), &late).await.unwrap().refused);

        for other in ["#2 ERROR: failed to fetch docker.io/speed/latest: 401 Unauthorized", "failed to push registry.example/patched/docker.io/speed/latest:v2.0.9-patched: connection reset"] {
            let tools = FakeTools { failing: Some(("copa", other)), ..FakeTools::new() };
            assert!(patch(&request(), &tools).await.is_err(), "{other}");
        }
    }

    #[tokio::test]
    async fn a_registry_without_token_logins_is_still_used() {
        let tools = FakeTools { failing: Some(("crane auth", "challenge scheme \"\" is not bearer")), ..FakeTools::new() };
        assert!(patch(&request(), &tools).await.unwrap().patched);
    }

    #[tokio::test]
    async fn images_that_copa_cannot_patch_name_the_reason() {
        let known = [
            ("level=error msg=\"unsupported osType chainguard\"\nError: failed to solve: unsupported operation", "unsupported osType chainguard"),
            ("#3 0.195 runc run failed: error during container init: exec: \"apk\": executable file not found in $PATH", "exec: \"apk\": executable file not found"),
        ];
        for (log, reason) in known {
            let tools = FakeTools { failing: Some(("copa", log)), ..FakeTools::new() };
            assert_eq!(patch(&request(), &tools).await.unwrap(), Outcome { reason: Some(reason.into()), ..Outcome::default() });
        }
    }

    #[test]
    fn a_failed_tool_reports_its_error_and_the_step_behind_it() {
        let args = strings(&["patch"]);
        let step = "#2 DONE 0.7s\n#3 0.4 the mirror is gone\n------\n > Updating package database:\n0.2 reading the index\n0.4 the mirror is gone\n------\nError: Patch Failed\n  failed to solve: exit code: 1\n\nError: failed to solve: exit code: 1";
        let push = "#9 pushing layers 0.0s done\n------\n > exporting to image:\n------\nError: failed to solve: denied: denied\n";
        let cases = [
            (step, "copa patch failed with exit status: 1: Error: failed to solve: exit code: 1 (0.4 the mirror is gone)"),
            (push, "copa patch failed with exit status: 1: Error: failed to solve: denied: denied"),
            ("starting\nkilled", "copa patch failed with exit status: 1: killed"),
            ("", "copa patch failed with exit status: 1:"),
        ];
        for (log, expected) in cases {
            assert_eq!(Outcome::failed(&failure("copa", &args, "exit status: 1", log)).error.as_deref(), Some(expected));
        }
        assert_eq!(Outcome::failed(&anyhow!("cause").context("step")).error.as_deref(), Some("step: cause"));
    }

    #[test]
    fn termination_messages_are_parsed() {
        let message = serde_json::to_string(&Outcome { patched: true, signed: true, digest: Some(COPA.into()), ..Outcome::default() }).unwrap();
        assert_eq!(message, format!(r#"{{"patched":true,"signed":true,"digest":"{COPA}"}}"#));
        assert_eq!(Outcome::parse(&message).unwrap().digest.as_deref(), Some(COPA));
        assert_eq!(Outcome::parse("  \n"), None);
        let crashed = Outcome::parse("thread 'main' panicked at src/main.rs").unwrap();
        assert_eq!(crashed.error.as_deref(), Some("thread 'main' panicked at src/main.rs"));
        let empty = Outcome::parse("{}").unwrap();
        assert!(empty.error.is_some() && !empty.patched);
    }

    #[test]
    fn digests_are_read_from_tool_output() {
        assert_eq!(digest_of(&format!("{AMD64}\n")).unwrap(), AMD64);
        assert_eq!(digest_of(&format!("pushed blob\n{REPOSITORY}@{COPA}\n")).unwrap(), COPA);
        assert!(digest_of("MANIFEST_UNKNOWN").is_err());
    }

    #[test]
    fn platforms_compare_os_architecture_and_variant() {
        let arm = serde_json::json!({"os": "linux", "architecture": "arm64", "variant": "v8"});
        assert!(check_platform(&arm, "linux/arm64").is_ok());
        assert!(check_platform(&arm, "linux/arm64/v8").is_ok());
        assert!(check_platform(&arm, "linux/arm/v7").is_err());
        assert!(check_platform(&serde_json::json!({}), "linux/amd64").unwrap_err().to_string().contains("unknown platform"));
    }

    #[test]
    fn long_messages_keep_their_start_and_end() {
        let text = format!("start {} end", "x".repeat(5000));
        let clipped = clip(&text);
        assert!(clipped.starts_with("start ") && clipped.ends_with(" end") && clipped.contains(" ... "));
        assert!(clipped.chars().count() < 3100);
    }
}
