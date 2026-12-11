use std::process::{ExitStatus, Stdio};
use std::sync::LazyLock;

use regex::{Captures, Regex};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

pub const STDERR_TAIL: usize = 64 << 10;
const READ_CHUNK: usize = 8192;
const LONG_RUN: usize = 32;
const LONG_SEGMENT: usize = 20;

pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: String,
    pub overflow: bool,
}

pub async fn output(command: &mut Command, limit: usize) -> std::io::Result<Output> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().ok_or_else(|| std::io::Error::other("the standard output is not piped"))?;
    let mut stderr = child.stderr.take().ok_or_else(|| std::io::Error::other("the standard error is not piped"))?;
    let (read, tail) = tokio::join!(
        async {
            let mut stdout = stdout;
            let read = capped(&mut stdout, limit).await;
            drop(stdout);
            if !matches!(read, Ok(Some(_))) {
                let _ = child.start_kill();
            }
            read
        },
        tail(&mut stderr, STDERR_TAIL)
    );
    let status = child.wait().await?;
    let stderr = String::from_utf8_lossy(&tail?).into_owned();
    Ok(match read? {
        Some(stdout) => Output { status, stdout, stderr, overflow: false },
        None => Output { status, stdout: Vec::new(), stderr, overflow: true },
    })
}

async fn capped(reader: &mut (impl AsyncRead + Unpin), limit: usize) -> std::io::Result<Option<Vec<u8>>> {
    let mut data = Vec::new();
    reader.take(limit as u64 + 1).read_to_end(&mut data).await?;
    Ok((data.len() <= limit).then_some(data))
}

async fn tail(reader: &mut (impl AsyncRead + Unpin), keep: usize) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    let mut buffer = [0u8; READ_CHUNK];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        kept.extend_from_slice(&buffer[..read]);
        if kept.len() > 2 * keep {
            kept.drain(..kept.len() - keep);
        }
    }
    if kept.len() > keep {
        kept.drain(..kept.len() - keep);
    }
    Ok(kept)
}

static PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"-----BEGIN [A-Z0-9 ]+-----(?s:.*?)(?:-----END [A-Z0-9 ]+-----|\z)", "[redacted]"),
        (r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+(?::[^/\s@]*)?@", "${1}[redacted]@"),
        (r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}", "${1} [redacted]"),
        (r#"(?i)\b(authorization|token|password|passwd|secret|api[_-]?key|access[_-]?key)\b(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;]+)"#, "${1}${2}[redacted]"),
        (r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b", "[redacted]"),
        (r"\bsk-[A-Za-z0-9_-]{16,}", "[redacted]"),
        (r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}", "[redacted]"),
    ]
    .into_iter()
    .filter_map(|(pattern, replacement)| Regex::new(pattern).ok().map(|regex| (regex, replacement)))
    .collect()
});

static LONG_TOKEN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(&format!(r"[A-Za-z0-9+/_=-]{{{LONG_RUN},}}")).ok());

fn mixed(text: &str) -> bool {
    text.bytes().any(|b| b.is_ascii_uppercase()) && text.bytes().any(|b| b.is_ascii_lowercase()) && text.bytes().any(|b| b.is_ascii_digit())
}

fn opaque(run: &str) -> bool {
    let letters = run.bytes().filter(u8::is_ascii_alphabetic).count();
    let upper = run.bytes().filter(u8::is_ascii_uppercase).count();
    mixed(run) && (4 * upper >= letters || run.split('/').any(|segment| segment.len() >= LONG_SEGMENT && mixed(segment)))
}

pub fn redact(text: &str) -> String {
    let mut clean = text.to_string();
    for (regex, replacement) in PATTERNS.iter() {
        clean = regex.replace_all(&clean, *replacement).into_owned();
    }
    match LONG_TOKEN.as_ref() {
        Some(regex) => regex.replace_all(&clean, |found: &Captures| if opaque(&found[0]) { "[redacted]".to_string() } else { found[0].to_string() }).into_owned(),
        None => clean,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", script]);
        command
    }

    #[tokio::test]
    async fn output_is_capped_and_the_tool_stopped() {
        let small = output(&mut shell("printf hello; printf oops >&2"), 1024).await.unwrap();
        assert!(small.status.success() && !small.overflow);
        assert_eq!(small.stdout, b"hello");
        assert_eq!(small.stderr, "oops");
        let started = std::time::Instant::now();
        let flood = output(&mut shell("yes flood; sleep 30"), 4096).await.unwrap();
        assert!(flood.overflow && flood.stdout.is_empty());
        assert!(started.elapsed() < Duration::from_secs(20));
        let noisy = output(&mut shell("i=0; while [ $i -lt 12000 ]; do echo line-$i >&2; i=$((i+1)); done"), 1024).await.unwrap();
        assert!(noisy.stderr.len() <= STDERR_TAIL && noisy.stderr.len() > STDERR_TAIL / 2);
        assert!(noisy.stderr.trim_end().ends_with("line-11999"));
        assert!(!noisy.stderr.starts_with("line-0\n"));
    }

    #[test]
    fn secrets_are_redacted_from_error_text() {
        let text = "Error: GET https://user:hunter2@charts.example.com/index.yaml: 401; Authorization: Bearer abcdefghijklmnop; token=s3cr3t-value password: 'pw 1'";
        let clean = redact(text);
        for secret in ["hunter2", "abcdefghijklmnop", "s3cr3t-value", "pw 1"] {
            assert!(!clean.contains(secret), "{clean}");
        }
        assert!(clean.contains("https://[redacted]@charts.example.com/index.yaml"), "{clean}");
        let keys = "ghp_0123456789abcdefghijABCDEFGHIJ sk-proj-abcdefghij0123456789 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXZhbHVl QmFzZTY0U2VjcmV0VmFsdWUxMjM0NTY3ODkwYWJjZGVm";
        assert_eq!(redact(keys), "[redacted] [redacted] [redacted] [redacted]");
        let pem = "before -----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY----- after";
        assert_eq!(redact(pem), "before [redacted] after");
        let plain = "[0002] ERROR failed to catalog: - oci-registry: UNAUTHORIZED: authentication required for ghcr.io/home-operations/prowlarr-some-long-name@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd";
        assert_eq!(redact(plain), plain);
        assert_eq!(redact("the token service of ghcr.io is down"), "the token service of ghcr.io is down");
    }

    #[test]
    fn paths_with_random_parts_survive_redaction() {
        let path = "Error: accumulating resources: open /tmp/.tmpAbC123/proposals/proposal-XyZ789/k8s/apps/media/sonarr/app/missing.yaml: no such file or directory";
        assert_eq!(redact(path), path);
        assert_eq!(redact("key Ab3dEfGhIjKlMnOpQrStUv/Wx4zAbCdEfGh+IjKl="), "key [redacted]");
        assert_eq!(redact("key Ab3dEfGhIjKlMn/OpQrStUvWx4zAb/CdEfGhIjKl5="), "key [redacted]");
        let pod = "GET apis/apps/v1/namespaces/default/deployments/Sonarr2/scale failed";
        assert_eq!(redact(pod), pod);
    }
}
