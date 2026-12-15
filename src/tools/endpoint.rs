use anyhow::{anyhow, bail};
use reqwest::Url;
use reqwest::redirect::{Attempt, Policy};

const CLUSTER_SUFFIXES: [&str; 2] = [".svc", ".svc.cluster.local"];
const REDIRECTS: usize = 5;

pub fn in_cluster(host: &str) -> bool {
    CLUSTER_SUFFIXES.iter().any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
}

pub fn secure(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some_and(|host| !host.is_empty()),
        "http" => url.host_str().is_some_and(in_cluster),
        _ => false,
    }
}

pub fn require_secure(url: &Url) -> anyhow::Result<()> {
    if !secure(url) {
        bail!("only https is allowed, or plain http to a cluster Service (*.svc or *.svc.cluster.local)");
    }
    Ok(())
}

fn follow(attempt: Attempt) -> reqwest::redirect::Action {
    if attempt.previous().len() >= REDIRECTS {
        attempt.error("too many redirects")
    } else if secure(attempt.url()) {
        attempt.follow()
    } else {
        attempt.error("redirect to an address that is not https")
    }
}

pub fn redirects() -> Policy {
    Policy::custom(follow)
}

pub fn size(bytes: usize) -> String {
    if bytes >= 1 << 20 { format!("{} MiB", bytes >> 20) } else { format!("{} KiB", bytes >> 10) }
}

pub fn too_large(limit: usize) -> anyhow::Error {
    anyhow!("the response is larger than {}", size(limit))
}

pub async fn read_limited(mut response: reqwest::Response, limit: usize) -> anyhow::Result<Vec<u8>> {
    if response.content_length().is_some_and(|length| length > limit as u64) {
        return Err(too_large(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(reqwest::Error::without_url)? {
        if body.len() + chunk.len() > limit {
            return Err(too_large(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
pub mod tests {
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    pub async fn serve(responses: Vec<String>) -> SocketAddr {
        recorded(responses).await.0
    }

    pub async fn recorded(responses: Vec<String>) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        tokio::spawn(async move {
            for response in responses {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut request = [0u8; 8192];
                let read = stream.read(&mut request).await.unwrap_or_default();
                let text = String::from_utf8_lossy(&request[..read]);
                let mut words = text.lines().next().unwrap_or_default().split_whitespace();
                let method = words.next().unwrap_or_default();
                let path = words.next().unwrap_or_default().split('?').next().unwrap_or_default();
                seen.lock().unwrap().push(format!("{method} {path}"));
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (address, requests)
    }

    pub fn reply(status: &str, headers: &[(&str, &str)], body: &str) -> String {
        let mut text = format!("HTTP/1.1 {status}\r\nconnection: close\r\ncontent-length: {}\r\n", body.len());
        for (name, value) in headers {
            text.push_str(&format!("{name}: {value}\r\n"));
        }
        text.push_str("\r\n");
        text.push_str(body);
        text
    }

    #[test]
    fn only_https_or_cluster_services_are_secure() {
        let secure = |text: &str| secure(&Url::parse(text).unwrap());
        assert!(secure("https://api.example.com/v1"));
        assert!(secure("http://litellm.litellm.svc:4000/v1"));
        assert!(secure("http://litellm.litellm.svc.cluster.local:4000/v1"));
        assert!(!secure("http://litellm.example:4000/v1"));
        assert!(!secure("http://evil.svc.example.com/"));
        assert!(!secure("http://svc.cluster.local.example.com/"));
        assert!(!secure("http://.svc/"));
        assert!(!secure("http://127.0.0.1:4000/v1"));
        assert!(!secure("ftp://files.example.com/index.yaml"));
        let error = require_secure(&Url::parse("http://litellm.example:4000/v1").unwrap()).unwrap_err();
        assert_eq!(error.to_string(), "only https is allowed, or plain http to a cluster Service (*.svc or *.svc.cluster.local)");
    }

    #[tokio::test]
    async fn bodies_over_the_limit_are_refused() {
        let declared = serve(vec![reply("200 OK", &[], &"x".repeat(2048))]).await;
        let response = reqwest::get(format!("http://{declared}/")).await.unwrap();
        assert_eq!(read_limited(response, 1024).await.unwrap_err().to_string(), "the response is larger than 1 KiB");
        let chunked = "HTTP/1.1 200 OK\r\nconnection: close\r\ntransfer-encoding: chunked\r\n\r\n400\r\n".to_string() + &"y".repeat(1024) + "\r\n400\r\n" + &"y".repeat(1024) + "\r\n0\r\n\r\n";
        let streamed = serve(vec![chunked]).await;
        let response = reqwest::get(format!("http://{streamed}/")).await.unwrap();
        assert_eq!(read_limited(response, 1500).await.unwrap_err().to_string(), "the response is larger than 1 KiB");
        let small = serve(vec![reply("200 OK", &[], "fine")]).await;
        let response = reqwest::get(format!("http://{small}/")).await.unwrap();
        assert_eq!(read_limited(response, 1024).await.unwrap(), b"fine");
    }

    #[tokio::test]
    async fn redirects_to_plain_http_are_refused() {
        let target = serve(vec![reply("200 OK", &[], "plain")]).await;
        let location = format!("http://{target}/next");
        let address = serve(vec![reply("302 Found", &[("location", &location)], "")]).await;
        let client = reqwest::Client::builder().redirect(redirects()).build().unwrap();
        let error = client.get(format!("http://{address}/")).send().await.unwrap_err();
        assert!(error.is_redirect(), "{error:?}");
    }
}
