use std::time::Duration;

use anyhow::{Context as _, Result};
use reqwest::header::{ACCEPT, HOST, LOCATION, USER_AGENT};
use reqwest::redirect::Policy;
use reqwest::{Client, Response, Url};
use tokio::time::{sleep, timeout};

use crate::api::Page;

const CONNECT: Duration = Duration::from_secs(3);
const ANSWER: Duration = Duration::from_secs(10);
const BODY: Duration = Duration::from_secs(5);
const BODY_LIMIT: usize = 1 << 20;
const REDIRECTS: usize = 3;
const ATTEMPTS: usize = 3;
const PAUSE: Duration = if cfg!(test) { Duration::from_millis(10) } else { Duration::from_secs(3) };
const AGENT: &str = "remediator";
const ANY: &str = "text/html,application/xhtml+xml,*/*;q=0.8";

pub fn client() -> Result<Client> {
    Client::builder().no_proxy().redirect(Policy::none()).connect_timeout(CONNECT).timeout(ANSWER).build().context("creating the HTTP client")
}

fn grade(status: Option<u16>) -> u8 {
    match status {
        None => 0,
        Some(500..) => 1,
        Some(400..) => 2,
        Some(_) => 3,
    }
}

pub fn worse(before: Option<u16>, after: Option<u16>) -> bool {
    grade(after) < grade(before)
}

pub fn failing(status: Option<u16>) -> bool {
    grade(status) < 2
}

pub fn opened(status: Option<u16>) -> bool {
    matches!(status, Some(200..=299))
}

pub fn same(one: &Page, other: &Page) -> bool {
    (one.port, &one.host, &one.path) == (other.port, &other.host, &other.path)
}

pub fn shown(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or_default()
}

pub fn answer(status: Option<u16>) -> String {
    match status {
        Some(status) => format!("HTTP {status}"),
        None => "no HTTP answer".into(),
    }
}

fn address(ip: &str, page: &Page) -> Option<Url> {
    let host = if ip.contains(':') { format!("[{ip}]") } else { ip.to_string() };
    let base = Url::parse(&format!("http://{host}:{}/", page.port)).ok()?;
    let url = base.join(&page.path).ok()?;
    (url.host() == base.host() && url.port_or_known_default() == base.port_or_known_default()).then_some(url)
}

fn next(url: &Url, host: Option<&str>, response: &Response) -> Option<Url> {
    if !response.status().is_redirection() {
        return None;
    }
    let target = url.join(response.headers().get(LOCATION)?.to_str().ok()?).ok()?;
    let own = target.host() == url.host() || (host.is_some() && target.host_str() == host.and_then(|host| host.split(':').next()));
    let mut followed = url.clone();
    followed.set_path(target.path());
    followed.set_query(target.query());
    (own && followed != *url).then_some(followed)
}

async fn finish(mut response: Response) {
    let mut read = 0;
    while let Ok(Some(chunk)) = response.chunk().await {
        read += chunk.len();
        if read > BODY_LIMIT {
            return;
        }
    }
}

async fn once(http: &Client, start: &Url, host: Option<&str>) -> Option<u16> {
    let mut url = start.clone();
    let mut status = None;
    for _ in 0..=REDIRECTS {
        let request = http.get(url.clone()).header(USER_AGENT, AGENT).header(ACCEPT, ANY);
        let request = match host {
            Some(host) => request.header(HOST, host),
            None => request,
        };
        let Ok(response) = request.send().await else {
            return status.filter(|_| url == *start);
        };
        status = Some(response.status().as_u16());
        let followed = next(&url, host, &response);
        let _ = timeout(BODY, finish(response)).await;
        match followed {
            Some(followed) => url = followed,
            None => break,
        }
    }
    status
}

pub async fn open(http: &Client, ip: &str, page: &Page) -> Page {
    let mut best = None;
    if let Some(url) = address(ip, page) {
        for attempt in 0..ATTEMPTS {
            if attempt > 0 {
                sleep(PAUSE).await;
            }
            let status = once(http, &url, page.host.as_deref()).await;
            if worse(status, best) || best.is_none() {
                best = status;
            }
            if !failing(best) {
                break;
            }
        }
    }
    Page { status: best, ..page.clone() }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::get;

    use super::*;

    async fn serve(app: Router) -> i32 {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await });
        port.into()
    }

    async fn status(port: i32, host: Option<&str>, path: &str) -> Option<u16> {
        let page = Page { port, host: host.map(String::from), path: path.into(), ..Page::default() };
        let opened = open(&client().unwrap(), "127.0.0.1", &page).await;
        assert_eq!(Page { status: None, ..opened.clone() }, page);
        opened.status
    }

    async fn known(headers: HeaderMap) -> StatusCode {
        if headers.get("host").is_some_and(|host| host == "shop.example.com") { StatusCode::OK } else { StatusCode::MISDIRECTED_REQUEST }
    }

    #[test]
    fn a_page_is_worse_only_when_it_answers_less_well() {
        let answers = [None, Some(500), Some(503), Some(404), Some(200), Some(302)];
        let worse: Vec<(usize, usize)> = (0..answers.len()).flat_map(|before| (0..answers.len()).map(move |after| (before, after))).filter(|(before, after)| worse(answers[*before], answers[*after])).collect();
        assert_eq!(worse, [(1, 0), (2, 0), (3, 0), (3, 1), (3, 2), (4, 0), (4, 1), (4, 2), (4, 3), (5, 0), (5, 1), (5, 2), (5, 3)]);
        assert_eq!([None, Some(500), Some(404), Some(200)].map(failing), [true, true, false, false]);
        assert_eq!([None, Some(500)].map(answer), ["no HTTP answer", "HTTP 500"]);
    }

    #[tokio::test]
    async fn a_page_is_opened_with_its_own_host_and_followed_on_that_host_only() {
        let app = Router::new()
            .route("/", get(known))
            .route("/start", get(|| async { Redirect::to("/broken") }))
            .route("/broken", get(|| async { StatusCode::NOT_FOUND }))
            .route("/named", get(|| async { Redirect::to("https://shop.example.com/broken?next=1") }))
            .route("/away", get(|| async { Redirect::to("https://login.example.com/broken") }))
            .route("/loop", get(|| async { Redirect::to("/loop") }));
        let port = serve(app).await;
        let shop = Some("shop.example.com");
        assert_eq!([status(port, shop, "/").await, status(port, None, "/").await], [Some(200), Some(421)]);
        assert_eq!([status(port, None, "/start").await, status(port, shop, "/named").await], [Some(404), Some(404)]);
        assert_eq!([status(port, shop, "/away").await, status(port, None, "/loop").await], [Some(303), Some(303)]);
        assert_eq!(status(port, None, "//other.example.com/").await, None);
    }

    #[tokio::test]
    async fn a_page_that_fails_at_first_gets_another_chance() {
        let count = Arc::new(AtomicUsize::new(0));
        let warming = count.clone();
        let app = Router::new()
            .route("/warm", get(move || async move { if warming.fetch_add(1, Ordering::SeqCst) == 0 { StatusCode::SERVICE_UNAVAILABLE } else { StatusCode::OK } }))
            .route("/down", get(|| async { StatusCode::INTERNAL_SERVER_ERROR.into_response() }));
        let port = serve(app).await;
        assert_eq!((status(port, None, "/warm").await, count.load(Ordering::SeqCst)), (Some(200), 2));
        assert_eq!(status(port, None, "/down").await, Some(500));
    }

    #[tokio::test]
    async fn an_address_of_either_kind_makes_a_url() {
        let page = Page { port: 80, path: "/ui/?a=b".into(), ..Page::default() };
        assert_eq!(address("fd00::1", &page).unwrap().as_str(), "http://[fd00::1]/ui/?a=b");
        assert_eq!(address("10.0.0.1", &Page { port: 3000, ..page }).unwrap().as_str(), "http://10.0.0.1:3000/ui/?a=b");
    }

    #[test]
    fn a_query_is_not_shown() {
        assert_eq!(["/health?key=a", "/#/login", "/api/v1", ""].map(shown), ["/health", "/", "/api/v1", ""]);
    }
}
