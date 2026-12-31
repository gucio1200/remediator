use std::time::Duration;

use futures::future::join_all;
use reqwest::Client;
use tokio::time::{Instant, sleep};

use crate::api::{Page, PageKind};
use crate::tools::page;

const PAUSE: Duration = if cfg!(test) { Duration::from_millis(10) } else { Duration::from_secs(20) };
const PATIENCE: Duration = if cfg!(test) { Duration::from_secs(2) } else { Duration::from_secs(120) };

pub async fn answers(http: &Client, address: &str, wanted: &[Page]) -> Vec<Page> {
    let until = Instant::now() + PATIENCE;
    let mut before: Vec<Page> = Vec::new();
    loop {
        let now = join_all(wanted.iter().map(|wanted| page::open(http, address, wanted))).await;
        if started(&before, &now) {
            return now;
        }
        if !before.is_empty() && Instant::now() >= until {
            return now.into_iter().zip(before).map(|(now, before)| if page::worse(now.status, before.status) { before } else { now }).collect();
        }
        before = now;
        sleep(PAUSE).await;
    }
}

fn started(before: &[Page], now: &[Page]) -> bool {
    let mut public = now.iter().filter(|page| page.kind == PageKind::Web).peekable();
    before == now && (public.peek().is_none() || public.any(|page| page::opened(page.status)))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::http::StatusCode;
    use axum::routing::get;
    use futures::FutureExt as _;

    use super::*;

    async fn asked(kind: PageKind, script: &'static [u16]) -> (Option<u16>, usize) {
        let count = Arc::new(AtomicUsize::new(0));
        let seen = count.clone();
        let steady = || async { StatusCode::NOT_FOUND };
        let app = Router::new().route("/metrics", get(steady)).route("/", get(move || async move { StatusCode::from_u16(script[seen.fetch_add(1, Ordering::SeqCst) % script.len()]).unwrap() }));
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port().into();
        tokio::spawn(async move { axum::serve(listener, app).await });
        let wanted = [("/", kind), ("/metrics", PageKind::Port)].map(|(path, kind)| Page { kind, port, path: path.into(), ..Page::default() });
        let found = answers(&page::client().unwrap(), "127.0.0.1", &wanted).await;
        assert_eq!((found.len(), found[1].status), (2, Some(404)));
        (found[0].status, count.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn a_page_counts_once_the_app_has_finished_starting() {
        assert_eq!(asked(PageKind::Web, &[200]).await, (Some(200), 2));
        assert_eq!(asked(PageKind::Web, &[200, 404, 404, 200, 200]).await, (Some(200), 5));
        assert_eq!(asked(PageKind::Port, &[404]).await, (Some(404), 2), "nothing says that this port has a page");
    }

    #[tokio::test]
    async fn a_page_that_never_settles_counts_by_its_worse_answer() {
        for script in [&[404][..], &[200, 404]] {
            let (status, asked) = asked(PageKind::Web, script).await;
            assert!(status == Some(404) && asked > 2, "{script:?} {status:?} {asked}");
        }
    }

    #[tokio::test]
    async fn an_app_without_pages_is_not_waited_for() {
        assert_eq!(answers(&page::client().unwrap(), "127.0.0.1", &[]).now_or_never(), Some(Vec::new()));
    }
}
