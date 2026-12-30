use std::net::Ipv4Addr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;
use crate::api::{Page, PageKind};

const SILENT: u16 = 0;
const HOST: &str = "search.example.com";

struct App {
    port: u16,
    answer: Arc<AtomicU16>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl App {
    async fn answering(status: u16) -> App {
        App::listening(Ipv4Addr::LOCALHOST, 0, status).await
    }

    async fn listening(address: Ipv4Addr, port: u16, status: u16) -> App {
        let listener = tokio::net::TcpListener::bind((address, port)).await.unwrap();
        let app = App { port: listener.local_addr().unwrap().port(), answer: Arc::new(AtomicU16::new(status)), asked: Arc::default() };
        let (answer, asked) = (app.answer.clone(), app.asked.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0; 4096];
                let read = stream.read(&mut request).await.unwrap_or_default();
                asked.lock().unwrap().push(String::from_utf8_lossy(&request[..read]).into_owned());
                let status = answer.load(Ordering::SeqCst);
                if status != SILENT {
                    let _ = stream.write_all(format!("HTTP/1.1 {status} Answer\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes()).await;
                }
            }
        });
        app
    }

    fn turns(&self, status: u16) {
        self.answer.store(status, Ordering::SeqCst);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn page(&self, path: &str, status: u16) -> Page {
        Page { kind: PageKind::Web, port: self.port.into(), host: Some(HOST.into()), path: path.into(), status: Some(status).filter(|status| *status != SILENT) }
    }
}

fn published(user: i64, pod: PodState, web: &App, broker: Option<&App>) -> Vec<(String, Value)> {
    let mut objects = cluster_with(&search_pod(user, "search:1"), Some(pod), Vec::new(), "started");
    objects[2].1["items"][0]["status"]["podIP"] = json!("127.0.0.1");
    let ports: Vec<Value> = [("http", 80, Some(web)), ("broker", 1883, broker)].into_iter().filter_map(|(name, port, app)| Some(json!({"name": name, "port": port, "targetPort": app?.port}))).collect();
    let service = json!({"metadata": {"name": "search", "namespace": "office"}, "spec": {"selector": {"app": "search"}, "ports": ports}});
    let rule = json!({"matches": [{"path": {"type": "PathPrefix", "value": "/ui?token=abc"}}], "backendRefs": [{"name": "search", "port": 80}]});
    let route = json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute", "metadata": {"name": "search", "namespace": "office"}, "spec": {"hostnames": [HOST], "rules": [rule]}});
    let list = |kind: &str, item: Value| json!({"apiVersion": "v1", "kind": kind, "metadata": {"resourceVersion": "1"}, "items": [item]});
    objects.push(("/api/v1/namespaces/office/services".into(), list("ServiceList", service)));
    objects.push(("/apis/gateway.networking.k8s.io/v1/namespaces/office/httproutes".into(), list("HTTPRouteList", route)));
    objects
}

fn old_pod() -> PodState {
    PodState::running(OLD_POD, at(-86400))
}

fn new_pod() -> PodState {
    PodState::running(NEW_POD, at(30))
}

async fn seen(objects: Vec<(String, Value)>, state: PullState) -> BTreeMap<String, Vec<Page>> {
    let (ctx, policy, _root) = stage(objects, Some(state)).await;
    record(&ctx, &policy, &pending(), None, at(0)).await.pages
}

async fn known(web: &App) -> Baseline {
    Baseline { pages: seen(published(977, old_pod(), web, None), PullState::Open).await, ..recorded(vec![user(1000)]) }
}

#[tokio::test]
async fn a_page_that_broke_with_the_change_fails_it_once_that_lasts() {
    let cases = [
        (200, 500, Some("HTTP 200 to HTTP 500")),
        (200, SILENT, Some("HTTP 200 to no HTTP answer")),
        (404, 503, Some("HTTP 404 to HTTP 503")),
        (200, 404, None),
        (500, 500, None),
        (SILENT, 500, None),
    ];
    for (before, after, broken) in cases {
        let web = App::answering(before).await;
        let baseline = known(&web).await;
        assert_eq!(baseline.pages, BTreeMap::from([(SEARCH.to_string(), vec![web.page("/", before), web.page("/ui?token=abc", before)])]));
        web.turns(after);
        let verdict = replay(baseline, 20, |_| published(1000, new_pod(), &web, None)).await;
        let expected = match broken {
            Some(turn) => (VerificationPhase::Failed, 14, format!("after the change: {SEARCH} pages: / on port {0} went from {turn}, /ui on port {0} went from {turn} (since {1})", web.port, stamp(minutes(2)))),
            None => (VerificationPhase::Passed, 11, format!("the change is live since {} and healthy after 10 minutes", stamp(minutes(1)))),
        };
        assert_eq!((verdict.phase, since_minute(&verdict), message(&verdict)), (expected.0, expected.1, expected.2.as_str()), "{before} then {after}");
    }
}

#[tokio::test]
async fn a_page_that_fails_only_for_a_while_passes() {
    let web = App::answering(200).await;
    let baseline = known(&web).await;
    let verdict = replay(baseline, 20, |minute| {
        web.turns(if (4..9).contains(&minute) { 502 } else { 200 });
        published(1000, new_pod(), &web, None)
    })
    .await;
    assert_eq!((verdict.phase, since_minute(&verdict)), (VerificationPhase::Passed, 11), "{}", message(&verdict));
    let check = verdict.checks.iter().find(|check| check.name == format!("{SEARCH} pages")).unwrap();
    assert!(check.passed && check.message.ends_with(&format!("(since {}) until {}", stamp(minutes(4)), stamp(minutes(9)))), "{check:?}");
}

#[tokio::test]
async fn a_live_app_gets_requests_only_where_it_is_known_to_speak_http() {
    let (web, broker) = (App::answering(200).await, App::answering(200).await);
    let pages = seen(published(977, old_pod(), &web, Some(&broker)), PullState::Open).await;
    assert_eq!(pages[SEARCH], [web.page("/", 200), web.page("/ui?token=abc", 200)]);
    let baseline = Baseline { pages: BTreeMap::from([(SEARCH.to_string(), [web.page("/", 200), broker.page("/", 200)].to_vec())]), ..recorded(vec![user(1000)]) };
    let verdict = replay(baseline, 20, |_| published(1000, new_pod(), &web, Some(&broker))).await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
    assert_eq!(broker.asked(), [""; 0]);
    let asked = web.asked();
    assert!(asked.len() > 10 && asked.iter().all(|request| request.contains(&format!("host: {HOST}\r\n"))), "{asked:?}");
}

#[tokio::test]
async fn a_page_that_the_change_moved_is_not_compared() {
    let (old, new) = (App::answering(200).await, App::answering(200).await);
    let baseline = known(&old).await;
    old.turns(SILENT);
    let verdict = replay(baseline, 20, |_| published(1000, new_pod(), &new, None)).await;
    assert_eq!(verdict.phase, VerificationPhase::Passed, "{}", message(&verdict));
}

#[tokio::test]
async fn a_page_that_is_known_in_another_way_after_the_change_is_still_compared() {
    let web = App::answering(200).await;
    let mut baseline = known(&web).await;
    baseline.pages.values_mut().flatten().for_each(|page| page.kind = PageKind::Probe);
    web.turns(500);
    let verdict = replay(baseline, 20, |_| published(1000, new_pod(), &web, None)).await;
    assert_eq!(verdict.phase, VerificationPhase::Failed, "{}", message(&verdict));
}

#[tokio::test]
async fn only_a_pod_that_carries_the_change_is_opened_after_the_merge() {
    let web = App::answering(200).await;
    let leaving = App::listening(Ipv4Addr::new(127, 0, 0, 2), web.port, 500).await;
    let live = VerificationStatus { applied_at: Some(stamp(minutes(1))), live_since: Some(stamp(minutes(1))), ..started(known(&web).await) };
    let mut old = published(977, old_pod(), &web, None)[3].1.clone();
    old["status"]["podIP"] = json!("127.0.0.2");
    let mut objects = published(1000, new_pod(), &web, None);
    objects[2].1["items"].as_array_mut().unwrap().insert(0, old);
    let (ctx, _policy, _root) = stage_at(objects, Some(PullState::Merged), minutes(2)).await;
    let facts = inspect(&ctx, &pending().spec.workloads[0], &spec(), &live, &[], &mut Events::default(), minutes(2)).await.0;
    assert_eq!((facts.pages, leaving.asked()), (Some(Vec::new()), Vec::new()));
}

#[tokio::test]
async fn pages_are_recorded_on_a_ready_pod_before_the_change_only() {
    let web = App::answering(200).await;
    let starting = PodState { ready: false, ..old_pod() };
    assert!(seen(published(977, starting, &web, None), PullState::Open).await.is_empty());
    assert_eq!(web.asked(), [""; 0]);
    assert!(seen(published(1000, new_pod(), &web, None), PullState::Merged).await.is_empty());
    assert_eq!(seen(published(977, old_pod(), &web, None), PullState::Open).await[SEARCH].len(), 2);
}

#[tokio::test]
async fn a_broken_page_of_a_workload_that_was_not_healthy_before_is_no_proof() {
    let web = App::answering(200).await;
    let baseline = Baseline { problems: vec![format!("{SEARCH}: pod {OLD_POD} is not ready")], ..known(&web).await };
    web.turns(500);
    let verdict = replay(baseline, 20, |_| published(1000, new_pod(), &web, None)).await;
    assert_eq!(verdict.phase, VerificationPhase::Inconclusive, "{}", message(&verdict));
    assert!(message(&verdict).contains(", but Deployment office/search was not known to be healthy before the change"), "{}", message(&verdict));
}
