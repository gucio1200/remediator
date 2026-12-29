use std::net::SocketAddr;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use k8s_openapi::api::core::v1::{Capabilities, Container, Pod, PodSpec, SecurityContext};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use super::status::{Clock, PULLING, STUCK};

pub const COMMAND: &str = "await-isolation";
pub const NAME: &str = "trial-isolation";
const ATTEMPT: Duration = Duration::from_secs(1);
const PAUSE: Duration = Duration::from_millis(250);
const QUIET: Duration = Duration::from_secs(5);
const LIMIT: Duration = Duration::from_secs(60);
const HANGING_SECONDS: i64 = 120;
const OPEN: i32 = 1;
const GONE: &str = "the check that trial pods are cut off looked for an operator that is gone, so it proves nothing";
const EARLIER: &str = "the check that trial pods are cut off began before the operator last started, so it proves nothing";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seal {
    pub image: String,
    pub peer: SocketAddr,
}

impl Seal {
    pub fn add(&self, spec: &mut PodSpec) {
        let Some(app) = spec.containers.first() else {
            return;
        };
        let rights = SecurityContext {
            allow_privilege_escalation: Some(false),
            capabilities: Some(Capabilities { add: None, drop: Some(vec!["ALL".into()]) }),
            read_only_root_filesystem: Some(true),
            ..app.security_context.clone().unwrap_or_default()
        };
        let check = Container {
            name: NAME.into(),
            image: Some(self.image.clone()),
            args: Some(vec![COMMAND.into(), self.peer.to_string()]),
            resources: app.resources.clone(),
            security_context: Some(rights),
            ..Container::default()
        };
        spec.init_containers.get_or_insert_default().insert(0, check);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Unknown,
    Blocked(String),
    Checking(i64),
    Sealed(i64),
    Open,
    Ended(String),
    Stale(&'static str),
}

impl State {
    pub fn of(pod: &Pod, current: Option<&Seal>, since: i64) -> State {
        let checks = pod.spec.iter().flat_map(|spec| spec.init_containers.iter().flatten());
        let Some(check) = checks.into_iter().find(|container| container.name == NAME) else {
            return State::Unknown;
        };
        let statuses = pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten());
        let state = statuses.filter(|status| status.name == NAME).find_map(|status| status.state.as_ref());
        let ended = state.and_then(|state| state.terminated.as_ref());
        match ended.map(|ended| ended.exit_code) {
            Some(OPEN) => return State::Open,
            Some(0) | None => {}
            Some(code) => return State::Ended(format!("exit code {code}, {}", ended.and_then(|ended| ended.reason.as_deref()).unwrap_or("unknown reason"))),
        }
        if check.args.as_ref().and_then(|args| args.get(1)) != current.map(|seal| seal.peer.to_string()).as_ref() {
            return State::Stale(GONE);
        }
        let seconds = |time: Option<&Time>| time.map(|time| time.0.as_second());
        let running = state.and_then(|state| state.running.as_ref());
        let begun = running.map(|running| running.started_at.as_ref()).or(ended.map(|ended| ended.started_at.as_ref()));
        if begun.is_some_and(|begun| seconds(begun).is_none_or(|begun| begun < since)) {
            return State::Stale(EARLIER);
        }
        if let Some(ended) = ended {
            return State::Sealed(seconds(ended.finished_at.as_ref()).unwrap_or_default());
        }
        if let Some(running) = running {
            return State::Checking(seconds(running.started_at.as_ref()).unwrap_or_default());
        }
        let waiting = state.and_then(|state| state.waiting.as_ref()).and_then(|waiting| waiting.reason.clone());
        waiting.filter(|reason| STUCK.contains(&reason.as_str()) || PULLING.contains(&reason.as_str())).map_or(State::Unknown, State::Blocked)
    }

    pub fn stale(&self) -> Option<&'static str> {
        match self {
            State::Stale(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn problem(&self, clock: &Clock) -> Option<String> {
        match self {
            State::Open => Some(format!("trial pods could still reach the operator {} s after they started", LIMIT.as_secs())),
            State::Ended(how) => Some(format!("the check that trial pods are cut off failed ({how})")),
            State::Blocked(reason) if clock.now >= clock.deadline => Some(format!("the check that trial pods are cut off could not start ({reason})")),
            State::Checking(since) if clock.now - since >= HANGING_SECONDS => Some(format!("the check that trial pods are cut off did not end within {HANGING_SECONDS} s")),
            _ => None,
        }
    }
}

pub async fn run(args: &[String]) -> Result<()> {
    let peer: SocketAddr = args.first().context("the address of a peer is required")?.parse().context("the peer needs an IP address and a port")?;
    let mut silence = Silence::from(Instant::now());
    loop {
        let reached = reached(peer).await;
        match silence.lasts(Instant::now(), reached) {
            Some(true) => break,
            Some(false) => bail!("{peer} could still be reached after {} s", LIMIT.as_secs()),
            None => sleep(PAUSE).await,
        }
    }
    println!("{peer} could not be reached for {} s", QUIET.as_secs());
    Ok(())
}

async fn reached(peer: SocketAddr) -> bool {
    timeout(ATTEMPT, TcpStream::connect(peer)).await.is_ok_and(|attempt| attempt.is_ok())
}

struct Silence {
    begun: Instant,
    answered: Instant,
}

impl From<Instant> for Silence {
    fn from(begun: Instant) -> Silence {
        Silence { begun, answered: begun }
    }
}

impl Silence {
    fn lasts(&mut self, now: Instant, reached: bool) -> Option<bool> {
        if reached {
            self.answered = now;
        }
        if now - self.answered >= QUIET { Some(true) } else { (now - self.begun >= LIMIT).then_some(false) }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const PEER: &str = "[fd00::7]:8080";

    fn seal() -> Seal {
        Seal { image: "registry.example.com/operator:1.0.0".into(), peer: PEER.parse().unwrap() }
    }

    fn checked(peer: &str, state: &Value) -> Pod {
        serde_json::from_value(json!({
            "spec": {"initContainers": [{"name": "setup"}, {"name": NAME, "args": [COMMAND, peer]}], "containers": [{"name": "web"}]},
            "status": {"initContainerStatuses": [
                {"name": "setup", "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 3}}},
                {"name": NAME, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": state}
            ]}
        }))
        .unwrap()
    }

    fn pod(state: &Value) -> Pod {
        checked(PEER, state)
    }

    fn stamp(seconds: i64) -> String {
        chrono::DateTime::from_timestamp(seconds, 0).unwrap().to_rfc3339()
    }

    #[test]
    fn the_wait_ends_after_a_quiet_time_without_any_answer_or_at_its_limit() {
        let cases: [&[(u64, bool, Option<bool>)]; 4] = [
            &[(0, false, None), (4_999, false, None), (5_000, false, Some(true))],
            &[(0, true, None), (300, false, None), (4_000, true, None), (8_999, false, None), (9_000, false, Some(true))],
            &[(0, true, None), (59_999, true, None), (60_000, true, Some(false))],
            &[(56_000, true, None), (60_000, false, Some(false))],
        ];
        for steps in cases {
            let begun = Instant::now();
            let mut silence = Silence::from(begun);
            for (after, reached, expected) in steps {
                assert_eq!(silence.lasts(begun + Duration::from_millis(*after), *reached), *expected, "{after} ms of {steps:?}");
            }
        }
    }

    #[tokio::test]
    async fn only_an_accepted_connection_counts_as_reached() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = listener.local_addr().unwrap();
        assert!(reached(peer).await);
        drop(listener);
        assert!(!reached(peer).await);
        for args in [Vec::new(), vec!["operator".to_string()], vec!["10.0.0.1".to_string()]] {
            assert!(run(&args).await.is_err(), "{args:?}");
        }
    }

    #[test]
    fn the_check_comes_first_and_has_no_more_rights_than_the_application() {
        let seal = seal();
        let mut spec: PodSpec = serde_json::from_value(json!({
            "initContainers": [{"name": "setup"}],
            "containers": [
                {"name": "web", "securityContext": {"runAsUser": 1000, "capabilities": {"add": ["CHOWN"]}}, "resources": {"limits": {"memory": "64Mi"}}, "volumeMounts": [{"name": "data", "mountPath": "/data"}]},
                {"name": "worker"}
            ]
        }))
        .unwrap();
        seal.add(&mut spec);
        let found = serde_json::to_value(spec.init_containers.unwrap()).unwrap();
        assert_eq!(
            found,
            json!([
                {
                    "name": NAME,
                    "image": "registry.example.com/operator:1.0.0",
                    "args": [COMMAND, "[fd00::7]:8080"],
                    "resources": {"limits": {"memory": "64Mi"}},
                    "securityContext": {"allowPrivilegeEscalation": false, "capabilities": {"drop": ["ALL"]}, "readOnlyRootFilesystem": true, "runAsUser": 1000}
                },
                {"name": "setup"}
            ])
        );
    }

    #[test]
    fn only_a_check_that_failed_or_takes_too_long_is_a_problem() {
        let at = |now: i64, deadline: i64| Clock { now, deadline, ready_seconds: 10, copied: None };
        let open = Some("trial pods could still reach the operator 60 s after they started");
        let killed = Some("the check that trial pods are cut off failed (exit code 137, OOMKilled)");
        let blocked = Some("the check that trial pods are cut off could not start (ErrImagePull)");
        let hanging = Some("the check that trial pods are cut off did not end within 120 s");
        let cases = [
            (json!({}), State::Unknown, [None, None, None]),
            (json!({"waiting": {"reason": "PodInitializing"}}), State::Unknown, [None, None, None]),
            (json!({"waiting": {"reason": "ErrImagePull"}}), State::Blocked("ErrImagePull".into()), [None, blocked, None]),
            (json!({"running": {"startedAt": "1970-01-01T00:01:00Z"}}), State::Checking(60), [None, None, hanging]),
            (json!({"terminated": {"exitCode": 0, "startedAt": "1970-01-01T00:01:35Z", "finishedAt": "1970-01-01T00:01:40Z"}}), State::Sealed(100), [None, None, None]),
            (json!({"terminated": {"exitCode": 1, "reason": "Error"}}), State::Open, [open, open, open]),
            (json!({"terminated": {"exitCode": 137, "reason": "OOMKilled"}}), State::Ended("exit code 137, OOMKilled".into()), [killed, killed, killed]),
            (json!({"terminated": {"exitCode": 0, "finishedAt": "1970-01-01T00:01:40Z"}}), State::Stale(EARLIER), [None, None, None]),
        ];
        for (state, expected, problems) in cases {
            let found = State::of(&pod(&state), Some(&seal()), 0);
            let seen = [at(179, 180), at(179, 179), at(180, i64::MAX)].map(|clock| found.problem(&clock));
            assert_eq!(seen.each_ref().map(Option::as_deref), problems, "{state}");
            assert_eq!(found, expected, "{state}");
        }
        assert_eq!(State::of(&Pod::default(), Some(&seal()), 0), State::Unknown);
    }

    #[test]
    fn only_a_check_against_the_running_operator_counts() {
        let sealed = json!({"terminated": {"exitCode": 0, "reason": "Completed", "startedAt": stamp(100), "finishedAt": stamp(106)}});
        let checking = json!({"running": {"startedAt": stamp(100)}});
        let waiting = json!({"waiting": {"reason": "PodInitializing"}});
        let gone = "[fd00::6]:8080";
        let cases = [
            (PEER, &sealed, 100, State::Sealed(106)),
            (PEER, &sealed, 101, State::Stale(EARLIER)),
            (PEER, &checking, 100, State::Checking(100)),
            (PEER, &checking, 101, State::Stale(EARLIER)),
            (PEER, &waiting, 101, State::Unknown),
            (gone, &waiting, 0, State::Stale(GONE)),
            (gone, &json!({"waiting": {"reason": "ErrImagePull"}}), 0, State::Stale(GONE)),
            (gone, &checking, 0, State::Stale(GONE)),
            (gone, &sealed, 0, State::Stale(GONE)),
            (gone, &json!({"terminated": {"exitCode": 1, "reason": "Error", "startedAt": stamp(50)}}), 101, State::Open),
            (gone, &json!({"terminated": {"exitCode": 2, "reason": "Error"}}), 101, State::Ended("exit code 2, Error".into())),
        ];
        for (peer, state, since, expected) in cases {
            assert_eq!(State::of(&checked(peer, state), Some(&seal()), since), expected, "{peer} {state} {since}");
        }
        assert_eq!(State::of(&pod(&sealed), None, 0), State::Stale(GONE));
        let unchecked: Pod = serde_json::from_value(json!({"spec": {"containers": [{"name": "web"}]}})).unwrap();
        assert_eq!(State::of(&unchecked, Some(&seal()), 0), State::Unknown);
        let stale = [State::Stale(GONE), State::Sealed(106), State::Open].map(|state| state.stale());
        assert_eq!(stale, [Some(GONE), None, None]);
        assert_eq!(State::Stale(EARLIER).problem(&Clock { now: 1_000, deadline: 0, ready_seconds: 10, copied: None }), None);
    }
}
