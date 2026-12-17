use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use k8s_openapi::api::core::v1::{Capabilities, Container, Pod, PodSpec, SecurityContext};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout};

use super::{PULLING, STUCK};

pub const COMMAND: &str = "await-isolation";
pub const NAME: &str = "trial-isolation";
const ATTEMPT: Duration = Duration::from_secs(1);
const PAUSE: Duration = Duration::from_millis(250);
const QUIET: Duration = Duration::from_secs(5);
const LIMIT: Duration = Duration::from_secs(60);
const OPEN: i32 = 1;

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
}

impl State {
    pub fn of(pod: &Pod) -> State {
        let statuses = pod.status.iter().flat_map(|status| status.init_container_statuses.iter().flatten());
        let Some(state) = statuses.filter(|status| status.name == NAME).find_map(|status| status.state.as_ref()) else {
            return State::Unknown;
        };
        let seconds = |time: Option<&Time>| time.map(|time| time.0.as_second()).unwrap_or_default();
        if let Some(ended) = &state.terminated {
            return match ended.exit_code {
                0 => State::Sealed(seconds(ended.finished_at.as_ref())),
                OPEN => State::Open,
                code => State::Ended(format!("exit code {code}, {}", ended.reason.as_deref().unwrap_or("unknown reason"))),
            };
        }
        if let Some(running) = &state.running {
            return State::Checking(seconds(running.started_at.as_ref()));
        }
        let waiting = state.waiting.as_ref().and_then(|waiting| waiting.reason.clone());
        waiting.filter(|reason| STUCK.contains(&reason.as_str()) || PULLING.contains(&reason.as_str())).map_or(State::Unknown, State::Blocked)
    }

    pub fn since(&self) -> Option<i64> {
        match self {
            State::Checking(since) | State::Sealed(since) => Some(*since),
            _ => None,
        }
    }

    pub fn problem(&self, late: bool) -> Option<String> {
        match self {
            State::Open => Some(format!("trial pods could still reach the operator {} s after they started", LIMIT.as_secs())),
            State::Ended(how) => Some(format!("the check that trial pods are cut off failed ({how})")),
            State::Blocked(reason) if late => Some(format!("the check that trial pods are cut off could not start ({reason})")),
            State::Checking(_) if late => Some("the check that trial pods are cut off did not end in time".into()),
            _ => None,
        }
    }
}

pub async fn run(args: &[String]) -> Result<()> {
    let peer: SocketAddr = args.first().context("the address of a peer is required")?.parse().context("the peer needs an IP address and a port")?;
    if !cut_off(async || reached(peer).await, PAUSE, QUIET, LIMIT).await {
        bail!("{peer} could still be reached after {} s", LIMIT.as_secs());
    }
    println!("{peer} could not be reached for {} s", QUIET.as_secs());
    Ok(())
}

async fn reached(peer: SocketAddr) -> bool {
    timeout(ATTEMPT, TcpStream::connect(peer)).await.is_ok_and(|attempt| attempt.is_ok())
}

async fn cut_off(reached: impl AsyncFn() -> bool, pause: Duration, quiet: Duration, limit: Duration) -> bool {
    let begun = Instant::now();
    let mut last = begun;
    while last.elapsed() < quiet {
        if reached().await {
            last = Instant::now();
        }
        if begun.elapsed() >= limit {
            return false;
        }
        sleep(pause).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use serde_json::{Value, json};

    use super::*;

    fn pod(state: &Value) -> Pod {
        serde_json::from_value(json!({"status": {"initContainerStatuses": [
            {"name": "setup", "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": {"terminated": {"exitCode": 3}}},
            {"name": NAME, "image": "", "imageID": "", "ready": false, "restartCount": 0, "state": state}
        ]}}))
        .unwrap()
    }

    #[tokio::test]
    async fn the_wait_ends_only_after_a_quiet_time_without_any_answer() {
        let answers = RefCell::new(vec![false, true, false, true]);
        let last = RefCell::new(Instant::now());
        let reached = async || {
            let answer = answers.borrow_mut().pop().unwrap_or(false);
            if answer {
                *last.borrow_mut() = Instant::now();
            }
            answer
        };
        let quiet = Duration::from_millis(40);
        assert!(cut_off(reached, Duration::from_millis(1), quiet, Duration::from_secs(20)).await);
        assert!(answers.borrow().is_empty() && last.borrow().elapsed() >= quiet);
        assert!(!cut_off(async || true, Duration::from_millis(1), quiet, Duration::from_millis(80)).await);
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
        let seal = Seal { image: "registry.example.com/operator:1.0.0".into(), peer: "[fd00::7]:8080".parse().unwrap() };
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
    fn only_a_check_that_failed_or_is_late_is_a_problem() {
        let open = Some("trial pods could still reach the operator 60 s after they started");
        let killed = Some("the check that trial pods are cut off failed (exit code 137, OOMKilled)");
        let blocked = Some("the check that trial pods are cut off could not start (ErrImagePull)");
        let hanging = Some("the check that trial pods are cut off did not end in time");
        let cases = [
            (json!({}), State::Unknown, None, None, None),
            (json!({"waiting": {"reason": "PodInitializing"}}), State::Unknown, None, None, None),
            (json!({"waiting": {"reason": "ErrImagePull"}}), State::Blocked("ErrImagePull".into()), None, None, blocked),
            (json!({"running": {"startedAt": "1970-01-01T00:01:00Z"}}), State::Checking(60), Some(60), None, hanging),
            (json!({"terminated": {"exitCode": 0, "finishedAt": "1970-01-01T00:01:40Z"}}), State::Sealed(100), Some(100), None, None),
            (json!({"terminated": {"exitCode": 1, "reason": "Error"}}), State::Open, None, open, open),
            (json!({"terminated": {"exitCode": 137, "reason": "OOMKilled"}}), State::Ended("exit code 137, OOMKilled".into()), None, killed, killed),
        ];
        for (state, expected, since, early, late) in cases {
            let found = State::of(&pod(&state));
            assert_eq!((found.since(), found.problem(false).as_deref(), found.problem(true).as_deref()), (since, early, late), "{state}");
            assert_eq!(found, expected, "{state}");
        }
        assert_eq!(State::of(&Pod::default()), State::Unknown);
    }
}
