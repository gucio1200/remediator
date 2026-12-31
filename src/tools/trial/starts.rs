use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Display, Formatter};

use k8s_openapi::api::core::v1::{Container, ContainerStatus, Pod, PodSpec};

use super::errors::{anonymous, signature};
use super::pod::containers;
use super::status::{Clock, STUCK, seconds, statuses};
use super::verdict::{denials, describe};
use super::{helps, probes};
use crate::api::{PodOutcome, TrialPhase, TrialPod, TrialProbe};
use crate::tools::probes::timed_out;
use crate::tools::text::clean;

const LINE_LIMIT: usize = 200;
const ALWAYS: &str = "Always";
const KILLED: [i32; 2] = [137, 143];

pub type Logs = BTreeMap<String, Vec<Line>>;

pub struct Line {
    shape: String,
    text: String,
}

pub fn lines(log: &str, pod: &str) -> Vec<Line> {
    log.lines().map(|line| anonymous(line, pod)).filter(|text| !text.is_empty()).map(|text| Line { shape: signature(&text), text }).collect()
}

fn shapes(lines: &[Line]) -> BTreeSet<&str> {
    lines.iter().map(|line| line.shape.as_str()).collect()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unstarted,
    Running { ready: bool },
    Stopped,
    Ended(i32),
}

impl State {
    fn of(status: &ContainerStatus) -> State {
        let now = status.state.as_ref();
        if now.is_some_and(|state| state.running.is_some()) {
            return State::Running { ready: status.ready };
        }
        let ended = [now, status.last_state.as_ref()].into_iter().flatten().find_map(|state| state.terminated.as_ref());
        ended.map_or(State::Unstarted, |ended| State::Ended(ended.exit_code))
    }
}

impl Display for State {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            State::Unstarted => formatter.write_str("never started"),
            State::Running { ready: true } => formatter.write_str("became ready"),
            State::Running { ready: false } => formatter.write_str("never became ready"),
            State::Stopped => formatter.write_str("was stopped by its health check"),
            State::Ended(code) => write!(formatter, "stopped with exit code {code}"),
        }
    }
}

fn own(pod: &Pod) -> impl Iterator<Item = &ContainerStatus> {
    statuses(pod).filter(|status| !helps(&status.name))
}

pub fn finished(pod: Option<&Pod>, clock: &Clock) -> bool {
    let Some(pod) = pod else {
        return true;
    };
    let over = matches!(pod.status.as_ref().and_then(|status| status.phase.as_deref()), Some("Succeeded" | "Failed"));
    over || clock.now >= clock.deadline || own(pod).all(|status| settled(pod, status, clock))
}

fn settled(pod: &Pod, status: &ContainerStatus, clock: &Clock) -> bool {
    let waits_for = || status.state.as_ref()?.waiting.as_ref()?.reason.as_deref();
    let since = || status.state.as_ref()?.running.as_ref()?.started_at.as_ref().map(seconds);
    match State::of(status) {
        State::Unstarted => waits_for().is_some_and(|reason| STUCK.contains(&reason)),
        State::Running { ready } => {
            let long = since().is_some_and(|since| clock.now - since >= i64::from(clock.ready_seconds));
            ready && long && probes::due(pod, status).is_none_or(|due| clock.now >= due)
        }
        State::Stopped | State::Ended(_) => true,
    }
}

pub type Side<'a, 'b> = (Option<&'a Pod>, Option<&'b TrialPod>);

pub struct Starts<'a> {
    changed: Vec<&'a Container>,
    lasting: BTreeSet<&'a str>,
    control: BTreeMap<&'a str, State>,
    candidate: BTreeMap<&'a str, State>,
}

impl<'a> Starts<'a> {
    pub fn of((before, after): &'a (PodSpec, PodSpec), control: Side<'a, '_>, candidate: Side<'a, '_>, ends: bool) -> Starts<'a> {
        let kept: Vec<&Container> = containers(before).collect();
        let mut changed: Vec<&Container> = containers(after).filter(|container| !kept.contains(container)).collect();
        if changed.is_empty() {
            changed = containers(after).collect();
        }
        let sidecars = after.init_containers.iter().flatten().filter(|container| container.restart_policy.as_deref() == Some(ALWAYS));
        let lasting = after.containers.iter().filter(|_| !ends).chain(sidecars).map(|container| container.name.as_str()).collect();
        let states = |(pod, seen): Side<'a, '_>| {
            let stopped = |name: &str| seen.is_some_and(|seen| seen.probes.iter().any(|check| check.stopped && check.container == name));
            pod.into_iter().flat_map(own).map(|status| (status.name.as_str(), if stopped(&status.name) { State::Stopped } else { State::of(status) })).collect()
        };
        Starts { changed, lasting, control: states(control), candidate: states(candidate) }
    }

    pub fn changed(&self) -> BTreeSet<String> {
        self.changed.iter().map(|container| container.name.clone()).collect()
    }

    pub fn start_only(&self) -> Vec<String> {
        self.changed.iter().filter(|container| !self.proven(&container.name, self.states(&container.name).0)).map(|container| container.name.clone()).collect()
    }

    pub fn verdict(&self, (control, before): (&TrialPod, &Logs), (candidate, after): (&TrialPod, &Logs), new_errors: usize) -> (TrialPhase, String) {
        if let Some(worse) = self.worse().or_else(|| denials(new_errors)) {
            return (TrialPhase::Failed, worse);
        }
        match self.apart(control, candidate).or_else(|| self.untried()).or_else(|| checked(control, candidate)).or_else(|| self.logged(before, after)) {
            Some(other) => (TrialPhase::Inconclusive, format!("{other}, so the trial proves nothing")),
            None => (TrialPhase::Passed, format!("like the current version, the candidate {} and logged nothing new", describe(candidate))),
        }
    }

    fn states(&self, name: &str) -> (State, State) {
        let state = |states: &BTreeMap<&str, State>| states.get(name).copied().unwrap_or(State::Unstarted);
        (state(&self.control), state(&self.candidate))
    }

    fn proven(&self, name: &str, state: State) -> bool {
        match state {
            State::Running { ready } => ready,
            State::Ended(0) => !self.lasting.contains(name),
            State::Unstarted | State::Stopped | State::Ended(_) => false,
        }
    }

    fn worse(&self) -> Option<String> {
        self.changed.iter().find_map(|container| {
            let (State::Ended(before), State::Ended(after)) = self.states(&container.name) else {
                return None;
            };
            let killed = [before, after].iter().any(|code| KILLED.contains(code));
            (after != before && after != 0 && !killed).then(|| format!("{} stopped with exit code {after} in the candidate but with {before} in the current version", container.name))
        })
    }

    fn apart(&self, control: &TrialPod, candidate: &TrialPod) -> Option<String> {
        if matches!(candidate.outcome, PodOutcome::Unscheduled | PodOutcome::Blocked | PodOutcome::Missing) {
            return Some(format!("the candidate {}", describe(candidate)));
        }
        if candidate.restarts > control.restarts {
            return Some(format!("the candidate restarted {} times and the current version {}", candidate.restarts, control.restarts));
        }
        let names: BTreeSet<&str> = self.control.keys().chain(self.candidate.keys()).copied().collect();
        names.into_iter().find_map(|name| {
            let (before, after) = self.states(name);
            (before != after).then(|| format!("{name} {after} in the candidate but {before} in the current version"))
        })
    }

    fn untried(&self) -> Option<String> {
        let ran = |image: &Option<String>| self.changed.iter().any(|container| container.image == *image && self.states(&container.name).1 != State::Unstarted);
        let missing = self.changed.iter().find(|container| !ran(&container.image))?;
        Some(format!("{} never started in a trial pod", missing.name))
    }

    fn logged(&self, control: &Logs, candidate: &Logs) -> Option<String> {
        self.changed.iter().find_map(|container| {
            let (name, (_, state)) = (&container.name, self.states(&container.name));
            if state == State::Unstarted {
                return None;
            }
            let (Some(before), Some(after)) = (control.get(name), candidate.get(name)) else {
                return Some(format!("the log of {name} could not be read in full"));
            };
            strange(before, after, self.proven(name, state)).map(|strange| format!("{name} logged {strange}"))
        })
    }
}

fn checked(control: &TrialPod, candidate: &TrialPod) -> Option<String> {
    let known = |check: &TrialProbe| control.probes.iter().find(|known| known.container == check.container && known.probe == check.probe)?.problem.as_deref();
    let alike = |before: &str, after: &str| signature(before) == signature(after) || (timed_out(before) && timed_out(after));
    candidate.probes.iter().find_map(|check| {
        let after = check.problem.as_deref()?;
        let failed = format!("the {} probe of {} failed with \"{after}\"", check.probe, check.container);
        match known(check) {
            Some(before) if alike(before, after) => None,
            Some(before) => Some(format!("{failed} in the candidate but with \"{before}\" in the current version")),
            None => Some(format!("{failed} only in the candidate")),
        }
    })
}

fn strange(before: &[Line], after: &[Line], proven: bool) -> Option<String> {
    let (known, reached) = (shapes(before), shapes(after));
    if let Some(line) = after.iter().find(|line| !known.contains(line.shape.as_str())) {
        return Some(format!("\"{}\" only in the candidate", clean(&line.text, LINE_LIMIT)));
    }
    match before.last() {
        _ if proven => None,
        None => Some("nothing in a trial pod".into()),
        Some(last) if reached.contains(last.shape.as_str()) => None,
        Some(last) => Some(format!("\"{}\" last in the current version but not in the candidate", clean(&last.text, LINE_LIMIT))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;
    use crate::api::ProbeKind;

    const LOG: &str = "2026-12-14 10:00:01 POD starts 3 workers\n\n2026-12-14 10:00:02 cannot reach the catalog (attempt 4/5)\n2026-12-14 10:00:09 cannot reach the catalog (attempt 5/5), request 0a1b2c3d\n";
    const LATER: &str = "2026-12-14 10:07:31 POD starts 3 workers\n2026-12-14 10:07:39 cannot reach the catalog (attempt 5/5), request 9f8e7d6c\n";
    const READY: State = State::Running { ready: true };
    const HANGING: State = State::Running { ready: false };

    type Seen<'a> = &'a [(&'a str, State, Option<&'a str>)];

    fn template(containers: &[(&str, &str)]) -> PodSpec {
        PodSpec { containers: containers.iter().map(|(name, image)| Container { name: name.to_string(), image: Some(image.to_string()), ..Container::default() }).collect(), ..PodSpec::default() }
    }

    fn status(name: &str, state: State) -> Value {
        let (ready, state) = match state {
            State::Unstarted => (false, json!({"waiting": {"reason": "PodInitializing"}})),
            State::Running { ready } => (ready, json!({"running": {"startedAt": "2026-12-14T10:00:05Z"}})),
            State::Stopped => (false, json!({"terminated": {"exitCode": 0}})),
            State::Ended(code) => (false, json!({"terminated": {"exitCode": code}})),
        };
        json!({"name": name, "image": "", "imageID": "", "ready": ready, "restartCount": 0, "state": state})
    }

    fn pod(phase: &str, containers: &[Value]) -> Pod {
        serde_json::from_value(json!({"metadata": {"name": "web"}, "status": {"phase": phase, "containerStatuses": containers}})).unwrap()
    }

    fn judge(templates: &(PodSpec, PodSpec), control: Seen, candidate: Seen, new_errors: usize) -> (TrialPhase, String, Vec<String>) {
        let pods = [control, candidate].map(|seen| pod("Running", &seen.iter().map(|(name, state, _)| status(name, *state)).collect::<Vec<_>>()));
        let said = |log: &str, pod: &str| lines(&log.replace("POD", pod), pod);
        let logs = [("web-control", control), ("web-candidate", candidate)].map(|(pod, seen)| -> Logs { seen.iter().filter_map(|(name, _, log)| Some((name.to_string(), said((*log)?, pod)))).collect() });
        let stopped = TrialPod { outcome: PodOutcome::Crashed, exit_code: Some(1), terminated: Some("Error".into()), ..TrialPod::default() };
        let starts = Starts::of(templates, (Some(&pods[0]), None), (Some(&pods[1]), None), true);
        let (phase, reason) = starts.verdict((&stopped, &logs[0]), (&stopped, &logs[1]), new_errors);
        (phase, reason, starts.start_only())
    }

    fn patched() -> (PodSpec, PodSpec) {
        (template(&[("app", "web:1")]), template(&[("app", "web:1-patched")]))
    }

    #[test]
    fn a_start_that_fails_alike_passes_and_is_noted() {
        let same = [("app", State::Ended(1), Some(LOG))];
        let later = [("app", State::Ended(1), Some(LATER))];
        for candidate in [&same, &later] {
            let expected = "like the current version, the candidate stopped with exit code 1 (Error) and logged nothing new";
            assert_eq!(judge(&patched(), &same, candidate, 0), (TrialPhase::Passed, expected.into(), vec!["app".into()]));
        }
        let hanging = [("app", HANGING, Some(LOG))];
        assert_eq!(judge(&patched(), &hanging, &hanging, 0).0, TrialPhase::Passed);
    }

    #[test]
    fn a_start_that_ends_in_another_way_fails_or_proves_nothing() {
        use TrialPhase::{Failed, Inconclusive};
        let cases = [
            (State::Ended(1), State::Ended(127), Failed, "app stopped with exit code 127 in the candidate but with 1 in the current version"),
            (State::Ended(0), State::Ended(1), Failed, "app stopped with exit code 1 in the candidate but with 0 in the current version"),
            (State::Ended(1), State::Ended(0), Inconclusive, "app stopped with exit code 0 in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing"),
            (State::Ended(143), State::Ended(137), Inconclusive, "app stopped with exit code 137 in the candidate but stopped with exit code 143 in the current version, so the trial proves nothing"),
            (State::Ended(1), READY, Inconclusive, "app became ready in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing"),
            (State::Ended(1), HANGING, Inconclusive, "app never became ready in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing"),
            (State::Ended(1), State::Unstarted, Inconclusive, "app never started in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing"),
            (READY, HANGING, Inconclusive, "app never became ready in the candidate but became ready in the current version, so the trial proves nothing"),
            (HANGING, State::Ended(1), Inconclusive, "app stopped with exit code 1 in the candidate but never became ready in the current version, so the trial proves nothing"),
        ];
        for (before, after, phase, expected) in cases {
            let (found, reason, _) = judge(&patched(), &[("app", before, Some(LOG))], &[("app", after, Some(LATER))], 0);
            assert_eq!((found, reason.as_str()), (phase, expected));
        }
    }

    #[test]
    fn a_log_that_differs_proves_nothing_and_its_first_line_is_named() {
        let odd = "2026-12-14 10:07:31 POD starts 3 workers\nlogin to https://admin:hunter2@catalog.example failed\nlibrary libssl.so.3 is missing\n";
        let cases = [
            (Some(LOG), Some(odd), "app logged \"login to https://[redacted]@catalog.example failed\" only in the candidate"),
            (Some(LOG), Some("2026-12-14 10:07:31 POD starts 3 workers\n"), "app logged \"2026-12-14 10:00:09 cannot reach the catalog (attempt 5/5), request 0a1b2c3d\" last in the current version but not in the candidate"),
            (Some(LOG), Some(""), "app logged \"2026-12-14 10:00:09 cannot reach the catalog (attempt 5/5), request 0a1b2c3d\" last in the current version but not in the candidate"),
            (Some(""), Some("starting\n"), "app logged \"starting\" only in the candidate"),
            (Some(""), Some(""), "app logged nothing in a trial pod"),
            (None, Some(LOG), "the log of app could not be read in full"),
            (Some(LOG), None, "the log of app could not be read in full"),
        ];
        for (before, after, expected) in cases {
            let (phase, reason, _) = judge(&patched(), &[("app", State::Ended(1), before)], &[("app", State::Ended(1), after)], 0);
            assert_eq!((phase, reason), (TrialPhase::Inconclusive, format!("{expected}, so the trial proves nothing")));
        }
        let same = [("app", State::Ended(1), Some(LOG))];
        let (phase, reason, _) = judge(&patched(), &same, &same, 1);
        assert_eq!((phase, reason.as_str()), (TrialPhase::Failed, "the candidate logged 1 new permission error line that the current version did not"));
    }

    #[test]
    fn a_changed_container_that_became_ready_or_finished_may_stop_logging_earlier() {
        let templates = (template(&[("setup", "web:1"), ("app", "web:1"), ("proxy", "proxy:1")]), template(&[("setup", "web:2"), ("app", "web:2"), ("proxy", "proxy:1")]));
        let seen = |log| [("setup", State::Ended(0), Some(log)), ("app", READY, Some(log)), ("proxy", State::Ended(1), None)];
        let expected = "like the current version, the candidate stopped with exit code 1 (Error) and logged nothing new";
        assert_eq!(judge(&templates, &seen(LOG), &seen("starting again\n"), 0).0, TrialPhase::Inconclusive);
        for shorter in ["2026-12-14 10:07:31 POD starts 3 workers\n", ""] {
            assert_eq!(judge(&templates, &seen(LOG), &seen(shorter), 0), (TrialPhase::Passed, expected.into(), Vec::new()));
        }
        assert_eq!(judge(&templates, &seen(""), &seen(""), 0).0, TrialPhase::Passed);
    }

    fn stopped(message: &str) -> TrialPod {
        let probe = TrialProbe { container: "app".into(), probe: ProbeKind::Liveness, problem: Some(message.into()), stopped: true };
        TrialPod { outcome: PodOutcome::Crashed, exit_code: Some(0), probes: vec![probe], ..TrialPod::default() }
    }

    #[test]
    fn a_container_stopped_by_its_health_check_is_compared_by_the_probe_and_not_by_the_exit_code() {
        use TrialPhase::{Inconclusive, Passed};
        let refused = "dial tcp <pod>:80: connect: connection refused";
        let crashed = || TrialPod { exit_code: Some(1), probes: Vec::new(), ..stopped("") };
        let unready = || TrialPod { probes: vec![TrialProbe { container: "app".into(), probe: ProbeKind::Readiness, problem: Some("not ready".into()), stopped: false }], ..crashed() };
        let cases = [
            ((0, stopped(refused)), (0, stopped(refused)), Passed, "like the current version, the candidate stopped with exit code 0 and logged nothing new"),
            ((143, stopped(refused)), (0, stopped(refused)), Passed, "like the current version, the candidate stopped with exit code 0 and logged nothing new"),
            ((0, stopped(refused)), (0, stopped("HTTP probe failed with statuscode: 500")), Inconclusive, "the liveness probe of app failed with \"HTTP probe failed with statuscode: 500\" in the candidate but with \"dial tcp <pod>:80: connect: connection refused\" in the current version, so the trial proves nothing"),
            ((0, stopped("context deadline exceeded")), (0, stopped("request canceled (Client.Timeout exceeded while awaiting headers)")), Passed, "like the current version, the candidate stopped with exit code 0 and logged nothing new"),
            ((1, crashed()), (1, unready()), Inconclusive, "the readiness probe of app failed with \"not ready\" only in the candidate, so the trial proves nothing"),
            ((0, stopped(refused)), (1, crashed()), Inconclusive, "app stopped with exit code 1 in the candidate but was stopped by its health check in the current version, so the trial proves nothing"),
            ((1, crashed()), (1, stopped(refused)), Inconclusive, "app was stopped by its health check in the candidate but stopped with exit code 1 in the current version, so the trial proves nothing"),
        ];
        let templates = patched();
        let logs = Logs::from([("app".to_string(), lines(LOG, "web"))]);
        for ((before, control), (after, candidate), phase, expected) in cases {
            let pods = [before, after].map(|code| pod("Failed", &[status("app", State::Ended(code))]));
            let starts = Starts::of(&templates, (Some(&pods[0]), Some(&control)), (Some(&pods[1]), Some(&candidate)), false);
            let (found, reason) = starts.verdict((&control, &logs), (&candidate, &logs), 0);
            assert_eq!((found, reason.as_str(), starts.start_only()), (phase, expected, vec!["app".to_string()]));
        }
    }

    #[test]
    fn a_container_that_should_keep_running_is_not_proven_by_exit_code_0() {
        let sidecar = |image: &str| PodSpec { init_containers: Some(vec![Container { name: "proxy".into(), image: Some(image.into()), restart_policy: Some(ALWAYS.into()), ..Container::default() }]), ..template(&[("app", image)]) };
        let templates = (sidecar("web:1"), sidecar("web:2"));
        let seen = pod("Succeeded", &[status("app", State::Ended(0)), status("proxy", State::Ended(0))]);
        let ended = TrialPod { outcome: PodOutcome::Completed, ..TrialPod::default() };
        let logs = |log: &str| Logs::from(["app", "proxy"].map(|name| (name.to_string(), lines(log, "web"))));
        for (ends, open) in [(true, vec!["proxy"]), (false, vec!["proxy", "app"])] {
            let starts = Starts::of(&templates, (Some(&seen), None), (Some(&seen), None), ends);
            assert_eq!(starts.start_only(), open);
            assert_eq!(starts.verdict((&ended, &logs(LOG)), (&ended, &logs(LATER)), 0).0, TrialPhase::Passed);
            assert_eq!(starts.verdict((&ended, &logs(LOG)), (&ended, &logs("POD starts\n")), 0).0, TrialPhase::Inconclusive);
        }
    }

    #[test]
    fn containers_the_change_leaves_alone_only_have_to_end_the_same() {
        let templates = (template(&[("app", "web:1"), ("proxy", "proxy:1")]), template(&[("app", "web:2"), ("proxy", "proxy:1")]));
        let seen = |proxy, log| [("app", State::Ended(1), Some(LOG)), ("proxy", proxy, log)];
        assert_eq!(judge(&templates, &seen(State::Ended(2), Some("one\n")), &seen(State::Ended(2), Some("two\n")), 0).0, TrialPhase::Passed);
        for (proxy, expected) in [(State::Ended(3), "stopped with exit code 3"), (READY, "became ready")] {
            let (phase, reason, _) = judge(&templates, &seen(State::Ended(2), None), &seen(proxy, None), 0);
            assert_eq!((phase, reason), (TrialPhase::Inconclusive, format!("proxy {expected} in the candidate but stopped with exit code 2 in the current version, so the trial proves nothing")));
        }
    }

    #[test]
    fn every_changed_image_has_to_start_once() {
        let templates = |image: &str| (template(&[("sort", "worker:1"), ("clean", "worker:1")]), template(&[("sort", "worker:2"), ("clean", image)]));
        let seen = [("sort", State::Ended(1), Some(LOG)), ("clean", State::Unstarted, None)];
        let (phase, _, only) = judge(&templates("worker:2"), &seen, &seen, 0);
        assert_eq!((phase, only), (TrialPhase::Passed, vec!["sort".to_string(), "clean".to_string()]));
        let (phase, reason, _) = judge(&templates("worker:3"), &seen, &seen, 0);
        assert_eq!((phase, reason.as_str()), (TrialPhase::Inconclusive, "clean never started in a trial pod, so the trial proves nothing"));
    }

    #[test]
    fn a_candidate_that_never_ran_or_restarts_more_often_proves_nothing() {
        let (templates, seen) = (patched(), pod("Failed", &[status("app", State::Ended(1))]));
        let logs = Logs::from([("app".to_string(), lines(LOG, "web-control"))]);
        let starts = Starts::of(&templates, (Some(&seen), None), (Some(&seen), None), true);
        let control = TrialPod { outcome: PodOutcome::Crashed, ..TrialPod::default() };
        let cases = [
            (TrialPod { outcome: PodOutcome::Blocked, terminated: Some("ImagePullBackOff".into()), ..TrialPod::default() }, "the candidate could not start its containers (ImagePullBackOff)"),
            (TrialPod { outcome: PodOutcome::Unscheduled, ..TrialPod::default() }, "the candidate was not scheduled"),
            (TrialPod { outcome: PodOutcome::Missing, ..TrialPod::default() }, "the candidate disappeared"),
            (TrialPod { restarts: 2, ..control.clone() }, "the candidate restarted 2 times and the current version 0"),
        ];
        for (candidate, expected) in cases {
            assert_eq!(starts.verdict((&control, &logs), (&candidate, &logs), 0), (TrialPhase::Inconclusive, format!("{expected}, so the trial proves nothing")));
        }
        assert_eq!(starts.verdict((&control, &logs), (&control, &logs), 0).0, TrialPhase::Passed);
    }

    #[test]
    fn containers_with_any_change_are_compared_and_all_of_them_when_none_changed() {
        let before = template(&[("app", "web:1"), ("proxy", "proxy:1")]);
        let mut after = before.clone();
        after.containers[1].command = Some(vec!["serve".into()]);
        let changed = |templates: &(PodSpec, PodSpec)| Starts::of(templates, (None, None), (None, None), true).changed().into_iter().collect::<Vec<_>>();
        assert_eq!(changed(&(before.clone(), after)), ["proxy"]);
        assert_eq!(changed(&(before.clone(), before)), ["app", "proxy"]);
    }

    #[test]
    fn a_pod_is_finished_once_none_of_its_containers_is_on_its_way() {
        let begun = 1_797_242_405;
        let clock = |after: i64| Clock { now: begun + after, deadline: begun + 300, ready_seconds: 30, copied: None };
        let waiting = |reason: &str| {
            let mut status = status("proxy", State::Unstarted);
            status["state"]["waiting"]["reason"] = json!(reason);
            status
        };
        let cases: [(&str, &[Value], i64, bool); 10] = [
            ("Running", &[status("app", State::Ended(1)), status("proxy", State::Ended(1))], 1, true),
            ("Running", &[status("app", State::Ended(1)), status("proxy", READY)], 29, false),
            ("Running", &[status("app", State::Ended(1)), status("proxy", READY)], 30, true),
            ("Running", &[status("app", State::Ended(1)), status("proxy", HANGING)], 299, false),
            ("Running", &[status("app", State::Ended(1)), status("proxy", HANGING)], 300, true),
            ("Pending", &[status("app", State::Ended(1)), status("proxy", State::Unstarted)], 1, false),
            ("Failed", &[status("app", State::Ended(1)), status("proxy", State::Unstarted)], 1, true),
            ("Pending", &[status("app", State::Ended(1)), waiting("CreateContainerError")], 1, true),
            ("Pending", &[status("app", State::Ended(1)), waiting("ImagePullBackOff")], 1, false),
            ("Running", &[status(super::super::seal::NAME, HANGING), status("app", State::Ended(1))], 1, true),
        ];
        for (phase, containers, after, expected) in cases {
            assert_eq!(finished(Some(&pod(phase, containers)), &clock(after)), expected, "{phase} {after} {containers:?}");
        }
        assert!(finished(None, &clock(1)));
    }

    #[test]
    fn a_sidecar_between_two_starts_counts_as_stopped() {
        let mut waiting = status("proxy", State::Unstarted);
        assert!(State::of(&serde_json::from_value(waiting.clone()).unwrap()) == State::Unstarted);
        waiting["lastState"] = json!({"terminated": {"exitCode": 2}});
        assert!(State::of(&serde_json::from_value(waiting).unwrap()) == State::Ended(2));
    }
}
