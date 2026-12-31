use super::volumes;
use crate::api::{Page, PodOutcome, TrialPhase, TrialPod};
use crate::tools::page;

pub fn verdict(control: &TrialPod, candidate: &TrialPod, new_errors: usize) -> (TrialPhase, String) {
    let kept_running = control.outcome == PodOutcome::Running && control.restarts == 0;
    if !kept_running && !matches!(control.outcome, PodOutcome::Healthy | PodOutcome::Completed) {
        return (TrialPhase::Inconclusive, format!("the current version {} in a trial pod, so the trial proves nothing", describe(control)));
    }
    if candidate.outcome == PodOutcome::Unscheduled {
        return (TrialPhase::Inconclusive, format!("the candidate {}", describe(candidate)));
    }
    let alike = candidate.outcome == control.outcome;
    let worse = if !alike && !(kept_running && candidate.outcome == PodOutcome::Healthy) {
        Some(format!("the candidate {} while the current version {}", describe(candidate), describe(control)))
    } else if candidate.restarts > control.restarts {
        Some(format!("the candidate restarted {} times, the current version {}", candidate.restarts, control.restarts))
    } else {
        denials(new_errors).or_else(|| worse_page(control, candidate))
    };
    match worse {
        Some(_) if control.restarts > 0 => {
            let times = if control.restarts == 1 { "once".to_string() } else { format!("{} times", control.restarts) };
            (TrialPhase::Inconclusive, format!("the current version restarted {times} by itself, so the trial proves nothing"))
        }
        Some(problem) => (TrialPhase::Failed, problem),
        None => {
            let compared = if alike { "like the current version".into() } else { format!("while the current version {}", describe(control)) };
            (TrialPhase::Passed, format!("the candidate {} {compared}", describe(candidate)))
        }
    }
}

pub(super) fn denials(new_errors: usize) -> Option<String> {
    let lines = match new_errors {
        0 => return None,
        1 => "1 new permission error line".to_string(),
        count => format!("{count} new permission error lines"),
    };
    Some(format!("the candidate logged {lines} that the current version did not"))
}

fn worse_page(control: &TrialPod, candidate: &TrialPod) -> Option<String> {
    let after = |container: &str, wanted: &Page| candidate.looks.iter().filter(|look| look.container == container).flat_map(|look| &look.pages).find(|page| page::same(page, wanted));
    control.looks.iter().flat_map(|look| look.pages.iter().map(move |page| (look, page))).find_map(|(look, before)| {
        let after = after(&look.container, before)?;
        page::worse(before.status, after.status).then(|| {
            format!("the candidate answers {} on port {} with {} while the current version answers with {}", page::shown(&before.path), before.port, page::answer(after.status), page::answer(before.status))
        })
    })
}

pub fn start_only(control: &TrialPod) -> Vec<String> {
    let closed = control.ports.iter().filter(|port| control.outcome == PodOutcome::Running && !port.opened);
    closed.map(|port| port.container.clone()).collect()
}

pub(super) fn describe(pod: &TrialPod) -> String {
    match pod.outcome {
        PodOutcome::Healthy => match pod.seconds_to_ready {
            Some(seconds) => format!("became ready after {seconds} s"),
            None => "became ready".into(),
        },
        PodOutcome::Running => {
            let closed: Vec<String> = pod.ports.iter().filter(|port| !port.opened).map(|port| port.port.to_string()).collect();
            let ports = format!("{} {}", if closed.len() == 1 { "port" } else { "ports" }, volumes::listed(&closed));
            match pod.restarts {
                0 => format!("kept running without opening {ports}"),
                count => format!("restarted {count} times without opening {ports}"),
            }
        }
        PodOutcome::Completed => "completed".into(),
        PodOutcome::Crashed => match (pod.exit_code, pod.terminated.as_deref()) {
            (Some(code), Some(reason)) => format!("stopped with exit code {code} ({reason})"),
            (Some(code), None) => format!("stopped with exit code {code}"),
            (None, Some(reason)) => format!("stopped ({reason})"),
            (None, None) => "stopped".into(),
        },
        PodOutcome::NotReady => "never became ready".into(),
        PodOutcome::Unscheduled => match pod.terminated.as_deref() {
            Some(message) => format!("was not scheduled ({message})"),
            None => "was not scheduled".into(),
        },
        PodOutcome::Blocked => format!("could not start its containers ({})", pod.terminated.as_deref().unwrap_or("unknown reason")),
        PodOutcome::Missing => "disappeared".into(),
        PodOutcome::Waiting => "did not settle".into(),
    }
}
