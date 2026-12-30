use futures::AsyncReadExt;
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, LogParams};

use super::live::{containers, started};
use super::signals::lines::{Line, permission_lines, reaches_back};
use crate::context::Context;
use crate::tools::work;

const LOG_BYTES: usize = 256 * 1024;
const LOG_LINES: i64 = 2_000;
const LOG_PODS: usize = 10;

#[derive(Debug, Default)]
pub struct Log {
    pub lines: Vec<Line>,
    pub read: usize,
    pub missed: bool,
    pub whole: bool,
}

async fn read_log(api: &Api<Pod>, name: &str, params: &LogParams) -> anyhow::Result<(String, bool)> {
    let mut log = Vec::new();
    api.log_stream(name, params).await?.read_to_end(&mut log).await?;
    let cut = log.len() >= LOG_BYTES;
    if cut {
        log.truncate(log.iter().rposition(|byte| *byte == b'\n').map_or(0, |last| last + 1));
    }
    Ok((String::from_utf8_lossy(&log).into_owned(), cut))
}

fn runs(pod: &Pod, only: &[String]) -> Vec<(String, bool)> {
    let names = pod.spec.iter().flat_map(|spec| spec.init_containers.iter().flatten().chain(&spec.containers)).map(|container| container.name.clone());
    let restarted = |name: &str| containers(pod).any(|status| status.name == name && status.last_state.as_ref().is_some_and(|state| state.terminated.is_some()));
    let wanted = names.filter(|name| only.is_empty() || only.contains(name));
    wanted.flat_map(|name| [true, false].into_iter().filter(|earlier| !earlier || restarted(&name)).map(|earlier| (name.clone(), earlier)).collect::<Vec<_>>()).collect()
}

fn gone(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref::<kube::Error>(), Some(kube::Error::Api(answer)) if matches!(answer.code, 400 | 404))
}

pub async fn read_logs(ctx: &Context, namespace: &str, pods: &[String], only: &[String], since: Option<i64>, phrases: &[String]) -> Log {
    let api = Api::<Pod>::namespaced(ctx.client.clone(), namespace);
    let mut found = Log { whole: pods.len() <= LOG_PODS, ..Log::default() };
    let mut source = 0;
    for name in pods.iter().take(LOG_PODS) {
        let Ok(Some(pod)) = api.get_opt(name).await else {
            found.missed = true;
            continue;
        };
        for (container, earlier) in runs(&pod, only) {
            source += 1;
            let started = started(&pod, &container);
            let head = LogParams { container: Some(container), previous: earlier, limit_bytes: i64::try_from(LOG_BYTES).ok(), since_seconds: since, timestamps: true, ..LogParams::default() };
            let tail = LogParams { tail_lines: Some(LOG_LINES), ..head.clone() };
            for (first, params) in [(true, head), (false, tail)] {
                let (log, cut) = match read_log(&api, name, &params).await {
                    Ok(log) => log,
                    Err(error) => {
                        found.missed |= !(earlier && gone(&error));
                        continue;
                    }
                };
                found.read += 1;
                let complete = !cut && log.len() < LOG_BYTES / 2;
                let (name, phrases) = (name.clone(), phrases.to_vec());
                let scan = work::heavy(move || (permission_lines(&log, &name, source, &phrases), reaches_back(&log, started)));
                let (lines, reaches_back) = scan.await.unwrap_or_default();
                found.whole &= !first || earlier || (!cut && (reaches_back || since.is_some()));
                found.lines.extend(lines);
                if complete {
                    break;
                }
            }
        }
    }
    found.whole &= found.read > 0 && !found.missed;
    found
}
