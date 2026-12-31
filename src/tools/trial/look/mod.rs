pub mod image;
mod writes;

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use futures::future::join_all;
use k8s_openapi::api::core::v1::{Container, EphemeralContainer, SecurityContext};
use serde::{Deserialize, Serialize};
use tokio::time::sleep;

use super::status::Identity;
use crate::api::{Page, TrialWrites};
use crate::tools::{page, work};

pub const COMMAND: &str = "look";
pub const PREFIX: &str = "trial-look-";
const WRITES: &str = "writes";
const PROCESS: &str = "/proc/1";
const SETTLE: Duration = Duration::from_secs(5);
const VERSION: u32 = 1;

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub address: String,
    #[serde(default)]
    pub pages: Vec<Page>,
    #[serde(default)]
    pub writes: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub look: u32,
    #[serde(default)]
    pub pages: Vec<Page>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writes: Option<TrialWrites>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filled: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

pub fn read(log: &str) -> Option<Report> {
    log.lines().rev().filter_map(|line| serde_json::from_str::<Report>(line).ok()).find(|report| report.look == VERSION)
}

pub fn helper(index: usize, container: &Container, identity: Option<Identity>, image: &str, plan: &Plan) -> Result<EphemeralContainer> {
    let own = container.security_context.clone().unwrap_or_default();
    Ok(EphemeralContainer {
        name: format!("{PREFIX}{index}"),
        image: Some(image.to_string()),
        args: Some(vec![COMMAND.into(), serde_json::to_string(plan).context("write the plan of the look")?]),
        target_container_name: Some(container.name.clone()),
        security_context: Some(SecurityContext {
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            run_as_user: identity.map(|identity| identity.user).or(own.run_as_user),
            run_as_group: identity.map(|identity| identity.group).or(own.run_as_group),
            ..own
        }),
        ..EphemeralContainer::default()
    })
}

pub async fn run(args: &[String]) -> Result<()> {
    let report = match args {
        [mode] if mode == image::COPY => return work::heavy(image::copy).await?,
        [mode, paths @ ..] if mode == image::ASK => {
            let paths = paths.to_vec();
            work::heavy(move || image::ask(&paths)).await??
        }
        [mode, recorded @ ..] if mode == WRITES => {
            let recorded = recorded.to_vec();
            let found = work::heavy(move || own_writes(Path::new(PROCESS), &recorded)).await??;
            Report { look: VERSION, writes: Some(found), ..Report::default() }
        }
        [plan] => look(&serde_json::from_str(plan).context("the plan of the look is not valid")?).await,
        _ => bail!("usage: remediator {COMMAND} <PLAN | {WRITES} PATH... | {} | {} PATH...>", image::COPY, image::ASK),
    };
    println!("{}", serde_json::to_string(&report).context("write the report")?);
    Ok(())
}

async fn look(plan: &Plan) -> Report {
    let mut report = Report { look: VERSION, ..Report::default() };
    match page::client() {
        Ok(http) => report.pages = join_all(plan.pages.iter().map(|wanted| page::open(&http, &plan.address, wanted))).await,
        Err(error) => report.problem = Some(format!("{error:#}")),
    }
    if plan.writes {
        sleep(SETTLE).await;
        let recorded = plan.recorded.clone();
        match work::heavy(move || app_writes(Path::new(PROCESS), &recorded)).await.and_then(|found| found) {
            Ok(found) => report.writes = Some(found),
            Err(error) => report.problem = Some(format!("{error:#}")),
        }
    }
    report
}

fn own_writes(process: &Path, recorded: &[String]) -> Result<TrialWrites> {
    let mounts = std::fs::read_to_string(process.join("mountinfo")).context("read the mount points of the app")?;
    writes::walk(&process.join("root"), &writes::mounts(&mounts), recorded)
}

fn app_writes(process: &Path, recorded: &[String]) -> Result<TrialWrites> {
    writes::shared(process)?;
    let Some(target) = writes::target(process)? else {
        return own_writes(process, recorded);
    };
    let output = Command::new("/proc/self/exe").args([COMMAND, WRITES]).args(recorded).uid(target.user).gid(target.group).output().context("look as the user of the app")?;
    let report = read(&String::from_utf8_lossy(&output.stdout));
    report.and_then(|report| report.writes).context("the files of the app are not readable for its own user")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_helper_runs_as_the_app_and_gains_nothing() {
        let container: Container = serde_json::from_value(json!({
            "name": "app", "image": "app", "volumeMounts": [{"name": "data", "mountPath": "/data"}], "env": [{"name": "KEY", "value": "secret"}],
            "securityContext": {"runAsUser": 0, "allowPrivilegeEscalation": true, "capabilities": {"drop": ["NET_RAW"]}}
        }))
        .unwrap();
        let plan = Plan { address: "10.0.0.7".into(), pages: vec![Page { port: 80, path: "/".into(), ..Page::default() }], writes: true, recorded: vec!["/var/tmp/x".into()] };
        let helper = helper(2, &container, Some(Identity { user: 1000, group: 100 }), "operator", &plan).unwrap();
        let args = json!([COMMAND, serde_json::to_string(&plan).unwrap()]);
        let expected = json!({
            "name": "trial-look-2", "image": "operator", "args": args, "targetContainerName": "app",
            "securityContext": {"runAsUser": 1000, "runAsGroup": 100, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": {"drop": ["NET_RAW"]}}
        });
        assert_eq!(serde_json::to_value(&helper).unwrap(), expected);
        assert_eq!(serde_json::from_str::<Plan>(helper.args.unwrap()[1].as_str()).unwrap(), plan);
    }

    #[test]
    fn the_last_report_in_the_log_counts() {
        assert_eq!(read(""), None);
        assert_eq!(read("{\"look\":2}\nnoise\n"), None);
        let report = Report { look: VERSION, problem: Some("late".into()), ..Report::default() };
        let log = format!("{{\"look\":1}}\n{}\n{{\"level\":\"INFO\"}}\n", serde_json::to_string(&report).unwrap());
        assert_eq!(read(&log), Some(report));
    }

    #[tokio::test]
    async fn a_pod_that_hides_its_app_is_reported() {
        let own = app_writes(Path::new("/proc/self"), &[]).unwrap_err();
        assert_eq!(own.to_string(), "the pod does not show the processes of the app");
        assert!(run(&[]).await.is_err());
        assert!(run(&["{".to_string()]).await.is_err());
    }
}
