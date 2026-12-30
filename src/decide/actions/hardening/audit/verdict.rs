use std::collections::BTreeSet;

use super::syscalls::BLOCKED_SYSCALLS;
use crate::decide::actions::hardening::observed::setuid_tool;
use crate::tools::paths::{TMP, on_volume, under};
use crate::tools::posture::{Check, ContainerEvidence, DEFAULT_CAPABILITIES, Posture, Workload};

pub enum Extra {
    Nothing,
    AddBack(BTreeSet<String>),
}

pub struct Refusal {
    pub reason: String,
    pub waiting: bool,
}

impl Refusal {
    fn because(reason: String) -> Refusal {
        Refusal { reason, waiting: false }
    }

    fn wait(reason: String) -> Refusal {
        Refusal { reason, waiting: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    Off,
    Writes,
    Page,
}

pub fn verdict(check: Check, who: &str, posture: &Posture, evidence: Option<&ContainerEvidence>, look: Look) -> Result<Extra, Refusal> {
    let case = Case { who, posture, evidence, look };
    match check {
        Check::Seccomp => case.seccomp(),
        Check::RunAsNonRoot => case.run_as_non_root(),
        Check::PrivilegeEscalation => case.privilege_escalation(),
        Check::Capabilities => case.capabilities(),
        Check::AddedCapabilities => case.added_capabilities(),
        Check::ReadOnlyRoot => case.read_only_root(),
        other => Err(Refusal::because(format!("{} needs an analyst", other.title()))),
    }
}

struct Case<'a> {
    who: &'a str,
    posture: &'a Posture,
    evidence: Option<&'a ContainerEvidence>,
    look: Look,
}

impl Case<'_> {
    fn seccomp(&self) -> Result<Extra, Refusal> {
        let who = self.who;
        if let Some(kind) = &self.posture.seccomp {
            return Err(Refusal::because(format!("{who} uses the seccomp profile {kind}")));
        }
        let found = complete(who, self.evidence)?;
        if found.syscalls.is_empty() {
            return Err(Refusal::wait(format!("the runtime profile of {who} lists no syscalls")));
        }
        let blocked: Vec<&str> = found.syscalls.iter().map(String::as_str).filter(|call| BLOCKED_SYSCALLS.contains(call)).collect();
        if !blocked.is_empty() {
            return Err(Refusal::because(format!("{who} calls {}, which RuntimeDefault blocks", blocked.join(", "))));
        }
        Ok(Extra::Nothing)
    }

    fn run_as_non_root(&self) -> Result<Extra, Refusal> {
        let who = self.who;
        if self.posture.run_as_non_root == Some(false) {
            return Err(Refusal::because(format!("{who} sets runAsNonRoot to false")));
        }
        match self.posture.run_as_user {
            Some(user) if user > 0 => Ok(Extra::Nothing),
            Some(_) => Err(Refusal::because(format!("{who} runs as user 0"))),
            None => Err(Refusal::because(format!("{who} sets no runAsUser, so the image decides whether it runs as root"))),
        }
    }

    fn privilege_escalation(&self) -> Result<Extra, Refusal> {
        let (who, posture) = (self.who, self.posture);
        if posture.allow_privilege_escalation == Some(true) {
            return Err(Refusal::because(format!("{who} sets allowPrivilegeEscalation to true")));
        }
        if posture.privileged {
            return Err(Refusal::because(format!("{who} runs privileged")));
        }
        if posture.added.iter().any(|capability| capability == "SYS_ADMIN") {
            return Err(Refusal::because(format!("{who} adds SYS_ADMIN")));
        }
        let found = complete(who, self.evidence)?;
        if let Some(tool) = setuid_tool(&found.execs) {
            return Err(Refusal::because(format!("{who} runs {tool}, which needs to gain privileges")));
        }
        let non_root = posture.run_as_user.is_some_and(|user| user > 0) || posture.run_as_non_root == Some(true);
        if non_root && !found.capabilities.is_empty() {
            let used: Vec<&str> = found.capabilities.iter().map(String::as_str).collect();
            return Err(Refusal::because(format!("{who} uses the capabilities {} without running as root", used.join(", "))));
        }
        Ok(Extra::Nothing)
    }

    fn capabilities(&self) -> Result<Extra, Refusal> {
        let (who, posture) = (self.who, self.posture);
        if posture.privileged {
            return Err(Refusal::because(format!("{who} runs privileged")));
        }
        let found = complete(who, self.evidence)?;
        if inert(posture) {
            return Ok(Extra::Nothing);
        }
        let foreign: Vec<&str> =
            found.capabilities.iter().map(String::as_str).filter(|capability| !DEFAULT_CAPABILITIES.contains(capability) && !posture.added.iter().any(|added| added == capability)).collect();
        if !foreign.is_empty() {
            return Err(Refusal::because(format!("{who} uses {}, which is neither a default nor an added capability", foreign.join(", "))));
        }
        let add_back: BTreeSet<String> = found
            .capabilities
            .iter()
            .filter(|capability| DEFAULT_CAPABILITIES.contains(&capability.as_str()) && !posture.added.contains(capability))
            .cloned()
            .collect();
        Ok(Extra::AddBack(add_back))
    }

    fn added_capabilities(&self) -> Result<Extra, Refusal> {
        let (who, posture) = (self.who, self.posture);
        if inert(posture) {
            return Ok(Extra::Nothing);
        }
        Err(Refusal::because(format!("{who} adds {} and may gain them because it does not run as a non-root user without privilege escalation", posture.added.join(", "))))
    }

    fn read_only_root(&self) -> Result<Extra, Refusal> {
        let (who, posture) = (self.who, self.posture);
        if posture.read_only_root == Some(false) {
            return Err(Refusal::because(format!("{who} sets readOnlyRootFilesystem to false")));
        }
        match self.look {
            Look::Page => return Ok(Extra::Nothing),
            Look::Off => return Err(Refusal::because(format!("only a trial that looks into {who} shows what a read-only root breaks"))),
            Look::Writes => {}
        }
        let found = complete(who, self.evidence)?;
        if !found.files {
            return Err(Refusal::wait(format!("the runtime profile of {who} lists no files")));
        }
        if let Some(path) = found.writes.iter().find(|path| !on_volume(path, &posture.mounts) && !under(path, TMP)) {
            return Err(Refusal::because(format!("{who} writes to {path}, which is not on a volume")));
        }
        Ok(Extra::Nothing)
    }
}

pub fn token_verdict(workload: &Workload, containers: &[(String, Option<&ContainerEvidence>)]) -> Result<(), Refusal> {
    let key = workload.key();
    for (name, evidence) in containers {
        let found = complete(&format!("{name} in {key}"), *evidence)?;
        if found.token {
            return Err(Refusal::because(format!("{name} in {key} reads its service account token")));
        }
        match found.calls_api {
            Some(false) => {}
            Some(true) => return Err(Refusal::because(format!("{name} in {key} talks to the Kubernetes API"))),
            None => return Err(Refusal::because("the Kubernetes API addresses could not be read".into())),
        }
        if !found.files {
            return Err(Refusal::wait(format!("the runtime profile of {name} in {key} lists no files")));
        }
    }
    Ok(())
}

fn complete<'e>(who: &str, evidence: Option<&'e ContainerEvidence>) -> Result<&'e ContainerEvidence, Refusal> {
    match evidence {
        None => Err(Refusal::wait(format!("no runtime profile of {who} exists yet"))),
        Some(found) if !found.complete => Err(Refusal::wait(format!("the runtime profile of {who} is not complete yet"))),
        Some(found) => Ok(found),
    }
}

fn inert(posture: &Posture) -> bool {
    posture.run_as_user.is_some_and(|user| user > 0) && posture.allow_privilege_escalation == Some(false) && !posture.privileged
}
