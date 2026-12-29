use std::collections::BTreeSet;

use anyhow::Result;

use super::TMP;
use crate::decide::actions::hardening::observed::{SYSTEM_PATHS, setuid_tool, under};
use crate::tools::posture::{Check, ContainerEvidence, DEFAULT_CAPABILITIES, Posture, Workload};

const KUBELET_FILES: [&str; 4] = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/termination-log"];

const BLOCKED_SYSCALLS: [&str; 62] = [
    "_sysctl",
    "acct",
    "add_key",
    "bpf",
    "clock_adjtime",
    "clock_settime",
    "create_module",
    "delete_module",
    "finit_module",
    "fsconfig",
    "fsmount",
    "fsopen",
    "fspick",
    "get_kernel_syms",
    "get_mempolicy",
    "init_module",
    "io_uring_enter",
    "io_uring_register",
    "io_uring_setup",
    "ioperm",
    "iopl",
    "kcmp",
    "kexec_file_load",
    "kexec_load",
    "keyctl",
    "lookup_dcookie",
    "mbind",
    "mount",
    "mount_setattr",
    "move_mount",
    "move_pages",
    "name_to_handle_at",
    "nfsservctl",
    "open_by_handle_at",
    "open_tree",
    "perf_event_open",
    "pivot_root",
    "process_vm_readv",
    "process_vm_writev",
    "ptrace",
    "query_module",
    "quotactl",
    "quotactl_fd",
    "reboot",
    "request_key",
    "set_mempolicy",
    "setns",
    "settimeofday",
    "stime",
    "swapoff",
    "swapon",
    "syslog",
    "sysfs",
    "umount",
    "umount2",
    "unshare",
    "uselib",
    "userfaultfd",
    "ustat",
    "vhangup",
    "vm86",
    "vm86old",
];

pub enum Extra {
    Nothing,
    AddBack(BTreeSet<String>),
    Tmp,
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

pub fn complete<'e>(who: &str, evidence: Option<&'e ContainerEvidence>) -> Result<&'e ContainerEvidence, Refusal> {
    match evidence {
        None => Err(Refusal::wait(format!("no runtime profile of {who} exists yet"))),
        Some(found) if !found.complete => Err(Refusal::wait(format!("the runtime profile of {who} is not complete yet"))),
        Some(found) => Ok(found),
    }
}

pub fn verdict(check: Check, who: &str, posture: &Posture, evidence: Option<&ContainerEvidence>) -> Result<Extra, Refusal> {
    match check {
        Check::Seccomp => {
            if let Some(kind) = &posture.seccomp {
                return Err(Refusal::because(format!("{who} uses the seccomp profile {kind}")));
            }
            let found = complete(who, evidence)?;
            if found.syscalls.is_empty() {
                return Err(Refusal::wait(format!("the runtime profile of {who} lists no syscalls")));
            }
            let blocked: Vec<&str> = found.syscalls.iter().map(String::as_str).filter(|call| BLOCKED_SYSCALLS.contains(call)).collect();
            if !blocked.is_empty() {
                return Err(Refusal::because(format!("{who} calls {}, which RuntimeDefault blocks", blocked.join(", "))));
            }
            Ok(Extra::Nothing)
        }
        Check::RunAsNonRoot => {
            if posture.run_as_non_root == Some(false) {
                return Err(Refusal::because(format!("{who} sets runAsNonRoot to false")));
            }
            match posture.run_as_user {
                Some(user) if user > 0 => Ok(Extra::Nothing),
                Some(_) => Err(Refusal::because(format!("{who} runs as user 0"))),
                None => Err(Refusal::because(format!("{who} sets no runAsUser, so the image decides whether it runs as root"))),
            }
        }
        Check::PrivilegeEscalation => {
            if posture.allow_privilege_escalation == Some(true) {
                return Err(Refusal::because(format!("{who} sets allowPrivilegeEscalation to true")));
            }
            if posture.privileged {
                return Err(Refusal::because(format!("{who} runs privileged")));
            }
            if posture.added.iter().any(|capability| capability == "SYS_ADMIN") {
                return Err(Refusal::because(format!("{who} adds SYS_ADMIN")));
            }
            let found = complete(who, evidence)?;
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
        Check::Capabilities => {
            if posture.privileged {
                return Err(Refusal::because(format!("{who} runs privileged")));
            }
            let found = complete(who, evidence)?;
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
        Check::AddedCapabilities if inert(posture) => Ok(Extra::Nothing),
        Check::AddedCapabilities => Err(Refusal::because(format!("{who} adds {} and may gain them because it does not run as a non-root user without privilege escalation", posture.added.join(", ")))),
        Check::ReadOnlyRoot => {
            if posture.read_only_root == Some(false) {
                return Err(Refusal::because(format!("{who} sets readOnlyRootFilesystem to false")));
            }
            let found = complete(who, evidence)?;
            let unmounted: Vec<&String> = found.writes.iter().filter(|path| !on_volume(path, &posture.mounts)).collect();
            if let Some(path) = unmounted.iter().find(|path| !under(path, TMP)) {
                return Err(Refusal::because(format!("{who} writes to {path}, which is not on a volume")));
            }
            Ok(if unmounted.is_empty() { Extra::Nothing } else { Extra::Tmp })
        }
        other => Err(Refusal::because(format!("{} needs an analyst", other.title()))),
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
    }
    Ok(())
}

fn inert(posture: &Posture) -> bool {
    posture.run_as_user.is_some_and(|user| user > 0) && posture.allow_privilege_escalation == Some(false) && !posture.privileged
}

fn on_volume(path: &str, mounts: &[String]) -> bool {
    SYSTEM_PATHS.iter().any(|directory| under(path, directory)) || KUBELET_FILES.contains(&path) || mounts.iter().any(|mount| under(path, mount))
}

pub fn covers_tmp(posture: &Posture) -> bool {
    posture.mounts.iter().any(|mount| under(TMP, mount))
}
