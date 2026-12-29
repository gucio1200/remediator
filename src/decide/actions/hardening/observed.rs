pub const SYSTEM_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];

const SETUID_TOOLS: [&str; 25] = [
    "bbsuid",
    "chage",
    "chfn",
    "chsh",
    "dbus-daemon-launch-helper",
    "doas",
    "expiry",
    "fusermount",
    "fusermount3",
    "gpasswd",
    "ksu",
    "newgidmap",
    "newgrp",
    "newuidmap",
    "pam_extrausers_chkpwd",
    "pam_timestamp_check",
    "passwd",
    "ping",
    "pkexec",
    "s6-overlay-suexec",
    "su",
    "sudo",
    "unix2_chkpwd",
    "unix_chkpwd",
    "userhelper",
];

pub fn setuid_tool<'e>(execs: impl IntoIterator<Item = &'e String>) -> Option<&'e str> {
    execs.into_iter().find_map(|exec| {
        let program = exec.split_whitespace().next()?;
        let name = program.rsplit('/').next()?;
        SETUID_TOOLS.contains(&name).then_some(name)
    })
}

pub fn under(path: &str, directory: &str) -> bool {
    let directory = directory.trim_end_matches('/');
    directory.is_empty() || path == directory || path.strip_prefix(directory).is_some_and(|rest| rest.starts_with('/'))
}
