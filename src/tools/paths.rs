pub const SYSTEM_PATHS: [&str; 3] = ["/dev", "/proc", "/sys"];
pub const TMP: &str = "/tmp";
const KUBELET_FILES: [&str; 4] = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf", "/dev/termination-log"];

pub fn under(path: &str, directory: &str) -> bool {
    let directory = directory.trim_end_matches('/');
    directory.is_empty() || path == directory || path.strip_prefix(directory).is_some_and(|rest| rest.starts_with('/'))
}

pub fn on_volume(path: &str, mounts: &[String]) -> bool {
    SYSTEM_PATHS.iter().any(|directory| under(path, directory)) || KUBELET_FILES.contains(&path) || mounts.iter().any(|mount| under(path, mount))
}
