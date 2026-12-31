use std::collections::BTreeSet;
use std::fs::{self, DirEntry, Metadata};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

use crate::api::TrialWrites;
use crate::tools::paths::{ROOT_FILES, under};

const MARKS: [&str; 2] = ["dev/fd", "dev/null"];
const HARMLESS_DIRECTORY: &str = "__pycache__";
const HARMLESS_SUFFIX: &str = ".pyc";
pub const DEPTH: usize = 128;
const LISTED: usize = 20;
const LINKS: usize = 40;
const WILDCARDS: [char; 2] = ['*', '\u{22EF}'];
const LIMIT: Duration = Duration::from_secs(40);

type Stamp = (i64, i64);

fn modified(metadata: &Metadata) -> Stamp {
    (metadata.mtime(), metadata.mtime_nsec())
}

fn changed(metadata: &Metadata) -> Stamp {
    (metadata.ctime(), metadata.ctime_nsec())
}

fn unescaped(field: &str) -> String {
    let mut out = Vec::with_capacity(field.len());
    let bytes = field.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let code = (bytes[index] == b'\\').then(|| field.get(index + 1..index + 4)).flatten().and_then(|octal| u8::from_str_radix(octal, 8).ok());
        match code {
            Some(byte) => {
                out.push(byte);
                index += 4;
            }
            None => {
                out.push(bytes[index]);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn mounts(mountinfo: &str) -> BTreeSet<String> {
    mountinfo.lines().filter_map(|line| line.split(' ').nth(4)).map(unescaped).filter(|path| path != "/").collect()
}

struct Walk<'a> {
    root: &'a Path,
    mounts: &'a BTreeSet<String>,
    began: Stamp,
    until: Instant,
    found: TrialWrites,
}

enum Landing {
    Elsewhere,
    Directory(String),
}

#[derive(Default)]
struct Seen {
    brought: bool,
    directories: Vec<String>,
    files: Vec<String>,
}

pub fn harmless(name: &str) -> bool {
    name == HARMLESS_DIRECTORY || name.ends_with(HARMLESS_SUFFIX)
}

pub fn child(parent: &str, name: &str) -> String {
    if parent == "/" { format!("/{name}") } else { format!("{parent}/{name}") }
}

pub fn hollow(metadata: &Metadata) -> bool {
    metadata.is_file() && metadata.len() == 0
}

pub fn filled(root: &Path, mounts: &BTreeSet<String>, path: &str, since: Option<Stamp>, depth: usize) -> bool {
    let entries = match fs::read_dir(root.join(path.trim_start_matches('/'))) {
        Ok(entries) => entries,
        Err(error) => return error.kind() != ErrorKind::NotFound,
    };
    let counts = |entry: DirEntry| {
        let name = entry.file_name().to_string_lossy().into_owned();
        let inner = child(path, &name);
        match entry.metadata() {
            _ if harmless(&name) || mounts.contains(&inner) => false,
            Ok(metadata) if metadata.is_dir() => filled(root, mounts, &inner, since, depth + 1),
            Ok(metadata) => !hollow(&metadata) && since.is_none_or(|since| changed(&metadata) <= since),
            Err(_) => true,
        }
    };
    depth > DEPTH || entries.flatten().any(counts)
}

fn steps(path: &Path) -> Vec<String> {
    let mut steps: Vec<String> = path.components().filter(|part| matches!(part, Component::Normal(_) | Component::ParentDir)).map(|part| part.as_os_str().to_string_lossy().into_owned()).collect();
    steps.reverse();
    steps
}

impl Walk<'_> {
    fn real(&self, path: &str) -> PathBuf {
        self.root.join(path.trim_start_matches('/'))
    }

    fn landing(&self, path: &str) -> Option<Landing> {
        let (mut at, mut rest, mut links) = ("/".to_string(), steps(Path::new(path)), 0);
        while let Some(name) = rest.pop() {
            if name == ".." {
                at.truncate(at.rfind('/').unwrap_or_default().max(1));
                continue;
            }
            if name.contains(WILDCARDS) {
                break;
            }
            let inner = child(&at, &name);
            if self.mounts.contains(&inner) {
                return (!ROOT_FILES.contains(&inner.as_str())).then_some(Landing::Elsewhere);
            }
            let metadata = match fs::symlink_metadata(self.real(&inner)) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == ErrorKind::NotFound && rest.is_empty() => break,
                Err(error) if error.kind() == ErrorKind::NotFound => return Some(Landing::Directory(inner)),
                Err(_) => return None,
            };
            if metadata.is_dir() {
                at = inner;
            } else if metadata.is_symlink() {
                links += 1;
                let target = fs::read_link(self.real(&inner)).ok().filter(|_| links <= LINKS)?;
                if target.is_absolute() {
                    at = "/".into();
                }
                rest.extend(steps(&target));
            } else if !metadata.is_file() || changed(&metadata) > self.began {
                return Some(Landing::Elsewhere);
            } else {
                break;
            }
        }
        let shared = at == "/" || filled(self.root, self.mounts, &at, Some(self.began), 0);
        (!shared).then_some(Landing::Directory(at))
    }

    fn follow(&self, recorded: &[String], seen: &mut Seen) -> Vec<String> {
        let mut followed = Vec::new();
        for path in recorded.iter().take_while(|_| Instant::now() <= self.until) {
            match self.landing(path) {
                Some(Landing::Directory(directory)) if !seen.files.iter().any(|file| under(file, &directory)) => seen.directories.push(directory),
                Some(Landing::Elsewhere) => {}
                _ => continue,
            }
            followed.push(path.clone());
        }
        followed
    }

    fn visit(&mut self, path: &str, metadata: &Metadata, depth: usize) -> Seen {
        let mut seen = Seen::default();
        let written = modified(metadata) > self.began;
        if depth > DEPTH || Instant::now() > self.until {
            self.found.complete = false;
            return seen;
        }
        let Ok(entries) = fs::read_dir(self.real(path)) else {
            let touched = written || changed(metadata) > self.began;
            return Seen { brought: true, files: touched.then(|| path.to_string()).into_iter().collect(), ..Seen::default() };
        };
        let mut explained = false;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let inner = child(path, &name);
            if self.mounts.contains(&inner) {
                continue;
            }
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(_) => {
                    explained = true;
                    continue;
                }
            };
            let fresh = modified(&metadata) > self.began;
            if harmless(&name) {
                seen.brought |= changed(&metadata) <= self.began;
                explained |= fresh;
                continue;
            }
            if metadata.is_dir() {
                let below = self.visit(&inner, &metadata, depth + 1);
                explained |= fresh && !below.brought;
                seen.brought |= below.brought;
                seen.directories.extend(below.directories);
                seen.files.extend(below.files);
            } else {
                let new = changed(&metadata) > self.began;
                seen.brought |= !new && !hollow(&metadata);
                explained |= new;
                if new {
                    seen.files.push(inner);
                }
            }
        }
        let entered = written || (changed(metadata) > self.began && !seen.files.is_empty());
        if entered && !seen.brought {
            return Seen { directories: vec![path.to_string()], ..Seen::default() };
        }
        if written && !explained {
            seen.files.push(path.to_string());
        }
        seen
    }
}

fn listed(found: Vec<String>, complete: &mut bool) -> Vec<String> {
    let mut found: Vec<String> = found.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    *complete &= found.len() <= LISTED;
    found.truncate(LISTED);
    found
}

fn topmost(found: &[String]) -> Vec<String> {
    found.iter().filter(|path| !found.iter().any(|other| other != *path && under(path, other))).cloned().collect()
}

pub fn walk(root: &Path, mounts: &BTreeSet<String>, recorded: &[String]) -> Result<TrialWrites> {
    let began = MARKS.iter().find_map(|mark| fs::symlink_metadata(root.join(mark)).ok()).map(|metadata| modified(&metadata)).context("nothing shows when the container started")?;
    let top = fs::symlink_metadata(root.join(".")).context("read the root directory of the container")?;
    let mut walk = Walk { root, mounts, began, until: Instant::now() + LIMIT, found: TrialWrites { complete: true, ..TrialWrites::default() } };
    let mut seen = walk.visit("/", &top, 0);
    let written = |path: &&str| fs::symlink_metadata(walk.real(path)).is_ok_and(|metadata| modified(&metadata) > began);
    seen.files.extend(ROOT_FILES.into_iter().filter(written).map(String::from));
    let followed = walk.follow(recorded, &mut seen);
    let mut complete = walk.found.complete;
    let (directories, files) = (listed(topmost(&seen.directories), &mut complete), listed(seen.files, &mut complete));
    Ok(TrialWrites { directories, files, followed, complete })
}

pub struct Target {
    pub user: u32,
    pub group: u32,
}

pub fn target(process: &Path) -> Result<Option<Target>> {
    match fs::read_dir(process.join("root")) {
        Ok(_) => Ok(None),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            let status = fs::read_to_string(process.join("status")).context("read the user of the app")?;
            let id = |field: &str| status.lines().find_map(|line| line.strip_prefix(field)?.split_whitespace().nth(1)?.parse().ok());
            Ok(Some(Target { user: id("Uid:").context("the user of the app is unknown")?, group: id("Gid:").context("the group of the app is unknown")? }))
        }
        Err(error) => Err(error).context("read the files of the app"),
    }
}

pub fn shared(process: &Path) -> Result<()> {
    let own = fs::metadata("/proc/self/root/.").context("read the own root directory")?;
    match fs::metadata(process.join("root/.")) {
        Ok(other) if (other.dev(), other.ino()) == (own.dev(), own.ino()) => bail!("the pod does not show the processes of the app"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{File, FileTimes, create_dir_all, write};
    use std::os::unix::fs::symlink;
    use std::thread::sleep;

    use super::*;

    const STEP: Duration = Duration::from_millis(20);

    struct Image {
        root: tempfile::TempDir,
    }

    impl Image {
        fn new(files: &[&str], directories: &[&str]) -> Image {
            Image::linked(files, directories, &[])
        }

        fn linked(files: &[&str], directories: &[&str], links: &[(&str, &str)]) -> Image {
            let root = tempfile::tempdir().unwrap();
            for directory in directories.iter().chain(&["dev"]) {
                create_dir_all(root.path().join(directory)).unwrap();
            }
            for file in files {
                let path = root.path().join(file);
                create_dir_all(path.parent().unwrap()).unwrap();
                write(path, "image").unwrap();
            }
            for (link, target) in links {
                symlink(target, root.path().join(link)).unwrap();
            }
            sleep(STEP);
            symlink("/proc/self/fd", root.path().join("dev/fd")).unwrap();
            sleep(STEP);
            Image { root }
        }

        fn write(&self, path: &str) {
            let path = self.root.path().join(path);
            create_dir_all(path.parent().unwrap()).unwrap();
            write(path, "app").unwrap();
        }

        fn followed(&self, mounts: &[&str], recorded: &[&str]) -> TrialWrites {
            let mounts = mounts.iter().map(|path| path.to_string()).chain(["/dev".to_string()]).collect();
            let found = walk(self.root.path(), &mounts, &names(recorded)).unwrap();
            assert!(found.complete);
            found
        }

        fn found(&self, mounts: &[&str]) -> (Vec<String>, Vec<String>) {
            let found = self.followed(mounts, &[]);
            (found.directories, found.files)
        }
    }

    fn names(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| path.to_string()).collect()
    }

    #[test]
    fn an_app_that_writes_nothing_has_nothing_to_cover() {
        let image = Image::new(&["app/server.js", "etc/passwd"], &["tmp"]);
        assert_eq!(image.found(&[]), (names(&[]), names(&[])));
    }

    #[test]
    fn a_directory_without_files_of_the_image_can_be_replaced_by_an_empty_volume() {
        let image = Image::new(&["app/server.js", "app/config/settings.yaml"], &["tmp", "run/lock"]);
        image.write("app/config/logs/app.log");
        image.write("tmp/upload");
        image.write("run/app.pid");
        assert_eq!(image.found(&["/app/config/settings.yaml"]), (names(&["/app/config", "/run", "/tmp"]), names(&[])));
        assert_eq!(image.found(&[]).0, names(&["/app/config/logs", "/run", "/tmp"]));
    }

    #[test]
    fn a_file_next_to_files_of_the_image_cannot_be_covered() {
        let image = Image::new(&["etc/passwd", "etc/group", "app/server.js"], &[]);
        image.write("etc/passwd");
        image.write("app/state.db");
        image.write("app/cache/one/two");
        assert_eq!(image.found(&[]), (names(&["/app/cache"]), names(&["/app/state.db", "/etc/passwd"])));
    }

    #[test]
    fn a_list_that_does_not_fit_is_not_complete() {
        for (count, complete) in [(LISTED, true), (LISTED + 1, false)] {
            let image = Image::new(&["app/server.js"], &[]);
            (0..count).for_each(|number| image.write(&format!("data-{number}/state")));
            let found = walk(image.root.path(), &["/dev".to_string()].into(), &[]).unwrap();
            assert_eq!((found.directories.len(), found.complete), (LISTED, complete));
        }
    }

    #[test]
    fn a_removed_temporary_file_still_counts() {
        let image = Image::new(&["app/server.js"], &["tmp"]);
        for path in ["tmp/x", "app/y"] {
            image.write(path);
            fs::remove_file(image.root.path().join(path)).unwrap();
        }
        assert_eq!(image.found(&[]), (names(&["/tmp"]), names(&["/app"])));
    }

    fn date_back(path: &Path) {
        let past = std::time::SystemTime::now() - Duration::from_secs(86_400);
        File::open(path).unwrap().set_times(FileTimes::new().set_modified(past)).unwrap();
    }

    #[test]
    fn a_file_with_an_old_date_is_still_written() {
        let image = Image::new(&["app/server.js", "app/share/index.html", "app/share/defaults.json"], &["data"]);
        image.write("data/copied");
        image.write("app/old");
        for path in ["data/copied", "data", "app/old", "app/share/defaults.json"] {
            date_back(&image.root.path().join(path));
        }
        assert_eq!(image.found(&[]), (names(&["/data"]), names(&["/app/old", "/app/share/defaults.json"])));
    }

    #[test]
    fn an_empty_file_of_the_image_is_no_loss() {
        let image = Image::new(&["app/server.js"], &["app/cache"]);
        File::create(image.root.path().join("app/cache/.keep")).unwrap();
        date_back(&image.root.path().join("app/cache/.keep"));
        image.write("app/cache/thumb");
        assert_eq!(image.found(&[]), (names(&["/app/cache"]), names(&[])));
    }

    #[test]
    fn a_write_below_does_not_hide_one_beside() {
        let image = Image::new(&["app/server.js", "app/lib/index.js"], &[]);
        image.write("app/lib/cache/x");
        image.write("app/y");
        fs::remove_file(image.root.path().join("app/y")).unwrap();
        assert_eq!(image.found(&[]), (names(&["/app/lib/cache"]), names(&["/app"])));
    }

    #[test]
    fn compiled_python_files_and_volumes_do_not_count() {
        let image = Image::new(&["app/main.py", "data/seed"], &["config"]);
        image.write("app/__pycache__/main.cpython-314.pyc");
        image.write("data/new");
        image.write("config/state");
        assert_eq!(image.found(&["/data", "/config"]), (names(&[]), names(&[])));
    }

    #[test]
    fn a_recorded_path_is_followed_to_where_the_write_lands() {
        let links = [("var/log/app/error.log", "/dev/stderr"), ("var/run", "/run"), ("app/cache", "../var/cache/app"), ("app/data", "/data/app"), ("app/loop", "loop")];
        let image = Image::linked(&["app/server.js", "app/lib/index.js"], &["var/tmp", "var/log/app", "var/spool", "srv", "home"], &links);
        let (volume, cannot): (Option<&[&str]>, Option<&[&str]>) = (Some(&[]), None);
        let cases = [
            ("/var/log/app/error.log", volume),
            ("/data/state", volume),
            ("/app/data/state", volume),
            ("/app/logs/access.log", volume),
            ("/var/tmp/etilqs_1", Some(&["/var/tmp"])),
            ("/var/spool/x", Some(&["/var/spool"])),
            ("/var/run/app.pid", Some(&["/run"])),
            ("/app/cache/thumbs/1", Some(&["/var/cache"])),
            ("/srv/../var/tmp/x", Some(&["/var/tmp"])),
            ("/home/app/.cache/fonts", Some(&["/home/app"])),
            ("/srv/\u{22EF}/x", Some(&["/srv"])),
            ("/srv/app-*/x", Some(&["/srv"])),
            ("/var/log/app/access.log", cannot),
            ("/app/server.js", cannot),
            ("/app/state.db", cannot),
            ("/app/\u{22EF}/x", cannot),
            ("/app/loop/x", cannot),
            ("/state.db", cannot),
            ("/*", cannot),
        ];
        for (path, lands) in cases {
            let found = image.followed(&["/data", "/app/logs"], &[path]);
            let expected = TrialWrites { directories: names(lands.unwrap_or_default()), files: Vec::new(), followed: names(&[path][..lands.iter().len()]), complete: true };
            assert_eq!(found, expected, "{path}");
        }
    }

    #[test]
    fn a_recorded_path_adds_to_what_the_look_finds_itself() {
        let expected = TrialWrites { directories: names(&["/srv", "/tmp"]), files: names(&["/etc/passwd"]), followed: names(&["/srv/two", "/etc/passwd", "/tmp/y"]), complete: true };
        for files in [&["app/server.js", "etc/passwd"][..], &["app/server.js", "etc/passwd", "etc/fstab"]] {
            let image = Image::new(files, &["srv/one", "tmp"]);
            for path in ["srv/one/state", "etc/passwd", "tmp/x"] {
                image.write(path);
            }
            assert_eq!(image.followed(&[], &["/srv/two", "/etc/passwd", "/etc/group", "/tmp/y"]), expected, "{files:?}");
        }
    }

    #[test]
    fn a_mounted_file_that_becomes_read_only_with_the_root_counts_when_it_is_written() {
        let mounted = ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"];
        let image = Image::new(&["app/server.js", "etc/hosts", "etc/hostname", "etc/resolv.conf"], &[]);
        let recorded = ["/etc/hosts", "/etc/resolv.conf"];
        let expected = |files: &[&str]| TrialWrites { directories: Vec::new(), files: names(files), followed: names(&["/etc/hosts"]), complete: true };
        assert_eq!(image.followed(&mounted, &recorded), expected(&[]));
        image.write("etc/hosts");
        image.write("etc/resolv.conf");
        assert_eq!(image.followed(&mounted, &recorded), expected(&["/etc/resolv.conf"]));
    }

    #[test]
    fn mount_points_come_from_the_mount_table() {
        let table = "2072 1738 0:148 / / rw,relatime - overlay overlay rw\n2073 2072 0:151 / /proc rw - proc proc rw\n2080 2072 8:1 /a /srv/my\\040files rw - ext4 /dev/sda1 rw\n";
        assert_eq!(mounts(table), BTreeSet::from(["/proc".to_string(), "/srv/my files".to_string()]));
    }

    #[test]
    fn a_root_without_a_start_mark_proves_nothing() {
        let root = tempfile::tempdir().unwrap();
        assert!(walk(root.path(), &BTreeSet::new(), &[]).is_err());
    }
}
