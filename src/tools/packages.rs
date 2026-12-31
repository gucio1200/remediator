use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::api::{ClosedIds, PackageUpdate, PackageUpdates};
use crate::tools::sanitize;
use crate::tools::scan::{OS_PACKAGES, Package, Report, SERIOUS};

const ROWS: usize = 100;
const ROW_IDS: usize = 5;
const IDS: usize = 20;

type Row = (String, Option<String>, Option<String>);
type Closed<'a> = BTreeSet<(usize, Reverse<&'a str>)>;

pub fn updates(before: &Report, after: &Report) -> Option<PackageUpdates> {
    let (old, new) = (&before.installed, &after.installed);
    if old.packages.is_empty() || new.packages.is_empty() || !new.system.split(' ').all(sanitize::version) {
        return None;
    }
    let closed = closed(before, after);
    let mut found: BTreeMap<Row, Closed> = BTreeMap::new();
    let mut updated = 0;
    for name in old.packages.keys().chain(new.packages.keys()).collect::<BTreeSet<_>>() {
        let (was, is) = (old.packages.get(name), new.packages.get(name));
        if was.map(|package| &package.version) == is.map(|package| &package.version) {
            continue;
        }
        updated += u32::from(was.is_some() && is.is_some());
        found.entry(row(was, is)).or_default().extend(closed.get(name.as_str()).into_iter().flatten().copied());
    }
    let mut rows: Vec<(Row, Closed)> = found.into_iter().collect();
    rows.sort_by_key(|(_, closed)| Reverse(closed.len()));
    let changed = rows.len();
    let updates: Vec<PackageUpdate> = rows.into_iter().map(update).filter(public).take(ROWS).collect();
    let more = (changed - updates.len()) as u32;
    let closes = ids(closed.into_values().flatten().collect(), IDS);
    (updated > 0).then(|| PackageUpdates { system: new.system.clone(), built: None, installed: old.packages.len() as u32, updated, updates, more, closes })
}

fn closed<'a>(before: &'a Report, after: &Report) -> BTreeMap<&'a str, Closed<'a>> {
    let left = after.serious();
    let mut closed: BTreeMap<&str, Closed> = BTreeMap::new();
    for finding in before.findings.iter().filter(|finding| OS_PACKAGES.contains(&finding.kind.as_str())) {
        if let Some(rank) = SERIOUS.iter().position(|severity| *severity == finding.severity)
            && !left.contains(&(finding.id.clone(), finding.package.clone()))
            && sanitize::advisory(&finding.id)
        {
            closed.entry(&finding.package).or_default().insert((rank, Reverse(&finding.id)));
        }
    }
    closed
}

fn row(was: Option<&Package>, is: Option<&Package>) -> Row {
    let versions = |shown: fn(&Package) -> &String| (was.map(shown).cloned(), is.map(shown).cloned());
    let source = versions(|package| &package.source_version);
    let (before, after) = if source.0 == source.1 { versions(|package| &package.version) } else { source };
    (was.or(is).map(|package| package.source.clone()).unwrap_or_default(), before, after)
}

fn update(((name, before, after), closed): (Row, Closed)) -> PackageUpdate {
    PackageUpdate { name, before, after, needed: !closed.is_empty(), closes: ids(closed, ROW_IDS) }
}

fn ids(closed: Closed, limit: usize) -> Option<ClosedIds> {
    ClosedIds::first(closed.into_iter().map(|(_, Reverse(id))| id.to_string()), limit)
}

fn public(update: &PackageUpdate) -> bool {
    sanitize::package(&update.name) && [&update.before, &update.after].into_iter().flatten().all(|version| sanitize::package_version(version))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::tools::scan::Installed;
    use crate::tools::scan::tests::{found, report};

    fn image(packages: &[(&str, &str, &str)], serious: &[(&str, &str, &str)]) -> Report {
        let packages = packages.iter().map(|(name, source, version)| (name.to_string(), Package { version: version.to_string(), source: source.to_string(), source_version: version.to_string() }));
        let findings = serious.iter().map(|(id, package, severity)| found(id, package, "apk", severity, &["9"]));
        Report { installed: Installed { system: "Alpine 3.24".into(), packages: packages.collect() }, ..report(findings) }
    }

    pub fn images() -> (Report, Report) {
        let before = image(
            &[("busybox", "busybox", "1.37.0-r31"), ("busybox-binsh", "busybox", "1.37.0-r31"), ("libcrypto3", "openssl", "3.5.9-r0"), ("libssl3", "openssl", "3.5.9-r0"), ("musl", "musl", "1.2.6-r3"), ("tzdata", "tzdata", "2026b-r0")],
            &[("VULN-1", "libcrypto3", "High"), ("VULN-1", "libssl3", "High"), ("VULN-2", "libssl3", "Critical"), ("VULN-3", "busybox", "High"), ("VULN-4", "musl", "Medium"), ("VULN-5", "tzdata", "High")],
        );
        let after = image(
            &[("busybox", "busybox", "1.37.0-r35"), ("busybox-binsh", "busybox", "1.37.0-r35"), ("libcrypto3", "openssl", "3.5.10-r0"), ("libssl3", "openssl", "3.5.10-r0"), ("musl", "musl", "1.2.6-r5"), ("tzdata", "tzdata", "2026b-r0")],
            &[("VULN-5", "tzdata", "High")],
        );
        (before, after)
    }

    #[test]
    fn packages_of_one_source_share_a_row_and_the_needed_ones_come_first() {
        let (before, after) = images();
        let found = updates(&before, &after).unwrap();
        assert_eq!((found.system.as_str(), found.installed, found.updated, found.more, &found.built), ("Alpine 3.24", 6, 5, 0, &None));
        let rows: Vec<(&str, &str, &str, bool)> = found.updates.iter().map(|row| (row.name.as_str(), row.before.as_deref().unwrap(), row.after.as_deref().unwrap(), row.needed)).collect();
        assert_eq!(rows, [("openssl", "3.5.9-r0", "3.5.10-r0", true), ("busybox", "1.37.0-r31", "1.37.0-r35", true), ("musl", "1.2.6-r3", "1.2.6-r5", false)]);
        assert_eq!(found.updates[0].closes, Some(ClosedIds { ids: vec!["VULN-2".into(), "VULN-1".into()], more: 0 }));
        assert_eq!(found.updates[2].closes, None);
    }

    #[test]
    fn a_rebuilt_package_shows_its_own_version() {
        let rebuilt = |version: &str| {
            let mut image = image(&[("libc6", "glibc", version)], &[]);
            image.installed.packages.get_mut("libc6").unwrap().source_version = "2.41-5".into();
            image
        };
        let found = updates(&rebuilt("2.41-5+b1"), &rebuilt("2.41-5+b2")).unwrap();
        assert_eq!((found.updates[0].before.as_deref(), found.updates[0].after.as_deref()), (Some("2.41-5+b1"), Some("2.41-5+b2")));
    }

    #[test]
    fn new_and_removed_packages_are_listed_but_count_as_no_update() {
        let before = image(&[("musl", "musl", "1.2.6-r3"), ("old", "old", "1")], &[]);
        let after = image(&[("musl", "musl", "1.2.6-r5"), ("new", "new", "2")], &[]);
        let found = updates(&before, &after).unwrap();
        assert_eq!((found.installed, found.updated), (2, 1));
        let rows: Vec<(&str, Option<&str>, Option<&str>)> = found.updates.iter().map(|row| (row.name.as_str(), row.before.as_deref(), row.after.as_deref())).collect();
        assert_eq!(rows, [("musl", Some("1.2.6-r3"), Some("1.2.6-r5")), ("new", None, Some("2")), ("old", Some("1"), None)]);
    }

    #[test]
    fn long_lists_are_cut_after_the_needed_packages() {
        let names: Vec<String> = (0..ROWS + 3).map(|number| format!("lib{number:03}")).collect();
        let versions = |version: &'static str| names.iter().map(|name| (name.as_str(), name.as_str(), version)).collect::<Vec<_>>();
        let ids: Vec<String> = (0..ROW_IDS + 2).map(|number| format!("VULN-{number}")).collect();
        let last = names.last().unwrap().as_str();
        let serious: Vec<(&str, &str, &str)> = ids.iter().map(|id| (id.as_str(), last, "High")).collect();
        let found = updates(&image(&versions("1"), &serious), &image(&versions("2"), &[])).unwrap();
        assert_eq!((found.updates.len(), found.more, found.updated as usize), (ROWS, 3, ROWS + 3));
        assert_eq!((found.updates[0].name.as_str(), found.updates[0].needed, found.updates[1].name.as_str()), (last, true, "lib000"));
        let closes = found.updates[0].closes.clone().unwrap();
        assert_eq!((closes.ids.len(), closes.ids[0].as_str(), closes.more), (ROW_IDS, "VULN-6", 2));
        assert_eq!(found.closes.map(|closes| (closes.ids.len(), closes.more)), Some((ROW_IDS + 2, 0)));
    }

    #[test]
    fn entries_that_cannot_be_published_are_only_counted() {
        let packages = |version: &'static str| [("musl", "musl", version), ("odd|name", "odd|name", version), ("exploitdb", "exploitdb", version)];
        let found = updates(&image(&packages("1"), &[]), &image(&packages("2"), &[])).unwrap();
        assert_eq!((found.updates.len(), found.updates[0].name.as_str(), found.updated, found.more), (1, "musl", 3, 2));
        let odd = |version: &'static str| updates(&image(&[("musl", "musl", "1")], &[]), &image(&[("musl", "musl", version)], &[])).unwrap();
        assert_eq!((odd("2 `rm`").updates.len(), odd("1:2~rc1+dfsg-3^git").updates.len()), (0, 1));
    }

    #[test]
    fn images_without_a_list_have_no_updates() {
        let (before, after) = images();
        let unlisted = Report { installed: Installed::default(), ..before.clone() };
        assert!(updates(&unlisted, &after).is_none() && updates(&before, &unlisted).is_none() && updates(&before, &before).is_none());
    }
}
