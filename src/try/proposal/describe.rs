use super::gate::{count, noted};
use crate::api::{ClosedIds, PackageUpdate, PackageUpdates, ProposalSpec};
use crate::tools::sanitize::{self, Hosts};
use crate::tools::text::enumerated;

const NAMED: usize = 10;
const UNFOLDED: usize = 10;

pub fn commit(spec: &ProposalSpec, notes: &[String]) -> String {
    let (needed, along) = parted(spec.packages.as_ref());
    let left = spec.packages.as_ref().map_or(0, |packages| packages.more as usize);
    let lines = [changes("needed", &needed, 0), changes("updated along", &along, left)];
    bulleted(&spec.body, lines.into_iter().flatten().chain(notes.iter().cloned()))
}

pub fn pull(spec: &ProposalSpec, notes: &[String]) -> String {
    let found = spec.findings.iter().flat_map(|findings| {
        let new = if findings.new > 0 { format!(", {} of them new", findings.new) } else { String::new() };
        let counts = format!("critical and high findings: {} → {}{new}", findings.before, findings.after);
        [Some(counts), findings.closes.as_ref().map(|closed| format!("closes {}", listed(closed)))]
    });
    let body = bulleted(&spec.body, found.flatten().chain(notes.iter().cloned()));
    match &spec.packages {
        Some(packages) => format!("{}\n\n{}", body.trim_end(), tables(packages)),
        None => body,
    }
}

pub fn problems(spec: &ProposalSpec, hosts: &Hosts) -> Vec<String> {
    let updates = || spec.packages.iter().flat_map(|packages| &packages.updates);
    let names = updates().map(|update| &update.name).filter(|name| !sanitize::package(name) || !sanitize::public_text(name, hosts).is_empty());
    let versions = updates().flat_map(|update| [&update.before, &update.after]).flatten().filter(|version| !sanitize::package_version(version));
    let closed = updates().filter_map(|update| update.closes.as_ref()).chain(spec.findings.iter().filter_map(|findings| findings.closes.as_ref()));
    let ids = closed.flat_map(|closed| &closed.ids).filter(|id| !sanitize::advisory(id));
    let named = |kind: &'static str| move |text: &String| format!("the {kind} {text} cannot be published");
    names.map(named("package name")).chain(versions.map(named("package version"))).chain(ids.map(named("advisory id"))).collect()
}

fn parted(packages: Option<&PackageUpdates>) -> (Vec<&PackageUpdate>, Vec<&PackageUpdate>) {
    packages.into_iter().flat_map(|packages| &packages.updates).partition(|update| update.needed)
}

fn bulleted(body: &str, lines: impl Iterator<Item = String>) -> String {
    lines.fold(body.to_string(), |body, line| noted(&body, &line))
}

fn changes(title: &str, updates: &[&PackageUpdate], left: usize) -> Option<String> {
    let more = updates.len().saturating_sub(NAMED) + left;
    let shown: Vec<String> = updates.iter().take(NAMED).map(ToString::to_string).collect();
    let ending = if more > 0 { format!(" and {more} more") } else { String::new() };
    (!shown.is_empty()).then(|| format!("{title}: {}{ending}", shown.join(", ")))
}

fn tables(packages: &PackageUpdates) -> String {
    let (needed, along) = parted(Some(packages));
    let mut parts = Vec::new();
    if packages.updates.len() > UNFOLDED {
        parts.extend((!needed.is_empty()).then(|| table(&needed)));
        let folded = count(along.len(), "package updated along", "packages updated along");
        parts.extend((!along.is_empty()).then(|| format!("<details><summary>{folded}</summary>\n\n{}\n\n</details>", table(&along))));
    } else {
        parts.push(table(&needed.into_iter().chain(along).collect::<Vec<_>>()));
    }
    parts.extend((packages.more > 0).then(|| format!("{} not shown", count(packages.more as usize, "more package is", "more packages are"))));
    parts.join("\n\n")
}

fn table(updates: &[&PackageUpdate]) -> String {
    let rows = updates.iter().map(|update| {
        let version = |version: &Option<String>, otherwise: &str| version.as_deref().map_or(otherwise.to_string(), cell);
        format!("| {} | {} | {} | {} |", cell(&update.name), version(&update.before, "new"), version(&update.after, "removed"), why(update))
    });
    ["| Package | Before | After | Why |".to_string(), "|---|---|---|---|".to_string()].into_iter().chain(rows).collect::<Vec<_>>().join("\n")
}

fn why(update: &PackageUpdate) -> String {
    match &update.closes {
        Some(closed) => format!("needed: {}", listed(closed)),
        None if update.needed => "needed".into(),
        None => "updated along".into(),
    }
}

fn listed(closed: &ClosedIds) -> String {
    enumerated(&closed.ids, closed.more as usize)
}

fn cell(text: &str) -> String {
    text.replace('_', "\\_").replace('~', "\\~")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ClosedFindings;

    const BODY: &str = "Issue:\n- The image is old\n\nSolution:\n- Same web 1.0, only system packages replaced";

    fn update(name: &str, needed: bool) -> PackageUpdate {
        PackageUpdate { name: name.into(), before: Some("1.0-r0".into()), after: Some("1.1-r0".into()), needed, closes: None }
    }

    fn spec(updates: Vec<PackageUpdate>, more: u32) -> ProposalSpec {
        ProposalSpec { body: BODY.into(), packages: Some(PackageUpdates { updates, more, ..PackageUpdates::default() }), ..ProposalSpec::default() }
    }

    fn closed(ids: &[&str], more: u32) -> Option<ClosedIds> {
        Some(ClosedIds { ids: ids.iter().map(ToString::to_string).collect(), more })
    }

    #[test]
    fn a_change_without_packages_reads_as_written() {
        let plain = ProposalSpec { body: BODY.into(), ..ProposalSpec::default() };
        assert_eq!((commit(&plain, &[]), pull(&plain, &[])), (BODY.to_string(), BODY.to_string()));
        let noted = format!("{BODY}\n- The rest stays");
        assert_eq!((commit(&plain, &["the rest stays".into()]), pull(&plain, &["the rest stays".into()])), (noted.clone(), noted));
    }

    #[test]
    fn the_commit_lists_the_packages_and_the_pull_request_shows_them_as_a_table() {
        let added = PackageUpdate { before: None, ..update("libnew", false) };
        let removed = PackageUpdate { after: None, ..update("libold", false) };
        let spec = spec(vec![update("openssl", true), update("busybox", true), update("musl", false), added, removed], 0);
        assert_eq!(
            commit(&spec, &["the rest stays".into()]),
            format!("{BODY}\n- Needed: openssl 1.0-r0 → 1.1-r0, busybox 1.0-r0 → 1.1-r0\n- Updated along: musl 1.0-r0 → 1.1-r0, libnew 1.1-r0 (new), libold 1.0-r0 (removed)\n- The rest stays")
        );
        assert_eq!(
            pull(&spec, &["the rest stays".into()]),
            format!(
                "{BODY}\n- The rest stays\n\n| Package | Before | After | Why |\n|---|---|---|---|\n| openssl | 1.0-r0 | 1.1-r0 | needed |\n| busybox | 1.0-r0 | 1.1-r0 | needed |\n| musl | 1.0-r0 | 1.1-r0 | updated along |\n| libnew | new | 1.1-r0 | updated along |\n| libold | 1.0-r0 | removed | updated along |"
            )
        );
    }

    #[test]
    fn long_lists_are_cut_in_the_commit_and_folded_in_the_pull_request() {
        let updates = (0..12).map(|number| update(&format!("lib{number:02}"), number < 11)).collect();
        let spec = spec(updates, 4);
        let commit = commit(&spec, &[]);
        assert!(commit.contains("lib09 1.0-r0 → 1.1-r0 and 1 more\n- Updated along: lib11 1.0-r0 → 1.1-r0 and 4 more"), "{commit}");
        let pull = pull(&spec, &[]);
        assert!(pull.contains("| lib10 | 1.0-r0 | 1.1-r0 | needed |\n\n<details><summary>1 package updated along</summary>\n\n| Package |"), "{pull}");
        assert!(pull.ends_with("| lib11 | 1.0-r0 | 1.1-r0 | updated along |\n\n</details>\n\n4 more packages are not shown"), "{pull}");
    }

    #[test]
    fn ids_and_counts_stay_out_of_the_commit() {
        let needed = PackageUpdate { closes: closed(&["VULN-2", "VULN-1"], 3), ..update("openssl", true) };
        let findings = Some(ClosedFindings { before: 42, after: 8, ..ClosedFindings::default() });
        let both = ProposalSpec { findings, ..spec(vec![needed], 0) };
        assert_eq!(commit(&both, &[]), format!("{BODY}\n- Needed: openssl 1.0-r0 → 1.1-r0"));
        let text = pull(&both, &[]);
        assert!(text.starts_with(&format!("{BODY}\n- Critical and high findings: 42 → 8\n\n| Package |")), "{text}");
        assert!(text.ends_with("| openssl | 1.0-r0 | 1.1-r0 | needed: VULN-2, VULN-1 and 3 more |"), "{text}");

        let only = ProposalSpec { packages: None, findings: Some(ClosedFindings { before: 42, after: 8, new: 3, closes: closed(&["VULN-2", "VULN-1"], 0) }), ..both };
        assert_eq!((commit(&only, &[]), pull(&only, &[])), (BODY.to_string(), format!("{BODY}\n- Critical and high findings: 42 → 8, 3 of them new\n- Closes VULN-2 and VULN-1")));
    }

    #[test]
    fn versions_are_not_read_as_markdown() {
        let odd = PackageUpdate { before: Some("1.2~rc1_p1".into()), after: Some("1.2~rc2".into()), ..update("lib_a", false) };
        assert!(pull(&spec(vec![odd], 0), &[]).contains(r"| lib\_a | 1.2\~rc1\_p1 | 1.2\~rc2 | updated along |"));
    }

    #[test]
    fn only_plain_names_versions_and_ids_are_published() {
        let hosts: Hosts = ["db.shop"].into_iter().collect();
        assert!(problems(&spec(vec![update("libstdc++6", true), PackageUpdate { before: Some("1.2.3.4-1".into()), ..update("zlib", true) }], 0), &hosts).is_empty());
        let odd = vec![update("db.shop", true), PackageUpdate { after: Some("1 | 2".into()), closes: closed(&["VULN-1", "<b>"], 0), ..update("musl", true) }];
        assert_eq!(problems(&spec(odd, 0), &hosts), ["the package name db.shop cannot be published", "the package version 1 | 2 cannot be published", "the advisory id <b> cannot be published"]);
        let counted = ProposalSpec { findings: Some(ClosedFindings { closes: closed(&["a b"], 0), ..ClosedFindings::default() }), ..ProposalSpec::default() };
        assert_eq!(problems(&counted, &hosts), ["the advisory id a b cannot be published"]);
    }
}
