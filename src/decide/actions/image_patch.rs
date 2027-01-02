use std::sync::Arc;

use anyhow::{Context as _, Result, bail, ensure};
use async_trait::async_trait;
use sha2::{Digest, Sha256};

use super::image_bump::{disabled, image_of, pinned_current, public_fields, replacements, tagged};
use super::{ActionModule, Input, Rendered};
use crate::api::{ActionKind, ClosedFindings, Decision, ImageTarget, PackageUpdate, PackageUpdates, PatchStatus, PullRequestsSpec, RemediationOption, narrowed, rejected};
use crate::tools::engine::{self, Current};
use crate::tools::image::ImageRef;
use crate::tools::registry::Registry;
use crate::tools::scan::{Report, gone};
use crate::tools::text::enumerated;
use crate::tools::{plan, version};

const TITLE_NAMES: usize = 3;

pub struct ImagePatch;

#[async_trait]
impl ActionModule for ImagePatch {
    fn kind(&self) -> ActionKind {
        ActionKind::ImagePatch
    }

    async fn options(&self, input: &Input<'_>) -> Result<Vec<RemediationOption>> {
        if disabled(input.policy, self.kind()) {
            return Ok(Vec::new());
        }
        let Some(prefix) = input.policy.spec.patched_prefix() else {
            return Ok(Vec::new());
        };
        let Some((current, _)) = pinned_current(input.target, input.findings, &input.snapshot.files, Some(prefix))? else {
            return Ok(Vec::new());
        };
        let mut found = again(input, prefix, &current).await?.filter(|option| !rejected(&option.id, input.rejected));
        if found.is_none() && current.patched {
            found = newer(input, prefix, &current).await?;
        }
        Ok(found.into_iter().collect())
    }

    async fn render(&self, input: &Input<'_>, option: &RemediationOption, _decision: Option<&Decision>) -> Result<Rendered> {
        let base = image_of(option.base.as_ref()).context("the option names no base image")?;
        let target = image_of(option.target.as_ref()).context("the option names no patched image")?;
        let (current, occurrences) = pinned_current(input.target, input.findings, &input.snapshot.files, input.policy.spec.patched_prefix())?
            .with_context(|| format!("{} is no longer pinned in the repository", base.name()))?;
        let planned = option.replaces.as_ref().map_or(Some(base.clone()), |image| image_of(Some(image))).context("the option names no running image")?;
        ensure!(unmoved(&planned, &current.image), "the repository pins {} by now, not {planned}", current.image);
        let replacements = replacements(&input.snapshot.files, &occurrences, &current.image, &target)?;
        let (packages, findings) = input.patch.map(|patch| shown(&input.policy.spec.pull_requests, patch)).unwrap_or_default();
        let (title, body) = patch_text(&current, &base, &target, packages.as_ref())?;
        Ok(Rendered { title, body, packages, findings, replacements, ..Rendered::default() })
    }
}

fn patch_id(base: &ImageRef) -> String {
    format!("patch:{}", base.tag.as_deref().unwrap_or_default())
}

async fn again(input: &Input<'_>, prefix: &str, current: &Current) -> Result<Option<RemediationOption>> {
    if rejected(&patch_id(&current.upstream), input.rejected) {
        return Ok(None);
    }
    if !current.patched {
        let report = scanned(input, &current.image).await?;
        return Ok(patch_option(prefix, current, &current.image, &report));
    }
    let report = input.baseline(&current.image).await?;
    let Some(tag) = current.upstream.tag.as_deref().filter(|_| report.serious_os_fixable() > 0) else {
        return Ok(None);
    };
    let digest = Registry::new().digest(&current.upstream, tag).await?;
    Ok(digest.and_then(|digest| patch_option(prefix, current, &current.upstream.with(tag, &digest), &report)))
}

async fn newer(input: &Input<'_>, prefix: &str, current: &Current) -> Result<Option<RemediationOption>> {
    let newest = engine::newest_upstream(&Registry::new(), current).await?;
    let Some(base) = newest.filter(|base| !rejected(&patch_id(base), input.rejected)) else {
        return Ok(None);
    };
    let report = scanned(input, &base).await?;
    Ok(patch_option(prefix, current, &base, &report).filter(|_| all_patchable(&report)))
}

async fn scanned(input: &Input<'_>, base: &ImageRef) -> Result<Arc<Report>> {
    match input.scan("patch-base", &engine::reference(base), base.tag.as_deref()).await {
        Err(error) if gone(&error).is_some() => bail!("the digest of {} is gone upstream, so there is no base to patch", tagged(&base.short(), base.tag.as_deref().unwrap_or_default())),
        scanned => scanned,
    }
}

fn all_patchable(report: &Report) -> bool {
    report.serious().len() == report.patchable().len()
}

fn unmoved(planned: &ImageRef, pinned: &ImageRef) -> bool {
    let same = |a: &Option<String>, b: &Option<String>| a.is_none() || b.is_none() || a == b;
    planned.name() == pinned.name() && planned.tag == pinned.tag && same(&planned.digest, &pinned.digest)
}

fn fingerprint(base: &ImageRef, report: &Report) -> String {
    let seen = serde_json::to_vec(&(&base.digest, report.patchable())).unwrap_or_default();
    hex::encode(&Sha256::digest(&seen)[..4])
}

fn patch_option(prefix: &str, current: &Current, base: &ImageRef, report: &Report) -> Option<RemediationOption> {
    if report.serious_os_fixable() == 0 {
        return None;
    }
    let tag = base.tag.as_deref()?;
    let target = engine::patched_target(prefix, base)?;
    let mut notes = Vec::new();
    if current.patched && current.upstream.tag != base.tag {
        let from = current.upstream.tag.as_deref().unwrap_or_default();
        notes.push(version::jump(from, tag).describe().to_string());
    }
    notes.push("updates the OS packages of the image; the scan shows the image before that".into());
    Some(RemediationOption {
        id: narrowed(&patch_id(base), &fingerprint(base, report)),
        action: ActionKind::ImagePatch,
        base: Some(engine::image_target(base)),
        target: Some(ImageTarget { digest: None, ..engine::image_target(&target) }),
        replaces: current.patched.then(|| engine::image_target(&current.image)),
        scan: Some(report.summary()),
        notes,
        rank: plan::rank(ActionKind::ImagePatch, 0),
        ..RemediationOption::default()
    })
}

fn shown(settings: &PullRequestsSpec, patch: &PatchStatus) -> (Option<PackageUpdates>, Option<ClosedFindings>) {
    let packages = patch.packages.clone().filter(|_| settings.packages).map(|packages| {
        let shown = |update: PackageUpdate| PackageUpdate { closes: update.closes.filter(|_| settings.vulnerabilities), ..update };
        PackageUpdates { updates: packages.updates.into_iter().map(shown).collect(), closes: None, ..packages }
    });
    let closes = patch.packages.as_ref().and_then(|packages| packages.closes.clone()).filter(|_| packages.is_none());
    let counts = patch.scan_before.as_ref().zip(patch.scan.as_ref()).filter(|_| settings.vulnerabilities);
    (packages, counts.map(|(before, after)| ClosedFindings { before: before.serious, after: after.serious, new: 0, closes }))
}

fn patch_text(current: &Current, base: &ImageRef, target: &ImageRef, packages: Option<&PackageUpdates>) -> Result<(String, String)> {
    let tag = base.tag.as_deref().unwrap_or_default();
    let short = base.short();
    let (from, source) = (current.image.name(), base.name());
    public_fields(&[&from, &target.name(), &source], &[tag, target.tag.as_deref().unwrap_or_default()])?;
    let same = !current.patched || current.upstream.tag == base.tag;
    let app = tagged(&short, tag);
    let title = format!("Update {app} OS packages");
    if let Some(packages) = packages.filter(|_| same) {
        return Ok((needed(packages).map_or(title, |names| format!("Update {names} in {app}")), package_text(current.patched, &app, packages)));
    }
    let issue = if !current.patched {
        format!("The OS packages in {app} are out of date")
    } else if same {
        format!("The OS packages in the patched build of {app} are out of date")
    } else {
        format!("{short} runs a patched build and upstream has released {tag}")
    };
    Ok((title, format!("Issue:\n- {issue}\n\nSolution:\n- Move {from} to {}, a build of {source}:{tag} with updated OS packages", pinned_name(target))))
}

fn needed(packages: &PackageUpdates) -> Option<String> {
    let mut names: Vec<&str> = Vec::new();
    for update in packages.updates.iter().filter(|update| update.needed) {
        if !names.contains(&update.name.as_str()) {
            names.push(&update.name);
        }
    }
    let shown = names.len().min(TITLE_NAMES);
    (shown > 0).then(|| enumerated(&names[..shown], names.len() - shown))
}

fn package_text(patched: bool, app: &str, packages: &PackageUpdates) -> String {
    let PackageUpdates { system, updated, installed, .. } = packages;
    let issue = match &packages.built {
        _ if patched => format!("The patched build is out of date, {system} has newer builds of {updated} of its {installed} system packages"),
        Some(day) => format!("The image was built on {day}, {system} has newer builds of {updated} of its {installed} system packages"),
        None => format!("{system} has newer builds of {updated} of the {installed} system packages in {app}"),
    };
    format!("Issue:\n- {issue}\n\nSolution:\n- Same {app}, only system packages replaced")
}

fn pinned_name(target: &ImageRef) -> String {
    match &target.tag {
        Some(tag) => format!("{}:{tag}", target.name()),
        None => target.name(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{Finding, Target};
    use crate::decide::actions::image_bump::tests::{NEW, OLD, PREFIX, assert_public, files, finding};
    use crate::api::ScanSummary;
    use crate::tools::packages::{self, tests::images};
    use crate::tools::plan::tests::report;
    use crate::tools::repo::{self, Files};

    fn image(text: &str) -> ImageRef {
        ImageRef::parse(text).unwrap()
    }

    fn upstream() -> Current {
        Current::new(image(&format!("ghcr.io/example/catalog:3.2.0.5840@{OLD}")), Some(PREFIX))
    }

    fn patched() -> Current {
        Current::new(image(&format!("{PREFIX}/ghcr.io/example/catalog:3.2.0.5840-patched@{OLD}")), Some(PREFIX))
    }

    #[test]
    fn upstream_images_patch_into_the_patched_registry() {
        let current = upstream();
        let option = patch_option(PREFIX, &current, &current.image, &report(&[("A", "apk", true), ("B", "go-module", true)])).unwrap();
        assert!(option.id.starts_with("patch:3.2.0.5840#") && option.id.len() == "patch:3.2.0.5840#".len() + 8, "{}", option.id);
        assert_eq!((option.replaces.as_ref(), option.notes.len()), (None, 1));
        assert_eq!(option.base.as_ref().unwrap().to_string(), format!("ghcr.io/example/catalog:3.2.0.5840@{OLD}"));
        assert_eq!(option.target.as_ref().unwrap().to_string(), "ghcr.io/gucio1200/patched/ghcr.io/example/catalog:3.2.0.5840-patched");
        assert_eq!(option.rank, plan::rank(ActionKind::ImagePatch, 0));
        assert!(option.rank > plan::rank(ActionKind::ImageBump, 999));
        assert!(!option.requires_analyst);
        assert!(patch_option(PREFIX, &current, &current.image, &report(&[("B", "go-module", true), ("C", "apk", false)])).is_none());
    }

    #[test]
    fn patched_images_patch_the_newest_upstream_tag() {
        let base = image(&format!("ghcr.io/example/catalog:3.3.0.6000@{NEW}"));
        let option = patch_option(PREFIX, &patched(), &base, &report(&[("A", "apk", true), ("B", "deb", true)])).unwrap();
        assert!(option.id.starts_with("patch:3.3.0.6000#"), "{}", option.id);
        assert_eq!(option.replaces.as_ref().unwrap().to_string(), format!("{PREFIX}/ghcr.io/example/catalog:3.2.0.5840-patched@{OLD}"));
        assert_eq!(option.base.as_ref().unwrap().to_string(), format!("ghcr.io/example/catalog:3.3.0.6000@{NEW}"));
        assert_eq!(option.target.as_ref().unwrap().to_string(), "ghcr.io/gucio1200/patched/ghcr.io/example/catalog:3.3.0.6000-patched");
        assert_eq!(option.notes[0], "minor update");
        assert!(!option.requires_analyst);
    }

    #[test]
    fn a_newer_version_replaces_a_patched_image_only_if_patching_fixes_all_of_it() {
        assert!(all_patchable(&report(&[("A", "apk", true), ("B", "deb", true)])));
        assert!(!all_patchable(&report(&[("A", "apk", true), ("B", "go-module", true)])));
        assert!(!all_patchable(&report(&[("A", "apk", true), ("C", "apk", false)])));
        let base = image(&format!("ghcr.io/example/catalog:3.3.0.6000@{NEW}"));
        assert!(patch_option(PREFIX, &patched(), &base, &report(&[])).is_none());
    }

    #[test]
    fn a_patched_image_is_built_again_from_the_same_version() {
        let base = image(&format!("ghcr.io/example/catalog:3.2.0.5840@{NEW}"));
        let option = patch_option(PREFIX, &patched(), &base, &report(&[("A", "apk", true)])).unwrap();
        assert_eq!(option.target.as_ref().unwrap().to_string(), format!("{PREFIX}/ghcr.io/example/catalog:3.2.0.5840-patched"));
        assert_eq!(option.notes, ["updates the OS packages of the image; the scan shows the image before that"]);
        let (title, body) = patch_text(&patched(), &base, &image_of(option.target.as_ref()).unwrap(), None).unwrap();
        assert_eq!(title, "Update catalog 3.2.0.5840 OS packages");
        assert!(body.starts_with("Issue:\n- The OS packages in the patched build of catalog 3.2.0.5840 are out of date\n"), "{body}");
        assert_public(&title);
        assert_public(&body);
    }

    fn built(day: Option<&str>) -> PackageUpdates {
        let (before, after) = images();
        PackageUpdates { built: day.map(Into::into), ..packages::updates(&before, &after).unwrap() }
    }

    fn texts(current: &Current, tag: &str, packages: &PackageUpdates) -> (String, String) {
        let base = image(&format!("ghcr.io/example/catalog:{tag}@{NEW}"));
        let target = engine::patched_target(PREFIX, &base).unwrap();
        let (title, body) = patch_text(current, &base, &target, Some(packages)).unwrap();
        assert_public(&title);
        assert_public(&body);
        (title, body)
    }

    #[test]
    fn the_text_names_the_packages_an_update_was_needed_for() {
        let (title, body) = texts(&upstream(), "3.2.0.5840", &built(Some("2026-11-17")));
        assert_eq!(title, "Update openssl and busybox in catalog 3.2.0.5840");
        assert_eq!(
            body,
            "Issue:\n- The image was built on 2026-11-17, Alpine 3.24 has newer builds of 5 of its 6 system packages\n\nSolution:\n- Same catalog 3.2.0.5840, only system packages replaced"
        );
        let (_, undated) = texts(&upstream(), "3.2.0.5840", &built(None));
        assert!(undated.starts_with("Issue:\n- Alpine 3.24 has newer builds of 5 of the 6 system packages in catalog 3.2.0.5840\n"), "{undated}");
        let (title, again) = texts(&patched(), "3.2.0.5840", &built(Some("2026-11-17")));
        assert_eq!(title, "Update openssl and busybox in catalog 3.2.0.5840");
        assert!(again.starts_with("Issue:\n- The patched build is out of date, Alpine 3.24 has newer builds of 5 of its 6 system packages\n"), "{again}");
    }

    #[test]
    fn a_patch_of_a_newer_version_is_named_after_the_version() {
        let (title, body) = texts(&patched(), "3.3.0.6000", &built(Some("2026-11-17")));
        assert_eq!(title, "Update catalog 3.3.0.6000 OS packages");
        assert!(body.starts_with("Issue:\n- catalog runs a patched build and upstream has released 3.3.0.6000\n"), "{body}");
    }

    #[test]
    fn a_title_names_at_most_three_packages_and_each_once() {
        let named = |names: &[&str]| {
            let updates = names.iter().map(|name| PackageUpdate { name: name.to_string(), needed: *name != "musl", ..PackageUpdate::default() });
            texts(&upstream(), "3.2.0.5840", &PackageUpdates { system: "Debian 13.5".into(), updates: updates.collect(), ..PackageUpdates::default() }).0
        };
        assert_eq!(named(&["musl"]), "Update catalog 3.2.0.5840 OS packages");
        assert_eq!(named(&["curl", "musl", "curl"]), "Update curl in catalog 3.2.0.5840");
        assert_eq!(named(&["curl", "glibc", "zlib"]), "Update curl, glibc and zlib in catalog 3.2.0.5840");
        assert_eq!(named(&["curl", "glibc", "zlib", "gcc-14", "krb5"]), "Update curl, glibc, zlib and 2 more in catalog 3.2.0.5840");
    }

    #[test]
    fn the_policy_chooses_what_a_pull_request_shows() {
        let summary = |serious: u32| Some(ScanSummary { serious, ..ScanSummary::default() });
        let patch = PatchStatus { scan_before: summary(5), scan: summary(1), packages: Some(built(None)), ..PatchStatus::default() };
        let chosen = |packages: bool, vulnerabilities: bool| shown(&PullRequestsSpec { packages, vulnerabilities }, &patch);
        assert_eq!(chosen(false, false), (None, None));

        let (packages, findings) = chosen(true, false);
        let packages = packages.unwrap();
        assert!(findings.is_none() && packages.closes.is_none() && packages.updates.iter().all(|update| update.closes.is_none()), "{packages:?}");
        assert_eq!(packages.updates.iter().filter(|update| update.needed).count(), 2);

        let (packages, findings) = chosen(true, true);
        assert_eq!(findings, Some(ClosedFindings { before: 5, after: 1, ..ClosedFindings::default() }));
        assert_eq!(packages.unwrap().updates[0].closes.as_ref().unwrap().ids, ["VULN-2", "VULN-1"]);

        let (packages, findings) = chosen(false, true);
        assert_eq!(packages, None);
        assert_eq!(findings.unwrap().closes.unwrap().ids, ["VULN-2", "VULN-3", "VULN-1"]);
        assert_eq!(shown(&PullRequestsSpec::default(), &PatchStatus::default()), (None, None));
    }

    #[test]
    fn the_option_changes_with_the_base_and_its_fixable_findings_only() {
        let id = |digest: &str, findings: &[(&str, &str, bool)]| {
            let current = Current::new(image(&format!("ghcr.io/x/app:1.0.0@{digest}")), Some(PREFIX));
            patch_option(PREFIX, &current, &current.image, &report(findings)).unwrap().id
        };
        let first = id(OLD, &[("A", "apk", true)]);
        assert_eq!(first, id(OLD, &[("A", "apk", true), ("B", "go-module", true), ("C", "apk", false)]));
        assert_ne!(first, id(OLD, &[("A", "apk", true), ("D", "apk", true)]));
        assert_ne!(first, id(NEW, &[("A", "apk", true)]));
    }

    #[test]
    fn a_build_never_replaces_another_image_than_the_planned_one() {
        let planned = image(&format!("ghcr.io/x/app:1.0.0@{OLD}"));
        assert!(unmoved(&planned, &planned) && unmoved(&planned, &image("ghcr.io/x/app:1.0.0")));
        for moved in [format!("ghcr.io/x/app:1.1.0@{NEW}"), format!("ghcr.io/x/app:1.0.0@{NEW}"), format!("{PREFIX}/ghcr.io/x/app:1.0.0@{OLD}")] {
            assert!(!unmoved(&planned, &image(&moved)), "{moved}");
        }
    }

    #[test]
    fn untagged_or_unmappable_images_get_no_option() {
        let fixable = report(&[("A", "apk", true)]);
        let digest_only = image(&format!("ghcr.io/x/app@{OLD}"));
        assert!(patch_option(PREFIX, &Current::new(digest_only.clone(), Some(PREFIX)), &digest_only, &fixable).is_none());
        let with_port = image("registry.local:5000/tools/app:1.0");
        assert!(patch_option(PREFIX, &Current::new(with_port.clone(), Some(PREFIX)), &with_port, &fixable).is_none());
    }

    fn rendered(repo: &Files, findings: &[Finding], target_name: &str, option: &RemediationOption) -> (Files, String, String) {
        let target = Target::image(target_name);
        let (current, occurrences) = pinned_current(&target, findings, repo, Some(PREFIX)).unwrap().unwrap();
        let patched = image_of(option.target.as_ref()).unwrap();
        let found = replacements(repo, &occurrences, &current.image, &patched).unwrap();
        let mut changed = repo.clone();
        for replacement in &found {
            let text = changed.get_mut(&replacement.file).unwrap();
            assert_eq!(text.matches(replacement.find.as_str()).count(), replacement.count as usize);
            *text = text.replace(replacement.find.as_str(), &replacement.replace);
        }
        let (title, body) = patch_text(&current, &image_of(option.base.as_ref()).unwrap(), &patched, None).unwrap();
        (changed, title, body)
    }

    #[test]
    fn dry_run_render_writes_the_patched_tag_without_digest() {
        let text = format!("image:\n  repository: ghcr.io/x/app\n  tag: 1.0.0\n  digest: {OLD}\nsidecar:\n  image: ghcr.io/x/app:1.0.0@{OLD}\n");
        let repo = files(&[("k8s/a/values.yaml", &text)]);
        let findings = vec![finding("a", &format!("ghcr.io/x/app:1.0.0@{OLD}"))];
        let current = Current::new(image(&format!("ghcr.io/x/app:1.0.0@{OLD}")), Some(PREFIX));
        let option = patch_option(PREFIX, &current, &current.image, &report(&[("A", "apk", true)])).unwrap();
        let (changed, title, body) = rendered(&repo, &findings, "ghcr.io/x/app", &option);
        assert_eq!(
            changed["k8s/a/values.yaml"],
            format!(
                "image:\n  repository: {PREFIX}/ghcr.io/x/app\n  tag: 1.0.0-patched\n  digest: \"\"\nsidecar:\n  image: {PREFIX}/ghcr.io/x/app:1.0.0-patched\n"
            )
        );
        assert_eq!(title, "Update app 1.0.0 OS packages");
        assert_eq!(
            body,
            format!("Issue:\n- The OS packages in app 1.0.0 are out of date\n\nSolution:\n- Move ghcr.io/x/app to {PREFIX}/ghcr.io/x/app:1.0.0-patched, a build of ghcr.io/x/app:1.0.0 with updated OS packages")
        );
        assert_public(&title);
        assert_public(&body);
    }

    #[test]
    fn built_patch_of_a_newer_tag_replaces_the_old_patch() {
        let text = format!("image: {PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}\n");
        let repo = files(&[("k8s/b.yaml", &text)]);
        let findings = vec![finding("a", &format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}"))];
        let current = Current::new(image(&format!("{PREFIX}/ghcr.io/x/app:1.0.0-patched@{OLD}")), Some(PREFIX));
        let mut option = patch_option(PREFIX, &current, &image(&format!("ghcr.io/x/app:1.1.0@{OLD}")), &report(&[("A", "apk", true)])).unwrap();
        option.target = Some(ImageTarget { digest: Some(NEW.into()), ..option.target.clone().unwrap() });
        let (changed, title, body) = rendered(&repo, &findings, "ghcr.io/x/app", &option);
        assert_eq!(changed["k8s/b.yaml"], format!("image: {PREFIX}/ghcr.io/x/app:1.1.0-patched@{NEW}\n"));
        assert_eq!(title, "Update app 1.1.0 OS packages");
        assert_eq!(
            body,
            format!("Issue:\n- app runs a patched build and upstream has released 1.1.0\n\nSolution:\n- Move {PREFIX}/ghcr.io/x/app to {PREFIX}/ghcr.io/x/app:1.1.0-patched, a build of ghcr.io/x/app:1.1.0 with updated OS packages")
        );
        assert_public(&title);
        assert_public(&body);
        assert_eq!(repo::locate(&changed, &image(&format!("{PREFIX}/ghcr.io/x/app:1.1.0-patched@{NEW}"))).len(), 1);
    }
}
