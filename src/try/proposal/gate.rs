use std::collections::BTreeSet;

use anyhow::Result;
use serde_json::Value;

use super::diff::{added_lines, diff};
use super::kustomize::{Render, render_check};
use super::short;
use crate::api::{FileChange, GateCheck, ProposalSpec, Replacement, RepositorySpec, ValueChange};
use crate::modules::forges::{self, Draft};
use crate::tools::repo::Files;
use crate::tools::sanitize::{self, Hosts};
use crate::tools::yamledit;

pub const MESSAGE_LIMIT: usize = 600;
const NOTED_PATHS: usize = 3;

pub struct Gate {
    pub checks: Vec<GateCheck>,
    pub changed: Files,
    pub diff: Option<String>,
    pub notes: Vec<String>,
    pub hostnames: bool,
}

impl Gate {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|check| check.passed)
    }

    pub fn problems(&self) -> String {
        self.checks.iter().filter(|check| !check.passed).map(|check| format!("{}: {}", check.name, check.message)).collect::<Vec<_>>().join("; ")
    }

    pub fn draft(&self, spec: &ProposalSpec, base: &str) -> Draft {
        Draft {
            branch: spec.branch.clone(),
            base_sha: base.to_string(),
            title: spec.title.clone(),
            body: self.notes.iter().fold(spec.body.clone(), |body, note| noted(&body, note)),
            files: self.changed.iter().map(|(path, content)| (path.clone(), Some(content.clone()))).collect(),
            labels: spec.labels.clone(),
        }
    }
}

pub async fn gate(spec: &ProposalSpec, base: &Files, repository: &RepositorySpec, renderer: &dyn Render, hosts: &Hosts) -> Result<Gate> {
    let mut files = base.clone();
    let mut overrides = Vec::new();
    let protected = forges::protected(repository.provider);
    let mut checks = vec![
        verdict("paths", path_problems(spec, &repository.path_prefix, protected), within(&repository.path_prefix, protected)),
        verdict("replacements", replace(&mut files, &spec.replacements), count(spec.replacements.len(), "replacement matched", "replacements matched")),
        verdict("values", set_values(&mut files, &spec.changes, &mut overrides), set_message(spec.changes.len(), &overrides, hosts)),
        verdict("new-files", create(&mut files, &spec.files), count(spec.files.len(), "new file", "new files")),
    ];
    let changed: Files = files.iter().filter(|(path, content)| base.get(*path) != Some(*content)).map(|(path, content)| (path.clone(), content.clone())).collect();
    let added = added_text(base, &changed);
    let secrets = findings(&added, sanitize::secrets);
    let leaks = !secrets.is_empty();
    let empty = if changed.is_empty() { vec!["the change does not modify any file".to_string()] } else { Vec::new() };
    checks.push(verdict("yaml", yaml_problems(base, &changed), "every changed YAML file parses".into()));
    checks.push(verdict("not-empty", empty, count(changed.len(), "file changes", "files change")));
    let written: Vec<String> = spec.files.iter().filter_map(|file| file.content.as_deref()).flat_map(sanitize::qualifiers).collect();
    let hosts = &hosts.published_in(changed.keys().filter_map(|path| base.get(path)).chain(&spec.names).chain(&written).map(String::as_str));
    let public = |hosts: &Hosts| {
        [screen(spec, hosts), verdict("public-files", findings(&added, |text| sanitize::public_text(text, hosts)), "the added lines are safe to publish".into())]
    };
    let passed = |checks: &[GateCheck]| checks.iter().all(|check| check.passed);
    let screened = public(hosts);
    let hostnames = !leaks && passed(&checks) && !passed(&screened) && passed(&public(&Hosts::default()));
    checks.extend(screened);
    checks.push(verdict("secrets", secrets, "no secret-like text is added".into()));
    if checks.iter().all(|check| check.passed) {
        checks.push(render_check(renderer, base, &files, &changed).await?);
    }
    let diff = (!leaks).then(|| diff(base, &changed));
    Ok(Gate { checks, changed, diff, notes: shared_note(&overrides, hosts).into_iter().collect(), hostnames })
}

pub fn applied(spec: &ProposalSpec, base: &Files) -> bool {
    let text = |path: &str| base.get(path).map(String::as_str);
    let replaced = spec.replacements.iter().all(|change| {
        let content = text(&change.file).unwrap_or_default();
        !change.find.is_empty() && !content.contains(&change.find) && !change.replace.is_empty() && content.matches(change.replace.as_str()).count() == change.count as usize
    });
    let created = spec.files.iter().all(|file| file.content.is_some() && file.content.as_deref() == text(&file.path));
    let planned = !(spec.replacements.is_empty() && spec.changes.is_empty() && spec.files.is_empty());
    if !(planned && replaced && created) {
        return false;
    }
    let mut files = base.clone();
    set_values(&mut files, &spec.changes, &mut Vec::new()).is_empty() && files == *base
}

pub fn changed_files(spec: &ProposalSpec, base: &Files) -> Files {
    let mut files = base.clone();
    replace(&mut files, &spec.replacements);
    set_values(&mut files, &spec.changes, &mut Vec::new());
    create(&mut files, &spec.files);
    files.into_iter().filter(|(path, content)| base.get(path) != Some(content)).collect()
}

pub fn screen(spec: &ProposalSpec, hosts: &Hosts) -> GateCheck {
    let problems = [("title", &spec.title), ("body", &spec.body), ("branch", &spec.branch)]
        .into_iter()
        .filter_map(|(field, text)| {
            let found = sanitize::public_text(text, hosts);
            (!found.is_empty()).then(|| format!("the {field} has {}", found.join(", ")))
        })
        .collect();
    verdict("public-text", problems, "the title, body and branch are safe to publish".into())
}

pub fn verdict(name: &str, problems: Vec<String>, success: String) -> GateCheck {
    let passed = problems.is_empty();
    let message = if passed { success } else { short(&problems.join("; ")) };
    GateCheck { name: name.into(), passed, message }
}

pub fn count(number: usize, one: &str, many: &str) -> String {
    if number == 1 { format!("1 {one}") } else { format!("{number} {many}") }
}

pub fn within(prefix: &str, protected: &[&str]) -> String {
    if prefix.is_empty() { format!("every path is outside {}", protected.join(" and ")) } else { format!("every path is under {prefix}") }
}

pub fn branch_problems(branch: &str, repository: &RepositorySpec) -> Vec<String> {
    let prefix = repository.branch_prefix.as_str();
    let mut problems = Vec::new();
    if prefix.is_empty() {
        problems.push("the policy has no branch prefix".to_string());
    } else if !branch.starts_with(prefix) || branch.len() == prefix.len() {
        problems.push(format!("{branch} is not a branch under {prefix}"));
    }
    if branch == repository.base_branch {
        problems.push(format!("{branch} is the base branch"));
    }
    if !valid_branch(branch) {
        problems.push(format!("\"{branch}\" is not a valid branch name"));
    }
    problems
}

fn valid_branch(branch: &str) -> bool {
    !branch.is_empty()
        && branch.len() <= 200
        && branch.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | '/'))
        && !branch.contains("..")
        && !branch.contains("//")
        && !branch.contains("/.")
        && !branch.starts_with(['.', '/', '-'])
        && !branch.ends_with(['.', '/'])
        && !branch.ends_with(".lock")
}

fn path_problems(spec: &ProposalSpec, prefix: &str, protected: &[&str]) -> Vec<String> {
    let touched: BTreeSet<&str> = spec
        .replacements
        .iter()
        .map(|replacement| replacement.file.as_str())
        .chain(spec.changes.iter().map(|change| change.file.as_str()))
        .chain(spec.files.iter().map(|file| file.path.as_str()))
        .collect();
    touched.into_iter().filter_map(|path| path_problem(path, prefix, protected)).collect()
}

pub fn path_problem(path: &str, prefix: &str, protected: &[&str]) -> Option<String> {
    if path.starts_with('/') || path.contains('\\') || path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        Some(format!("\"{path}\" is not a clean relative path"))
    } else if let Some(name) = path.split('/').find(|part| protected.contains(part)) {
        Some(format!("{path} is protected: the code host reads {name}"))
    } else if !path.starts_with(prefix) {
        Some(format!("{path} is outside {prefix}"))
    } else {
        None
    }
}

pub fn replace(files: &mut Files, replacements: &[Replacement]) -> Vec<String> {
    let mut problems = Vec::new();
    for (index, replacement) in replacements.iter().enumerate() {
        let label = format!("replacement {} in {}", index + 1, replacement.file);
        let Some(content) = files.get_mut(&replacement.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        if replacement.find.is_empty() {
            problems.push(format!("{label}: the search text is empty"));
            continue;
        }
        let found = content.matches(replacement.find.as_str()).count();
        if found != replacement.count as usize {
            problems.push(format!("{label}: found {}, expected {}", count(found, "time", "times"), replacement.count));
            continue;
        }
        *content = content.replace(&replacement.find, &replacement.replace);
    }
    problems
}

fn set_values(files: &mut Files, changes: &[ValueChange], overrides: &mut Vec<String>) -> Vec<String> {
    let mut problems = Vec::new();
    for change in changes {
        let label = format!("{} in {}", change.key, change.file);
        let Some(content) = files.get_mut(&change.file) else {
            problems.push(format!("{label}: the file does not exist"));
            continue;
        };
        match yamledit::edit(content, change.document.as_deref(), &change.key, &change.value) {
            Ok(edited) => {
                *content = edited.text;
                for path in edited.overrides {
                    if !overrides.contains(&path) {
                        overrides.push(path);
                    }
                }
            }
            Err(error) => problems.push(format!("{label}: {error:#}")),
        }
    }
    problems
}

fn set_message(changes: usize, overrides: &[String], hosts: &Hosts) -> String {
    let set = count(changes, "value set", "values set");
    match shared_note(overrides, hosts) {
        Some(note) => format!("{set}; {note}"),
        None => set,
    }
}

pub fn shared_note(paths: &[String], hosts: &Hosts) -> Option<String> {
    let named: Vec<String> = paths.iter().take(NOTED_PATHS).map(|path| sanitize::code(path)).collect();
    let subject = match (named.as_slice(), paths.len().saturating_sub(NOTED_PATHS)) {
        ([], _) => return None,
        ([only], 0) => only.clone(),
        ([rest @ .., last], 0) => format!("{} and {last}", rest.join(", ")),
        (named, more) => format!("{} and {}", named.join(", "), count(more, "other value", "other values")),
    };
    let note = if paths.len() == 1 {
        format!("{subject} was shared through a YAML anchor and is now overridden locally")
    } else {
        format!("{subject} were shared through a YAML anchor and are now overridden locally")
    };
    if paths.iter().all(|path| sanitize::key(path)) && sanitize::public_text(&note, hosts).is_empty() {
        return Some(note);
    }
    Some(if paths.len() == 1 { "a value shared through a YAML anchor is now overridden locally" } else { "values shared through a YAML anchor are now overridden locally" }.into())
}

pub fn noted(body: &str, note: &str) -> String {
    let mut characters = note.chars();
    let capitalized: String = characters.next().map(|first| first.to_uppercase().chain(characters).collect()).unwrap_or_default();
    let ending = if body.ends_with('\n') { "\n" } else { "" };
    format!("{}\n- {capitalized}{ending}", body.trim_end())
}

fn create(files: &mut Files, created: &[FileChange]) -> Vec<String> {
    let mut problems = Vec::new();
    for file in created {
        let Some(content) = &file.content else {
            problems.push(format!("{} has no content", file.path));
            continue;
        };
        if !is_yaml(&file.path) {
            problems.push(format!("{} must be a .yaml or .yml file", file.path));
        } else if files.contains_key(&file.path) {
            problems.push(format!("{} already exists", file.path));
        } else {
            files.insert(file.path.clone(), content.clone());
        }
    }
    problems
}

fn yaml_problems(base: &Files, changed: &Files) -> Vec<String> {
    changed
        .iter()
        .filter(|(path, _)| is_yaml(path))
        .filter(|(path, _)| base.get(*path).is_none_or(|before| parse(before).is_ok()))
        .filter_map(|(path, content)| parse(content).err().map(|error| format!("{path} no longer parses: {error}")))
        .collect()
}

fn parse(text: &str) -> Result<(), String> {
    serde_saphyr::from_multiple::<Value>(text).map(drop).map_err(|error| error.to_string().lines().next().unwrap_or_default().to_string())
}

fn added_text(base: &Files, changed: &Files) -> Vec<(String, String)> {
    changed.iter().map(|(path, content)| (path.clone(), added_lines(base.get(path).map(String::as_str).unwrap_or_default(), content))).collect()
}

fn findings(added: &[(String, String)], scan: impl Fn(&str) -> Vec<String>) -> Vec<String> {
    added
        .iter()
        .filter_map(|(path, lines)| {
            let found = scan(lines);
            (!found.is_empty()).then(|| format!("{path} adds {}", found.join(", ")))
        })
        .collect()
}

fn is_yaml(path: &str) -> bool {
    path.ends_with(".yaml") || path.ends_with(".yml")
}
