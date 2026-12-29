use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};

const LAYERS: [&str; 14] = ["api", "tools", "base", "modules", "context", "find", "decide", "try", "check", "flow", "upgrade", "commands", "runner", "main"];
const NOT_TOOLS: [&str; 7] = [
    "analysts/http",
    "forges/checkout",
    "platforms/release",
    "platforms/shared",
    "scanners/program",
    "scanners/scans",
    "sources/values_audit",
];
const ALSO_CALLED: [(&str, &[&str]); 6] = [
    ("argocd", &["argoproj", "Argo CD"]),
    ("copa", &["buildctl", "buildkit", "cosign"]),
    ("flux", &["GitRepository", "HelmRelease", "HelmRepository", "OCIRepository", "fluxcd"]),
    ("github", &["octocrab"]),
    ("kubescape", &["ConfigurationScan", "ContainerProfile", "SecurityException", "VulnerabilityManifest"]),
    ("openai", &["chat/completions"]),
];
const EVERY_TOOL: [&str; 3] = ["api/policy.rs", "tools/process.rs", "tools/sanitize.rs"];
const OWN_API_GROUP: &str = "remediation.gucio1200.github.io";

static TEST_MODULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?ms)^#\[cfg\(test\)\]\n(?:pub(?:\([a-z]+\))? )?mod \w+ \{.*?^\}\n?").unwrap());

fn collect(directory: &Path, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") && !path.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

fn sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut found = Vec::new();
    collect(&root, &mut found);
    found.sort();
    found.iter().map(|path| (path.strip_prefix(&root).unwrap().to_str().unwrap().to_string(), fs::read_to_string(path).unwrap())).collect()
}

fn module(path: &str) -> Option<(&str, &str)> {
    let (kind, file) = path.strip_prefix("modules/")?.split_once('/')?;
    Some((kind, file.split('/').next()?.trim_end_matches(".rs")))
}

fn tool(path: &str) -> Option<&str> {
    let (kind, name) = module(path)?;
    (name != "mod" && !NOT_TOOLS.contains(&format!("{kind}/{name}").as_str())).then_some(name)
}

fn registers(path: &str, name: &str, files: &[(String, String)]) -> bool {
    module(path).is_some_and(|(kind, file)| file == "mod" && files.iter().any(|(other, _)| tool(other) == Some(name) && module(other).is_some_and(|(found, _)| found == kind)))
}

fn words(name: &str) -> Regex {
    let others = ALSO_CALLED.iter().filter(|(tool, _)| *tool == name).flat_map(|(_, others)| others.iter().copied());
    let words: Vec<String> = std::iter::once(name).chain(others).map(regex::escape).collect();
    RegexBuilder::new(&words.join("|")).case_insensitive(true).build().unwrap()
}

fn layer(name: &str) -> Option<usize> {
    LAYERS.iter().position(|layer| *layer == name.trim_start_matches("r#"))
}

fn uses(code: &str) -> BTreeSet<&str> {
    let single = Regex::new(r"crate::((?:r#)?\w+)").unwrap();
    let grouped = Regex::new(r"crate::\{([^;]*)\};").unwrap();
    let names = single.captures_iter(code).map(|found| found.get(1).unwrap().as_str());
    let groups = grouped.captures_iter(code).flat_map(|found| found.get(1).unwrap().as_str().split(','));
    names.chain(groups).filter_map(|name| name.trim().split("::").next()).filter(|name| !name.is_empty()).collect()
}

#[test]
fn a_layer_uses_only_the_layers_below_it() {
    let mut found = Vec::new();
    for (path, text) in sources() {
        let own = path.split(['/', '.']).next().and_then(layer).unwrap_or_else(|| panic!("src/{path} belongs to no layer"));
        let code = TEST_MODULE.replace_all(&text, "");
        let above = uses(&code).into_iter().filter(|name| layer(name).is_none_or(|layer| layer > own)).map(|name| format!("src/{path} uses {name}"));
        found.extend(above);
    }
    assert!(found.is_empty(), "the order is {}:\n{}", LAYERS.join(" < "), found.join("\n"));
}

#[test]
fn a_tool_is_named_only_in_its_own_module() {
    let files = sources();
    let tools: BTreeSet<&str> = files.iter().filter_map(|(path, _)| tool(path)).collect();
    assert!(tools.is_superset(&BTreeSet::from(["copa", "discord", "flux", "github", "grype", "kubescape", "openai"])), "{tools:?}");
    let mut found = Vec::new();
    for name in &tools {
        let words = words(name);
        for (path, text) in &files {
            if tool(path) == Some(name) || EVERY_TOOL.contains(&path.as_str()) || registers(path, name, &files) {
                continue;
            }
            let code = TEST_MODULE.replace_all(text, "").replace(OWN_API_GROUP, "");
            found.extend(code.lines().filter(|line| words.is_match(line)).map(|line| format!("src/{path} names {name}: {}", line.trim())));
        }
    }
    assert!(found.is_empty(), "ask the interface of the tool instead, or list a helper file in NOT_TOOLS:\n{}", found.join("\n"));
}

#[test]
fn every_listed_module_exists() {
    let files = sources();
    for (name, _) in ALSO_CALLED {
        assert!(files.iter().any(|(path, _)| tool(path) == Some(name)), "no tool is called {name}");
    }
    for listed in NOT_TOOLS {
        assert!(files.iter().any(|(path, _)| module(path).is_some_and(|(kind, name)| format!("{kind}/{name}") == listed)), "{listed} does not exist");
    }
}
