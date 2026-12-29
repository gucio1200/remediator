use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use async_trait::async_trait;
use serde_json::Value;

use super::diff::tail;
use crate::api::GateCheck;
use crate::context::Context;
use crate::tools::repo::Files;
use crate::tools::{render, work};

pub const RENDER_TAIL: usize = 400;
const KUSTOMIZATIONS: [&str; 2] = ["kustomization.yaml", "kustomization.yml"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    pub directory: String,
    pub error: String,
}

#[async_trait]
pub trait Render: Send + Sync {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>>;
}

fn is_kustomization(path: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| path == *name || path.ends_with(&format!("/{name}")))
}

pub async fn render_check(renderer: &dyn Render, base: &Files, files: &Files, changed: &Files) -> Result<GateCheck> {
    let directories = app_directories(files, changed);
    if directories.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: "no kustomization covers the changed files".into() });
    }
    let broken = renderer.render(files, &directories).await?;
    if broken.is_empty() {
        return Ok(GateCheck { name: "render".into(), passed: true, message: format!("kustomize build passed for {}", directories.join(", ")) });
    }
    let existing: Vec<String> = broken.iter().map(|item| item.directory.clone()).filter(|directory| has_kustomization(base, directory)).collect();
    let inherited = renderer.render(base, &existing).await?;
    let caused: Vec<Broken> = broken.into_iter().filter(|item| !inherited.iter().any(|old| old.directory == item.directory)).collect();
    if caused.is_empty() {
        bail!("The base does not render: {}", describe(&inherited));
    }
    Ok(GateCheck { name: "render".into(), passed: false, message: describe(&caused) })
}

fn describe(broken: &[Broken]) -> String {
    let text = broken.iter().map(|item| format!("kustomize build {}: {}", item.directory, item.error)).collect::<Vec<_>>().join("; ");
    tail(&text, RENDER_TAIL)
}

pub fn app_directories(files: &Files, changed: &Files) -> Vec<String> {
    changed.keys().filter_map(|path| nearest_kustomization(files, path)).collect::<BTreeSet<_>>().into_iter().collect()
}

pub fn nearest_kustomization(files: &Files, path: &str) -> Option<String> {
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if has_kustomization(files, parent) {
            return Some(parent.to_string());
        }
        current = parent;
    }
    None
}

pub fn has_kustomization(files: &Files, directory: &str) -> bool {
    KUSTOMIZATIONS.iter().any(|name| files.contains_key(&format!("{directory}/{name}")))
}

pub struct Kustomize {
    pub binary: PathBuf,
    pub workdir: PathBuf,
}

impl Kustomize {
    pub fn new(ctx: &Context) -> Kustomize {
        Kustomize { binary: ctx.settings.kustomize.clone(), workdir: ctx.settings.workdir.join("proposals") }
    }
}

#[async_trait]
impl Render for Kustomize {
    async fn render(&self, files: &Files, directories: &[String]) -> Result<Vec<Broken>> {
        if directories.is_empty() {
            return Ok(Vec::new());
        }
        tokio::fs::create_dir_all(&self.workdir).await.with_context(|| format!("create {}", self.workdir.display()))?;
        let tree = tempfile::Builder::new().prefix("proposal-").tempdir_in(&self.workdir).context("create a directory for rendering")?;
        let (root, copy) = (tree.path().to_path_buf(), files.clone());
        work::heavy(move || write_copy(&root, copy)).await.context("write the files for rendering")??;
        let mut broken = Vec::new();
        for directory in directories {
            match render::kustomize_build(&self.binary, tree.path(), directory).await {
                Ok(_) => {}
                Err(error) if environmental(&error) => return Err(error.context(format!("kustomize build {directory} could not run"))),
                Err(error) => broken.push(Broken { directory: directory.clone(), error: relative(&format!("{error:#}"), tree.path()) }),
            }
        }
        Ok(broken)
    }
}

pub fn relative(error: &str, root: &Path) -> String {
    let mut roots = vec![root.to_string_lossy().into_owned()];
    roots.extend(std::fs::canonicalize(root).ok().map(|real| real.to_string_lossy().into_owned()));
    roots.sort_by_key(|root| std::cmp::Reverse(root.len()));
    let text = roots.iter().fold(error.to_string(), |text, root| text.replace(&format!("{root}/"), "").replace(root.as_str(), "."));
    match text.split_once(": ...") {
        Some((head, cut)) => format!("{head}: ...{}", cut.split_once(char::is_whitespace).map_or("", |(_, rest)| rest)),
        None => text,
    }
}

pub fn environmental(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<std::io::Error>() || cause.is::<tokio::time::error::Elapsed>())
}

pub fn write_copy(root: &Path, mut files: Files) -> Result<()> {
    for path in placeholders(&files) {
        files.entry(path).or_default();
    }
    write_tree(root, &files)
}

pub fn write_tree(root: &Path, files: &Files) -> Result<()> {
    for (path, content) in files {
        let relative = Path::new(path);
        if !relative.components().all(|part| matches!(part, Component::Normal(_))) {
            bail!("{path} is not a clean relative path");
        }
        let target = root.join(relative);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("create the directory of {path}"))?;
        }
        std::fs::write(&target, content).with_context(|| format!("write {path}"))?;
    }
    Ok(())
}

pub fn placeholders(files: &Files) -> Vec<String> {
    files
        .iter()
        .filter(|(path, _)| is_kustomization(path))
        .flat_map(|(path, content)| generator_inputs(path, content))
        .filter(|input| !files.contains_key(input))
        .collect()
}

fn generator_inputs(path: &str, content: &str) -> Vec<String> {
    let directory = path.rsplit_once('/').map_or("", |(directory, _)| directory);
    let Ok(document) = serde_saphyr::from_str::<Value>(content) else {
        return Vec::new();
    };
    let generators = ["configMapGenerator", "secretGenerator"].into_iter().flat_map(|key| document.get(key).and_then(Value::as_array)).flatten();
    let mut inputs = Vec::new();
    for generator in generators {
        let files = strings(generator, "files").map(|entry| entry.split_once('=').map_or(entry, |(_, file)| file));
        let envs = strings(generator, "envs").chain(generator.get("env").and_then(Value::as_str));
        inputs.extend(files.chain(envs).filter_map(|input| resolve(directory, input)));
    }
    inputs
}

fn strings<'a>(value: &'a Value, key: &str) -> impl Iterator<Item = &'a str> + use<'a> {
    value.get(key).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
}

pub fn resolve(directory: &str, relative: &str) -> Option<String> {
    let mut parts: Vec<&str> = directory.split('/').filter(|part| !part.is_empty()).collect();
    for part in relative.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}
