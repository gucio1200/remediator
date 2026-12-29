pub mod audit;
pub mod plan;

use anyhow::{Context as _, Result, bail};

use crate::api::{RemediationPolicy, RemediationPolicySpec, RepositorySpec};

const SHARED_OPTIONS: [&str; 6] = ["--repo", "--policy", "--prefix", "--repository", "--base-branch", "--branch-prefix"];

fn only(args: &[String], own: &[&str]) -> Result<()> {
    let known = |arg: &str| SHARED_OPTIONS.contains(&arg) || own.contains(&arg);
    match args.iter().find(|arg| arg.starts_with("--") && !known(arg)) {
        Some(unknown) => bail!("there is no option {unknown}"),
        None => Ok(()),
    }
}

fn policy(option: impl Fn(&str) -> Option<String>) -> Result<RemediationPolicySpec> {
    let mut spec = match option("--policy") {
        Some(file) => {
            let text = std::fs::read_to_string(&file).with_context(|| format!("read {file}"))?;
            serde_saphyr::from_str::<RemediationPolicy>(&text).with_context(|| format!("{file} is not a RemediationPolicy"))?.spec
        }
        None => {
            let repository = RepositorySpec { base_branch: "main".into(), path_prefix: "k8s/".into(), branch_prefix: "remediation/".into(), ..RepositorySpec::default() };
            RemediationPolicySpec { repository, ..RemediationPolicySpec::default() }
        }
    };
    let repository = &mut spec.repository;
    if let Some(named) = option("--repository") {
        let (owner, name) = named.rsplit_once('/').context("--repository takes OWNER/NAME")?;
        (repository.owner, repository.name) = (owner.into(), name.into());
    }
    for (name, setting) in [("--prefix", &mut repository.path_prefix), ("--base-branch", &mut repository.base_branch), ("--branch-prefix", &mut repository.branch_prefix)] {
        if let Some(value) = option(name) {
            *setting = value;
        }
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_works_with_the_settings_of_a_policy() {
        let file = |name: &str| format!("{}/examples/{name}", env!("CARGO_MANIFEST_DIR"));
        let given = |options: &[(&str, &str)]| {
            let options: Vec<(String, String)> = options.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
            policy(move |name| options.iter().find(|(known, _)| known == name).map(|(_, value)| value.clone()))
        };
        for name in ["policy-minimal.yaml", "policy-full.yaml"] {
            let written: serde_json::Value = serde_saphyr::from_str(&std::fs::read_to_string(file(name)).unwrap()).unwrap();
            let read = serde_json::to_value(given(&[("--policy", &file(name))]).unwrap()).unwrap();
            for (setting, value) in written["spec"]["repository"].as_object().unwrap() {
                assert_eq!(&read["repository"][setting], value, "{name}");
            }
        }
        let plain = given(&[]).unwrap().repository;
        assert_eq!((plain.path_prefix.as_str(), plain.base_branch.as_str(), plain.branch_prefix.as_str(), plain.name.as_str()), ("k8s/", "main", "remediation/", ""));
        let adjusted = given(&[("--policy", &file("policy-full.yaml")), ("--repository", "group/team/shop"), ("--prefix", "apps/")]).unwrap().repository;
        assert_eq!((adjusted.owner.as_str(), adjusted.name.as_str(), adjusted.path_prefix.as_str()), ("group/team", "shop", "apps/"));
        assert_eq!(given(&[("--repository", "shop")]).unwrap_err().to_string(), "--repository takes OWNER/NAME");
        let wrong = given(&[("--policy", &file("../Cargo.toml"))]).unwrap_err().to_string();
        assert!(wrong.ends_with("Cargo.toml is not a RemediationPolicy"), "{wrong}");
    }

    #[test]
    fn a_command_refuses_an_option_it_does_not_have() {
        let args = |line: &str| line.split_whitespace().map(String::from).collect::<Vec<String>>();
        assert!(only(&args("--repo /repo --release web/shop --cluster"), &["--release", "--cluster"]).is_ok());
        let error = only(&args("--repo /repo --release web/shop --github example/gitops"), &["--release"]).unwrap_err();
        assert_eq!(error.to_string(), "there is no option --github");
    }
}
