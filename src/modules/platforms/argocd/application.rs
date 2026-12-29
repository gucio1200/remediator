use serde_json::Value;

use super::api::reference;
use super::manifest::Manifest;
use super::owner::instance;
use super::sources::{source_kinds, sources};
use crate::api::{ObjectRef, RepositorySpec};
use crate::modules::platforms::release::text;
use crate::tools::repo::Files;

pub(super) struct Application<'a> {
    pub files: &'a Files,
    pub repository: &'a RepositorySpec,
    pub owner: ObjectRef,
    pub instance: Option<String>,
    pub project: String,
    pub namespace: String,
    pub kinds: Vec<&'a str>,
    pub manifest: Manifest,
    pub sources: Vec<(String, &'a Value)>,
}

impl<'a> Application<'a> {
    pub fn of(object: &'a Value, files: &'a Files, repository: &'a RepositorySpec, manifest: Manifest) -> Application<'a> {
        let field = |pointer: &str| text(object, pointer).unwrap_or_default().to_string();
        Application {
            files,
            repository,
            owner: reference(object),
            instance: instance(object),
            project: field("/spec/project"),
            namespace: field("/spec/destination/namespace"),
            kinds: source_kinds(object),
            manifest,
            sources: sources(&object["spec"]),
        }
    }
}
