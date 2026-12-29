use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use serde_json::Value;

use super::render::Rendered;
use super::{ERROR_LIMIT, Slot, Subject};
use crate::modules::platforms::release::clip;
use crate::tools::image::ImageRef;
use crate::tools::posture::{self, Check, Posture};
use crate::tools::registry::Registry;

const MAX_ID: u32 = 2_147_483_647;
const USER_LIMIT: usize = 32;
const LATEST: &str = "latest";

#[async_trait]
pub trait Images: Send + Sync {
    async fn user(&self, image: &str) -> Result<String>;
}

pub struct RegistryImages {
    registry: Registry,
}

impl RegistryImages {
    pub fn new() -> RegistryImages {
        RegistryImages { registry: Registry::new() }
    }
}

#[async_trait]
impl Images for RegistryImages {
    async fn user(&self, image: &str) -> Result<String> {
        let mut reference = ImageRef::parse(image).with_context(|| format!("{} is not an image reference", clip(image, ERROR_LIMIT)))?;
        if reference.tag.is_none() && reference.digest.is_none() {
            reference.tag = Some(LATEST.into());
        }
        self.registry.user(&reference).await
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ids {
    User(u32),
    Group(u32),
    Nothing(String),
}

impl Ids {
    fn id(&self) -> Option<u32> {
        match self {
            Ids::User(id) | Ids::Group(id) => Some(*id),
            Ids::Nothing(_) => None,
        }
    }

    fn note(&self, who: &str) -> String {
        match self {
            Ids::User(id) => format!("{who}: runAsUser and runAsGroup may only be {id}, the numeric USER of its image; set both together"),
            Ids::Group(id) => format!("{who}: runAsGroup may only be {id}, its runAsUser; set it next to that runAsUser"),
            Ids::Nothing(reason) => format!("{who}: no runAsUser, runAsGroup or fsGroup is proposed because {reason}"),
        }
    }
}

pub async fn derive_ids(rendered: &Rendered, images: &dyn Images) -> BTreeMap<Slot, Ids> {
    let mut users: BTreeMap<String, Result<String, String>> = BTreeMap::new();
    let mut found = BTreeMap::new();
    for workload in &rendered.workloads {
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let ids = match spec_ids(&posture) {
                Some(ids) => ids,
                None => {
                    let image = container.spec.get("image").and_then(Value::as_str).unwrap_or_default().to_string();
                    if !users.contains_key(&image) {
                        let user = images.user(&image).await.map_err(|error| clip(&format!("{error:#}"), ERROR_LIMIT));
                        users.insert(image.clone(), user);
                    }
                    match &users[&image] {
                        Ok(user) => image_ids(user),
                        Err(error) => Ids::Nothing(format!("its image config could not be read: {error}")),
                    }
                }
            };
            found.insert((workload.key(), Some(container.name.clone())), ids);
        }
    }
    found
}

pub fn id_notes(subject: &Subject<'_>, rendered: &Rendered, ids: &BTreeMap<Slot, Ids>) -> Vec<String> {
    let mut notes = Vec::new();
    for workload in rendered.workloads.iter().filter(|workload| subject.covers(&workload.key())) {
        for container in workload.containers() {
            let posture = posture::posture(&workload.pod, container.spec);
            let slot = (workload.key(), Some(container.name.clone()));
            if let Some(found) = ids.get(&slot).filter(|_| !posture.compliant(Check::RootGroup)) {
                notes.push(found.note(&format!("{} in {}", container.name, workload.key())));
            }
        }
    }
    notes
}

pub fn spec_ids(posture: &Posture) -> Option<Ids> {
    if let Some(group) = posture.run_as_group {
        return Some(Ids::Nothing(format!("it already sets runAsGroup {group}")));
    }
    let user = posture.run_as_user?;
    Some(match u32::try_from(user).ok().filter(|id| (1..=MAX_ID).contains(id)) {
        Some(id) => Ids::Group(id),
        None => Ids::Nothing(format!("it runs as user {user}")),
    })
}

pub fn image_ids(user: &str) -> Ids {
    let user = user.trim();
    if user.is_empty() {
        return Ids::Nothing("its image sets no USER, so it runs as root".into());
    }
    let shown = if user.chars().count() <= USER_LIMIT && user.chars().all(|character| character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.' | ':')) {
        format!("USER {user}")
    } else {
        "a USER".to_string()
    };
    let (name, group) = user.split_once(':').map_or((user, None), |(name, group)| (name, Some(group)));
    let (Some(uid), Some(gid)) = (numeric(name), group.map_or(Some(0), numeric)) else {
        return Ids::Nothing(format!("its image sets {shown}, which is not a numeric user and group"));
    };
    if !(1..=MAX_ID).contains(&uid) {
        return Ids::Nothing(format!("its image sets {shown}, which is not a non-root user id"));
    }
    if gid > 0 {
        return Ids::Nothing(format!("its image sets {shown}, which already names a non-zero group"));
    }
    Ids::User(uid)
}

pub fn numeric(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())).then(|| text.parse().ok()).flatten()
}

pub fn common_id(ids: &BTreeMap<Slot, Ids>, slots: &BTreeSet<Slot>) -> Option<u32> {
    let mut found: Option<u32> = None;
    for slot in slots {
        let id = ids.get(slot)?.id()?;
        if found.is_some_and(|known| known != id) {
            return None;
        }
        found = Some(id);
    }
    found
}
