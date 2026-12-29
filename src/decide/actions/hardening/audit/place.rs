use anyhow::Result;

use super::Subject;
use crate::decide::actions::hardening::yaml::{Node, parse_documents};
use crate::modules::platforms::release::{dotted, pointer, read_by};
use crate::modules::platforms::{Deployed, Place};
use crate::tools::repo::Files;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spot {
    pub file: String,
    pub document: Option<String>,
    pub key: String,
}

impl Spot {
    pub fn at(place: &Place, files: &Files, path: &[String]) -> Spot {
        Spot { file: place.file.clone(), document: place.selector(files), key: place.key(path) }
    }
}

pub fn place<'r>(deployed: &'r Deployed, path: &[String]) -> Result<&'r Place, String> {
    let release = &deployed.release;
    let wanted = (1..=path.len()).rev().find_map(|depth| release.defining(&pointer(&path[..depth]))).unwrap_or_else(|| release.fallback());
    let readers = deployed.readers_of(wanted);
    if readers.is_empty() {
        return Ok(wanted);
    }
    let after = release.sources.iter().rposition(|source| &source.place == wanted).map_or(release.sources.len(), |index| index + 1);
    let later = release.sources[after..].iter().rev().map(|source| &source.place).find(|place| deployed.readers_of(place).is_empty());
    let own = release.own.as_ref().filter(|place| deployed.readers_of(place).is_empty());
    later.or(own).ok_or_else(|| format!("{} can only be set in {}, which {}, too", dotted(path), wanted.file, read_by(&readers)))
}

pub fn spot(subject: &Subject<'_>, path: &[String]) -> Result<Spot, String> {
    place(subject.deployed, path).map(|place| Spot::at(place, subject.files, path))
}

fn named(document: &Node, object: &str) -> bool {
    let text = |key: &str| document.at(key).and_then(Node::text).unwrap_or_default();
    format!("{}/{}", text("kind"), text("metadata.name")) == object
}

pub fn shared(files: &Files, place: &Place, key: &str) -> bool {
    let Some(documents) = files.get(&place.file).and_then(|text| parse_documents(text).ok()) else {
        return false;
    };
    let document = match &place.object {
        Some(object) => documents.iter().find(|document| named(document, object)),
        None => documents.first(),
    };
    document.is_some_and(|document| document.shared_along(key))
}
