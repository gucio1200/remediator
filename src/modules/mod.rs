pub mod actions;
pub mod analysts;
pub mod exceptions;
pub mod forges;
pub mod notifiers;
pub mod patchers;
pub mod platforms;
pub mod profilers;
pub mod release_notes;
pub mod scanners;
pub mod sources;

use crate::tools::repo::Files;

pub struct Snapshot {
    pub sha: String,
    pub files: Files,
}
