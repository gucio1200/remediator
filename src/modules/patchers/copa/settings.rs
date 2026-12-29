pub const DEFAULT_NAMESPACE: &str = "remediator-patch";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSettings {
    pub namespace: String,
    pub runner_image: String,
    pub buildkit_image: String,
}

impl JobSettings {
    pub fn from_env() -> JobSettings {
        let read = |name: &str| std::env::var(name).ok().map(|value| value.trim().to_string()).filter(|value| !value.is_empty());
        JobSettings {
            namespace: read("PATCH_NAMESPACE").unwrap_or_else(|| DEFAULT_NAMESPACE.into()),
            runner_image: read("PATCH_RUNNER_IMAGE").unwrap_or_default(),
            buildkit_image: read("PATCH_BUILDKIT_IMAGE").unwrap_or_default(),
        }
    }

    pub fn missing(&self) -> Option<&'static str> {
        if self.runner_image.is_empty() {
            Some("PATCH_RUNNER_IMAGE")
        } else if self.buildkit_image.is_empty() {
            Some("PATCH_BUILDKIT_IMAGE")
        } else {
            None
        }
    }
}
