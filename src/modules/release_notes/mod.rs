pub(crate) mod github;

use std::sync::Arc;

use async_trait::async_trait;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Release {
    pub tag: String,
    pub url: String,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub draft: bool,
    pub prerelease: bool,
}

#[async_trait]
pub trait ReleaseNotes: Send + Sync {
    fn repository(&self, source: &str) -> Option<String>;
    async fn releases(&self, repository: &str) -> anyhow::Result<Vec<Release>>;
}

pub fn all() -> Vec<Arc<dyn ReleaseNotes>> {
    vec![Arc::new(github::GitHub::anonymous())]
}

pub fn serving(source: &str, own: Option<Arc<dyn ReleaseNotes>>) -> Option<(Arc<dyn ReleaseNotes>, String)> {
    own.into_iter().chain(all()).find_map(|reader| reader.repository(source).map(|repository| (reader, repository)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Own(&'static str);

    #[async_trait]
    impl ReleaseNotes for Own {
        fn repository(&self, source: &str) -> Option<String> {
            source.strip_prefix(self.0).map(String::from)
        }

        async fn releases(&self, _repository: &str) -> anyhow::Result<Vec<Release>> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn the_reader_of_the_code_host_goes_before_the_public_ones() {
        let cases = [
            (Some("https://git.example.com/"), "https://git.example.com/team/apps/shop", Some((true, "team/apps/shop"))),
            (Some("https://git.example.com/"), "https://github.com/example/shop", Some((false, "example/shop"))),
            (Some("https://github.com/"), "https://github.com/example/shop", Some((true, "example/shop"))),
            (Some("https://git.example.com/"), "https://shop.example.com", None),
            (None, "https://github.com/example/shop", Some((false, "example/shop"))),
            (None, "https://git.example.com/team/apps/shop", None),
        ];
        for (host, source, expected) in cases {
            let own: Option<Arc<dyn ReleaseNotes>> = host.map(|host| Arc::new(Own(host)) as Arc<dyn ReleaseNotes>);
            let found = serving(source, own.clone()).map(|(reader, repository)| (own.is_some_and(|own| Arc::ptr_eq(&own, &reader)), repository));
            assert_eq!(found, expected.map(|(own, repository)| (own, repository.to_string())), "{source} with {host:?}");
        }
    }
}
