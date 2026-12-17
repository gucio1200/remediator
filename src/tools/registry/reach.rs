use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::{Action, Attempt, Policy};
use reqwest::{ClientBuilder, Url};

use super::api_host;

const REDIRECTS: usize = 5;
const PROXY_SETTINGS: [&str; 4] = ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"];
const RESERVED_V4: [(Ipv4Addr, u32); 14] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(192, 88, 99, 0), 24),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(224, 0, 0, 0), 3),
];
const GLOBAL_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
const RESERVED_V6: [(Ipv6Addr, u32); 4] = [
    (Ipv6Addr::new(0x2001, 0, 0, 0, 0, 0, 0, 0), 23),
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0), 16),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];
const TRANSLATED_V6: (Ipv6Addr, u32) = (Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);

struct System;

struct Guard<R> {
    own: Vec<String>,
    proxies: Vec<String>,
    seen: Arc<Mutex<HashSet<IpAddr>>>,
    names: R,
}

impl Resolve for System {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let found: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            Ok(Box::new(found.into_iter()) as Addrs)
        })
    }
}

impl<R: Resolve> Resolve for Guard<R> {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let (own, proxy) = (self.own.contains(&host), self.proxies.contains(&host));
        let near = self.own.iter().any(|own| domain(own).is_some_and(|shared| domain(&host) == Some(shared)));
        let (seen, found) = (self.seen.clone(), self.names.resolve(name));
        Box::pin(async move {
            let found: Vec<SocketAddr> = found.await?.collect();
            let inside = match seen.lock() {
                Ok(mut seen) => {
                    seen.extend(found.iter().filter(|_| own).map(SocketAddr::ip));
                    !seen.is_empty() && !seen.iter().any(|address| public(*address))
                }
                Err(_) => false,
            };
            if own || proxy || (near && inside) || found.iter().all(|address| public(address.ip())) {
                return Ok(Box::new(found.into_iter()) as Addrs);
            }
            Err(format!("{host} has an address that is not public").into())
        })
    }
}

pub fn client(registry: &str) -> ClientBuilder {
    guarded(registry, proxies(|name| std::env::var(name).ok()), System)
}

fn guarded(registry: &str, proxies: Vec<String>, names: impl Resolve + 'static) -> ClientBuilder {
    let guard = Guard { own: hosts(registry), proxies, seen: Arc::default(), names };
    let registry = registry.to_string();
    ClientBuilder::new().https_only(true).redirect(Policy::custom(move |attempt| follow(&registry, attempt))).dns_resolver(guard)
}

fn follow(registry: &str, attempt: Attempt) -> Action {
    match stopped(registry, attempt.url(), attempt.previous().len()) {
        Some(reason) => attempt.error(reason),
        None => attempt.follow(),
    }
}

fn stopped(registry: &str, url: &Url, visited: usize) -> Option<String> {
    if visited >= REDIRECTS {
        return Some("too many redirects".into());
    }
    refusal(registry, url).map(|reason| format!("redirect to an address that {reason}"))
}

pub fn refusal(registry: &str, url: &Url) -> Option<&'static str> {
    let host = url.host_str().unwrap_or_default();
    let literal = host.trim_matches(['[', ']']).parse::<IpAddr>().ok();
    if url.scheme() != "https" {
        Some("is not https")
    } else if !url.username().is_empty() || url.password().is_some() {
        Some("names a user")
    } else if literal.is_some_and(|address| !public(address)) && !hosts(registry).iter().any(|own| own == host) {
        Some("is not public")
    } else {
        None
    }
}

fn hosts(registry: &str) -> Vec<String> {
    [registry, api_host(registry)].into_iter().filter_map(|name| named(&format!("https://{name}"))).collect()
}

fn proxies(setting: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let address = |value: String| if value.contains("://") { value } else { format!("http://{value}") };
    PROXY_SETTINGS.iter().filter_map(|name| setting(name)).filter_map(|value| named(&address(value))).collect()
}

fn named(address: &str) -> Option<String> {
    Url::parse(address).ok()?.host_str().map(str::to_ascii_lowercase)
}

fn domain(host: &str) -> Option<&str> {
    let start = host.rmatch_indices('.').nth(1).map_or(0, |(dot, _)| dot + 1);
    let last = &host[start..];
    last.split_once('.').filter(|(name, top)| !name.is_empty() && !top.is_empty()).map(|_| last)
}

fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => !RESERVED_V4.iter().any(|(block, bits)| (u32::from(address) ^ u32::from(*block)) >> (32 - bits) == 0),
        IpAddr::V6(address) => match translated(address) {
            Some(address) => public(address.into()),
            None => within(address, GLOBAL_V6) && !RESERVED_V6.iter().any(|block| within(address, *block)),
        },
    }
}

fn translated(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let [.., a, b, c, d] = address.octets();
    address.to_ipv4_mapped().or_else(|| within(address, TRANSLATED_V6).then(|| Ipv4Addr::new(a, b, c, d)))
}

fn within(address: Ipv6Addr, (block, bits): (Ipv6Addr, u32)) -> bool {
    (u128::from(address) ^ u128::from(block)) >> (128 - bits) == 0
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::tools::endpoint::tests::{recorded, reply, serve};

    struct Names(HashMap<&'static str, Vec<&'static str>>);

    impl Resolve for Names {
        fn resolve(&self, name: Name) -> Resolving {
            let found = self.0.get(name.as_str()).map(|addresses| addresses.iter().map(|address| SocketAddr::new(address.parse().unwrap(), 0)).collect::<Vec<_>>());
            Box::pin(async move { found.map(|found| Box::new(found.into_iter()) as Addrs).ok_or_else(|| "no such name".into()) })
        }
    }

    fn names(entries: &[(&'static str, &[&'static str])]) -> Names {
        Names(entries.iter().map(|(name, addresses)| (*name, addresses.to_vec())).collect())
    }

    fn guard(registry: &str, proxies: &[&str], names: Names) -> Guard<Names> {
        Guard { own: hosts(registry), proxies: proxies.iter().map(|name| name.to_string()).collect(), seen: Arc::default(), names }
    }

    async fn resolves(guard: &Guard<Names>, name: &str) -> Result<usize, String> {
        guard.resolve(name.parse().unwrap()).await.map(Iterator::count).map_err(|error| error.to_string())
    }

    fn refused(name: &str) -> Result<usize, String> {
        Err(format!("{name} has an address that is not public"))
    }

    #[test]
    fn reserved_blocks_are_not_public() {
        let reserved = [
            "0.0.0.0", "0.255.255.255", "10.0.0.0", "10.255.255.255", "100.64.0.0", "100.127.255.255", "127.0.0.1", "127.255.255.255", "169.254.0.0", "169.254.169.254",
            "169.254.255.255", "172.16.0.0", "172.31.255.255", "192.0.0.0", "192.0.0.255", "192.0.2.1", "192.88.99.1", "192.168.0.0", "192.168.255.255", "198.18.0.0",
            "198.19.255.255", "198.51.100.1", "203.0.113.255", "224.0.0.0", "239.255.255.255", "240.0.0.0", "255.255.255.255", "::", "::1", "::10.0.0.1", "::ffff:10.0.0.1",
            "::ffff:127.0.0.1", "64:ff9b::10.0.0.1", "64:ff9b::169.254.169.254", "64:ff9b:1::1", "100::1", "1fff:ffff::", "2001::1", "2001:1ff:ffff::", "2001:db8::1",
            "2001:db8:ffff::", "2002::1", "2002:a00:1::", "3fff::1", "3fff:fff:ffff::", "4000::", "5f00::1", "fc00::1", "fdff:ffff::1", "fe80::1", "fec0::1", "ff02::1",
        ];
        for address in reserved {
            assert!(!public(address.parse().unwrap()), "{address}");
        }
        let open = [
            "1.0.0.0", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0", "169.253.255.255", "169.255.0.0", "172.15.255.255",
            "172.32.0.0", "191.255.255.255", "192.0.1.0", "192.0.3.0", "192.88.98.255", "192.88.100.0", "192.167.255.255", "192.169.0.0", "198.17.255.255", "198.20.0.0",
            "198.51.99.255", "198.51.101.0", "203.0.112.255", "203.0.114.0", "223.255.255.255", "2000::", "2001:200::", "2001:db7:ffff::", "2001:db9::", "2003::", "3ffe:ffff::",
            "3fff:1000::", "::ffff:1.0.0.0", "64:ff9b::1.0.0.0",
        ];
        for address in open {
            assert!(public(address.parse().unwrap()), "{address}");
        }
    }

    #[tokio::test]
    async fn a_registry_inside_the_network_may_name_hosts_of_its_own_domain() {
        let found = names(&[
            ("registry.shop.example", &["10.0.0.5"]),
            ("auth.shop.example", &["10.0.0.6"]),
            ("auth.example", &["10.0.0.6"]),
            ("auth.other.example", &["10.0.0.6"]),
            ("mixed.example.com", &["1.0.0.1", "10.0.0.6"]),
            ("mapped.example.com", &["::ffff:10.0.0.6"]),
            ("cdn.example.com", &["1.0.0.1", "2003::1"]),
        ]);
        let guard = guard("Registry.shop.example:5000", &[], found);
        assert_eq!(resolves(&guard, "auth.shop.example").await, refused("auth.shop.example"));
        let cases = [
            ("registry.shop.example", Ok(1)),
            ("auth.shop.example", Ok(1)),
            ("AUTH.shop.example", Err("no such name".to_string())),
            ("auth.example", refused("auth.example")),
            ("auth.other.example", refused("auth.other.example")),
            ("mixed.example.com", refused("mixed.example.com")),
            ("mapped.example.com", refused("mapped.example.com")),
            ("cdn.example.com", Ok(2)),
        ];
        for (name, expected) in cases {
            assert_eq!(resolves(&guard, name).await, expected, "{name}");
        }
    }

    #[tokio::test]
    async fn a_public_registry_names_only_public_hosts() {
        let entries: [(&str, &[&str]); 4] = [("registry.co.example", &["1.0.0.1"]), ("auth.co.example", &["1.0.0.2"]), ("intranet.co.example", &["10.0.0.6"]), ("cdn.example.com", &["1.0.0.3"])];
        let mut guard = guard("registry.co.example", &[], names(&entries));
        for (name, expected) in [("registry.co.example", Ok(1)), ("auth.co.example", Ok(1)), ("cdn.example.com", Ok(1)), ("intranet.co.example", refused("intranet.co.example"))] {
            assert_eq!(resolves(&guard, name).await, expected, "{name}");
        }
        guard.names.0.insert("registry.co.example", vec!["10.0.0.5"]);
        assert_eq!(resolves(&guard, "registry.co.example").await, Ok(1));
        assert_eq!(resolves(&guard, "intranet.co.example").await, refused("intranet.co.example"));
    }

    #[tokio::test]
    async fn the_proxy_of_the_operator_may_be_inside_the_network() {
        let set = |values: &'static [(&str, &str)]| proxies(|name| values.iter().find(|(key, _)| *key == name).map(|(_, value)| value.to_string()));
        assert_eq!(set(&[("HTTPS_PROXY", "http://user:pass@Proxy.example:3128/"), ("all_proxy", "other.example:8080"), ("HTTP_PROXY", "plain.example")]), ["proxy.example", "other.example"]);
        assert_eq!(set(&[("HTTPS_PROXY", "")]), Vec::<String>::new());
        let found = names(&[("proxy.example", &["10.0.0.7"]), ("auth.example.net", &["10.0.0.7"])]);
        let guard = guard("registry.example.org", &["proxy.example"], found);
        assert_eq!(resolves(&guard, "proxy.example").await, Ok(1));
        assert_eq!(resolves(&guard, "auth.example.net").await, refused("auth.example.net"));
    }

    #[test]
    fn domains_are_the_last_two_labels() {
        for (host, expected) in [("auth.shop.example", Some("shop.example")), ("shop.example", Some("shop.example")), ("registry", None), ("auth.example.", None), (".example", None), ("", None)] {
            assert_eq!(domain(host), expected, "{host:?}");
        }
    }

    #[test]
    fn redirects_end_after_the_fifth_address() {
        let url = Url::parse("https://files.example.net/blob").unwrap();
        assert_eq!(stopped("registry.example", &url, 4), None);
        assert_eq!(stopped("registry.example", &url, 5).as_deref(), Some("too many redirects"));
    }

    #[tokio::test]
    async fn no_connection_goes_to_a_private_address_behind_a_token_host_or_a_redirect() {
        let (inner, connections) = recorded(vec![String::new(); 2]).await;
        let port = inner.port();
        let local: &[&str] = &["127.0.0.1"];
        let built = || {
            let found = names(&[("registry.shop.example", local), ("files.shop.example", local), ("files.example.net", local), ("auth.example.net", local)]);
            guarded("registry.shop.example", Vec::new(), found).https_only(false).build().unwrap()
        };
        let failed = |error: reqwest::Error| format!("{:#}", anyhow::Error::new(error));
        let error = failed(built().get(format!("https://auth.example.net:{port}/token")).send().await.unwrap_err());
        assert!(error.ends_with("auth.example.net has an address that is not public"), "{error}");

        let redirected = |target: String| async move {
            let first = serve(vec![reply("302 Found", &[("location", &target)], "")]).await;
            failed(built().get(format!("http://registry.shop.example:{}/v2/", first.port())).send().await.unwrap_err())
        };
        let cases = [
            (format!("https://files.example.net:{port}/blob"), "files.example.net has an address that is not public"),
            (format!("https://127.0.0.1:{port}/blob"), "redirect to an address that is not public"),
            (format!("https://2130706433:{port}/blob"), "redirect to an address that is not public"),
            (format!("https://[::ffff:127.0.0.1]:{port}/blob"), "redirect to an address that is not public"),
            (format!("https://user@files.shop.example:{port}/blob"), "redirect to an address that names a user"),
            (format!("http://files.shop.example:{port}/blob"), "redirect to an address that is not https"),
        ];
        for (target, expected) in cases {
            let error = redirected(target.clone()).await;
            assert!(error.ends_with(expected), "{target}: {error}");
        }
        assert_eq!(connections.lock().unwrap().len(), 0);

        redirected(format!("https://files.shop.example:{port}/blob")).await;
        assert_eq!(connections.lock().unwrap().len(), 1);
    }
}
