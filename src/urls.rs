//! URL normalisation for relays and Blossom servers.

use nostr_sdk::prelude::RelayUrl;

/// Longest URL accepted anywhere.
pub const MAX_URL_LEN: usize = 256;

/// Hosts that are never public: special-use and internal names, trailing
/// dots (`localhost.`), single labels. Names that merely resolve to private
/// addresses are caught later, at connect time (see `guard`).
fn host_ok(host: &str) -> bool {
    const BLOCKED_SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".internal",
        ".intranet",
        ".corp",
        ".home",
        ".lan",
        ".home.arpa",
        ".arpa",
        ".onion",
        ".test",
        ".invalid",
        ".example",
    ];
    let h = host.to_ascii_lowercase();
    !(h.is_empty()
        || h.len() > 253
        || h.ends_with('.')
        || h == "localhost"
        || !h.contains('.')
        || h.parse::<std::net::IpAddr>().is_ok()
        || h.starts_with('[')
        || BLOCKED_SUFFIXES.iter().any(|s| h.ends_with(s)))
}

/// Canonical relay URL (`wss://host[:port][/path]`, no trailing slash), or None
/// for anything that shouldn't be in a public list: plain ws://, onion,
/// localhost, private addresses, bare IPs.
pub fn relay(input: &str) -> Option<String> {
    if input.trim().len() > MAX_URL_LEN {
        return None;
    }
    let url = RelayUrl::parse(input.trim()).ok()?;
    let s = url.as_str_without_trailing_slash().to_owned();
    if !s.starts_with("wss://") || s.contains('@') || s.contains('#') {
        return None;
    }
    if url.is_onion() || url.is_localhost() || url.is_local_addr() {
        return None;
    }
    let host = url.domain()?;
    if !host_ok(host) {
        return None;
    }
    Some(s)
}

/// Canonical Blossom server URL (`https://host[:port]/path/`, always ending in
/// a slash, no query or fragment), or None for anything not public https.
pub fn blossom(input: &str) -> Option<String> {
    if input.trim().len() > MAX_URL_LEN {
        return None;
    }
    let mut url = url::Url::parse(input.trim()).ok()?;
    if url.scheme() != "https" {
        return None;
    }
    if !matches!(url.host(), Some(url::Host::Domain(_))) {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    if !host_ok(&host) {
        return None;
    }
    url.set_query(None);
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);
    let mut s = url.to_string();
    if !s.ends_with('/') {
        s.push('/');
    }
    Some(s)
}

/// The https:// address of a relay, where its NIP-11 document lives.
pub fn relay_http(relay: &str) -> String {
    relay.replacen("wss://", "https://", 1)
}

/// Host part of a URL, for matching exclude lists given as bare hosts.
pub fn host(url: &str) -> Option<String> {
    url::Url::parse(url)
        .ok()?
        .host_str()
        .map(|h| h.to_ascii_lowercase())
}

/// True if `url` matches any entry of `list`, given as URLs or bare hosts.
pub fn listed(url: &str, list: &[String], norm: fn(&str) -> Option<String>) -> bool {
    let h = host(url);
    list.iter().any(|entry| {
        let e = entry.trim();
        norm(e).as_deref() == Some(url) || h.as_ref().is_some_and(|v| v.eq_ignore_ascii_case(e))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_urls() {
        assert_eq!(
            relay("wss://Relay.Damus.io/").as_deref(),
            Some("wss://relay.damus.io")
        );
        assert_eq!(relay("wss://nos.lol").as_deref(), Some("wss://nos.lol"));
        assert_eq!(relay("ws://nos.lol"), None);
        assert_eq!(relay("wss://127.0.0.1:7777"), None);
        assert_eq!(relay("wss://localhost"), None);
        assert_eq!(relay("not a url"), None);
        assert_eq!(relay("https://nos.lol"), None);
        for bad in [
            "wss://localhost./",
            "wss://foo.localhost",
            "wss://metadata.google.internal",
            "wss://printer.local",
            "wss://router.home.arpa",
            "wss://[::1]",
            "wss://2130706433",
            "wss://0x7f.0.0.1",
        ] {
            assert_eq!(relay(bad), None, "{bad}");
        }
    }

    #[test]
    fn blossom_urls() {
        assert_eq!(
            blossom("https://blossom.primal.net").as_deref(),
            Some("https://blossom.primal.net/")
        );
        assert_eq!(
            blossom("https://Cdn.Example.com/blossom?x=1#y").as_deref(),
            Some("https://cdn.example.com/blossom/")
        );
        assert_eq!(blossom("http://blossom.primal.net"), None);
        assert_eq!(blossom("https://10.0.0.1/"), None);
        assert_eq!(blossom("https://localhost./"), None);
        assert_eq!(blossom("https://foo.localhost/"), None);
        assert_eq!(blossom("https://[::1]/"), None);
        assert_eq!(blossom("https://2130706433/"), None);
        assert_eq!(
            blossom(&format!("https://{}.example.com/", "a".repeat(300))),
            None
        );
    }

    #[test]
    fn exclude_matching() {
        let list = vec!["purplepag.es".to_string(), "wss://nos.lol".to_string()];
        assert!(listed("wss://purplepag.es", &list, relay));
        assert!(listed("wss://nos.lol", &list, relay));
        assert!(!listed("wss://relay.damus.io", &list, relay));
    }

    #[test]
    fn preserve_case_sensitive_routes() {
        assert_eq!(
            relay("wss://Relay.org/Case?ID=X").as_deref(),
            Some("wss://relay.org/Case?ID=X")
        );
        assert!(relay("wss://user:password@relay.org").is_none());
    }
}
