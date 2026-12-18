//! Outbound connections only go to public internet addresses.
//!
//! Relay and Blossom URLs come from users and from public Nostr events, so a
//! name like `169.254.169.254.nip.io` or `localhost.` must not let the server
//! reach its own network. URL text is filtered in `urls`; here names are
//! resolved and every address checked:
//! - HTTP (reqwest) uses [`PublicResolver`], so the check and the connection
//!   use the same addresses, and redirects are off.
//! - Websockets (nostr-sdk) are checked with [`public_url`] right before
//!   connecting. A DNS server that answers differently a moment later could
//!   still slip past that; the window is small and the probe only learns
//!   "answered or not".

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// True for addresses on the public internet.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            // NAT64 (64:ff9b::/96) embeds an IPv4 address.
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
                let v4 =
                    Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                return is_public_v4(v4);
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] & 0xffc0) == 0xfec0 // site-local (deprecated)
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0100 && s[1..4] == [0, 0, 0]) // discard 100::/64
                || s[0] == 0) // ::/16 incl. IPv4-compatible
        }
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0 // 0.0.0.0/8
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || o[0] >= 240) // reserved 240.0.0.0/4
}

/// Resolve `host:port` and return only public addresses; an error if there
/// are none (so a name that resolves to anything private fails closed).
pub async fn resolve_public(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "unreachable (DNS)".to_string())?
        .collect();
    if addrs.is_empty() {
        return Err("unreachable (DNS)".into());
    }
    // Any private answer disqualifies the name: a mix is a rebinding attempt
    // or a misconfiguration, and either way it isn't a public server.
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err("refused: resolves to a private address".into());
    }
    Ok(addrs)
}

/// Check a ws(s):// or http(s):// URL's host resolves to public addresses only.
pub async fn public_url(url: &str) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|_| "bad url".to_string())?;
    let host = u.host_str().ok_or_else(|| "bad url".to_string())?;
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return if is_public(ip) {
            Ok(())
        } else {
            Err("refused: private address".into())
        };
    }
    let port = u.port_or_known_default().unwrap_or(443);
    resolve_public(host, port).await.map(|_| ())
}

/// Keep only URLs whose hosts resolve to public addresses.
pub async fn keep_public(urls: &[String]) -> Vec<String> {
    let checks = futures::future::join_all(urls.iter().map(|u| async move {
        match public_url(u).await {
            Ok(()) => Some(u.clone()),
            Err(e) => {
                tracing::debug!("skipping {u}: {e}");
                None
            }
        }
    }))
    .await;
    checks.into_iter().flatten().collect()
}

/// reqwest DNS resolver that only hands out public addresses.
pub struct PublicResolver;

impl reqwest::dns::Resolve for PublicResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            // reqwest sets the port itself; 0 is just for the lookup.
            match resolve_public(&host, 0).await {
                Ok(addrs) => Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs),
                Err(e) => Err(e.into()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn private_ranges_are_refused() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.8",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "2001:db8::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public(ip(s)), "{s} should be refused");
        }
    }

    #[test]
    fn public_addresses_pass() {
        for s in [
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1111",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(ip(s)), "{s} should pass");
        }
    }

    #[tokio::test]
    async fn names_resolving_to_loopback_are_refused() {
        assert!(public_url("wss://localhost").await.is_err());
        assert!(public_url("https://127.0.0.1/").await.is_err());
        assert!(public_url("https://[::1]/").await.is_err());
    }
}
