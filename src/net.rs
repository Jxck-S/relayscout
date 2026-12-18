//! Talking to relays and Blossom servers: fetching events, probing, sending.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine as _;
use futures::StreamExt;
use nostr_sdk::prelude::*;
use serde::Deserialize;
use sha2::Digest;

/// Max probes in flight at once.
const PARALLEL: usize = 16;

/// Largest NIP-11 document read from a relay.
const MAX_NIP11_BYTES: usize = 64 * 1024;

/// A client connected to those of `relays` that resolve to public addresses
/// (see `guard`), and the list it kept.
async fn client_for(relays: &[String], timeout: Duration) -> (Client, Vec<String>) {
    let relays = crate::guard::keep_public(relays).await;
    let client = Client::default();
    for r in &relays {
        if let Err(e) = client.add_relay(r.as_str()).connect_timeout(timeout).await {
            tracing::debug!("skipping relay {r}: {e}");
        }
    }
    client.connect().and_wait(timeout).await;
    (client, relays)
}

/// Reduce a network error to a coarse reason. Raw socket errors ("connection
/// refused" vs "reset") would turn probes of user-entered URLs into a port
/// scanner, and they're shown to other users on the discovery page.
fn coarse(e: &str) -> String {
    let l = e.to_ascii_lowercase();
    if l.contains("private address") {
        "refused: resolves to a private address".into()
    } else if l.starts_with("refused:") || l.starts_with("unreachable") {
        e.to_string()
    } else if l.contains("timeout") || l.contains("timed out") || l.contains("elapsed") {
        "timed out".into()
    } else if l.contains("certificate") || l.contains("tls") || l.contains("handshake") {
        "TLS error".into()
    } else {
        "unreachable".into()
    }
}

/// What a fetch got back: the verified events, and how many relays were
/// connected when the request went out. `answered == 0` means nothing could be
/// read, which is not the same as "no such events".
pub struct Fetched {
    pub events: Vec<Event>,
    pub answered: usize,
}

/// Fetch events matching `filter` from all `relays`, keeping only events with a
/// valid id and signature.
pub async fn fetch(relays: &[String], filter: Filter, timeout: Duration) -> Fetched {
    if relays.is_empty() {
        return Fetched {
            events: Vec::new(),
            answered: 0,
        };
    }
    let (client, relays) = client_for(relays, timeout).await;
    let answered = client
        .relays()
        .await
        .values()
        .filter(|r| r.status().is_connected())
        .count();
    let target = ReqTarget::manual(relays.iter().map(|r| (r.as_str(), vec![filter.clone()])));
    let events = if answered == 0 {
        Vec::new()
    } else {
        match client.fetch_events(target).timeout(timeout).await {
            Ok(evs) => evs.into_iter().filter(|e| e.verify().is_ok()).collect(),
            Err(e) => {
                tracing::debug!("fetch failed: {e}");
                Vec::new()
            }
        }
    };
    client.shutdown().await;
    Fetched { events, answered }
}

/// Largest `limit` to ask for in one REQ. Relays cap it (purplepag.es refuses
/// anything over 500 outright, others silently return at most 500).
const PAGE: usize = 500;

/// Read up to `total` events matching `filter` from each relay, paging back in
/// time with `until` so relays that cap `limit` still give a full sample.
/// Relays are read separately and in parallel; results are merged and
/// deduplicated by id, keeping only events with a valid signature.
pub async fn fetch_sample(
    relays: &[String],
    filter: Filter,
    total: usize,
    timeout: Duration,
) -> Fetched {
    let per_relay = futures::future::join_all(relays.iter().map(|r| {
        let filter = filter.clone();
        async move {
            let (client, _) = client_for(std::slice::from_ref(r), timeout).await;
            let connected = client
                .relays()
                .await
                .values()
                .any(|x| x.status().is_connected());
            let mut out: Vec<Event> = Vec::new();
            if connected {
                let mut until: Option<Timestamp> = None;
                while out.len() < total {
                    let mut f = filter.clone().limit(PAGE.min(total - out.len()));
                    if let Some(u) = until {
                        f = f.until(u);
                    }
                    let page = match client
                        .fetch_events(ReqTarget::single(r.as_str(), [f]))
                        .timeout(timeout)
                        .await
                    {
                        Ok(evs) => evs.into_iter().collect::<Vec<_>>(),
                        Err(e) => {
                            tracing::debug!("{r}: sample page failed: {e}");
                            break;
                        }
                    };
                    let Some(oldest) = page.iter().map(|e| e.created_at).min() else {
                        break;
                    };
                    out.extend(page);
                    // Keep paging until a relay returns nothing: relays often
                    // send a little less than the limit mid-history. Step past
                    // the oldest second seen (a few events sharing it may be
                    // missed; for a sample that's fine).
                    if oldest.as_secs() == 0 || until.is_some_and(|u| oldest >= u) {
                        break;
                    }
                    until = Some(Timestamp::from_secs(oldest.as_secs() - 1));
                }
            }
            client.shutdown().await;
            tracing::debug!("{r}: sampled {} events", out.len());
            (connected, out)
        }
    }))
    .await;

    let mut seen = std::collections::HashSet::new();
    let mut events = Vec::new();
    let mut answered = 0;
    for (connected, evs) in per_relay {
        answered += usize::from(connected);
        for e in evs {
            if seen.insert(e.id) && e.verify().is_ok() {
                events.push(e);
            }
        }
    }
    Fetched { events, answered }
}

/// Newest valid event per author (for replaceable kinds).
pub fn newest_per_author(events: Vec<Event>) -> Vec<Event> {
    let mut best: HashMap<PublicKey, Event> = HashMap::new();
    for e in events {
        match best.get(&e.pubkey) {
            Some(cur) if cur.created_at >= e.created_at => {}
            _ => {
                best.insert(e.pubkey, e);
            }
        }
    }
    best.into_values().collect()
}

/// Outcome of one probe.
#[derive(Debug, Clone)]
pub struct Probe {
    pub ok: bool,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
    /// The server says it needs auth or payment, or restricts who may write.
    pub ineligible: Option<String>,
}

impl Probe {
    fn fail(error: impl Into<String>) -> Self {
        Self {
            ok: false,
            rtt_ms: None,
            error: Some(error.into()),
            ineligible: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct Nip11 {
    #[serde(default)]
    limitation: Option<Nip11Limits>,
}

#[derive(Debug, Default, Deserialize)]
struct Nip11Limits {
    #[serde(default)]
    auth_required: Option<bool>,
    #[serde(default)]
    payment_required: Option<bool>,
    #[serde(default)]
    restricted_writes: Option<bool>,
}

/// Why a relay's NIP-11 document rules it out of a public list, if it does.
fn nip11_reason(doc: &Nip11) -> Option<String> {
    let l = doc.limitation.as_ref()?;
    if l.payment_required == Some(true) {
        Some("relay requires payment".into())
    } else if l.auth_required == Some(true) {
        Some("relay requires auth".into())
    } else if l.restricted_writes == Some(true) {
        Some("relay restricts writes".into())
    } else {
        None
    }
}

/// Read at most `max` bytes of a response body; None if it's bigger.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Option<Vec<u8>> {
    if resp.content_length().is_some_and(|n| n as usize > max) {
        return None;
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len() + chunk.len() > max {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Check a relay: read its NIP-11 document, connect, and time a small REQ.
pub async fn probe_relay(http: &reqwest::Client, url: &str, timeout: Duration) -> Probe {
    if let Err(e) = crate::guard::public_url(url).await {
        return Probe::fail(e);
    }
    let ineligible = match http
        .get(crate::urls::relay_http(url))
        .header("Accept", "application/nostr+json")
        .timeout(timeout)
        .send()
        .await
    {
        Ok(resp) => read_capped(resp, MAX_NIP11_BYTES)
            .await
            .and_then(|b| serde_json::from_slice::<Nip11>(&b).ok())
            .as_ref()
            .and_then(nip11_reason),
        Err(_) => None, // plenty of good relays serve no NIP-11; the socket test decides
    };

    let client = Client::default();
    if let Err(e) = client.add_relay(url).connect_timeout(timeout).await {
        tracing::debug!("{url}: bad url: {e}");
        return Probe::fail("bad url");
    }
    if let Err(e) = client.try_connect_relay(url, timeout).await {
        client.shutdown().await;
        return Probe::fail(coarse(&e.to_string()));
    }
    let start = Instant::now();
    let filter = Filter::new().kind(Kind::RelayList).limit(1);
    let res = client
        .fetch_events(ReqTarget::single(url, [filter]))
        .timeout(timeout)
        .await;
    let rtt = start.elapsed().as_millis() as u64;
    client.shutdown().await;
    match res {
        Ok(_) if rtt < timeout.as_millis() as u64 => Probe {
            ok: true,
            rtt_ms: Some(rtt),
            error: None,
            ineligible,
        },
        Ok(_) => Probe::fail("timed out"),
        Err(e) => Probe::fail(coarse(&e.to_string())),
    }
}

/// Signed BUD-01 upload authorization for the BUD-06 preflight. Signed with a
/// throwaway key, so the check shows whether a server takes uploads from
/// accounts it doesn't know, and never uses an account key.
fn upload_auth(sha256_hex: &str) -> Option<String> {
    let keys = Keys::generate();
    let expires = Timestamp::from(Timestamp::now().as_secs() + 300);
    let event = EventBuilder::new(Kind::Custom(24242), "Check upload")
        .tag(Tag::hashtag("upload"))
        .tag(Tag::parse(["x", sha256_hex]).ok()?)
        .tag(Tag::expiration(expires))
        .finalize(&keys)
        .ok()?;
    Some(format!(
        "Nostr {}",
        base64::engine::general_purpose::STANDARD.encode(event.as_json())
    ))
}

/// Check a Blossom server: reachable, and (BUD-06) willing to take an upload
/// from an account it doesn't know, without payment.
pub async fn probe_blossom(http: &reqwest::Client, url: &str, timeout: Duration) -> Probe {
    let start = Instant::now();
    match http.get(url).timeout(timeout).send().await {
        Ok(resp) if resp.status().is_server_error() => {
            return Probe::fail(format!("http {}", resp.status()));
        }
        Ok(_) => {}
        Err(e) => return Probe::fail(coarse(&format!("{e:?}"))),
    }
    let rtt = start.elapsed().as_millis() as u64;

    // A tiny PNG-sized blob that is never actually sent.
    let blob = b"relayscout upload check";
    let sha = hex::encode(sha2::Sha256::digest(blob));
    let mut req = http
        .head(format!("{url}upload"))
        .timeout(timeout)
        .header("X-SHA-256", &sha)
        .header("X-Content-Length", blob.len().to_string())
        .header("X-Content-Type", "image/png");
    if let Some(auth) = upload_auth(&sha) {
        req = req.header("Authorization", auth);
    }
    let ineligible = match req.send().await {
        Ok(resp) => match resp.status().as_u16() {
            402 => Some("server requires payment".to_string()),
            401 | 403 => Some("server refuses uploads from unknown accounts".to_string()),
            _ => None, // 200 takes it; 404/405/501 just don't implement BUD-06
        },
        Err(_) => None,
    };
    Probe {
        ok: true,
        rtt_ms: Some(rtt),
        error: None,
        ineligible,
    }
}

/// Probe many URLs at once.
pub async fn probe_all<F, Fut>(urls: Vec<String>, f: F) -> BTreeMap<String, Probe>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Probe>,
{
    futures::stream::iter(urls.into_iter().map(|u| {
        let fut = f(u.clone());
        async move { (u, fut.await) }
    }))
    .buffer_unordered(PARALLEL)
    .collect()
    .await
}

/// Result of sending one event.
#[derive(Debug, Default, Clone)]
pub struct SendReport {
    pub accepted: Vec<String>,
    /// Relay -> reason it refused or failed.
    pub failed: BTreeMap<String, String>,
}

impl SendReport {
    /// Failures where the relay answered and said no, as opposed to network trouble.
    pub fn refusals(&self) -> impl Iterator<Item = (&String, &String)> {
        self.failed.iter().filter(|(_, why)| {
            let w = why.to_ascii_lowercase();
            !(w.contains("timeout")
                || w.contains("timed out")
                || w.contains("connect")
                || w.contains("not found")
                || w.contains("disconnected"))
        })
    }
}

/// Send an already signed event to `relays`.
pub async fn send(event: &Event, relays: &[String], timeout: Duration) -> Result<SendReport> {
    let (client, relays) = client_for(relays, timeout).await;
    if relays.is_empty() {
        anyhow::bail!("no public relay to send to");
    }
    let out = client
        .send_event(event)
        .to(relays.iter().map(|r| r.as_str()))
        .ok_timeout(timeout)
        .await;
    client.shutdown().await;
    let out = out?;
    let mut report = SendReport::default();
    for url in out.success.keys() {
        report
            .accepted
            .push(url.as_str_without_trailing_slash().to_string());
    }
    for (url, why) in out.failed {
        report
            .failed
            .insert(url.as_str_without_trailing_slash().to_string(), why);
    }
    report.accepted.sort();
    Ok(report)
}

/// Post a warning to the configured webhook (Discord-compatible).
pub async fn alert(http: &reqwest::Client, webhook: Option<&str>, message: &str) {
    tracing::warn!("{message}");
    let Some(url) = webhook else { return };
    let body = serde_json::json!({ "content": format!("relayscout: {message}") });
    if let Err(e) = http.post(url).json(&body).send().await {
        tracing::warn!("alert webhook failed: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nip11_rules_out_paid_and_auth_relays() {
        let paid: Nip11 =
            serde_json::from_str(r#"{"limitation":{"payment_required":true}}"#).unwrap();
        assert!(nip11_reason(&paid).is_some());
        let auth: Nip11 = serde_json::from_str(r#"{"limitation":{"auth_required":true}}"#).unwrap();
        assert!(nip11_reason(&auth).is_some());
        let open: Nip11 =
            serde_json::from_str(r#"{"name":"x","limitation":{"max_message_length":1}}"#).unwrap();
        assert!(nip11_reason(&open).is_none());
        let bare: Nip11 = serde_json::from_str(r#"{}"#).unwrap();
        assert!(nip11_reason(&bare).is_none());
    }

    #[test]
    fn upload_auth_is_a_valid_signed_event() {
        let header = upload_auth(&"ab".repeat(32)).unwrap();
        let b64 = header.strip_prefix("Nostr ").unwrap();
        let json = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        let ev = Event::from_json(json).unwrap();
        ev.verify().unwrap();
        assert_eq!(ev.kind, Kind::Custom(24242));
    }

    #[test]
    fn newest_per_author_keeps_latest() {
        let keys = Keys::generate();
        let old = EventBuilder::new(Kind::RelayList, "")
            .custom_created_at(Timestamp::from(100))
            .finalize(&keys)
            .unwrap();
        let new = EventBuilder::new(Kind::RelayList, "")
            .custom_created_at(Timestamp::from(200))
            .finalize(&keys)
            .unwrap();
        let got = newest_per_author(vec![new.clone(), old]);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, new.id);
    }

    #[test]
    fn timeouts_are_not_refusals() {
        let mut r = SendReport::default();
        r.failed.insert("wss://a".into(), "timeout".into());
        r.failed
            .insert("wss://b".into(), "blocked: not on whitelist".into());
        let refused: Vec<_> = r.refusals().map(|(u, _)| u.clone()).collect();
        assert_eq!(refused, vec!["wss://b".to_string()]);
    }
}
