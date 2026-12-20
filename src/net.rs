//! Talking to relays and Blossom servers: fetching events, probing, sending.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use futures::StreamExt;
use nostr_sdk::prelude::*;
use serde::Deserialize;
use sha2::Digest;

/// Max probes in flight at once.
const PARALLEL: usize = 16;

/// Largest NIP-11 document read from a relay.
const MAX_NIP11_BYTES: usize = 64 * 1024;

use futures::SinkExt;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(PARALLEL);
const MAX_FRAME: usize = 128 * 1024;
const PAGE: usize = 500;
const MAX_RELAYS: usize = 150;

async fn connect(url: &str) -> Result<Socket> {
    let u = url::Url::parse(url)?;
    ensure!(u.scheme() == "wss", "insecure relay");
    let addresses = crate::guard::resolve_public(
        u.domain().context("no domain")?,
        u.port_or_known_default().unwrap_or(443),
    )
    .await
    .map_err(anyhow::Error::msg)?;
    let stream = TcpStream::connect(addresses.as_slice()).await?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    // The TCP peer is fixed. The URL is used only for the handshake and TLS identity.
    Ok(
        tokio_tungstenite::client_async_tls_with_config(url, stream, Some(config), None)
            .await?
            .0,
    )
}

async fn receive(ws: &mut Socket, remaining: &mut usize) -> Result<Value> {
    loop {
        let msg = ws.next().await.context("closed")??;
        *remaining = remaining.checked_sub(msg.len() + 1).context("byte limit")?;
        if let Message::Text(t) = msg {
            return Ok(serde_json::from_str(&t)?);
        }
        ensure!(msg.is_ping() || msg.is_pong(), "unexpected message");
    }
}

fn accept_frame(m: Value, filter: &Filter, limit: usize, events: &mut Vec<Event>) -> Result<bool> {
    if m[1] != "rs" {
        return Ok(false);
    }
    match m[0].as_str() {
        Some("EOSE") => return Ok(true),
        Some("EVENT") => {
            ensure!(events.len() < limit, "event limit");
            let e: Event = serde_json::from_value(m[2].clone())?;
            ensure!(
                filter.match_event(&e, MatchEventOptions::new()),
                "filter mismatch"
            );
            // Oversized events (spam relay lists with thousands of entries
            // turn up on every indexer) are skipped, not fatal: failing the
            // page for one of them made every discovery sample come back empty.
            let max_tags = if e.kind == Kind::ContactList {
                5000
            } else {
                256
            };
            if e.tags.len() > max_tags {
                tracing::debug!("skipping event {} with {} tags", e.id, e.tags.len());
                return Ok(false);
            }
            e.verify()?;
            events.push(e);
        }
        Some("CLOSED") => bail!("subscription closed"),
        _ => {}
    }
    Ok(false)
}

// A closed subscription, partial result or timeout must never become an empty list.
async fn page(url: &str, filter: &Filter, limit: usize, timeout: Duration) -> Result<Vec<Event>> {
    let _permit = SLOTS.acquire().await?;
    tokio::time::timeout(timeout, async {
        let mut ws = connect(url).await?;
        ws.send(Message::text(json!(["REQ", "rs", filter]).to_string()))
            .await?;
        let mut events = Vec::new();
        let mut remaining = 2 * 1024 * 1024;
        for _ in 0..limit + 32 {
            let m = receive(&mut ws, &mut remaining).await?;
            if accept_frame(m, filter, limit, &mut events)? {
                return Ok(events);
            }
        }
        bail!("message limit")
    })
    .await?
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

#[derive(Default)]
pub struct Fetched {
    pub events: Vec<Event>,
    /// Number of completed subscriptions (EOSE).
    pub answered: usize,
}

pub fn newer(a: &Event, b: &Event) -> bool {
    a.created_at > b.created_at || (a.created_at == b.created_at && a.id < b.id)
}

pub async fn fetch(relays: &[String], filter: Filter, timeout: Duration) -> Fetched {
    let requests = futures::stream::iter(
        relays
            .iter()
            .take(MAX_RELAYS)
            .map(|url| page(url, &filter, PAGE, timeout))
            .collect::<Vec<_>>(),
    )
    .buffer_unordered(8);
    futures::pin_mut!(requests);
    let mut out = Fetched::default();
    let mut seen = std::collections::HashSet::new();
    let mut budget = 8usize * 1024 * 1024;
    while let Some(result) = requests.next().await {
        if let Ok(events) = result {
            out.answered += 1;
            for e in events {
                if seen.insert(e.id) {
                    let Some(left) = budget.checked_sub(e.as_json().len()) else {
                        return Fetched::default();
                    };
                    budget = left;
                    out.events.push(e);
                }
            }
        }
    }
    out
}

// Page through each source, overlapping the boundary second, and refuse a
// saturated bucket when the relay gives us no way to advance safely.
//
// Fail closed per source: a source that breaks partway (an oversized frame,
// a timeout) has its partial results dropped, so a truncated read can't skew
// popularity. The complete reads from the other sources are kept. Before,
// one source failing emptied the whole sample.
pub async fn fetch_sample(
    relays: &[String],
    filter: Filter,
    total: usize,
    timeout: Duration,
) -> Fetched {
    let mut per_source: HashMap<usize, Vec<Event>> = HashMap::new();
    let mut budget = 192usize * 1024 * 1024;
    let mut retained = 64usize * 1024 * 1024;
    let mut seen = std::collections::HashSet::new();
    let mut cursors: Vec<_> = relays
        .iter()
        .take(8)
        .enumerate()
        .map(|(source, url)| (source, url, None, 0usize))
        .collect();
    for _ in 0..256 {
        if cursors.is_empty() {
            break;
        }
        let mut requests = futures::stream::iter(
            cursors
                .into_iter()
                .map(|(source, url, until, count)| {
                    let mut f = filter.clone().limit(PAGE);
                    if let Some(t) = until {
                        f = f.until(t)
                    }
                    async move {
                        (
                            source,
                            url,
                            until,
                            count,
                            page(url, &f, PAGE, timeout).await,
                        )
                    }
                })
                .collect::<Vec<_>>(),
        )
        .buffer_unordered(4);
        cursors = Vec::new();
        while let Some((source, url, until, count, result)) = requests.next().await {
            let events = match result {
                Ok(events) => events,
                Err(e) => {
                    if count > 0 {
                        tracing::warn!(
                            "discovery: {url} failed after {count} events ({e:#}); dropping its partial read"
                        );
                        if let Some(v) = per_source.remove(&source) {
                            for ev in &v {
                                retained = retained.saturating_add(ev.as_json().len() + 256);
                            }
                        }
                    }
                    continue;
                }
            };
            let Some(oldest) = events.iter().map(|e| e.created_at).min() else {
                per_source.entry(source).or_default();
                continue;
            };
            let n = events.len();
            let mut added = 0;
            let mine = per_source.entry(source).or_default();
            for e in events {
                let size = e.as_json().len();
                let Some(left) = budget.checked_sub(size) else {
                    return Fetched::default();
                };
                budget = left;
                if !seen.insert((source, e.id)) {
                    continue;
                }
                let Some(left) = retained.checked_sub(size + 256) else {
                    return Fetched::default();
                };
                retained = left;
                mine.push(e);
                added += 1;
                if count + added >= total {
                    break;
                }
            }
            if count + added >= total || oldest.as_secs() == 0 {
                continue;
            }
            let next = if until == Some(oldest) {
                if n == PAGE {
                    tracing::warn!("discovery: saturated timestamp on {url}; dropping its read");
                    per_source.remove(&source);
                    continue;
                }
                Timestamp::from_secs(oldest.as_secs() - 1)
            } else {
                oldest
            };
            cursors.push((source, url, Some(next), count + added));
        }
    }
    // Sources still paging after the round limit are incomplete too.
    for (source, ..) in &cursors {
        per_source.remove(source);
    }
    let answered = per_source.len();
    Fetched {
        events: newest_per_author(per_source.into_values().flatten().collect()),
        answered,
    }
}

/// Newest valid event per author (for replaceable kinds).
pub fn newest_per_author(events: Vec<Event>) -> Vec<Event> {
    let mut best: HashMap<PublicKey, Event> = HashMap::new();
    for e in events {
        match best.get(&e.pubkey) {
            Some(cur) if !newer(&e, cur) => {}
            _ => {
                best.insert(e.pubkey, e);
            }
        }
    }
    best.into_values().collect()
}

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
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len() + chunk.len() > max {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Check a relay: read its NIP-11 document, connect, and time a small REQ.
pub async fn probe_relay(http: &reqwest::Client, url: &str, timeout: Duration) -> Probe {
    let Ok(permit) = SLOTS.acquire().await else {
        return Probe::fail("shutdown");
    };
    let ineligible = match http
        .get(crate::urls::relay_http(url))
        .header("Accept", "application/nostr+json")
        .timeout(timeout)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => match read_capped(resp, MAX_NIP11_BYTES)
            .await
            .and_then(|b| serde_json::from_slice::<Nip11>(&b).ok())
        {
            Some(doc) => nip11_reason(&doc),
            None => Some("unknown relay policy".into()),
        },
        _ => Some("unknown relay policy".into()),
    };
    drop(permit);
    let start = Instant::now();
    match page(
        url,
        &Filter::new().kind(Kind::RelayList).limit(1),
        1,
        timeout,
    )
    .await
    {
        Ok(_) => Probe {
            ok: true,
            rtt_ms: Some(start.elapsed().as_millis() as u64),
            error: None,
            ineligible,
        },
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
    let Ok(_permit) = SLOTS.acquire().await else {
        return Probe::fail("shutdown");
    };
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
            200 => None,
            429 | 500 | 502..=599 => return Probe::fail("temporary upload failure"),
            _ => Some("upload capability unknown".into()),
        },
        Err(_) => return Probe::fail("upload preflight failed"),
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
            matches!(
                why.split_once(':').map(|p| p.0),
                Some("blocked" | "restricted" | "auth-required" | "payment-required")
            )
        })
    }
}

async fn deliver(
    url: &str,
    event: &Event,
    timeout: Duration,
    authorized: &(impl Fn() -> Result<bool> + Sync),
) -> Result<Option<String>> {
    let _permit = SLOTS.acquire().await?;
    tokio::time::timeout(timeout, async {
        let mut ws = connect(url).await?;
        ensure!(authorized()?, "publishing disabled");
        ws.send(Message::text(json!(["EVENT", event]).to_string()))
            .await?;
        let mut budget = 64 * 1024;
        for _ in 0..16 {
            let m = receive(&mut ws, &mut budget).await?;
            if m[0] == "OK" && m[1] == event.id.to_hex() {
                return match m[2].as_bool() {
                    Some(true) => Ok(None),
                    Some(false) => Ok(Some(
                        m[3].as_str()
                            .unwrap_or("refused")
                            .chars()
                            .take(200)
                            .collect(),
                    )),
                    None => bail!("bad receipt"),
                };
            }
        }
        bail!("missing receipt")
    })
    .await?
}

pub async fn send(
    event: &Event,
    relays: &[String],
    timeout: Duration,
    authorized: &(impl Fn() -> Result<bool> + Sync),
) -> Result<SendReport> {
    ensure!(
        !relays.is_empty() && relays.len() <= MAX_RELAYS,
        "invalid destination count"
    );
    let mut results = futures::stream::iter(
        relays
            .iter()
            .map(|url| async move { (url, deliver(url, event, timeout, authorized).await) })
            .collect::<Vec<_>>(),
    )
    .buffer_unordered(PARALLEL);
    let mut report = SendReport::default();
    while let Some((url, result)) = results.next().await {
        match result {
            Ok(None) => report.accepted.push(url.clone()),
            Ok(Some(why)) => {
                report.failed.insert(url.clone(), why);
            }
            Err(_) => {
                report
                    .failed
                    .insert(url.clone(), "transport failure".into());
            }
        }
    }
    Ok(report)
}

/// Post a warning to the configured webhook (Discord-compatible).
pub async fn alert(http: &reqwest::Client, webhook: Option<&str>, message: &str) {
    tracing::warn!("{message}");
    let Some(url) = webhook else { return };
    let body = serde_json::json!({ "content": format!("relayscout: {message}") });
    if http.post(url).json(&body).send().await.is_err() {
        tracing::warn!("alert webhook failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_matching_eose_completes_a_verified_read() {
        let filter = Filter::new().kind(Kind::RelayList);
        let e = EventBuilder::new(Kind::RelayList, "")
            .finalize(&Keys::generate())
            .unwrap();
        let mut events = vec![];
        assert!(!accept_frame(json!(["EOSE", "other"]), &filter, 1, &mut events).unwrap());
        assert!(accept_frame(json!(["CLOSED", "rs", "blocked"]), &filter, 1, &mut events).is_err());
        let mut bad = json!(["EVENT", "rs", e]);
        bad[2]["content"] = json!("tampered");
        assert!(accept_frame(bad, &filter, 1, &mut events).is_err());
        assert!(!accept_frame(json!(["EVENT", "rs", e]), &filter, 1, &mut events).unwrap());
        assert!(accept_frame(json!(["EVENT", "rs", e]), &filter, 1, &mut events).is_err());
        assert!(accept_frame(json!(["EOSE", "rs"]), &filter, 1, &mut events).unwrap());
        assert_eq!(events, vec![e]);
    }

    #[test]
    fn oversized_events_are_skipped_not_fatal() {
        let filter = Filter::new().kind(Kind::RelayList);
        let tags: Vec<Tag> = (0..300)
            .map(|i| Tag::parse(["r", &format!("wss://r{i}.example")]).unwrap())
            .collect();
        let big = EventBuilder::new(Kind::RelayList, "")
            .tags(tags)
            .finalize(&Keys::generate())
            .unwrap();
        let ok = EventBuilder::new(Kind::RelayList, "")
            .finalize(&Keys::generate())
            .unwrap();
        let mut events = vec![];
        assert!(!accept_frame(json!(["EVENT", "rs", big]), &filter, 2, &mut events).unwrap());
        assert!(!accept_frame(json!(["EVENT", "rs", ok]), &filter, 2, &mut events).unwrap());
        assert!(accept_frame(json!(["EOSE", "rs"]), &filter, 2, &mut events).unwrap());
        assert_eq!(events, vec![ok]);
    }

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

    #[test]
    fn same_second_uses_lowest_id() {
        let k = Keys::generate();
        let make = |text: &str| {
            EventBuilder::new(Kind::RelayList, text.to_owned())
                .custom_created_at(Timestamp::from_secs(100))
                .finalize(&k)
                .unwrap()
        };
        let (a, b) = (make("a"), make("b"));
        let expected = a.id.min(b.id);
        assert_eq!(
            newest_per_author(vec![a.clone(), b.clone()])[0].id,
            expected
        );
        assert_eq!(newest_per_author(vec![b, a])[0].id, expected);
    }
}
