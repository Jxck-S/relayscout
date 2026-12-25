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
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream,
    tungstenite::{Message, protocol::WebSocketConfig},
};

type Socket = WebSocketStream<MaybeTlsStream<TcpStream>>;
static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(PARALLEL);
const MAX_FRAME: usize = 128 * 1024;
const PAGE: usize = 500;

// Discovery reads whole relays, so it has its own limits. Frames may be larger
// than MAX_FRAME so that a spam list is received and skipped: refusing the
// frame closes the connection and loses the read.
const SAMPLE_FRAME: usize = 2 * 1024 * 1024;
const SAMPLE_PAGE_BYTES: usize = 8 * 1024 * 1024;
/// What one source may keep in memory. Going over drops that source only.
const SAMPLE_RETAINED: usize = 40 * 1024 * 1024;
/// Sources read at once, per kind.
const SAMPLE_PARALLEL: usize = 3;
const SAMPLE_MAX_PAGES: usize = 1000;
/// A source slower than this is dropped.
const SAMPLE_DEADLINE: Duration = Duration::from_secs(150);
/// When this runs out, the sources read so far are used and the rest dropped.
pub const SAMPLE_TOTAL: Duration = Duration::from_secs(300);
/// Waits before retrying a page on a new connection (rate limits, resets).
const SAMPLE_BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(8),
    Duration::from_secs(20),
];
const MAX_RELAYS: usize = 150;

async fn connect(url: &str, max_frame: usize) -> Result<Socket> {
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
        .max_message_size(Some(max_frame))
        .max_frame_size(Some(max_frame));
    // The TCP peer is fixed. The URL is used only for the handshake and TLS identity.
    Ok(
        tokio_tungstenite::client_async_tls_with_config(url, stream, Some(config), None)
            .await?
            .0,
    )
}

async fn receive<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    remaining: &mut usize,
) -> Result<Value> {
    loop {
        let msg = ws.next().await.context("closed")??;
        *remaining = remaining.checked_sub(msg.len() + 1).context("byte limit")?;
        if let Message::Text(t) = msg {
            return Ok(serde_json::from_str(&t)?);
        }
        ensure!(msg.is_ping() || msg.is_pong(), "unexpected message");
    }
}

/// One page of a subscription. `received` and `oldest` also count skipped
/// events, so paging moves past them.
#[derive(Default)]
struct Page {
    events: Vec<Event>,
    received: usize,
    oldest: Option<Timestamp>,
}

fn accept_frame(
    m: Value,
    sub: &str,
    filter: &Filter,
    limit: usize,
    page: &mut Page,
) -> Result<bool> {
    if m[1] != sub {
        return Ok(false);
    }
    match m[0].as_str() {
        Some("EOSE") => return Ok(true),
        Some("EVENT") => {
            ensure!(page.received < limit, "event limit");
            let e: Event = serde_json::from_value(m[2].clone())?;
            ensure!(
                filter.match_event(&e, MatchEventOptions::new()),
                "filter mismatch"
            );
            page.received += 1;
            page.oldest = Some(page.oldest.map_or(e.created_at, |t| t.min(e.created_at)));
            // Oversized events (spam relay lists with thousands of entries
            // turn up on every indexer) are skipped, not fatal: failing the
            // page for one of them made every discovery sample come back empty.
            let max_tags = if e.kind == Kind::ContactList {
                5000
            } else {
                256
            };
            if e.tags.len() > max_tags || e.as_json().len() > MAX_FRAME {
                tracing::debug!("skipping event {} with {} tags", e.id, e.tags.len());
                return Ok(false);
            }
            e.verify()?;
            page.events.push(e);
        }
        Some("CLOSED") => bail!(
            "subscription closed: {}",
            m[2].as_str()
                .unwrap_or("")
                .chars()
                .take(120)
                .collect::<String>()
        ),
        _ => {}
    }
    Ok(false)
}

// A closed subscription, partial result or timeout must never become an empty list.
async fn read_page<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    sub: &str,
    filter: &Filter,
    limit: usize,
    max_bytes: usize,
) -> Result<Page> {
    ws.send(Message::text(json!(["REQ", sub, filter]).to_string()))
        .await?;
    let mut page = Page::default();
    let mut remaining = max_bytes;
    for _ in 0..limit + 32 {
        let m = receive(ws, &mut remaining).await?;
        if accept_frame(m, sub, filter, limit, &mut page)? {
            return Ok(page);
        }
    }
    bail!("message limit")
}

async fn page(url: &str, filter: &Filter, limit: usize, timeout: Duration) -> Result<Vec<Event>> {
    let _permit = SLOTS.acquire().await?;
    tokio::time::timeout(timeout, async {
        let mut ws = connect(url, MAX_FRAME).await?;
        let page = read_page(&mut ws, "rs", filter, limit, 2 * 1024 * 1024).await?;
        Ok(page.events)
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

/// Sample up to `total` recent events from each source, newest per author.
///
/// Fail closed per source: one that breaks partway, runs out of time or goes
/// over its memory limit is dropped whole, so a truncated read can't skew
/// popularity. No source can empty the reads of the others.
pub async fn fetch_sample(
    relays: &[String],
    filter: Filter,
    total: usize,
    timeout: Duration,
) -> Fetched {
    let mut reads = futures::stream::iter(
        relays
            .iter()
            .take(8)
            .map(|url| {
                let filter = &filter;
                async move {
                    let read = async {
                        let _permit = SLOTS.acquire().await?;
                        let connect = || connect(url, SAMPLE_FRAME);
                        read_source(connect, filter, total, timeout, &SAMPLE_BACKOFF).await
                    };
                    let result = tokio::time::timeout(SAMPLE_DEADLINE, read)
                        .await
                        .unwrap_or_else(|_| Err(anyhow::anyhow!("too slow")));
                    (url, result)
                }
            })
            .collect::<Vec<_>>(),
    )
    .buffer_unordered(SAMPLE_PARALLEL);
    let mut best = HashMap::new();
    let mut answered = 0;
    let deadline = tokio::time::Instant::now() + SAMPLE_TOTAL;
    loop {
        let (url, result) = match tokio::time::timeout_at(deadline, reads.next()).await {
            Ok(Some(read)) => read,
            Ok(None) => break,
            Err(_) => {
                tracing::warn!("discovery: out of time, using the {answered} sources read");
                break;
            }
        };
        match result {
            Ok(events) => {
                tracing::debug!("discovery: {url} gave {} authors", events.len());
                answered += 1;
                for e in events {
                    keep_newest(&mut best, e);
                }
            }
            Err(e) => tracing::warn!("discovery: {url} dropped: {e:#}"),
        }
    }
    Fetched {
        events: best.into_values().collect(),
        answered,
    }
}

/// Page through one source, overlapping the boundary second, and refuse a
/// saturated second when the relay gives us no way to advance safely.
///
/// All pages share one connection: a connection per page got us rate limited
/// (429, 503) long before the sample was complete.
async fn read_source<S, C, Fut>(
    connect: C,
    filter: &Filter,
    total: usize,
    timeout: Duration,
    backoff: &[Duration],
) -> Result<Vec<Event>>
where
    S: AsyncRead + AsyncWrite + Unpin,
    C: Fn() -> Fut,
    Fut: Future<Output = Result<WebSocketStream<S>>>,
{
    let mut ws = None;
    let mut best = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    let mut retained = 0;
    let mut until = None;
    for n in 0..SAMPLE_MAX_PAGES {
        let mut f = filter.clone().limit(PAGE);
        if let Some(t) = until {
            f = f.until(t);
        }
        let sub = format!("rs{n}");
        let mut waits = backoff.iter();
        let page = loop {
            let attempt = tokio::time::timeout(timeout, async {
                let mut sock = match ws.take() {
                    Some(sock) => sock,
                    None => connect().await?,
                };
                let page = read_page(&mut sock, &sub, &f, PAGE, SAMPLE_PAGE_BYTES).await?;
                sock.send(Message::text(json!(["CLOSE", sub]).to_string()))
                    .await?;
                anyhow::Ok((sock, page))
            })
            .await
            .unwrap_or_else(|_| Err(anyhow::anyhow!("timed out")));
            match attempt {
                Ok((sock, page)) => {
                    ws = Some(sock);
                    break page;
                }
                Err(e) => match waits.next() {
                    Some(wait) => tokio::time::sleep(*wait).await,
                    None => {
                        return Err(e.context(format!("failed after {} events", seen.len())));
                    }
                },
            }
        };
        let Some(oldest) = page.oldest else {
            return Ok(best.into_values().collect());
        };
        for e in page.events {
            if !seen.insert(e.id) {
                continue;
            }
            retained += e.as_json().len() + 256;
            ensure!(retained <= SAMPLE_RETAINED, "sample too large");
            keep_newest(&mut best, e);
            if seen.len() >= total {
                return Ok(best.into_values().collect());
            }
        }
        if oldest.as_secs() == 0 {
            return Ok(best.into_values().collect());
        }
        until = Some(if until == Some(oldest) {
            ensure!(page.received < PAGE, "saturated timestamp");
            Timestamp::from_secs(oldest.as_secs() - 1)
        } else {
            oldest
        });
    }
    bail!("too many pages")
}

fn keep_newest(best: &mut HashMap<PublicKey, Event>, e: Event) {
    match best.get(&e.pubkey) {
        Some(cur) if !newer(&e, cur) => {}
        _ => {
            best.insert(e.pubkey, e);
        }
    }
}

/// Newest valid event per author (for replaceable kinds).
pub fn newest_per_author(events: Vec<Event>) -> Vec<Event> {
    let mut best: HashMap<PublicKey, Event> = HashMap::new();
    for e in events {
        keep_newest(&mut best, e);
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
        let mut ws = connect(url, MAX_FRAME).await?;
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
        let mut page = Page::default();
        assert!(!accept_frame(json!(["EOSE", "other"]), "rs", &filter, 1, &mut page).unwrap());
        assert!(
            accept_frame(
                json!(["CLOSED", "rs", "blocked"]),
                "rs",
                &filter,
                1,
                &mut page
            )
            .is_err()
        );
        let mut bad = json!(["EVENT", "rs", e]);
        bad[2]["content"] = json!("tampered");
        assert!(accept_frame(bad, "rs", &filter, 1, &mut page).is_err());
        // An error ends the page, so the next read starts a new one.
        let mut page = Page::default();
        assert!(!accept_frame(json!(["EVENT", "rs", e]), "rs", &filter, 1, &mut page).unwrap());
        assert!(accept_frame(json!(["EVENT", "rs", e]), "rs", &filter, 1, &mut page).is_err());
        assert!(accept_frame(json!(["EOSE", "rs"]), "rs", &filter, 1, &mut page).unwrap());
        assert_eq!(page.events, vec![e]);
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
        let mut page = Page::default();
        assert!(!accept_frame(json!(["EVENT", "rs", big]), "rs", &filter, 2, &mut page).unwrap());
        assert!(!accept_frame(json!(["EVENT", "rs", ok]), "rs", &filter, 2, &mut page).unwrap());
        assert!(accept_frame(json!(["EOSE", "rs"]), "rs", &filter, 2, &mut page).unwrap());
        assert_eq!(page.events, vec![ok]);
        assert_eq!(page.received, 2);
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

    type Pipe = WebSocketStream<tokio::io::DuplexStream>;

    fn list(at: u64, tags: usize) -> Event {
        EventBuilder::new(Kind::RelayList, "")
            .tags((0..tags).map(|i| Tag::parse(["r", &format!("wss://r{i}.example")]).unwrap()))
            .custom_created_at(Timestamp::from_secs(at))
            .finalize(&Keys::generate())
            .unwrap()
    }

    /// A relay holding `events`. It hangs up after `pages` answers.
    async fn relay(events: Vec<Event>, pages: usize) -> Result<Pipe> {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(1 << 20);
        tokio::spawn(async move {
            let mut ws = WebSocketStream::from_raw_socket(b, Role::Server, None).await;
            let mut answered = 0;
            while let Some(Ok(Message::Text(t))) = ws.next().await {
                let m: Value = serde_json::from_str(&t).unwrap();
                if m[0] != "REQ" {
                    continue;
                }
                if answered == pages {
                    return;
                }
                answered += 1;
                let until = m[2]["until"].as_u64().unwrap_or(u64::MAX);
                let mut hits: Vec<_> = events
                    .iter()
                    .filter(|e| e.created_at.as_secs() <= until)
                    .collect();
                hits.sort_by_key(|e| std::cmp::Reverse(e.created_at));
                for e in hits.into_iter().take(PAGE) {
                    let frame = json!(["EVENT", m[1], e]).to_string();
                    ws.send(Message::text(frame)).await.unwrap();
                }
                let eose = json!(["EOSE", m[1]]).to_string();
                ws.send(Message::text(eose)).await.unwrap();
            }
        });
        Ok(WebSocketStream::from_raw_socket(a, Role::Client, None).await)
    }

    async fn sample(events: &[Event], pages: usize, retries: usize) -> (Result<usize>, usize) {
        let connections = std::cell::Cell::new(0);
        let connect = || {
            connections.set(connections.get() + 1);
            relay(events.to_vec(), pages)
        };
        let filter = Filter::new().kind(Kind::RelayList);
        let backoff = vec![Duration::ZERO; retries];
        let got = read_source(connect, &filter, 10_000, Duration::from_secs(20), &backoff).await;
        (got.map(|v| v.len()), connections.get())
    }

    #[tokio::test]
    async fn sampling_pages_over_one_connection() {
        let events: Vec<_> = (0..1200).map(|i| list(10_000 + i, 1)).collect();
        let (got, connections) = sample(&events, 100, 0).await;
        assert_eq!((got.unwrap(), connections), (1200, 1));
    }

    #[tokio::test]
    async fn sampling_reconnects_and_resumes() {
        let events: Vec<_> = (0..1200).map(|i| list(10_000 + i, 1)).collect();
        let (got, connections) = sample(&events, 1, 1).await;
        assert_eq!(got.unwrap(), 1200);
        assert!(connections > 1);
        // Without a retry left, a partial read is an error, not a short sample.
        assert!(sample(&events, 1, 0).await.0.is_err());
    }

    #[tokio::test]
    async fn sampling_moves_past_a_page_of_spam() {
        let mut events: Vec<_> = (0..PAGE as u64).map(|i| list(20_000 + i, 300)).collect();
        // Bigger than MAX_FRAME, which used to close the connection.
        events.push(list(30_000, 5000));
        events.extend((0..10).map(|i| list(10_000 + i, 1)));
        assert_eq!(sample(&events, 100, 0).await.0.unwrap(), 10);
    }

    /// Reads the default seeds for real: cargo test live_sample -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "needs the network"]
    async fn live_sample() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter("relayscout=debug")
            .try_init();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let s = crate::settings::Settings::default();
        let mut seeds = s.seeds;
        seeds.extend(["wss://nos.lol".into(), "wss://relay.damus.io".into()]);
        let timeout = Duration::from_secs(s.probe_timeout_secs) * 4;
        let start = Instant::now();
        let (r, b) = tokio::join!(
            fetch_sample(
                &seeds,
                Filter::new().kind(Kind::RelayList),
                s.sample_lists,
                timeout
            ),
            fetch_sample(
                &seeds,
                Filter::new().kind(Kind::BlossomServerList),
                s.sample_lists,
                timeout
            ),
        );
        println!(
            "{} relay lists from {}, {} Blossom lists from {}, {:?}",
            r.events.len(),
            r.answered,
            b.events.len(),
            b.answered,
            start.elapsed()
        );
        assert!(r.answered >= 3 && b.answered >= 1);
        assert!(start.elapsed() < SAMPLE_TOTAL + Duration::from_secs(5));
    }
}
