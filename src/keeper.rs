//! The work: check seeds, rediscover when due, probe, then reconcile each
//! managed account's relay list (kind 10002) and Blossom server list (kind
//! 10063). Runs are serialised; the scheduler and the web UI both call in.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use nostr_sdk::prelude::*;
use tokio::sync::RwLock;

use crate::crypto::Vault;
use crate::db::{Account, Db};
use crate::net;
use crate::select::{self, Candidate};
use crate::settings::{ListSettings, Mode, Settings};
use crate::state::{self, AccountState, State};
use crate::urls;

/// A probe newer than this is reused instead of probing again.
const FRESH_SECS: u64 = 20 * 60;
/// Popular relays sampled in discovery besides the seeds.
const EXTRA_SOURCES: usize = 3;
/// How often account profiles are re-read for the UI.
const PROFILE_REFRESH_SECS: u64 = 3600;
/// Most account-specific entries (pinned, starter, published) probed per run.
const MAX_EXTRA_PROBES: usize = 400;
/// Most followed authors used for trusted discovery.
const MAX_TRUSTED_AUTHORS: usize = 5000;
/// Authors per lookup request (two list kinds each, under the 500-event cap
/// some indexers enforce).
const AUTHOR_CHUNK: usize = 200;
/// After a failed run, try again this soon (or at the normal interval if sooner).
const RETRY_SECS: u64 = 3600;
/// Longest a discovery may take. The sampler has to give up first, so that it
/// can return the sources it did read.
const DISCOVERY_DEADLINE: Duration = Duration::from_secs(420);
const _: () = assert!(net::SAMPLE_TOTAL.as_secs() < DISCOVERY_DEADLINE.as_secs());

pub struct Keeper {
    pub db: Arc<Db>,
    pub state: Arc<RwLock<State>>,
    vault: Arc<Vault>,
    http: reqwest::Client,
    work: tokio::sync::Mutex<()>,
    /// Accounts queued or running, for the UI.
    busy: std::sync::Mutex<BTreeSet<i64>>,
    /// What the worker is doing right now, for the UI.
    /// What the worker is doing, and for which account (if any).
    activity: std::sync::Mutex<Option<(String, Option<i64>)>>,
    /// When account profiles (name, picture) were last re-read.
    profiles_read_at: std::sync::Mutex<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunKind {
    /// Due by schedule.
    Scheduled,
    /// "Run now" in the UI: like a scheduled run.
    Manual,
    /// Plan only, never send, schedule untouched.
    Preview,
}

/// An account's lists as currently published.
#[derive(Debug, Default)]
struct Current {
    relay_event: Option<Event>,
    blossom_event: Option<Event>,
    profile_event: Option<Event>,
    /// (canonical url, marker) as published.
    relays: Vec<(String, Option<RelayMetadata>)>,
    blossom: Vec<String>,
    /// How many relays answered the read. Zero means the lists are unknown.
    answered: usize,
}

impl Current {
    fn relay_urls(&self) -> Vec<String> {
        self.relays.iter().map(|(u, _)| u.clone()).collect()
    }
    /// Relays the account writes to: where clients look for its events now.
    fn write_relays(&self) -> Vec<String> {
        self.relays
            .iter()
            .filter(|(_, m)| *m != Some(RelayMetadata::Read))
            .map(|(u, _)| u.clone())
            .collect()
    }
}

impl Keeper {
    pub fn new(db: Arc<Db>, vault: Arc<Vault>) -> Result<Self> {
        let mut state = db.load_state()?;
        if state.discovery_version != 1 {
            state = State {
                discovery_version: 1,
                ..Default::default()
            };
        }
        let http = reqwest::Client::builder()
            .user_agent(concat!("relayscout/", env!("CARGO_PKG_VERSION")))
            // Only public addresses, checked after DNS (see `guard`), and no
            // redirects: a relay could otherwise bounce us anywhere.
            .no_proxy()
            .dns_resolver(crate::guard::PublicResolver)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            db,
            state: Arc::new(RwLock::new(state)),
            vault,
            http,
            work: tokio::sync::Mutex::new(()),
            busy: Default::default(),
            activity: Default::default(),
            profiles_read_at: Default::default(),
        })
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Make sure the unlocked master key is the one the database was set up
    /// with (recorded on first use), and that a key file once protected by a
    /// passphrase has not been swapped for a plain one. Run before serving requests.
    pub fn check_vault_fingerprint(&self) -> anyhow::Result<()> {
        self.verify_vault(&self.vault)
    }

    pub fn verify_vault(&self, v: &Vault) -> Result<()> {
        let Some(fp) = v.fingerprint() else {
            return Ok(());
        };
        if self.db.kv_get("vault_fingerprint")?.is_none() {
            for a in self.db.accounts(None)? {
                let (secret, _) = v.open(&a.nsec_enc, &a.pubkey)?;
                anyhow::ensure!(
                    Keys::parse(secret.as_str())?.public_key().to_hex() == a.pubkey,
                    "stored key mismatch"
                );
            }
        }
        self.db.verify_vault(
            &fp,
            v.is_protected(),
            std::env::var("RELAYSCOUT_ALLOW_UNPROTECTED_KEY").as_deref() == Ok("1"),
        )
    }

    pub fn busy_accounts(&self) -> BTreeSet<i64> {
        self.busy.lock().map(|b| b.clone()).unwrap_or_default()
    }

    pub fn current_activity(&self) -> Option<(String, Option<i64>)> {
        self.activity.lock().ok().and_then(|a| a.clone())
    }

    fn set_activity(&self, what: Option<&str>) {
        self.set_activity_for(what, None);
    }

    fn set_activity_for(&self, what: Option<&str>, account: Option<i64>) {
        if let Ok(mut a) = self.activity.lock() {
            *a = what.map(|w| (w.to_string(), account));
        }
    }

    /// Mark accounts as queued; returns false for any already queued.
    pub fn enqueue(&self, ids: &[i64]) -> Vec<i64> {
        let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        ids.iter().copied().filter(|id| b.insert(*id)).collect()
    }

    fn done(&self, ids: &[i64]) {
        let mut b = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        for id in ids {
            b.remove(id);
        }
    }

    /// Called by the scheduler: run whatever is due.
    pub async fn tick(&self) {
        let settings = match self.db.settings() {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("reading settings: {e:#}");
                return;
            }
        };
        self.refresh_profiles_if_due(&settings).await;
        let due = if self.vault.is_locked() {
            Vec::new()
        } else {
            self.db.due_accounts(state::now()).unwrap_or_default()
        };
        let maintenance = {
            let st = self.state.read().await;
            st.discovery_due(settings.discovery_hours) || st.probe_due(settings.probe_hours)
        };
        if due.is_empty() && !maintenance {
            return;
        }
        let ids = self.enqueue(&due);
        if ids.is_empty() && !maintenance {
            return; // all due ones are already queued by someone else
        }
        if let Err(e) = self.run(&ids, RunKind::Scheduled, false).await {
            tracing::error!("scheduled run failed: {e:#}");
        }
    }

    /// Re-read every account's profile (kind 0) hourly, and right after
    /// startup, so a changed name or picture shows without waiting for the
    /// daily list run. Read only: nothing is signed or sent.
    async fn refresh_profiles_if_due(&self, s: &Settings) {
        {
            let mut at = self
                .profiles_read_at
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if state::now().saturating_sub(*at) < PROFILE_REFRESH_SECS {
                return;
            }
            *at = state::now();
        }
        let Ok(accounts) = self.db.accounts(None) else {
            return;
        };
        let mut where_: BTreeSet<String> = Self::seeds(s).into_iter().collect();
        for a in &accounts {
            where_.extend(a.state.current_relays.iter().take(20).cloned());
        }
        let where_: Vec<String> = where_.into_iter().collect();
        let Ok(pks) = accounts
            .iter()
            .map(|a| PublicKey::from_hex(&a.pubkey))
            .collect::<Result<Vec<_>, _>>()
        else {
            return;
        };
        let filter = Filter::new().authors(pks).kind(Kind::Metadata);
        let Ok(fetched) = tokio::time::timeout(
            Self::timeout(s) * 3,
            net::fetch(&where_, filter, Self::timeout(s) * 2),
        )
        .await
        else {
            return;
        };
        let mut updated = 0;
        for a in &accounts {
            let Some(ev) = fetched
                .events
                .iter()
                .filter(|e| e.kind == Kind::Metadata && e.pubkey.to_hex() == a.pubkey)
                .max_by(|x, y| {
                    x.created_at
                        .cmp(&y.created_at)
                        .then_with(|| y.id.cmp(&x.id))
                })
            else {
                continue;
            };
            let Ok(m) = Metadata::from_json(&ev.content) else {
                continue;
            };
            let name = m.display_name.or(m.name).filter(|n| !n.trim().is_empty());
            let picture = m.picture.filter(|u| u.starts_with("https://"));
            if name == a.state.profile_name && picture == a.state.profile_picture {
                continue;
            }
            let mut st = a.state.clone();
            st.profile_name = name;
            st.profile_picture = picture;
            // A run that changed the account meanwhile wins; try again next hour.
            if self.db.update_account_state(a, &st, None).is_ok() {
                updated += 1;
            }
        }
        if updated > 0 {
            tracing::info!("profiles re-read: {updated} updated");
        }
    }

    /// Run the given accounts (already passed through `enqueue`). Seeds are
    /// checked, and discovery and the full probe run when due or forced.
    pub async fn run(&self, ids: &[i64], kind: RunKind, force_discovery: bool) -> Result<()> {
        let res = self.run_inner(ids, kind, force_discovery).await;
        self.done(ids);
        self.set_activity(None);
        res
    }

    async fn run_inner(&self, ids: &[i64], kind: RunKind, force_discovery: bool) -> Result<()> {
        let _guard = self.work.lock().await;
        let settings = self.db.settings()?;

        self.set_activity(Some("checking seed relays"));
        tokio::time::timeout(Duration::from_secs(120), self.check_seeds(&settings))
            .await
            .context("seed deadline exceeded")?;

        let mut full_probe = self.state.read().await.probe_due(settings.probe_hours);
        if force_discovery
            || self
                .state
                .read()
                .await
                .discovery_due(settings.discovery_hours)
        {
            self.set_activity(Some("discovering relays and Blossom servers"));
            self.state.write().await.last_discovery_attempt = Some(state::now());
            if tokio::time::timeout(DISCOVERY_DEADLINE, self.discover(&settings))
                .await
                .is_err()
            {
                let w = "discovery deadline exceeded, keeping previous sample";
                tracing::warn!("{w}");
                self.db.log(None, "warn", w);
            }
            full_probe = true;
        }

        let mut accounts = Vec::new();
        let mut currents = Vec::new();
        if !self.vault.is_locked() {
            for id in ids {
                let Some(a) = self.db.account(*id)? else {
                    continue;
                };
                self.set_activity_for(Some(&format!("reading lists of {}", a.label)), Some(a.id));
                currents.push(
                    self.read_current(&settings, &a, PublicKey::from_hex(&a.pubkey)?)
                        .await,
                );
                accounts.push(a);
            }
        }
        let mut extra_relays = BTreeSet::new();
        let mut extra_blossom = BTreeSet::new();
        for (a, cur) in accounts.iter().zip(&currents) {
            extra_relays.extend(cur.relay_urls());
            extra_relays.extend(a.settings.relays.always.iter().cloned());
            if cur.relay_event.is_none() {
                extra_relays.extend(a.settings.relays.starter.iter().cloned());
            }
            extra_blossom.extend(cur.blossom.iter().cloned());
            extra_blossom.extend(a.settings.blossom.always.iter().cloned());
            if cur.blossom_event.is_none() {
                extra_blossom.extend(a.settings.blossom.starter.iter().cloned());
            }
        }
        self.set_activity(Some("probing relays and Blossom servers"));
        tokio::time::timeout(
            Duration::from_secs(180),
            self.probe(
                &settings,
                rotate(extra_relays, MAX_EXTRA_PROBES),
                rotate(extra_blossom, MAX_EXTRA_PROBES),
                full_probe,
            ),
        )
        .await
        .context("probe deadline exceeded")?;

        for (a, cur) in accounts.iter().zip(currents) {
            self.set_activity_for(Some(&format!("updating {}", a.label)), Some(a.id));
            match self.reconcile(&settings, a, cur, kind).await {
                Ok(st) => {
                    let next = (kind != RunKind::Preview)
                        .then(|| state::now() + a.settings.interval_hours * 3600);
                    if let Err(e) = self.db.update_account_state(a, &st, next) {
                        tracing::warn!("state update skipped: {e}");
                    }
                }
                Err(e) => {
                    tracing::warn!("account {}: {e:#}", a.label);
                    self.db.log(Some(a.id), "error", &format!("{e:#}"));
                    let mut st = a.state.clone();
                    st.last_message = Some(format!("error: {e:#}"));
                    let next = (kind != RunKind::Preview).then(|| self.retry_at(a));
                    if let Err(e) = self.db.update_account_state(a, &st, next) {
                        tracing::warn!("state update skipped: {e}");
                    }
                }
            }
        }

        let mut st = self.state.write().await;
        st.prune();
        self.db.save_state(&st)?;
        Ok(())
    }

    fn retry_at(&self, a: &Account) -> u64 {
        state::now() + RETRY_SECS.min(a.settings.interval_hours * 3600)
    }

    fn timeout(s: &Settings) -> Duration {
        Duration::from_secs(s.probe_timeout_secs)
    }

    fn seeds(s: &Settings) -> Vec<String> {
        s.seeds.iter().filter_map(|u| urls::relay(u)).collect()
    }

    fn relay_excluded(s: &Settings, url: &str) -> bool {
        urls::listed(url, &s.seeds, urls::relay)
            || urls::listed(url, &s.exclude_relays, urls::relay)
    }

    fn blossom_excluded(s: &Settings, url: &str) -> bool {
        urls::listed(url, &s.exclude_blossom, urls::blossom)
    }

    /// Ask each seed for one relay list. A seed that fails `dead_after_failures`
    /// checks in a row is reported once; recovery is reported too.
    pub async fn check_seeds(&self, s: &Settings) {
        let timeout = Self::timeout(s);
        let seeds = Self::seeds(s);
        let results = net::probe_all(seeds.clone(), |u| {
            let http = self.http.clone();
            async move { net::probe_relay(&http, &u, timeout).await }
        })
        .await;

        let mut alerts = Vec::new();
        {
            let mut st = self.state.write().await;
            st.seeds.retain(|k, _| seeds.contains(k));
            for (url, p) in &results {
                let h = st.seeds.entry(url.clone()).or_default();
                if p.ok {
                    if h.alerted {
                        alerts.push(format!("seed relay {url} is answering again"));
                    }
                    h.consecutive_failures = 0;
                    h.last_ok = Some(state::now());
                    h.last_error = None;
                    h.alerted = false;
                } else {
                    h.consecutive_failures += 1;
                    h.last_error = p.error.clone();
                    tracing::warn!(
                        "seed {url} did not answer ({} in a row): {}",
                        h.consecutive_failures,
                        p.error.as_deref().unwrap_or("no detail")
                    );
                    if h.consecutive_failures >= s.dead_after_failures && !h.alerted {
                        h.alerted = true;
                        alerts.push(format!(
                            "seed relay {url} has failed {} checks in a row ({}); replace it in the seed list",
                            h.consecutive_failures,
                            p.error.as_deref().unwrap_or("no detail")
                        ));
                    }
                }
            }
            let alive = st
                .seeds
                .values()
                .filter(|h| h.consecutive_failures == 0)
                .count();
            if alive == 0 {
                alerts.push("no seed relay is answering; list lookups will fail".to_string());
            }
            tracing::info!("seed check: {alive}/{} answering", seeds.len());
        }
        for a in alerts {
            self.db.log(None, "warn", &a);
            net::alert(&self.http, s.alert_webhook.as_deref(), &a).await;
        }
    }

    /// Sample recent relay and Blossom lists from the seeds and count how many
    /// people use each relay and server.
    pub async fn discover(&self, s: &Settings) {
        // Read from the seeds plus the busiest relays found last time. Only
        // purplepag.es among the indexers keeps Blossom lists, and big general
        // relays hold plenty, so this keeps discovery going if one source dies.
        // They're only read from here: unlike seeds, they stay eligible for lists.
        let mut seeds = Self::seeds(s);
        {
            let st = self.state.read().await;
            for u in top_n(&st.relay_popularity, EXTRA_SOURCES) {
                if !seeds.contains(&u) && !Self::relay_excluded(s, &u) {
                    seeds.push(u);
                }
            }
        }
        let timeout = Self::timeout(s) * 4;

        // Only administrator-owned accounts can contribute trust roots.
        // Fake accounts nobody follows can't move popularity.
        let mut trusted = None;
        if s.trusted_discovery {
            let authors = self.trusted_authors(&seeds, timeout).await;
            let (r, b) = self.lists_of(&seeds, &authors, timeout).await;
            if r.len() < s.min_trusted_authors {
                // Too few followed people with lists (bot accounts often
                // follow no one): sample everyone instead, and say so.
                self.db.log(
                    None,
                    "warn",
                    &format!(
                        "trusted discovery: only {} followed people have relay lists \
                         (need {}), using the public sample",
                        r.len(),
                        s.min_trusted_authors
                    ),
                );
            } else {
                trusted = Some((authors.len(), r, b));
            }
        }
        let (mode, n_trusted, relay_lists, blossom_lists) = match trusted {
            Some((n, r, b)) => ("trusted", n, r, b),
            None => {
                let n = s.sample_lists;
                let (r, b) = tokio::join!(
                    net::fetch_sample(&seeds, Filter::new().kind(Kind::RelayList), n, timeout),
                    net::fetch_sample(
                        &seeds,
                        Filter::new().kind(Kind::BlossomServerList),
                        n,
                        timeout
                    ),
                );
                (
                    "public",
                    0,
                    net::newest_per_author(r.events),
                    net::newest_per_author(b.events),
                )
            }
        };

        let mut relay_pop: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &relay_lists {
            let mut mine = BTreeSet::new();
            for (url, meta) in nip65::extract_relay_list(ev) {
                if meta == Some(RelayMetadata::Read) {
                    continue;
                }
                if let Some(u) = urls::relay(url.as_str()) {
                    mine.insert(u);
                }
            }
            // A list with a single write relay is almost always generated:
            // bridged Fediverse accounts (momostr, mostr) and app-made
            // accounts list only their home relay, by the thousand. People
            // choosing relays list several. Don't let those skew popularity.
            if mine.len() < 2 {
                continue;
            }
            for u in mine {
                if relay_pop.len() >= 20000 {
                    self.too_many_urls();
                    return;
                }
                if !Self::relay_excluded(s, &u) {
                    *relay_pop.entry(u).or_default() += 1;
                }
            }
        }

        let mut blossom_pop: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &blossom_lists {
            let mine: BTreeSet<String> = server_tags(ev).collect();
            for u in mine {
                if blossom_pop.len() >= 20000 {
                    self.too_many_urls();
                    return;
                }
                if !Self::blossom_excluded(s, &u) {
                    *blossom_pop.entry(u).or_default() += 1;
                }
            }
        }

        let msg = format!(
            "discovery ({mode} sample): {} relay lists -> {} relays, {} Blossom lists -> {} servers",
            relay_lists.len(),
            relay_pop.len(),
            blossom_lists.len(),
            blossom_pop.len()
        );
        tracing::info!("{msg}");

        let mut st = self.state.write().await;
        if relay_pop.is_empty() || blossom_pop.is_empty() {
            // Keep the previous sample rather than wiping it; try again next cycle.
            let w = "discovery incomplete for one or both lists; keeping the previous sample";
            tracing::warn!("{w}");
            self.db.log(None, "warn", w);
            return;
        }
        self.db.log(None, "info", &msg);
        let t = state::now();
        if !relay_pop.is_empty() {
            for u in relay_pop.keys() {
                st.relay_first_seen.entry(u.clone()).or_insert(t);
            }
            st.relay_popularity = relay_pop;
            st.sampled_relay_lists = relay_lists.len();
        }
        if !blossom_pop.is_empty() {
            for u in blossom_pop.keys() {
                st.blossom_first_seen.entry(u.clone()).or_insert(t);
            }
            st.blossom_popularity = blossom_pop;
            st.sampled_blossom_lists = blossom_lists.len();
        }
        st.sample_mode = Some(mode.to_string());
        st.trusted_authors = n_trusted;
        st.last_discovery = Some(t);
    }

    fn too_many_urls(&self) {
        let w = "discovery found too many different servers, keeping the previous sample";
        tracing::warn!("{w}");
        self.db.log(None, "warn", w);
    }

    /// The managed accounts and everyone they follow (kind 3).
    async fn trusted_authors(&self, sources: &[String], timeout: Duration) -> Vec<PublicKey> {
        let admins: BTreeSet<_> = self
            .db
            .users()
            .unwrap_or_default()
            .into_iter()
            .filter(|u| u.is_admin)
            .map(|u| u.id)
            .collect();
        let managed: Vec<PublicKey> = self
            .db
            .accounts(None)
            .unwrap_or_default()
            .iter()
            .filter(|a| admins.contains(&a.user_id))
            .filter_map(|a| PublicKey::from_hex(&a.pubkey).ok())
            .collect();
        if managed.is_empty() {
            return Vec::new();
        }
        let mut out: BTreeSet<PublicKey> = managed.iter().copied().collect();
        let fetched = net::fetch(
            sources,
            Filter::new()
                .authors(managed.iter().copied())
                .kind(Kind::ContactList),
            timeout,
        )
        .await;
        for ev in net::newest_per_author(fetched.events) {
            if !managed.contains(&ev.pubkey) {
                continue;
            }
            out.extend(ev.tags.public_keys());
        }
        let mut authors: Vec<_> = out.into_iter().collect();
        use rand::seq::SliceRandom;
        authors.shuffle(&mut rand::rng());
        authors.truncate(MAX_TRUSTED_AUTHORS);
        authors
    }

    /// Newest relay and Blossom lists of `authors`.
    async fn lists_of(
        &self,
        sources: &[String],
        authors: &[PublicKey],
        timeout: Duration,
    ) -> (Vec<Event>, Vec<Event>) {
        let mut all = Vec::new();
        let mut budget = 64usize * 1024 * 1024;
        for chunk in authors.chunks(AUTHOR_CHUNK) {
            let f = Filter::new()
                .authors(chunk.iter().copied())
                .kinds([Kind::RelayList, Kind::BlossomServerList]);
            let fetched = net::fetch(sources, f, timeout).await;
            if fetched.answered == 0 {
                return (vec![], vec![]);
            }
            for e in fetched.events {
                let Some(left) = budget.checked_sub(e.as_json().len()) else {
                    return (vec![], vec![]);
                };
                budget = left;
                all.push(e);
            }
            if all.len() > 20_000 {
                return (vec![], vec![]);
            }
        }
        let allowed: BTreeSet<&PublicKey> = authors.iter().collect();
        let all: Vec<Event> = all
            .into_iter()
            .filter(|e| allowed.contains(&e.pubkey))
            .collect();
        let (r, b): (Vec<Event>, Vec<Event>) =
            all.into_iter().partition(|e| e.kind == Kind::RelayList);
        (net::newest_per_author(r), net::newest_per_author(b))
    }

    /// Probe what needs it. A full probe covers the most used candidates;
    /// `extra_*` (what accounts publish, pin or start from) are probed unless
    /// checked within the last few minutes.
    async fn probe(
        &self,
        s: &Settings,
        extra_relays: BTreeSet<String>,
        extra_blossom: BTreeSet<String>,
        full: bool,
    ) {
        let (mut relays, mut blossom) = {
            let st = self.state.read().await;
            let stale = |h: Option<&state::Health>| {
                h.is_none_or(|h| state::now().saturating_sub(h.last_checked) > FRESH_SECS)
            };
            let mut r: BTreeSet<String> = extra_relays
                .into_iter()
                .filter(|u| stale(st.relays.get(u)))
                .collect();
            let mut b: BTreeSet<String> = extra_blossom
                .into_iter()
                .filter(|u| stale(st.blossom.get(u)))
                .collect();
            if full {
                r.extend(explore(&st.relay_popularity, s.max_relay_probes));
                b.extend(explore(&st.blossom_popularity, s.max_blossom_probes));
            }
            (r, b)
        };
        relays.retain(|u| !Self::relay_excluded(s, u));
        blossom.retain(|u| !Self::blossom_excluded(s, u));

        let timeout = Self::timeout(s);
        let (relay_results, blossom_results) = tokio::join!(
            net::probe_all(relays.into_iter().collect(), |u| {
                let http = self.http.clone();
                async move { net::probe_relay(&http, &u, timeout).await }
            }),
            net::probe_all(blossom.into_iter().collect(), |u| {
                let http = self.http.clone();
                async move { net::probe_blossom(&http, &u, timeout).await }
            }),
        );

        let mut st = self.state.write().await;
        let (mut r_ok, mut b_ok) = (0, 0);
        let (r_n, b_n) = (relay_results.len(), blossom_results.len());
        for (u, p) in relay_results {
            r_ok += usize::from(p.ok && p.ineligible.is_none());
            let h = st.relays.entry(u).or_default();
            h.record(p.ok, p.rtt_ms, p.error);
            if p.ok {
                h.ineligible = p.ineligible;
            }
        }
        for (u, p) in blossom_results {
            b_ok += usize::from(p.ok && p.ineligible.is_none());
            let h = st.blossom.entry(u).or_default();
            h.record(p.ok, p.rtt_ms, p.error);
            if p.ok {
                h.ineligible = p.ineligible;
            }
        }
        if full {
            st.last_probe = Some(state::now());
        }
        tracing::info!(
            "probes: {r_ok}/{r_n} relays usable, {b_ok}/{b_n} Blossom servers usable{}",
            if full { " (full)" } else { "" }
        );
    }

    /// Look up an account's current lists and profile on the seeds, the relays
    /// it last published to, and the busiest relays seen in discovery.
    async fn read_current(&self, s: &Settings, a: &Account, pk: PublicKey) -> Current {
        let mut where_: BTreeSet<String> = Self::seeds(s).into_iter().collect();
        where_.extend(a.state.current_relays.iter().take(50).cloned());
        {
            let st = self.state.read().await;
            let mut pop: Vec<(&String, &usize)> = st.relay_popularity.iter().collect();
            pop.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            where_.extend(
                pop.into_iter()
                    .filter(|(u, _)| !Self::relay_excluded(s, u))
                    .take(10)
                    .map(|(u, _)| u.clone()),
            );
        }
        let where_: Vec<String> = where_.into_iter().collect();
        let filter = Filter::new().author(pk).kinds([
            Kind::RelayList,
            Kind::BlossomServerList,
            Kind::Metadata,
        ]);
        let Ok(fetched) = tokio::time::timeout(
            Self::timeout(s) * 3,
            net::fetch(&where_, filter, Self::timeout(s) * 2),
        )
        .await
        else {
            return Current::default();
        };
        let events = fetched.events;

        let newest = |k: Kind| {
            events
                .iter()
                .filter(|e| e.kind == k && e.pubkey == pk)
                .max_by(|a, b| {
                    a.created_at
                        .cmp(&b.created_at)
                        .then_with(|| b.id.cmp(&a.id))
                })
                .cloned()
        };
        let mut cur = Current {
            relay_event: newest(Kind::RelayList),
            blossom_event: newest(Kind::BlossomServerList),
            profile_event: newest(Kind::Metadata),
            answered: fetched.answered,
            ..Default::default()
        };
        if let Some(ev) = &cur.relay_event {
            let mut seen = BTreeSet::new();
            for (url, meta) in nip65::extract_relay_list(ev) {
                if let Some(u) = urls::relay(url.as_str())
                    && seen.insert(u.clone())
                {
                    cur.relays.push((u, meta));
                }
            }
        }
        if let Some(ev) = &cur.blossom_event {
            let mut seen = BTreeSet::new();
            cur.blossom = server_tags(ev).filter(|u| seen.insert(u.clone())).collect();
        }
        if cur.relays.len() > 50 || cur.blossom.len() > 50 {
            return Current::default();
        }
        cur
    }

    /// Choose one list. Returns what it should be.
    async fn choose(
        &self,
        s: &Settings,
        l: &ListSettings,
        kind: Kind,
        published: Option<&[String]>,
        acct: &AccountState,
    ) -> Vec<String> {
        let is_relay = kind == Kind::RelayList;
        let norm: fn(&str) -> Option<String> = if is_relay { urls::relay } else { urls::blossom };
        let never = |u: &str| urls::listed(u, &l.never, norm);
        let allowed = |u: &str| {
            !never(u)
                && !(if is_relay {
                    Self::relay_excluded(s, u)
                } else {
                    Self::blossom_excluded(s, u)
                })
        };
        let pins: Vec<String> = l.always.iter().filter(|u| allowed(u)).cloned().collect();
        if l.mode == Mode::Manual {
            // Exactly what the user listed, healthy or not.
            return pins;
        }
        // Nothing published yet: start from the starter list.
        let existing: Vec<String> = match published {
            Some(p) => p.to_vec(),
            None => l.starter.clone(),
        };
        let st = self.state.read().await;
        let (pop, health) = if is_relay {
            (&st.relay_popularity, &st.relays)
        } else {
            (&st.blossom_popularity, &st.blossom)
        };
        let first_seen = if is_relay {
            &st.relay_first_seen
        } else {
            &st.blossom_first_seen
        };
        // Candidates: what discovery found (once it has been around a few
        // days), plus this account's own entries. Other users' pins are not
        // candidates for this account.
        let min_age = s.candidate_min_age_days * 86_400;
        let own: BTreeSet<&String> = existing.iter().chain(&pins).collect();
        // Either kind of sample: trusted mode falls back to the public one
        // when too few followed people have lists.
        let mut all: BTreeSet<&String> = pop
            .keys()
            .filter(|_| st.sample_mode.is_some())
            .filter(|u| {
                first_seen
                    .get(*u)
                    .is_some_and(|t| state::now().saturating_sub(*t) >= min_age)
            })
            .collect();
        all.extend(own.iter().copied());
        let cands: Vec<Candidate> = all
            .into_iter()
            .filter(|u| allowed(u))
            .map(|u| Candidate {
                url: u,
                popularity: pop.get(u).copied().unwrap_or(0),
                health: health.get(u),
                rejected: is_relay && acct.rejected_recently(u),
            })
            .collect();
        select::pick(&cands, &existing, &pins, l.keep_existing, l.count)
    }

    async fn reconcile(
        &self,
        s: &Settings,
        acct: &Account,
        cur: Current,
        kind: RunKind,
    ) -> Result<AccountState> {
        let pol = &acct.settings;
        let prev = &acct.state;
        if cur.answered == 0 {
            anyhow::bail!(
                "no relay answered, so the current lists are unknown; changing nothing this run"
            );
        }
        // A list this service saw before that now reads as missing or older is
        // more likely a bad read than a real change: don't build over it.
        let relay_unread = stale_version(
            prev.relay_list_created_at,
            prev.relay_event_id.as_deref(),
            cur.relay_event.as_ref(),
        );
        let blossom_unread = stale_version(
            prev.blossom_list_created_at,
            prev.blossom_event_id.as_deref(),
            cur.blossom_event.as_ref(),
        );

        let cur_relays = cur.relay_urls();
        let want_relays = if pol.relays.mode == Mode::Off {
            cur_relays.clone()
        } else {
            self.choose(
                s,
                &pol.relays,
                Kind::RelayList,
                cur.relay_event.as_ref().map(|_| cur_relays.as_slice()),
                prev,
            )
            .await
        };
        let want_blossom = if pol.blossom.mode == Mode::Off {
            cur.blossom.clone()
        } else {
            self.choose(
                s,
                &pol.blossom,
                Kind::BlossomServerList,
                cur.blossom_event.as_ref().map(|_| cur.blossom.as_slice()),
                prev,
            )
            .await
        };

        let rebroadcast_secs = pol.rebroadcast_after_days * 24 * 3600;
        let (relay_fresh, blossom_fresh) = {
            let st = self.state.read().await;
            discovery_fresh(&st, s)
        };
        let relay_action = if relay_unread {
            Action::Skip(
                "published relay list missing or older than last seen; read looks incomplete",
            )
        } else {
            decide(
                Kind::RelayList,
                pol.relays.mode != Mode::Off,
                &want_relays,
                &cur_relays,
                broadcast_age(cur.relay_event.as_ref(), prev.relay_sent.as_ref()),
                rebroadcast_secs,
            )
        };
        let blossom_action = if blossom_unread {
            Action::Skip(
                "published Blossom list missing or older than last seen; read looks incomplete",
            )
        } else {
            decide(
                Kind::BlossomServerList,
                pol.blossom.mode != Mode::Off,
                &want_blossom,
                &cur.blossom,
                broadcast_age(cur.blossom_event.as_ref(), prev.blossom_sent.as_ref()),
                rebroadcast_secs,
            )
        };
        // Auto mode picks from discovery and probe results. If those are
        // missing or stale, a "change" would only reflect missing data.
        let relay_action = hold_if_stale(relay_action, pol.relays.mode, relay_fresh);
        let blossom_action = hold_if_stale(blossom_action, pol.blossom.mode, blossom_fresh);
        let notes = [
            relay_action.describe("relay list", &cur_relays, &want_relays),
            blossom_action.describe("Blossom list", &cur.blossom, &want_blossom),
        ];

        // Where to send: the new relays, the relays clients find the account on
        // today, and the seeds (indexers keep profiles and lists).
        let mut dest: BTreeSet<String> = want_relays
            .iter()
            .filter(|url| {
                !cur.relays
                    .iter()
                    .any(|(u, m)| u == *url && *m == Some(RelayMetadata::Read))
            })
            .cloned()
            .collect();
        dest.extend(cur.write_relays());
        dest.extend(Self::seeds(s));
        let dest: Vec<String> = dest.into_iter().collect();

        let publish = s.publishing_enabled && pol.publish && kind != RunKind::Preview;
        let authorized = || -> Result<bool> {
            Ok(!self.vault.is_locked()
                && self.db.account(acct.id)?.is_some_and(|a| {
                    a.revision == acct.revision
                        && a.user_id == acct.user_id
                        && a.pubkey == acct.pubkey
                        && a.settings.publish
                })
                && self.db.settings()? == *s)
        };
        let mut a = prev.clone();
        let mut to_send: Vec<(&str, Event)> = Vec::new();
        if publish
            && (matches!(relay_action, Action::Replace | Action::Rebroadcast)
                || matches!(blossom_action, Action::Replace | Action::Rebroadcast))
        {
            anyhow::ensure!(authorized()?, "publishing policy changed");
            let latest = self
                .read_current(s, acct, PublicKey::from_hex(&acct.pubkey)?)
                .await;
            anyhow::ensure!(
                latest.answered > 0
                    && latest.relay_event == cur.relay_event
                    && latest.blossom_event == cur.blossom_event,
                "lists changed during probes or confirmation failed"
            );
            let sign = |builder: EventBuilder, previous: &Option<Event>| -> Result<Event> {
                anyhow::ensure!(authorized()?, "publishing policy changed");
                let now = state::now();
                anyhow::ensure!(
                    previous
                        .as_ref()
                        .is_none_or(|ev| ev.created_at.as_secs() < now),
                    "wait for clock to pass current event"
                );
                let (secret, legacy) = self.vault.open(&acct.nsec_enc, &acct.pubkey)?;
                let keys = Keys::parse(secret.as_str()).context("invalid stored signing key")?;
                anyhow::ensure!(
                    keys.public_key().to_hex() == acct.pubkey,
                    "account identity mismatch"
                );
                if legacy {
                    self.db
                        .reseal(acct, &self.vault.seal(&secret, &acct.pubkey)?)?;
                }
                Ok(builder
                    .custom_created_at(Timestamp::from_secs(now))
                    .finalize(&keys)?)
            };
            match &relay_action {
                Action::Replace => {
                    let entries = want_relays
                        .iter()
                        .map(|u| -> Result<_> {
                            // Keep the read/write marker an existing entry already had.
                            let meta = cur
                                .relays
                                .iter()
                                .find(|(c, _)| c == u)
                                .and_then(|(_, m)| *m);
                            Ok((RelayUrl::parse(u)?, meta))
                        })
                        .collect::<Result<Vec<_>>>()?;
                    to_send.push((
                        "relay list",
                        sign(
                            RelayList::new(entries).into_event_builder(),
                            &cur.relay_event,
                        )?,
                    ));
                }
                Action::Rebroadcast => {
                    if let Some(ev) = &cur.relay_event {
                        to_send.push(("relay list (rebroadcast)", ev.clone()));
                    }
                }
                Action::Keep | Action::Skip(_) => {}
            }
            match &blossom_action {
                Action::Replace => {
                    let servers = want_blossom
                        .iter()
                        .map(|u| Url::parse(u))
                        .collect::<Result<Vec<_>, _>>()?;
                    to_send.push((
                        "Blossom list",
                        sign(
                            BlossomServerList::new(servers).into_event_builder(),
                            &cur.blossom_event,
                        )?,
                    ));
                }
                Action::Rebroadcast => {
                    if let Some(ev) = &cur.blossom_event {
                        to_send.push(("Blossom list (rebroadcast)", ev.clone()));
                    }
                }
                Action::Keep | Action::Skip(_) => {}
            }
        }
        let mut rejected_now: Vec<String> = Vec::new();
        let mut published = false;
        let mut sent_relay_list = false;
        let mut sent_blossom_list = false;
        if publish {
            for (what, ev) in &to_send {
                if !authorized()? {
                    break;
                }
                match net::send(ev, &dest, Self::timeout(s), &authorized).await {
                    Ok(rep) => {
                        self.db.log(
                            Some(acct.id),
                            "info",
                            &format!(
                                "sent {what} to {}/{} relays",
                                rep.accepted.len(),
                                dest.len()
                            ),
                        );
                        for (u, why) in rep.refusals() {
                            self.db.log(
                                Some(acct.id),
                                "warn",
                                &format!("{u} refused {what}: {why}"),
                            );
                            if ev.kind == Kind::RelayList && want_relays.contains(u) {
                                rejected_now.push(u.clone());
                            }
                        }
                        let landed = !rep.accepted.is_empty();
                        published |= landed;
                        if landed {
                            let record = Some((ev.id.to_hex(), state::now()));
                            if ev.kind == Kind::RelayList {
                                a.relay_sent = record;
                            } else {
                                a.blossom_sent = record;
                            }
                        }
                        match *what {
                            "relay list" => sent_relay_list = landed,
                            "Blossom list" => sent_blossom_list = landed,
                            _ => {}
                        }
                    }
                    Err(e) => {
                        self.db
                            .log(Some(acct.id), "error", &format!("sending {what}: {e:#}"))
                    }
                }
            }
        }
        let why_dry = if kind == RunKind::Preview {
            "preview"
        } else if !s.publishing_enabled {
            "dry run: publishing is off globally"
        } else {
            "dry run: publishing is off for this account"
        };
        let summary = if publish {
            notes.join("; ")
        } else {
            format!("{why_dry}; {}", notes.join("; "))
        };
        self.db.log(Some(acct.id), "info", &summary);
        a.planned_relays = want_relays.clone();
        a.planned_blossom = want_blossom.clone();
        a.last_dry_run = !publish;
        let sent_at = |what: &str| {
            to_send
                .iter()
                .find(|(w, _)| *w == what)
                .map(|(_, e)| e.created_at.as_secs())
        };
        // After an incomplete read keep what was known before, so the guard
        // still holds next run.
        if sent_relay_list {
            a.current_relays = want_relays.clone();
            a.relay_event_id = a.relay_sent.as_ref().map(|v| v.0.clone());
            a.relay_list_created_at = sent_at("relay list");
            a.current_relay_markers = want_relays
                .iter()
                .filter_map(|u| {
                    let m = cur
                        .relays
                        .iter()
                        .find(|(c, _)| c == u)
                        .and_then(|(_, m)| *m)?;
                    Some((u.clone(), m.as_str().to_string()))
                })
                .collect();
        } else if !relay_unread {
            a.current_relays = cur_relays.clone();
            a.relay_event_id = cur.relay_event.as_ref().map(|e| e.id.to_hex());
            a.relay_list_created_at = cur.relay_event.as_ref().map(|e| e.created_at.as_secs());
            a.current_relay_markers = cur
                .relays
                .iter()
                .filter_map(|(u, m)| m.map(|m| (u.clone(), m.as_str().to_string())))
                .collect();
        }
        if sent_blossom_list {
            a.current_blossom = want_blossom;
            a.blossom_event_id = a.blossom_sent.as_ref().map(|v| v.0.clone());
            a.blossom_list_created_at = sent_at("Blossom list");
        } else if !blossom_unread {
            a.current_blossom = cur.blossom.clone();
            a.blossom_event_id = cur.blossom_event.as_ref().map(|e| e.id.to_hex());
            a.blossom_list_created_at = cur.blossom_event.as_ref().map(|e| e.created_at.as_secs());
        }
        if let Some(p) = &cur.profile_event
            && let Ok(m) = Metadata::from_json(&p.content)
        {
            a.profile_name = m.display_name.or(m.name).filter(|n| !n.trim().is_empty());
            a.profile_picture = m.picture.filter(|u| u.starts_with("https://"));
        }
        a.last_reconcile = Some(state::now());
        if published {
            a.last_publish = Some(state::now());
        }
        for u in rejected_now {
            a.rejections.insert(u, state::now());
        }
        a.rejections
            .retain(|_, t| state::now().saturating_sub(*t) < state::REJECTION_SECS);
        a.last_message = Some(summary);
        Ok(a)
    }
}

/// What to do with one list.
#[derive(Debug, PartialEq, Eq)]
enum Action {
    /// Sign and send a new list.
    Replace,
    /// Send the existing signed list again (unchanged, but getting old).
    Rebroadcast,
    /// Leave it.
    Keep,
    /// Leave it, with a reason worth logging.
    Skip(&'static str),
}

impl Action {
    fn describe(&self, what: &str, cur: &[String], want: &[String]) -> String {
        match self {
            Action::Replace => {
                let added: Vec<&String> = want.iter().filter(|u| !cur.contains(u)).collect();
                let removed: Vec<&String> = cur.iter().filter(|u| !want.contains(u)).collect();
                if added.is_empty() && removed.is_empty() {
                    format!("{what}: update priority order")
                } else {
                    format!("{what}: update, add {added:?}, drop {removed:?}")
                }
            }
            Action::Rebroadcast => format!("{what}: unchanged, rebroadcast"),
            Action::Keep => format!("{what}: unchanged"),
            Action::Skip(why) => format!("{what}: left as is ({why})"),
        }
    }
}

fn broadcast_age(ev: Option<&Event>, sent: Option<&(String, u64)>) -> Option<u64> {
    let e = ev?;
    let last = sent.filter(|v| v.0 == e.id.to_hex()).map_or(0, |v| v.1);
    Some(state::now().saturating_sub(last.max(e.created_at.as_secs())))
}

fn stale_version(at: Option<u64>, id: Option<&str>, got: Option<&Event>) -> bool {
    stale_read(at, got)
        || got.is_some_and(|e| {
            e.created_at.as_secs() > state::now()
                || (Some(e.created_at.as_secs()) == at
                    && id.is_some_and(|v| v < e.id.to_hex().as_str()))
        })
}

/// True when an earlier cycle saw a list published at `seen_at` but this read
/// returned nothing, or something older.
fn stale_read(seen_at: Option<u64>, got: Option<&Event>) -> bool {
    match (seen_at, got) {
        (Some(_), None) => true,
        (Some(t), Some(ev)) => ev.created_at.as_secs() < t,
        (None, _) => false,
    }
}

const STALE_DATA: &str = "discovery or probe data missing or stale; not changing the list";

/// Whether discovery and probe results are recent and non-empty enough to
/// act on, for relays and for Blossom servers.
pub fn discovery_fresh(st: &state::State, s: &Settings) -> (bool, bool) {
    let now = state::now();
    let recent =
        |t: Option<u64>, hours: u64| t.is_some_and(|t| now.saturating_sub(t) <= 2 * hours * 3600);
    let base = recent(st.last_discovery, s.discovery_hours) && recent(st.last_probe, s.probe_hours);
    (
        base && !st.relay_popularity.is_empty() && !st.relays.is_empty(),
        base && !st.blossom_popularity.is_empty() && !st.blossom.is_empty(),
    )
}

/// Turn a list change into a skip when auto mode would act on stale data.
fn hold_if_stale(action: Action, mode: Mode, fresh: bool) -> Action {
    if action == Action::Replace && mode == Mode::Auto && !fresh {
        Action::Skip(STALE_DATA)
    } else {
        action
    }
}

fn decide(
    kind: Kind,
    managed: bool,
    want: &[String],
    cur: &[String],
    age_secs: Option<u64>,
    rebroadcast_secs: u64,
) -> Action {
    if !managed {
        return Action::Skip("not managed");
    }
    if want.is_empty() {
        // Never publish an empty list over a real one.
        return Action::Skip("no healthy candidates found");
    }
    let unchanged = if kind == Kind::BlossomServerList {
        want == cur
    } else {
        select::same_set(want, cur)
    };
    if !unchanged {
        return Action::Replace;
    }
    match age_secs {
        Some(a) if a >= rebroadcast_secs => Action::Rebroadcast,
        _ => Action::Keep,
    }
}

/// Canonical URLs from a Blossom list's `server` tags.
fn server_tags(ev: &Event) -> impl Iterator<Item = String> + '_ {
    ev.tags.iter().filter_map(|t| {
        let s = t.as_slice();
        (s.first().map(String::as_str) == Some("server"))
            .then(|| s.get(1).and_then(|u| urls::blossom(u)))
            .flatten()
    })
}

fn rotate(urls: BTreeSet<String>, limit: usize) -> BTreeSet<String> {
    if urls.len() <= limit {
        return urls;
    }
    let mut v: Vec<_> = urls.into_iter().collect();
    use rand::seq::SliceRandom;
    v.shuffle(&mut rand::rng());
    v.into_iter().take(limit).collect()
}

fn explore(pop: &BTreeMap<String, usize>, limit: usize) -> BTreeSet<String> {
    let reserve = (limit / 10).max(1);
    let mut urls = top(pop, limit.saturating_sub(reserve));
    let rest = pop.keys().filter(|u| !urls.contains(*u)).cloned().collect();
    urls.extend(rotate(rest, reserve));
    urls
}

fn top(pop: &BTreeMap<String, usize>, n: usize) -> BTreeSet<String> {
    top_n(pop, n).into_iter().collect()
}

/// The `n` most used, most used first.
fn top_n(pop: &BTreeMap<String, usize>, n: usize) -> Vec<String> {
    let mut v: Vec<(&String, &usize)> = pop.iter().collect();
    v.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    v.into_iter().take(n).map(|(u, _)| u.clone()).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn stale_read_guards_missing_or_older_lists() {
        use nostr_sdk::prelude::*;
        let keys = Keys::generate();
        let ev = EventBuilder::new(Kind::RelayList, "")
            .custom_created_at(Timestamp::from_secs(1_000))
            .finalize(&keys)
            .unwrap();
        assert!(!super::stale_read(None, None));
        assert!(!super::stale_read(None, Some(&ev)));
        assert!(super::stale_read(Some(1_000), None));
        assert!(!super::stale_read(Some(1_000), Some(&ev)));
        assert!(!super::stale_read(Some(900), Some(&ev)));
        assert!(super::stale_read(Some(1_100), Some(&ev)));
    }

    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn stale_discovery_blocks_auto_changes_only() {
        let s = Settings::default();
        let mut st = State::default();
        assert_eq!(discovery_fresh(&st, &s), (false, false));
        assert_eq!(
            hold_if_stale(Action::Replace, Mode::Auto, false),
            Action::Skip(STALE_DATA)
        );
        assert_eq!(
            hold_if_stale(Action::Replace, Mode::Manual, false),
            Action::Replace
        );
        assert_eq!(
            hold_if_stale(Action::Rebroadcast, Mode::Auto, false),
            Action::Rebroadcast
        );
        assert_eq!(
            hold_if_stale(Action::Replace, Mode::Auto, true),
            Action::Replace
        );

        st.last_discovery = Some(state::now());
        st.last_probe = Some(state::now());
        st.relay_popularity.insert("wss://a".into(), 3);
        st.relays.insert("wss://a".into(), Default::default());
        assert_eq!(discovery_fresh(&st, &s), (true, false));
        st.last_probe = Some(state::now() - 3 * s.probe_hours * 3600);
        assert_eq!(discovery_fresh(&st, &s), (false, false));
    }

    #[test]
    fn decide_never_wipes_and_rebroadcasts_old_lists() {
        let week = 7 * 24 * 3600;
        assert_eq!(
            decide(Kind::RelayList, true, &[], &s(&["wss://a"]), Some(0), week),
            Action::Skip("no healthy candidates found")
        );
        assert_eq!(
            decide(Kind::RelayList, true, &s(&["wss://a"]), &s(&[]), None, week),
            Action::Replace
        );
        assert_eq!(
            decide(
                Kind::RelayList,
                true,
                &s(&["wss://a", "wss://b"]),
                &s(&["wss://b", "wss://a"]),
                Some(10),
                week
            ),
            Action::Keep
        );
        assert_eq!(
            decide(
                Kind::RelayList,
                true,
                &s(&["wss://a"]),
                &s(&["wss://a"]),
                Some(week + 1),
                week
            ),
            Action::Rebroadcast
        );
        assert_eq!(
            decide(
                Kind::RelayList,
                false,
                &s(&["wss://a"]),
                &s(&[]),
                None,
                week
            ),
            Action::Skip("not managed")
        );
    }

    #[test]
    fn server_tags_are_canonical() {
        let keys = Keys::generate();
        let ev = BlossomServerList::new([
            Url::parse("https://blossom.primal.net").unwrap(),
            Url::parse("http://insecure.example").unwrap(),
        ])
        .finalize(&keys)
        .unwrap();
        let got: Vec<String> = server_tags(&ev).collect();
        assert_eq!(got, vec!["https://blossom.primal.net/".to_string()]);
    }

    #[test]
    fn top_takes_most_used() {
        let mut m = BTreeMap::new();
        m.insert("wss://a".to_string(), 1);
        m.insert("wss://b".to_string(), 9);
        m.insert("wss://c".to_string(), 5);
        let t = top(&m, 2);
        assert!(t.contains("wss://b") && t.contains("wss://c"));
    }

    #[test]
    fn broadcast_uses_receipt_and_checks_ties() {
        let e = EventBuilder::new(Kind::RelayList, "")
            .custom_created_at(Timestamp::from_secs(100))
            .finalize(&Keys::generate())
            .unwrap();
        assert!(stale_version(Some(100), Some(&"0".repeat(64)), Some(&e)));
        assert!(!stale_version(Some(100), Some(&e.id.to_hex()), Some(&e)));
        assert!(broadcast_age(Some(&e), Some(&(e.id.to_hex(), state::now()))).unwrap() < 5);
        assert!(broadcast_age(Some(&e), Some(&("other".into(), state::now()))).unwrap() > 100);
    }

    #[tokio::test]
    async fn preview_needs_no_secret_and_keeps_blossom_order() {
        let db = Arc::new(Db::memory().unwrap());
        let uid = db
            .create_user("alice", "h", true, false, true)
            .unwrap()
            .unwrap();
        let mut policy = crate::settings::AccountSettings::default();
        policy.blossom.mode = Mode::Manual;
        policy.blossom.always = s(&["https://b.org/", "https://a.org/"]);
        policy.publish = true;
        let keys = Keys::generate();
        let id = db
            .create_account(
                uid,
                "a",
                &keys.public_key().to_hex(),
                b"unreadable",
                &policy,
            )
            .unwrap();
        let a = db.account(id).unwrap().unwrap();
        let k = Keeper::new(
            db,
            Arc::new(Vault::from_key(&crate::crypto::random_bytes())),
        )
        .unwrap();
        let cur = Current {
            answered: 1,
            blossom: s(&["https://a.org/", "https://b.org/"]),
            ..Default::default()
        };
        let st = k
            .reconcile(&Settings::default(), &a, cur, RunKind::Preview)
            .await
            .unwrap();
        assert!(st.last_message.unwrap().contains("Blossom list: update"));
        assert!(st.last_publish.is_none());
        assert!(
            k.reconcile(
                &Settings::default(),
                &a,
                Current::default(),
                RunKind::Manual
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn enforce_age_seeds_and_starter_scope() {
        let k = Keeper::new(
            Arc::new(Db::memory().unwrap()),
            Arc::new(Vault::from_key(&crate::crypto::random_bytes())),
        )
        .unwrap();
        let s = Settings::default();
        let mut l = ListSettings::default();
        l.always.push(s.seeds[0].clone());
        l.mode = Mode::Manual;
        let a = AccountState::default();
        assert!(k.choose(&s, &l, Kind::RelayList, None, &a).await.is_empty());
        l.mode = Mode::Auto;
        let url = "wss://relay.org".to_owned();
        l.starter.push(url.clone());
        {
            let mut st = k.state.write().await;
            st.sample_mode = Some("trusted".into());
            st.relay_popularity.insert(url.clone(), 42);
            st.relays
                .entry(url.clone())
                .or_default()
                .record(true, Some(1), None);
        }
        assert!(
            k.choose(&s, &l, Kind::RelayList, Some(&[]), &a)
                .await
                .is_empty()
        );
        assert_eq!(k.choose(&s, &l, Kind::RelayList, None, &a).await, vec![url]);
    }
}
