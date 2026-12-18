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
/// Most account-specific entries (pinned, starter, published) probed per run.
const MAX_EXTRA_PROBES: usize = 400;
/// Most followed authors used for trusted discovery.
const MAX_TRUSTED_AUTHORS: usize = 5000;
/// Authors per lookup request (two list kinds each, under the 500-event cap
/// some indexers enforce).
const AUTHOR_CHUNK: usize = 200;
/// After a failed run, try again this soon (or at the normal interval if sooner).
const RETRY_SECS: u64 = 3600;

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
        let state = db.load_state()?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("relayscout/", env!("CARGO_PKG_VERSION")))
            // Only public addresses, checked after DNS (see `guard`), and no
            // redirects: a relay could otherwise bounce us anywhere.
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
        })
    }

    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// Make sure the unlocked master key is the one the database was set up
    /// with (recorded on first use), and that a key file once protected by a
    /// passphrase hasn't been swapped for a plain one. On a mismatch the vault
    /// is locked again: sealing new keys under a stranger's master key would
    /// hand them over.
    pub fn check_vault_fingerprint(&self) -> anyhow::Result<()> {
        let Some(fp) = self.vault.fingerprint() else {
            return Ok(());
        };
        if self.vault.is_protected() {
            self.db.kv_set("vault_protected", "1")?;
        } else if self.db.kv_get("vault_protected")?.as_deref() == Some("1") {
            if std::env::var("RELAYSCOUT_ALLOW_UNPROTECTED_KEY").as_deref() == Ok("1") {
                tracing::warn!("accepting a plain master.key (RELAYSCOUT_ALLOW_UNPROTECTED_KEY)");
                self.db.kv_set("vault_protected", "0")?;
                return self.check_vault_fingerprint();
            }
            self.vault.lock();
            anyhow::bail!(
                "master.key was passphrase-protected before but is now plain. If you \
                 replaced it on purpose, set RELAYSCOUT_ALLOW_UNPROTECTED_KEY=1 once \
                 (or protect it with `relayscout set-passphrase`)"
            );
        }
        match self.db.kv_get("vault_fingerprint")? {
            None => self.db.kv_set("vault_fingerprint", &fp)?,
            Some(stored) if stored == fp => {}
            Some(_) => {
                self.vault.lock();
                anyhow::bail!(
                    "this master key is not the one the database was set up with: \
                     restore the original master.key (stored account keys can't be \
                     opened otherwise)"
                );
            }
        }
        Ok(())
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
        self.check_seeds(&settings).await;

        let mut full_probe = self.state.read().await.probe_due(settings.probe_hours);
        if force_discovery
            || self
                .state
                .read()
                .await
                .discovery_due(settings.discovery_hours)
        {
            self.set_activity(Some("discovering relays and Blossom servers"));
            self.discover(&settings).await;
            full_probe = true;
        }

        let mut accounts: Vec<(Account, Keys)> = Vec::new();
        // While locked, accounts wait (their schedule is left as is) and run
        // once an admin unlocks the vault.
        let ids: &[i64] = if self.vault.is_locked() { &[] } else { ids };
        for id in ids {
            let Some(a) = self.db.account(*id)? else {
                continue;
            };
            match self
                .vault
                .open(&a.nsec_enc, &a.pubkey)
                .and_then(|(s, legacy)| {
                    let k = Keys::parse(s.as_str()).context("parsing stored key")?;
                    if legacy {
                        // Reseal in the current (cascade) format.
                        self.db
                            .replace_account_key(a.id, &self.vault.seal(&s, &a.pubkey)?)?;
                        tracing::info!("resealed the key of {} in the current format", a.label);
                    }
                    Ok(k)
                }) {
                Ok(k) => accounts.push((a, k)),
                Err(e) => {
                    self.db.log(Some(a.id), "error", &format!("{e:#}"));
                    let next = (kind != RunKind::Preview).then(|| self.retry_at(&a));
                    self.db.update_account_state(a.id, &a.state, next)?;
                }
            }
        }

        let mut currents = Vec::new();
        for (a, keys) in &accounts {
            self.set_activity_for(Some(&format!("reading lists of {}", a.label)), Some(a.id));
            currents.push(self.read_current(&settings, a, keys.public_key()).await);
        }

        let mut extra_relays = BTreeSet::new();
        let mut extra_blossom = BTreeSet::new();
        for ((a, _), cur) in accounts.iter().zip(&currents) {
            extra_relays.extend(cur.relay_urls());
            extra_relays.extend(a.settings.relays.always.iter().cloned());
            extra_relays.extend(a.settings.relays.starter.iter().cloned());
            extra_blossom.extend(cur.blossom.iter().cloned());
            extra_blossom.extend(a.settings.blossom.always.iter().cloned());
            extra_blossom.extend(a.settings.blossom.starter.iter().cloned());
        }
        self.set_activity(Some("probing relays and Blossom servers"));
        self.probe(
            &settings,
            extra_relays.into_iter().take(MAX_EXTRA_PROBES).collect(),
            extra_blossom.into_iter().take(MAX_EXTRA_PROBES).collect(),
            full_probe,
        )
        .await;

        for ((a, keys), cur) in accounts.iter().zip(currents) {
            self.set_activity_for(Some(&format!("updating {}", a.label)), Some(a.id));
            match self.reconcile(&settings, a, keys, cur, kind).await {
                Ok(st) => {
                    let next = (kind != RunKind::Preview)
                        .then(|| state::now() + a.settings.interval_hours * 3600);
                    self.db.update_account_state(a.id, &st, next)?;
                }
                Err(e) => {
                    tracing::warn!("account {}: {e:#}", a.label);
                    self.db.log(Some(a.id), "error", &format!("{e:#}"));
                    let mut st = a.state.clone();
                    st.last_message = Some(format!("error: {e:#}"));
                    let next = (kind != RunKind::Preview).then(|| self.retry_at(a));
                    self.db.update_account_state(a.id, &st, next)?;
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
                if !seeds.contains(&u) {
                    seeds.push(u);
                }
            }
        }
        let timeout = Self::timeout(s) * 4;
        self.state.write().await.last_discovery_attempt = Some(state::now());

        // Trusted sample: the lists of people the managed accounts follow.
        // Fake accounts nobody follows can't move popularity.
        let mut trusted = None;
        if s.trusted_discovery {
            let authors = self.trusted_authors(&seeds, timeout).await;
            let (r, b) = self.lists_of(&seeds, &authors, timeout).await;
            if r.len() >= s.min_trusted_authors {
                trusted = Some((authors.len(), r, b));
            } else {
                let w = format!(
                    "trusted discovery: only {} followed people have relay lists (need {}); \
                     using the public sample, which fake accounts can skew",
                    r.len(),
                    s.min_trusted_authors
                );
                tracing::warn!("{w}");
                self.db.log(None, "warn", &w);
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
                if !Self::relay_excluded(s, &u) {
                    *relay_pop.entry(u).or_default() += 1;
                }
            }
        }

        let mut blossom_pop: BTreeMap<String, usize> = BTreeMap::new();
        for ev in &blossom_lists {
            let mine: BTreeSet<String> = server_tags(ev).collect();
            for u in mine {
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
        if relay_lists.is_empty() && blossom_lists.is_empty() {
            // Keep the previous sample rather than wiping it; try again next cycle.
            let w = "discovery got nothing from the seeds; keeping the previous sample";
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

    /// The managed accounts and everyone they follow (kind 3).
    async fn trusted_authors(&self, sources: &[String], timeout: Duration) -> Vec<PublicKey> {
        let managed: Vec<PublicKey> = self
            .db
            .accounts(None)
            .unwrap_or_default()
            .iter()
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
        out.into_iter().take(MAX_TRUSTED_AUTHORS).collect()
    }

    /// Newest relay and Blossom lists of `authors`.
    async fn lists_of(
        &self,
        sources: &[String],
        authors: &[PublicKey],
        timeout: Duration,
    ) -> (Vec<Event>, Vec<Event>) {
        let mut all = Vec::new();
        for chunk in authors.chunks(AUTHOR_CHUNK) {
            let f = Filter::new()
                .authors(chunk.iter().copied())
                .kinds([Kind::RelayList, Kind::BlossomServerList]);
            all.extend(net::fetch(sources, f, timeout).await.events);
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
                r.extend(top(&st.relay_popularity, s.max_relay_probes));
                b.extend(top(&st.blossom_popularity, s.max_blossom_probes));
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
            h.ineligible = p.ineligible;
        }
        for (u, p) in blossom_results {
            b_ok += usize::from(p.ok && p.ineligible.is_none());
            let h = st.blossom.entry(u).or_default();
            h.record(p.ok, p.rtt_ms, p.error);
            h.ineligible = p.ineligible;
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
        where_.extend(a.state.current_relays.iter().cloned());
        {
            let st = self.state.read().await;
            let mut pop: Vec<(&String, &usize)> = st.relay_popularity.iter().collect();
            pop.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            where_.extend(pop.into_iter().take(10).map(|(u, _)| u.clone()));
        }
        let where_: Vec<String> = where_.into_iter().collect();
        let filter = Filter::new().author(pk).kinds([
            Kind::RelayList,
            Kind::BlossomServerList,
            Kind::Metadata,
        ]);
        let fetched = net::fetch(&where_, filter, Self::timeout(s) * 2).await;
        let events = fetched.events;

        let newest = |k: Kind| {
            events
                .iter()
                .filter(|e| e.kind == k && e.pubkey == pk)
                .max_by_key(|e| e.created_at)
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
        let pins: Vec<String> = l.always.iter().filter(|u| !never(u)).cloned().collect();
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
        let own: BTreeSet<&String> = existing.iter().chain(&pins).chain(&l.starter).collect();
        let mut all: BTreeSet<&String> = pop
            .keys()
            .filter(|u| {
                first_seen
                    .get(*u)
                    .is_none_or(|t| state::now().saturating_sub(*t) >= min_age)
            })
            .collect();
        all.extend(own.iter().copied());
        let cands: Vec<Candidate> = all
            .into_iter()
            .filter(|u| !never(u))
            .filter(|u| {
                if is_relay {
                    !Self::relay_excluded(s, u)
                } else {
                    !Self::blossom_excluded(s, u)
                }
            })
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
        keys: &Keys,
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
        let relay_unread = stale_read(prev.relay_list_created_at, cur.relay_event.as_ref());
        let blossom_unread = stale_read(prev.blossom_list_created_at, cur.blossom_event.as_ref());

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
        let age = |ev: &Option<Event>| {
            ev.as_ref()
                .map(|e| state::now().saturating_sub(e.created_at.as_secs()))
        };
        let relay_action = if relay_unread {
            Action::Skip(
                "published relay list missing or older than last seen; read looks incomplete",
            )
        } else {
            decide(
                pol.relays.mode != Mode::Off,
                &want_relays,
                &cur_relays,
                age(&cur.relay_event),
                rebroadcast_secs,
            )
        };
        let blossom_action = if blossom_unread {
            Action::Skip(
                "published Blossom list missing or older than last seen; read looks incomplete",
            )
        } else {
            decide(
                pol.blossom.mode != Mode::Off,
                &want_blossom,
                &cur.blossom,
                age(&cur.blossom_event),
                rebroadcast_secs,
            )
        };
        let notes = [
            relay_action.describe("relay list", &cur_relays, &want_relays),
            blossom_action.describe("Blossom list", &cur.blossom, &want_blossom),
        ];

        // Where to send: the new relays, the relays clients find the account on
        // today, and the seeds (indexers keep profiles and lists).
        let mut dest: BTreeSet<String> = want_relays.iter().cloned().collect();
        dest.extend(cur.write_relays());
        dest.extend(Self::seeds(s));
        let dest: Vec<String> = dest.into_iter().collect();

        let mut to_send: Vec<(&str, Event)> = Vec::new();
        match &relay_action {
            Action::Replace => {
                let entries = want_relays.iter().map(|u| {
                    // Keep the read/write marker an existing entry already had.
                    let meta = cur
                        .relays
                        .iter()
                        .find(|(c, _)| c == u)
                        .and_then(|(_, m)| *m);
                    (RelayUrl::parse(u).expect("canonical relay url"), meta)
                });
                to_send.push(("relay list", RelayList::new(entries).finalize(keys)?));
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
                let servers = want_blossom.iter().filter_map(|u| Url::parse(u).ok());
                to_send.push((
                    "Blossom list",
                    BlossomServerList::new(servers).finalize(keys)?,
                ));
            }
            Action::Rebroadcast => {
                if let Some(ev) = &cur.blossom_event {
                    to_send.push(("Blossom list (rebroadcast)", ev.clone()));
                }
            }
            Action::Keep | Action::Skip(_) => {}
        }
        if !to_send.is_empty()
            && let Some(p) = &cur.profile_event
        {
            // The profile as it is, already signed by the account: never re-signed.
            to_send.push(("profile (rebroadcast)", p.clone()));
        }

        let publish = s.publishing_enabled && pol.publish && kind != RunKind::Preview;
        let mut rejected_now: Vec<String> = Vec::new();
        let mut published = false;
        let mut sent_relay_list = false;
        let mut sent_blossom_list = false;
        // The account may have been deleted while this run was going.
        let publish = publish && self.db.account(acct.id)?.is_some();
        if publish {
            for (what, ev) in &to_send {
                match net::send(ev, &dest, Self::timeout(s)).await {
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
                            if want_relays.contains(u) {
                                rejected_now.push(u.clone());
                            }
                        }
                        let landed = !rep.accepted.is_empty();
                        published |= landed;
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
        let summary = if !publish && !to_send.is_empty() {
            let kinds: Vec<&str> = to_send.iter().map(|(w, _)| *w).collect();
            format!(
                "{why_dry}, would send {} to {} relays; {}",
                kinds.join(", "),
                dest.len(),
                notes.join("; ")
            )
        } else if !publish {
            format!("{why_dry}; {}", notes.join("; "))
        } else {
            notes.join("; ")
        };
        self.db.log(Some(acct.id), "info", &summary);

        let mut a = prev.clone();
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
            a.relay_list_created_at = cur.relay_event.as_ref().map(|e| e.created_at.as_secs());
            a.current_relay_markers = cur
                .relays
                .iter()
                .filter_map(|(u, m)| m.map(|m| (u.clone(), m.as_str().to_string())))
                .collect();
        }
        if sent_blossom_list {
            a.current_blossom = want_blossom;
            a.blossom_list_created_at = sent_at("Blossom list");
        } else if !blossom_unread {
            a.current_blossom = cur.blossom.clone();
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
                format!("{what}: update, add {added:?}, drop {removed:?}")
            }
            Action::Rebroadcast => format!("{what}: unchanged, rebroadcast"),
            Action::Keep => format!("{what}: unchanged"),
            Action::Skip(why) => format!("{what}: left as is ({why})"),
        }
    }
}

/// True when an earlier cycle saw a list published at `seen_at` but this read
/// returned nothing, or something older.
fn stale_read(seen_at: Option<u64>, got: Option<&Event>) -> bool {
    match (seen_at, got) {
        (Some(t), None) => t > 0,
        (Some(t), Some(ev)) => ev.created_at.as_secs() < t,
        (None, _) => false,
    }
}

fn decide(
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
    if !select::same_set(want, cur) {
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
    fn decide_never_wipes_and_rebroadcasts_old_lists() {
        let week = 7 * 24 * 3600;
        assert_eq!(
            decide(true, &[], &s(&["wss://a"]), Some(0), week),
            Action::Skip("no healthy candidates found")
        );
        assert_eq!(
            decide(true, &s(&["wss://a"]), &s(&[]), None, week),
            Action::Replace
        );
        assert_eq!(
            decide(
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
                true,
                &s(&["wss://a"]),
                &s(&["wss://a"]),
                Some(week + 1),
                week
            ),
            Action::Rebroadcast
        );
        assert_eq!(
            decide(false, &s(&["wss://a"]), &s(&[]), None, week),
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
}
