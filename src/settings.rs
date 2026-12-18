//! Settings edited in the web UI: global (admin) and per managed account.
//! Stored as JSON in SQLite. Every field has a default so older rows load.

use serde::{Deserialize, Serialize};

use crate::urls;

/// Global settings, admin only.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Indexer relays: read to discover and look up lists, and sent each
    /// account's profile and lists. Never put in a published relay list.
    pub seeds: Vec<String>,
    /// A seed failing this many checks in a row raises an alert.
    pub dead_after_failures: u32,
    /// How often the relay and Blossom lists of other people are re-sampled.
    pub discovery_hours: u64,
    /// How often the most popular candidates are re-probed, even when no
    /// account is due.
    pub probe_hours: u64,
    /// How many recent lists of each kind to sample per seed.
    pub sample_lists: usize,
    pub max_relay_probes: usize,
    pub max_blossom_probes: usize,
    pub probe_timeout_secs: u64,
    /// Never put in anyone's list (URLs or bare hosts).
    pub exclude_relays: Vec<String>,
    pub exclude_blossom: Vec<String>,
    /// Discord-compatible webhook ({"content": ...}) for alerts.
    pub alert_webhook: Option<String>,
    /// Master switch. Off: every account runs as a dry run.
    pub publishing_enabled: bool,
    /// Count only the lists of people the managed accounts follow (and the
    /// accounts themselves) toward popularity. Anyone can publish lists from
    /// thousands of fresh keys, so a plain public sample can be gamed.
    pub trusted_discovery: bool,
    /// Below this many followed people with lists, fall back to the public
    /// sample.
    pub min_trusted_authors: usize,
    /// A relay or server first seen in discovery is only picked
    /// automatically after this many days.
    pub candidate_min_age_days: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            seeds: vec![
                "wss://purplepag.es".into(),
                "wss://user.kindpag.es".into(),
                "wss://indexer.coracle.social".into(),
                "wss://directory.yabu.me".into(),
                "wss://profiles.nostr1.com".into(),
            ],
            dead_after_failures: 3,
            discovery_hours: 24,
            probe_hours: 6,
            // purplepag.es alone holds ~40k relay lists and ~35k Blossom
            // lists; the newest few thousand skew toward brand-new accounts
            // and rank noticeably differently from the full picture.
            sample_lists: 25_000,
            max_relay_probes: 60,
            max_blossom_probes: 30,
            probe_timeout_secs: 8,
            // The Fediverse bridges publish a list for every bridged account,
            // so they look far more popular than they are.
            exclude_relays: vec![
                "wss://relay.momostr.pink".into(),
                "wss://relay.mostr.pub".into(),
            ],
            exclude_blossom: Vec::new(),
            alert_webhook: None,
            publishing_enabled: true,
            trusted_discovery: true,
            min_trusted_authors: 50,
            candidate_min_age_days: 3,
        }
    }
}

impl Settings {
    /// Normalise and check; returns a message fit for the UI on error.
    pub fn validated(mut self) -> Result<Self, String> {
        self.seeds = norm_list(&self.seeds, urls::relay, "seed relay")?;
        self.exclude_relays = host_list(&self.exclude_relays, "excluded relay")?;
        self.exclude_blossom = host_list(&self.exclude_blossom, "excluded Blossom")?;
        if self.seeds.is_empty() {
            return Err("at least one seed relay is needed".into());
        }
        if self.discovery_hours == 0 || self.probe_hours == 0 {
            return Err("discovery and probe intervals must be at least 1 hour".into());
        }
        if !(2..=60).contains(&self.probe_timeout_secs) {
            return Err("probe timeout must be 2 to 60 seconds".into());
        }
        self.sample_lists = self.sample_lists.clamp(100, 100_000);
        self.max_relay_probes = self.max_relay_probes.clamp(5, 500);
        self.max_blossom_probes = self.max_blossom_probes.clamp(5, 500);
        self.dead_after_failures = self.dead_after_failures.max(1);
        self.min_trusted_authors = self.min_trusted_authors.clamp(1, 10_000);
        self.candidate_min_age_days = self.candidate_min_age_days.min(90);
        self.alert_webhook = self
            .alert_webhook
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(w) = &self.alert_webhook {
            let ok = w.len() <= 1024
                && url::Url::parse(w).is_ok_and(|u| {
                    u.scheme() == "https" && matches!(u.host(), Some(url::Host::Domain(_)))
                });
            if !ok {
                return Err("alert webhook must be an https:// URL with a host name".into());
            }
        }
        Ok(self)
    }
}

/// How one list (relays or Blossom servers) is managed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Always-keep entries first, then healthy existing ones, then the best
    /// of what discovery found.
    #[default]
    Auto,
    /// Publish exactly the always-keep list, nothing else.
    Manual,
    /// Leave this list alone.
    Off,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ListSettings {
    pub mode: Mode,
    /// Target size in auto mode.
    pub count: usize,
    /// Always in the list while reachable (in manual mode: the whole list).
    pub always: Vec<String>,
    /// Never in the list.
    pub never: Vec<String>,
    /// Used as the starting point when the account has no published list yet.
    pub starter: Vec<String>,
    /// Keep entries already published while they stay healthy (less churn).
    pub keep_existing: bool,
}

impl Default for ListSettings {
    fn default() -> Self {
        Self::new(5)
    }
}

impl ListSettings {
    fn new(count: usize) -> Self {
        Self {
            mode: Mode::Auto,
            count,
            always: Vec::new(),
            never: Vec::new(),
            starter: Vec::new(),
            keep_existing: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountSettings {
    pub relays: ListSettings,
    pub blossom: ListSettings,
    /// Hours between scheduled runs (1 = hourly, 24 = daily, 168 = weekly).
    pub interval_hours: u64,
    /// Sign and send. Off: dry run, the plan is shown but nothing is sent.
    pub publish: bool,
    /// Resend an unchanged list (same signed event) once it's this old.
    pub rebroadcast_after_days: u64,
}

impl Default for AccountSettings {
    fn default() -> Self {
        Self {
            relays: ListSettings::new(5),
            blossom: ListSettings::new(4),
            interval_hours: 24,
            publish: false,
            rebroadcast_after_days: 7,
        }
    }
}

impl AccountSettings {
    pub fn validated(mut self) -> Result<Self, String> {
        for (l, norm, what) in [
            (
                &mut self.relays,
                urls::relay as fn(&str) -> Option<String>,
                "relay",
            ),
            (&mut self.blossom, urls::blossom, "Blossom server"),
        ] {
            l.always = norm_list(&l.always, norm, what)?;
            l.starter = norm_list(&l.starter, norm, what)?;
            // `never` may also hold bare hosts.
            l.never = host_list(&l.never, what)?;
            l.count = l.count.clamp(1, 30);
            if l.mode == Mode::Manual && l.always.is_empty() {
                return Err(format!(
                    "manual {what} list needs at least one entry in the always list"
                ));
            }
        }
        if self.interval_hours == 0 || self.interval_hours > 24 * 90 {
            return Err("schedule must be between 1 hour and 90 days".into());
        }
        self.rebroadcast_after_days = self.rebroadcast_after_days.clamp(1, 365);
        Ok(self)
    }
}

/// Normalise a list of URLs, dropping duplicates; error names the bad entry.
/// Most entries in any one user-edited list.
pub const MAX_LIST: usize = 50;

fn check_len(list: &[String], what: &str) -> Result<(), String> {
    if list.len() > MAX_LIST {
        return Err(format!("at most {MAX_LIST} entries per {what} list"));
    }
    if list.iter().any(|s| s.len() > crate::urls::MAX_URL_LEN) {
        return Err(format!(
            "{what} entries can be at most {} characters",
            crate::urls::MAX_URL_LEN
        ));
    }
    Ok(())
}

/// Normalise a `never`/exclude list (URLs or bare hosts).
fn host_list(list: &[String], what: &str) -> Result<Vec<String>, String> {
    check_len(list, what)?;
    let mut out: Vec<String> = Vec::new();
    for s in list
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn norm_list(
    list: &[String],
    norm: fn(&str) -> Option<String>,
    what: &str,
) -> Result<Vec<String>, String> {
    check_len(list, what)?;
    let mut out: Vec<String> = Vec::new();
    for s in list.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let u = norm(s).ok_or_else(|| format!("not a usable public {what} URL: {s}"))?;
        if !out.contains(&u) {
            out.push(u);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_validate() {
        Settings::default().validated().unwrap();
        AccountSettings::default().validated().unwrap();
    }

    #[test]
    fn lists_are_normalised_and_checked() {
        let mut a = AccountSettings::default();
        a.relays.always = vec!["wss://Nos.lol/".into(), "wss://nos.lol".into()];
        let a = a.validated().unwrap();
        assert_eq!(a.relays.always, vec!["wss://nos.lol".to_string()]);

        let mut b = AccountSettings::default();
        b.relays.always = vec!["ws://insecure.example".into()];
        assert!(b.validated().is_err());

        let mut c = AccountSettings::default();
        c.blossom.mode = Mode::Manual;
        assert!(c.validated().is_err(), "manual mode needs entries");
    }

    #[test]
    fn missing_fields_take_defaults() {
        let a: AccountSettings = serde_json::from_str(r#"{"publish":true}"#).unwrap();
        assert!(a.publish);
        assert_eq!(a.relays.count, 5);
        let s: Settings = serde_json::from_str("{}").unwrap();
        assert!(!s.seeds.is_empty());
    }
}
