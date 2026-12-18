//! Discovery and probe state (kept in SQLite as JSON) and each managed
//! account's last-known lists.

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

/// How many recent probe results are kept per relay or server.
pub const HISTORY_LEN: usize = 20;
/// How long a relay that rejected one of our list events stays out.
pub const REJECTION_SECS: u64 = 7 * 24 * 3600;
/// Wait after a discovery that got nothing.
pub const DISCOVERY_RETRY_SECS: u64 = 3600;
/// Probe results unused for this long are dropped.
pub const PRUNE_SECS: u64 = 30 * 24 * 3600;

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Health {
    /// Recent probe results, newest last.
    pub history: VecDeque<bool>,
    pub last_checked: u64,
    pub last_ok: Option<u64>,
    pub last_rtt_ms: Option<u64>,
    pub last_error: Option<String>,
    /// Set when the server says it needs auth or payment, or restricts writes.
    pub ineligible: Option<String>,
}

impl Health {
    pub fn record(&mut self, ok: bool, rtt_ms: Option<u64>, error: Option<String>) {
        let t = now();
        self.history.push_back(ok);
        while self.history.len() > HISTORY_LEN {
            self.history.pop_front();
        }
        self.last_checked = t;
        if ok {
            self.last_ok = Some(t);
            self.last_rtt_ms = match (self.last_rtt_ms, rtt_ms) {
                (Some(old), Some(new)) => Some(old.saturating_mul(3).saturating_add(new) / 4),
                (_, v) => v,
            };
            self.last_error = None;
        } else {
            self.last_error = error;
        }
    }

    pub fn last_result(&self) -> Option<bool> {
        self.history.back().copied()
    }

    /// Plain share of successful probes, for display.
    pub fn success_rate(&self) -> Option<f64> {
        let n = self.history.len();
        (n > 0).then(|| self.history.iter().filter(|b| **b).count() as f64 / n as f64)
    }

    /// Smoothed share of successful probes (Laplace, so new entries sit at 0.5).
    pub fn uptime(&self) -> f64 {
        let ok = self.history.iter().filter(|b| **b).count() as f64;
        (ok + 1.0) / (self.history.len() as f64 + 2.0)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SeedHealth {
    pub consecutive_failures: u32,
    pub last_ok: Option<u64>,
    pub last_error: Option<String>,
    /// True once a "dead" warning has gone out, so it isn't repeated every cycle.
    pub alerted: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AccountState {
    pub planned_relays: Vec<String>,
    pub planned_blossom: Vec<String>,
    pub current_relays: Vec<String>,
    pub current_blossom: Vec<String>,
    pub relay_list_created_at: Option<u64>,
    pub blossom_list_created_at: Option<u64>,
    pub relay_event_id: Option<String>,
    pub blossom_event_id: Option<String>,
    pub relay_sent: Option<(String, u64)>,
    pub blossom_sent: Option<(String, u64)>,
    pub last_reconcile: Option<u64>,
    pub last_publish: Option<u64>,
    pub last_message: Option<String>,
    /// Relay URL -> when it rejected one of this account's list events.
    pub rejections: BTreeMap<String, u64>,
    /// Published relay entries with their read/write marker ("read", "write"
    /// or none for both), for display.
    pub current_relay_markers: BTreeMap<String, String>,
    /// Whether the last run was a dry run.
    pub last_dry_run: bool,
    /// Display name from the account's kind 0, if found.
    pub profile_name: Option<String>,
    pub profile_picture: Option<String>,
}

impl AccountState {
    pub fn rejected_recently(&self, relay: &str) -> bool {
        self.rejections
            .get(relay)
            .is_some_and(|t| now().saturating_sub(*t) < REJECTION_SECS)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    pub relays: BTreeMap<String, Health>,
    pub blossom: BTreeMap<String, Health>,
    pub seeds: BTreeMap<String, SeedHealth>,
    /// How many sampled relay lists name each relay (as a write relay).
    pub relay_popularity: BTreeMap<String, usize>,
    /// How many sampled Blossom lists name each server.
    pub blossom_popularity: BTreeMap<String, usize>,
    /// How many lists the last discovery sampled.
    pub sampled_relay_lists: usize,
    pub sampled_blossom_lists: usize,
    pub last_discovery: Option<u64>,
    /// Last discovery attempt, successful or not (for backing off).
    pub last_discovery_attempt: Option<u64>,
    /// Last time the popular candidates were all probed.
    pub last_probe: Option<u64>,
    /// When each relay / server first showed up in discovery.
    pub relay_first_seen: BTreeMap<String, u64>,
    pub blossom_first_seen: BTreeMap<String, u64>,
    /// How the last sample was taken: authors followed by the managed
    /// accounts ("trusted") or the public sample ("public"), and how many
    /// followed authors there were.
    pub discovery_version: u8,
    pub sample_mode: Option<String>,
    pub trusted_authors: usize,
}

impl State {
    pub fn discovery_due(&self, every_hours: u64) -> bool {
        let due = self
            .last_discovery
            .is_none_or(|t| now().saturating_sub(t) >= every_hours * 3600);
        // After a failed attempt, wait an hour before trying again.
        let backed_off = self
            .last_discovery_attempt
            .is_some_and(|t| now().saturating_sub(t) < DISCOVERY_RETRY_SECS);
        due && !backed_off
    }

    /// Drop probe results nobody needs any more: not in discovery and not
    /// checked for a month (user entries that were removed, dead servers).
    pub fn prune(&mut self) {
        let cutoff = now().saturating_sub(PRUNE_SECS);
        let (rp, bp) = (&self.relay_popularity, &self.blossom_popularity);
        self.relays
            .retain(|u, h| rp.contains_key(u) || h.last_checked >= cutoff);
        self.blossom
            .retain(|u, h| bp.contains_key(u) || h.last_checked >= cutoff);
        self.relay_first_seen
            .retain(|u, t| rp.contains_key(u) || *t >= cutoff);
        self.blossom_first_seen
            .retain(|u, t| bp.contains_key(u) || *t >= cutoff);
    }

    pub fn probe_due(&self, every_hours: u64) -> bool {
        self.last_probe
            .is_none_or(|t| now().saturating_sub(t) >= every_hours * 3600)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_bounded_and_uptime_smoothed() {
        let mut h = Health::default();
        assert!((h.uptime() - 0.5).abs() < 1e-9);
        for _ in 0..30 {
            h.record(true, Some(100), None);
        }
        assert_eq!(h.history.len(), HISTORY_LEN);
        assert!(h.uptime() > 0.9);
        h.record(false, None, Some("timeout".into()));
        assert_eq!(h.last_result(), Some(false));
        assert_eq!(h.last_rtt_ms, Some(100));
    }
}
