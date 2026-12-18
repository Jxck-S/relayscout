//! Scoring and picking relays or Blossom servers. Pure functions, no I/O.

use std::collections::{BTreeMap, BTreeSet};

use crate::state::Health;

/// What is known about one candidate when choosing.
#[derive(Debug, Clone)]
pub struct Candidate<'a> {
    pub url: &'a str,
    pub popularity: usize,
    pub health: Option<&'a Health>,
    /// This account had a list event rejected here recently.
    pub rejected: bool,
}

impl Candidate<'_> {
    fn fresh(&self) -> bool {
        self.health
            .is_some_and(|h| crate::state::now().saturating_sub(h.last_checked) <= 24 * 3600)
    }
    fn grace(&self) -> bool {
        self.fresh()
            && !self.rejected
            && self.health.is_some_and(|h| {
                h.ineligible.is_none()
                    && h.last_result() == Some(false)
                    && h.history.iter().rev().nth(1) == Some(&true)
            })
    }
    /// Usable now: its latest probe passed, it asks for no auth or payment,
    /// and it hasn't refused this account's lists lately.
    pub fn eligible(&self) -> bool {
        self.fresh()
            && !self.rejected
            && self
                .health
                .is_some_and(|h| h.ineligible.is_none() && h.last_result() == Some(true))
    }

    /// Answered its latest probe. Enough for a pinned entry: you may well pay
    /// for, or be allowed on, a server that turns strangers away.
    pub fn reachable(&self) -> bool {
        self.fresh() && !self.rejected && self.health.is_some_and(|h| h.last_result() == Some(true))
    }
}

/// Weights for the score. Popularity matters most (others can find you there),
/// then responsiveness, then a steady record.
const W_POPULARITY: f64 = 0.5;
const W_LATENCY: f64 = 0.3;
const W_UPTIME: f64 = 0.2;
const SLOW_MS: f64 = 3000.0;

pub fn score(c: &Candidate<'_>, max_popularity: usize) -> f64 {
    let pop = if max_popularity == 0 {
        0.0
    } else {
        ((1 + c.popularity) as f64).ln() / ((1 + max_popularity) as f64).ln()
    };
    let (latency, uptime) = match c.health {
        Some(h) => {
            let rtt = h.last_rtt_ms.map(|r| r as f64).unwrap_or(SLOW_MS);
            (1.0 - (rtt.min(SLOW_MS) / SLOW_MS), h.uptime())
        }
        None => (0.0, 0.5),
    };
    W_POPULARITY * pop + W_LATENCY * latency + W_UPTIME * uptime
}

/// Pick up to `count` URLs.
///
/// Order of preference: pinned entries that answer (always all of them,
/// even past `count`), then entries already in the published list that are
/// still healthy (when `keep_existing`), then the best scoring of the rest.
pub fn pick(
    candidates: &[Candidate<'_>],
    existing: &[String],
    pinned: &[String],
    keep_existing: bool,
    count: usize,
) -> Vec<String> {
    let max_pop = candidates
        .iter()
        .filter(|c| c.eligible())
        .map(|c| c.popularity)
        .max()
        .unwrap_or(0);
    let by_url: BTreeMap<&str, &Candidate<'_>> = candidates.iter().map(|c| (c.url, c)).collect();
    let reachable = |u: &str| by_url.get(u).is_some_and(|c| c.reachable());

    let mut out: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push = |u: &str, out: &mut Vec<String>| {
        if seen.insert(u.to_string()) {
            out.push(u.to_string());
        }
    };

    for u in pinned {
        if reachable(u) {
            push(u, &mut out);
        }
    }

    let mut ranked: Vec<&Candidate<'_>> = candidates.iter().filter(|c| c.eligible()).collect();
    ranked.sort_by(|a, b| {
        score(b, max_pop)
            .partial_cmp(&score(a, max_pop))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.url.cmp(b.url))
    });

    if keep_existing {
        // Preserve the order of surviving entries, including Blossom priority.
        for u in existing {
            if out.len() >= count {
                break;
            }
            if by_url
                .get(u.as_str())
                .is_some_and(|c| c.eligible() || c.grace())
            {
                push(u, &mut out);
            }
        }
    }

    for c in &ranked {
        if out.len() >= count {
            break;
        }
        push(c.url, &mut out);
    }
    out
}

/// Same members, order ignored.
pub fn same_set(a: &[String], b: &[String]) -> bool {
    let a: BTreeSet<&String> = a.iter().collect();
    let b: BTreeSet<&String> = b.iter().collect();
    a == b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy(rtt: u64) -> Health {
        let mut h = Health::default();
        h.record(true, Some(rtt), None);
        h
    }

    fn dead() -> Health {
        let mut h = Health::default();
        h.record(false, None, Some("timeout".into()));
        h
    }

    #[test]
    fn picks_popular_fast_healthy_relays() {
        let (a, b, c, d) = (healthy(100), healthy(2500), dead(), healthy(100));
        let mut paid = healthy(50);
        paid.ineligible = Some("payment required".into());
        let cands = vec![
            Candidate {
                url: "wss://a",
                popularity: 900,
                health: Some(&a),
                rejected: false,
            },
            Candidate {
                url: "wss://b",
                popularity: 900,
                health: Some(&b),
                rejected: false,
            },
            Candidate {
                url: "wss://c",
                popularity: 1000,
                health: Some(&c),
                rejected: false,
            },
            Candidate {
                url: "wss://d",
                popularity: 5,
                health: Some(&d),
                rejected: false,
            },
            Candidate {
                url: "wss://paid",
                popularity: 1000,
                health: Some(&paid),
                rejected: false,
            },
        ];
        let got = pick(&cands, &[], &[], true, 2);
        assert_eq!(got, vec!["wss://a".to_string(), "wss://b".to_string()]);
    }

    #[test]
    fn pinned_and_existing_come_first() {
        let (a, b, c) = (healthy(100), healthy(100), healthy(100));
        let cands = vec![
            Candidate {
                url: "wss://a",
                popularity: 1000,
                health: Some(&a),
                rejected: false,
            },
            Candidate {
                url: "wss://b",
                popularity: 10,
                health: Some(&b),
                rejected: false,
            },
            Candidate {
                url: "wss://c",
                popularity: 1,
                health: Some(&c),
                rejected: false,
            },
        ];
        let got = pick(&cands, &["wss://b".into()], &["wss://c".into()], true, 2);
        assert_eq!(got, vec!["wss://c".to_string(), "wss://b".to_string()]);

        // Without keep_existing, the slot after the pin goes to the best scorer.
        let got = pick(&cands, &["wss://b".into()], &["wss://c".into()], false, 2);
        assert_eq!(got, vec!["wss://c".to_string(), "wss://a".to_string()]);
    }

    #[test]
    fn dead_or_rejecting_existing_entries_are_dropped() {
        let (a, b, c) = (healthy(100), dead(), healthy(100));
        let cands = vec![
            Candidate {
                url: "wss://a",
                popularity: 10,
                health: Some(&a),
                rejected: false,
            },
            Candidate {
                url: "wss://b",
                popularity: 10,
                health: Some(&b),
                rejected: false,
            },
            Candidate {
                url: "wss://c",
                popularity: 10,
                health: Some(&c),
                rejected: true,
            },
        ];
        let got = pick(&cands, &["wss://b".into(), "wss://c".into()], &[], true, 3);
        assert_eq!(got, vec!["wss://a".to_string()]);
    }

    #[test]
    fn unprobed_candidates_are_never_picked() {
        let cands = vec![Candidate {
            url: "wss://x",
            popularity: 99,
            health: None,
            rejected: false,
        }];
        assert!(pick(&cands, &[], &[], true, 3).is_empty());
    }

    #[test]
    fn set_comparison_ignores_order() {
        assert!(same_set(
            &["a".into(), "b".into()],
            &["b".into(), "a".into()]
        ));
        assert!(!same_set(&["a".into()], &["a".into(), "b".into()]));
    }

    #[test]
    fn grace_expires_after_two_failures_or_stale_probe() {
        let mut h = healthy(10);
        h.record(false, None, None);
        let check = |h: &Health| {
            pick(
                &[Candidate {
                    url: "a",
                    health: Some(h),
                    popularity: 1,
                    rejected: false,
                }],
                &["a".into()],
                &[],
                true,
                1,
            )
        };
        assert_eq!(check(&h), vec!["a"]);
        h.record(false, None, None);
        assert!(check(&h).is_empty());
        h.record(true, Some(10), None);
        h.last_checked = 0;
        assert!(check(&h).is_empty());
    }
}
