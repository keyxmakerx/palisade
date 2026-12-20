//! Time burned in the maze: per-address visits, reported as deltas to Palisade.
//!
//! A visit runs from an address's first maze page to the end of its last one,
//! and ends after [`IDLE`] without a page. Every [`EVERY`] the sweep turns what
//! each visit added into a [`Burn`] for the link. Bounded like everything else:
//! at most [`MAX_VISITS`] addresses and [`MAX_OUT`] reports waiting.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::proto::Burn;

/// A gap this long ends a visit.
pub const IDLE: Duration = Duration::from_secs(600);
/// How often visits are turned into reports.
pub const EVERY: Duration = Duration::from_secs(60);
/// Maze pages after which a visitor is a crawler: a weak event, then slow answers.
pub const CRAWLER: u64 = 3;
const MAX_VISITS: usize = 10_000;
const MAX_OUT: usize = 2_000;

struct Visit {
    first: Instant,
    last: Instant,
    pages: u64,
    sent_pages: u64,
    sent_ms: u64,
    reported: bool,
}

#[derive(Default)]
pub struct Trail {
    visits: Mutex<HashMap<IpAddr, Visit>>,
    out: Mutex<VecDeque<Burn>>,
    swept: Mutex<Option<Instant>>,
}

impl Trail {
    /// Count a maze page for `ip`; returns the pages in its visit so far.
    pub fn page(&self, ip: IpAddr, now: Instant) -> u64 {
        let mut g = self.visits.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() >= MAX_VISITS && !g.contains_key(&ip) {
            // Full: end the stalest visits now rather than track more.
            drop(g);
            self.sweep_at(now, true);
            g = self.visits.lock().unwrap_or_else(|p| p.into_inner());
            if g.len() >= MAX_VISITS {
                return 1;
            }
        }
        if g.get(&ip)
            .is_some_and(|v| now.duration_since(v.last) >= IDLE)
        {
            // A new visit; the old one's tail is reported by the next sweep.
            let old = g.remove(&ip);
            drop(g);
            if let Some(v) = old {
                self.report(ip, &v, true);
            }
            g = self.visits.lock().unwrap_or_else(|p| p.into_inner());
        }
        let v = g.entry(ip).or_insert(Visit {
            first: now,
            last: now,
            pages: 0,
            sent_pages: 0,
            sent_ms: 0,
            reported: false,
        });
        v.pages += 1;
        v.last = v.last.max(now);
        v.pages
    }

    /// The answer for `ip` went out at `now` (after any delay): extend its visit.
    pub fn done(&self, ip: IpAddr, now: Instant) {
        let mut g = self.visits.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = g.get_mut(&ip) {
            v.last = v.last.max(now);
        }
    }

    fn report(&self, ip: IpAddr, v: &Visit, last: bool) -> bool {
        let ms = u64::try_from(v.last.duration_since(v.first).as_millis()).unwrap_or(u64::MAX);
        let (dp, dm) = (v.pages - v.sent_pages, ms.saturating_sub(v.sent_ms));
        if dp == 0 && dm == 0 && (v.reported || !last) {
            return false;
        }
        let mut q = self.out.lock().unwrap_or_else(|p| p.into_inner());
        if q.len() >= MAX_OUT {
            q.pop_front();
        }
        q.push_back(Burn {
            at: super::now_ms(),
            ip: ip.to_string(),
            pages: dp,
            ms: dm,
            new: !v.reported,
        });
        true
    }

    /// Report what visits added since the last sweep; end idle ones. Runs at
    /// most every [`EVERY`] unless `force`.
    pub fn sweep_at(&self, now: Instant, force: bool) {
        {
            let mut s = self.swept.lock().unwrap_or_else(|p| p.into_inner());
            if !force && s.is_some_and(|t| now.duration_since(t) < EVERY) {
                return;
            }
            *s = Some(now);
        }
        let mut g = self.visits.lock().unwrap_or_else(|p| p.into_inner());
        let mut ended = Vec::new();
        for (ip, v) in g.iter_mut() {
            let idle = now.duration_since(v.last) >= IDLE;
            if self.report(*ip, v, idle) {
                v.sent_pages = v.pages;
                v.sent_ms =
                    u64::try_from(v.last.duration_since(v.first).as_millis()).unwrap_or(u64::MAX);
                v.reported = true;
            }
            if idle {
                ended.push(*ip);
            }
        }
        for ip in ended {
            g.remove(&ip);
        }
    }

    /// Up to `n` reports for the link.
    pub fn take(&self, n: usize) -> Vec<Burn> {
        let mut q = self.out.lock().unwrap_or_else(|p| p.into_inner());
        let n = n.min(q.len());
        q.drain(..n).collect()
    }

    /// The link failed: keep these for the next try (oldest first, still bounded).
    pub fn put_back(&self, v: Vec<Burn>) {
        let mut q = self.out.lock().unwrap_or_else(|p| p.into_inner());
        for b in v.into_iter().rev() {
            if q.len() >= MAX_OUT {
                break;
            }
            q.push_front(b);
        }
    }
}

/// A long-tailed delay for a crawler's maze page, like a busy small server:
/// usually under a second, now and then many seconds. `u` is a byte of entropy.
pub fn delay(u: [u8; 2]) -> Duration {
    // u in (0, 1]; 300 ms / u^0.9 gives a median near 0.7 s and a 1% tail near 20 s.
    let u = (f64::from(u16::from_be_bytes(u)) + 1.0) / 65_536.0;
    let ms = 150.0 + 300.0 / u.powf(0.9);
    Duration::from_millis(ms.min(20_000.0) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn visits_become_deltas_then_end() {
        let t = Trail::default();
        let a = ip("192.0.2.7");
        let t0 = Instant::now();
        assert_eq!(t.page(a, t0), 1);
        assert_eq!(t.page(a, t0 + Duration::from_secs(5)), 2);
        t.done(a, t0 + Duration::from_secs(9));
        t.sweep_at(t0 + Duration::from_secs(10), true);
        let r = t.take(10);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].pages, r[0].ms, r[0].new), (2, 9000, true));
        // Nothing new: no report. More pages: a delta, not a new visitor.
        t.sweep_at(t0 + Duration::from_secs(20), true);
        assert!(t.take(10).is_empty());
        t.page(a, t0 + Duration::from_secs(30));
        t.sweep_at(t0 + Duration::from_secs(31), true);
        let r = t.take(10);
        assert_eq!((r[0].pages, r[0].ms, r[0].new), (1, 21_000, false));
        // Idle: the visit ends, and the next page starts a new one.
        t.sweep_at(t0 + Duration::from_secs(30) + IDLE, true);
        assert!(t.take(10).is_empty());
        assert_eq!(t.page(a, t0 + IDLE * 2), 1);
    }

    #[test]
    fn sweeps_are_spaced_and_put_back_keeps_order() {
        let t = Trail::default();
        let t0 = Instant::now();
        t.page(ip("192.0.2.8"), t0);
        t.sweep_at(t0, false);
        t.page(ip("192.0.2.9"), t0);
        t.sweep_at(t0 + Duration::from_secs(1), false);
        let r = t.take(10);
        assert_eq!(r.len(), 1, "the second sweep came too soon");
        t.put_back(r.clone());
        assert_eq!(t.take(10), r);
    }

    #[test]
    fn delays_are_long_tailed_and_capped() {
        assert!(delay([0, 0]) <= Duration::from_secs(20));
        assert!(delay([255, 255]) < Duration::from_millis(500));
        let mut v: Vec<Duration> = (0..=255u8).map(|b| delay([b, 0x80])).collect();
        v.sort();
        assert!(v[128] < Duration::from_millis(1200), "median {:?}", v[128]);
        assert!(v[255] > Duration::from_secs(5), "tail {:?}", v[255]);
    }
}
