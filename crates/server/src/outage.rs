//! clamd outages (A1): which endpoints are down, why, and when to try again.
//!
//! A scan that cannot reach clamd is not failed. Its endpoint is paused, the
//! job goes back to the queue, and other queued jobs for that endpoint wait
//! instead of each failing in turn. A prober PINGs the endpoint with
//! exponential backoff and jitter, and the queue resumes once it answers.
//! Jobs give up only after `CLAMD_RETRY_MAX_MINUTES`.
//!
//! Nothing here touches the database, so it is cheap to read from any page.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::db::now_ms;
use crate::scan;

/// First wait after clamd stops answering; it doubles up to [`MAX_WAIT`].
pub const FIRST_WAIT: Duration = Duration::from_secs(15);
/// Longest wait between two probes.
pub const MAX_WAIT: Duration = Duration::from_secs(600);
/// After this long without ever reaching an endpoint, a refusal reads as "still loading".
const STARTING_MS: i64 = 20 * 60_000;
/// A job is tried at most this many times before it gives up, even if clamd keeps coming back.
pub const MAX_ATTEMPTS: u32 = 10;
/// clamd dropping the connection this many times while scanning one job means the
/// job itself likely crashes it: the job fails with `CLAMD_CRASHED` instead of
/// taking clamd down again and again.
pub const MAX_DISCONNECTS: u32 = 2;
/// Timeouts after the request was sent (a stalled write, a relay that never
/// answered) are tried again once, then the job gives up.
pub const MAX_LATE_TIMEOUTS: u32 = 2;

/// One endpoint clamd that is down right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outage {
    /// Endpoint id (0 on an agent, which has one clamd).
    pub endpoint_id: i64,
    /// When it was first found down (ms since the epoch).
    pub since_ms: i64,
    /// The latest reason code, one of the `scan::CLAMD_*` codes.
    pub reason: &'static str,
    /// Failed tries and probes since `since_ms`.
    pub failures: u32,
    /// When the next probe is due (ms since the epoch).
    pub next_try_ms: i64,
}

impl Outage {
    /// The reason in plain English (translated in templates by its code).
    pub fn reason_text(&self) -> &'static str {
        scan::reason_text(self.reason)
    }
}

#[derive(Debug)]
struct Down {
    since_ms: i64,
    reason: &'static str,
    failures: u32,
    wait: Duration,
    next: Instant,
    next_ms: i64,
}

#[derive(Debug, Clone, Copy)]
struct Timing {
    first: Duration,
    max: Duration,
}

/// Shared state of every clamd endpoint this process uses.
pub struct ClamdHealth {
    down: Mutex<HashMap<i64, Down>>,
    /// Endpoints that answered at least once since start.
    answered: Mutex<HashSet<i64>>,
    /// Tries per job id, so a job cannot loop forever on a clamd that flaps.
    attempts: Mutex<HashMap<String, u32>>,
    /// Times clamd dropped the connection while scanning each job.
    disconnects: Mutex<HashMap<String, u32>>,
    timing: Mutex<Timing>,
    born_ms: i64,
    /// Woken when an endpoint goes down, so the prober picks it up at once.
    pub wake: tokio::sync::Notify,
}

impl Default for ClamdHealth {
    fn default() -> Self {
        Self {
            down: Mutex::default(),
            answered: Mutex::default(),
            attempts: Mutex::default(),
            disconnects: Mutex::default(),
            timing: Mutex::new(Timing {
                first: FIRST_WAIT,
                max: MAX_WAIT,
            }),
            born_ms: now_ms(),
            wake: tokio::sync::Notify::new(),
        }
    }
}

/// `d` scaled by a random factor between 0.8 and 1.2, so many waiters do not retry in step.
fn jitter(d: Duration) -> Duration {
    d.mul_f64(rand::random_range(0.8..1.2))
}

impl ClamdHealth {
    /// Change the backoff (tests use milliseconds).
    pub fn set_timing(&self, first: Duration, max: Duration) {
        if let Ok(mut g) = self.timing.lock() {
            *g = Timing {
                first,
                max: max.max(first),
            };
        }
    }

    fn timing(&self) -> Timing {
        self.timing.lock().map_or(
            Timing {
                first: FIRST_WAIT,
                max: MAX_WAIT,
            },
            |g| *g,
        )
    }

    /// The reason code for a transient error on endpoint `id`. A refusal from an
    /// endpoint that never answered since start reads as "still loading".
    pub fn reason(&self, id: i64, e: &clamd::Error) -> &'static str {
        use clamd::Fault;
        let fault = e.fault();
        let fresh = now_ms() - self.born_ms < STARTING_MS
            && !self.answered.lock().is_ok_and(|g| g.contains(&id));
        match fault {
            Fault::Loading => scan::CLAMD_LOADING,
            Fault::Refused | Fault::Disconnected if fresh => scan::CLAMD_LOADING,
            Fault::Refused => scan::CLAMD_REFUSED,
            Fault::Disconnected => scan::CLAMD_DISCONNECTED,
            Fault::Timeout => scan::CLAMD_TIMEOUT,
            Fault::Unreachable => scan::CLAMD_UNREACHABLE,
            Fault::Final => scan::reason_of(e),
        }
    }

    /// The reason for an endpoint only the sampler saw down.
    fn unsampled_reason(&self, id: i64) -> &'static str {
        let fresh = now_ms() - self.born_ms < STARTING_MS
            && !self.answered.lock().is_ok_and(|g| g.contains(&id));
        if fresh {
            scan::CLAMD_LOADING
        } else {
            scan::CLAMD_UNREACHABLE
        }
    }

    /// Move the start of an outage `by` earlier (tests of the give-up limit).
    #[doc(hidden)]
    pub fn backdate(&self, id: i64, by: Duration) {
        let ms = i64::try_from(by.as_millis()).unwrap_or(0);
        if let Ok(mut g) = self.down.lock()
            && let Some(d) = g.get_mut(&id)
        {
            d.since_ms -= ms;
        }
    }

    /// Record that endpoint `id` could not be reached. Starts an outage, or
    /// keeps its start and doubles the wait. Returns the reason code.
    pub fn failed(&self, id: i64, e: &clamd::Error) -> &'static str {
        let reason = self.reason(id, e);
        self.failed_with(id, reason);
        reason
    }

    /// [`ClamdHealth::failed`] with a reason already known.
    pub fn failed_with(&self, id: i64, reason: &'static str) {
        let t = self.timing();
        let now = now_ms();
        let started = {
            let Ok(mut g) = self.down.lock() else {
                return;
            };
            let started = !g.contains_key(&id);
            let d = g.entry(id).or_insert(Down {
                since_ms: now,
                reason,
                failures: 0,
                wait: Duration::ZERO,
                next: Instant::now(),
                next_ms: now,
            });
            d.reason = reason;
            d.failures = d.failures.saturating_add(1);
            d.wait = if d.wait.is_zero() {
                t.first
            } else {
                (d.wait * 2).min(t.max)
            };
            let w = jitter(d.wait);
            d.next = Instant::now() + w;
            d.next_ms = now + i64::try_from(w.as_millis()).unwrap_or(i64::MAX / 2);
            started
        };
        if started {
            self.wake.notify_one();
        }
    }

    /// Record that endpoint `id` answered. Returns the outage it ends, if any.
    pub fn answered(&self, id: i64) -> Option<Outage> {
        if let Ok(mut g) = self.answered.lock() {
            g.insert(id);
        }
        let d = self.down.lock().ok()?.remove(&id)?;
        Some(Outage {
            endpoint_id: id,
            since_ms: d.since_ms,
            reason: d.reason,
            failures: d.failures,
            next_try_ms: d.next_ms,
        })
    }

    /// True while endpoint `id` is paused.
    pub fn is_down(&self, id: i64) -> bool {
        self.down.lock().is_ok_and(|g| g.contains_key(&id))
    }

    /// The outage of endpoint `id`, if it is down.
    pub fn outage(&self, id: i64) -> Option<Outage> {
        let g = self.down.lock().ok()?;
        g.get(&id).map(|d| Outage {
            endpoint_id: id,
            since_ms: d.since_ms,
            reason: d.reason,
            failures: d.failures,
            next_try_ms: d.next_ms,
        })
    }

    /// Every endpoint that is down, oldest outage first.
    pub fn outages(&self) -> Vec<Outage> {
        let Ok(g) = self.down.lock() else {
            return Vec::new();
        };
        let mut v: Vec<Outage> = g
            .iter()
            .map(|(id, d)| Outage {
                endpoint_id: *id,
                since_ms: d.since_ms,
                reason: d.reason,
                failures: d.failures,
                next_try_ms: d.next_ms,
            })
            .collect();
        v.sort_by_key(|o| (o.since_ms, o.endpoint_id));
        v
    }

    /// Paused endpoint ids.
    pub fn paused(&self) -> Vec<i64> {
        self.down
            .lock()
            .map(|g| g.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Endpoints whose next probe is due.
    pub(crate) fn due(&self) -> Vec<i64> {
        let now = Instant::now();
        self.down
            .lock()
            .map(|g| {
                g.iter()
                    .filter(|(_, d)| d.next <= now)
                    .map(|(id, _)| *id)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Time until the next probe is due, if any endpoint is down.
    pub(crate) fn next_due(&self) -> Option<Duration> {
        let now = Instant::now();
        let g = self.down.lock().ok()?;
        g.values()
            .map(|d| d.next.saturating_duration_since(now))
            .min()
    }

    /// Time until endpoint `id` should be tried again (zero if it is not down).
    pub fn wait_for(&self, id: i64) -> Duration {
        let now = Instant::now();
        self.down
            .lock()
            .ok()
            .and_then(|g| g.get(&id).map(|d| d.next.saturating_duration_since(now)))
            .unwrap_or_default()
    }

    /// Count one more try of `job`; returns the new count.
    pub fn attempt(&self, job: &str) -> u32 {
        let Ok(mut g) = self.attempts.lock() else {
            return 1;
        };
        // Finished jobs are normally removed; this only bounds a leak.
        if g.len() > 10_000 {
            g.clear();
        }
        let n = g.entry(job.to_owned()).or_insert(0);
        *n = n.saturating_add(1);
        *n
    }

    /// Tries of `job` so far.
    pub fn attempts(&self, job: &str) -> u32 {
        self.attempts
            .lock()
            .ok()
            .and_then(|g| g.get(job).copied())
            .unwrap_or(0)
    }

    /// Count one more time clamd dropped the connection while scanning `job`; returns the count.
    pub fn disconnected(&self, job: &str) -> u32 {
        let Ok(mut g) = self.disconnects.lock() else {
            return 1;
        };
        if g.len() > 10_000 {
            g.clear();
        }
        let n = g.entry(job.to_owned()).or_insert(0);
        *n = n.saturating_add(1);
        *n
    }

    /// Forget the try count of a job that finished.
    pub fn forget(&self, job: &str) {
        if let Ok(mut g) = self.attempts.lock() {
            g.remove(job);
        }
        if let Ok(mut g) = self.disconnects.lock() {
            g.remove(job);
        }
    }
}

/// An enabled endpoint whose clamd is down, for pages and status headlines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointDown {
    pub endpoint_id: i64,
    pub name: String,
    /// One of the `scan::CLAMD_*` codes; `scan::reason_text` gives the English text.
    pub reason: &'static str,
    /// When it was first found down; `None` when only the sampler saw it.
    pub since_ms: Option<i64>,
    /// When the queue tries it again; `None` when no scan is paused on it.
    pub next_try_ms: Option<i64>,
    /// Queued scans of this server that wait for it.
    pub waiting: i64,
    /// True when scans for it are paused (a scan failed to reach it).
    pub paused: bool,
}

/// Every enabled endpoint that is down: paused after a scan could not reach
/// it, or failing the 30 s metrics sampler. Reads memory plus one count query
/// per down endpoint.
pub async fn down_endpoints(st: &crate::app::AppState) -> Vec<EndpointDown> {
    let Ok(eps) = st.db.list_endpoints().await else {
        return Vec::new();
    };
    let sampled = st.metrics.clamd_status();
    let h = &st.runner.health;
    let mut out = Vec::new();
    for ep in eps.into_iter().filter(|e| e.enabled) {
        let outage = h.outage(ep.id);
        let sampler_down = sampled.iter().any(|c| c.name == ep.name && !c.available);
        if outage.is_none() && !sampler_down {
            continue;
        }
        let waiting = st.db.queued_for_endpoint(ep.id).await.unwrap_or(0);
        out.push(EndpointDown {
            endpoint_id: ep.id,
            reason: outage
                .as_ref()
                .map_or_else(|| h.unsampled_reason(ep.id), |o| o.reason),
            since_ms: outage.as_ref().map(|o| o.since_ms),
            next_try_ms: outage.as_ref().map(|o| o.next_try_ms),
            paused: outage.is_some(),
            waiting,
            name: ep.name,
        });
    }
    out
}

/// How a call through [`with_retry`] ended without a result.
#[derive(Debug)]
pub enum Failed {
    /// A final error: clamd answered, or the problem is local.
    Final(clamd::Error),
    /// clamd stayed unreachable for the whole wait, or the tries ran out; the last reason code.
    GaveUp(&'static str),
    /// clamd dropped the connection [`MAX_DISCONNECTS`] times on this job: it likely
    /// crashes on what it is given (`CLAMD_CRASHED`).
    Crashed,
}

impl Failed {
    /// The reason code to report for it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::GaveUp(reason) => reason,
            Self::Final(e) => scan::reason_of(e),
            Self::Crashed => scan::CLAMD_CRASHED,
        }
    }
}

/// Whether `e` happened while connecting (refused, unreachable, connect timeout):
/// then clamd itself is away. Anything later may be about the one request.
pub fn connect_phase(e: &clamd::Error) -> bool {
    matches!(
        e,
        clamd::Error::Connect(_) | clamd::Error::Timeout("connect")
    )
}

/// Whether a transient error happened after the request reached clamd, so the
/// request itself may be what clamd chokes on.
fn late_timeout(e: &clamd::Error) -> bool {
    matches!(e, clamd::Error::Timeout(w) if *w != "connect")
}

/// Run `f` (one job's request) until it succeeds, fails for good, or gives up:
/// clamd unreachable for `max_wait` (counted from the shared outage of `id` or
/// from this call, whichever began first, so another job's success does not
/// restart the clock), [`MAX_ATTEMPTS`] tries, [`MAX_LATE_TIMEOUTS`] timeouts
/// after the request was sent, or [`MAX_DISCONNECTS`] dropped connections
/// (then [`Failed::Crashed`]). Waits back off on the shared outage, so
/// concurrent callers wait together and a give-up holds until clamd answers again.
/// Used where a job cannot go back to a queue (the agent's own scans, relay).
pub async fn with_retry<T, F, Fut>(
    h: &ClamdHealth,
    id: i64,
    max_wait: Duration,
    mut f: F,
) -> Result<T, Failed>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, clamd::Error>>,
{
    let max_ms = i64::try_from(max_wait.as_millis()).unwrap_or(i64::MAX);
    let started = now_ms();
    let (mut tries, mut drops, mut late) = (0u32, 0u32, 0u32);
    loop {
        tries += 1;
        match f().await {
            Ok(v) => {
                h.answered(id);
                return Ok(v);
            }
            Err(e) if e.is_transient() => {
                let reason = h.failed(id, &e);
                if e.fault() == clamd::Fault::Disconnected {
                    drops += 1;
                    if drops >= MAX_DISCONNECTS {
                        return Err(Failed::Crashed);
                    }
                }
                if late_timeout(&e) {
                    late += 1;
                    if late >= MAX_LATE_TIMEOUTS {
                        return Err(Failed::GaveUp(reason));
                    }
                }
                if tries >= MAX_ATTEMPTS {
                    return Err(Failed::GaveUp(reason));
                }
                let Some(o) = h.outage(id) else {
                    return Err(Failed::GaveUp(reason));
                };
                let left = max_ms - (now_ms() - o.since_ms.min(started));
                if left <= 0 {
                    return Err(Failed::GaveUp(reason));
                }
                let left = Duration::from_millis(u64::try_from(left).unwrap_or(0));
                tokio::time::sleep(h.wait_for(id).min(left)).await;
            }
            Err(e) => {
                if matches!(e, clamd::Error::Clamd(_) | clamd::Error::Protocol(_)) {
                    // clamd did answer.
                    h.answered(id);
                }
                return Err(Failed::Final(e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused() -> clamd::Error {
        clamd::Error::Connect(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
    }

    #[test]
    fn backoff_doubles_up_to_the_cap_and_clears_on_answer() {
        let h = ClamdHealth::default();
        h.set_timing(Duration::from_secs(15), Duration::from_secs(60));
        h.answered(1);
        assert_eq!(h.answered(1), None, "nothing to end");
        assert_eq!(h.failed(1, &refused()), scan::CLAMD_REFUSED);
        let since = h.outage(1).expect("down").since_ms;
        let mut waits = Vec::new();
        for _ in 0..5 {
            waits.push(h.wait_for(1).as_secs_f64());
            h.failed(1, &refused());
        }
        // 15, 30, 60, 60, 60 with ±20 % jitter.
        assert!((12.0..=18.0).contains(&waits[0]), "{waits:?}");
        assert!((24.0..=36.0).contains(&waits[1]), "{waits:?}");
        assert!(
            waits[2..].iter().all(|w| (48.0..=72.0).contains(w)),
            "{waits:?}"
        );
        let o = h.outage(1).expect("down");
        assert_eq!((o.since_ms, o.failures), (since, 6), "start kept");
        assert!(h.is_down(1) && !h.is_down(2));
        assert_eq!(h.paused(), vec![1]);
        let ended = h.answered(1).expect("was down");
        assert_eq!(ended.failures, 6);
        assert!(!h.is_down(1));
        assert!(h.outages().is_empty());
    }

    #[test]
    fn a_refusal_before_the_first_answer_reads_as_loading() {
        let h = ClamdHealth::default();
        assert_eq!(h.reason(7, &refused()), scan::CLAMD_LOADING);
        h.answered(7);
        assert_eq!(h.reason(7, &refused()), scan::CLAMD_REFUSED);
        assert_eq!(
            h.reason(7, &clamd::Error::Timeout("connect")),
            scan::CLAMD_TIMEOUT
        );
    }

    #[tokio::test]
    async fn retry_waits_then_succeeds_or_gives_up() {
        let h = ClamdHealth::default();
        h.set_timing(Duration::from_millis(5), Duration::from_millis(20));
        h.answered(0);
        let mut n = 0;
        let r = with_retry(&h, 0, Duration::from_secs(5), || {
            n += 1;
            let ok = n >= 3;
            async move { if ok { Ok(n) } else { Err(refused()) } }
        })
        .await;
        assert_eq!(r.ok(), Some(3));
        assert!(!h.is_down(0), "answered clears the outage");

        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_millis(60), || async {
            Err(refused())
        })
        .await;
        assert!(matches!(r, Err(Failed::GaveUp(scan::CLAMD_REFUSED))));
        // Still down past the wait: the next caller gives up at once.
        let t = Instant::now();
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_millis(60), || async {
            Err(refused())
        })
        .await;
        assert!(matches!(r, Err(Failed::GaveUp(_))));
        assert!(t.elapsed() < Duration::from_millis(50));

        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_secs(5), || async {
            Err(clamd::Error::StreamTooLarge(1))
        })
        .await;
        assert!(
            matches!(r, Err(Failed::Final(_))),
            "final errors are not retried"
        );
    }

    /// A file that crashes or hangs clamd is not fed to it forever.
    #[tokio::test]
    async fn retry_stops_on_a_job_that_keeps_breaking_clamd() {
        let h = ClamdHealth::default();
        h.set_timing(Duration::from_millis(1), Duration::from_millis(2));
        h.answered(0);
        // Two dropped connections on the same job: it crashed clamd, stop.
        let mut n = 0;
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_secs(60), || {
            n += 1;
            async { Err(clamd::Error::Closed) }
        })
        .await;
        assert!(matches!(r, Err(Failed::Crashed)), "{r:?}");
        assert_eq!(n, 2);
        assert_eq!(Failed::Crashed.code(), scan::CLAMD_CRASHED);
        // A timeout after the request was sent: one more try, then give up.
        h.answered(0);
        let mut n = 0;
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_secs(60), || {
            n += 1;
            async { Err(clamd::Error::Timeout("write")) }
        })
        .await;
        assert!(
            matches!(r, Err(Failed::GaveUp(scan::CLAMD_TIMEOUT))),
            "{r:?}"
        );
        assert_eq!(n, 2);
        // A scan clamd sat on for the whole scan timeout is final at once.
        let mut n = 0;
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_secs(60), || {
            n += 1;
            async { Err(clamd::Error::Timeout(clamd::SCAN_READ)) }
        })
        .await;
        assert!(matches!(r, Err(Failed::Final(_))), "{r:?}");
        assert_eq!(n, 1);
        // Connection refusals interleaved with other jobs' successes: the tries
        // still run out, though every success ends the shared outage.
        h.answered(0);
        let mut n = 0;
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_secs(60), || {
            n += 1;
            h.answered(0);
            async { Err(refused()) }
        })
        .await;
        assert!(
            matches!(r, Err(Failed::GaveUp(scan::CLAMD_REFUSED))),
            "{r:?}"
        );
        assert_eq!(n, MAX_ATTEMPTS);
    }

    #[tokio::test]
    async fn another_jobs_success_does_not_restart_the_clock() {
        let h = ClamdHealth::default();
        h.set_timing(Duration::from_millis(20), Duration::from_millis(20));
        h.answered(0);
        let t = Instant::now();
        let r: Result<(), Failed> = with_retry(&h, 0, Duration::from_millis(100), || {
            // Someone else's scan succeeds between our tries.
            h.answered(0);
            async { Err(refused()) }
        })
        .await;
        assert!(matches!(r, Err(Failed::GaveUp(_))));
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    }

    #[test]
    fn attempts_are_counted_per_job() {
        let h = ClamdHealth::default();
        assert_eq!(h.attempt("a"), 1);
        assert_eq!(h.attempt("a"), 2);
        assert_eq!(h.attempts("b"), 0);
        assert_eq!(h.disconnected("a"), 1);
        assert_eq!(h.disconnected("a"), 2);
        h.forget("a");
        assert_eq!(h.attempts("a"), 0);
        assert_eq!(h.disconnected("a"), 1, "forgotten with the job");
    }
}
