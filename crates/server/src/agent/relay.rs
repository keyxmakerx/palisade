//! Relay mode (C5), server side: an agent host without its own clamd sends each
//! file over its authenticated HTTPS link, and the server streams it straight
//! into its clamd INSTREAM. Contents stay in memory, in small chunks: never on
//! disk, never in a log. Both sides opt in: the host with `AGENT_RELAY=true`, an
//! admin per agent in Hosts > Agents. clamd's port is never exposed for this.

use std::collections::{BTreeMap, HashMap};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::{Body, HttpBody};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use super::Caller;
use super::proto::{RELAY_HEADER, RELAY_VERSION, RelayGrant, RelayReply, Report};
use crate::app::AppState;
use crate::config::Config;
use crate::db::endpoints::Endpoint;
use crate::scan;

/// The longest one relayed file may take, upload and verdict together.
pub const TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// A body that sends nothing for this long is dropped.
const STALL: Duration = Duration::from_secs(60);
/// The agent's upload pace is judged over windows this long (time spent waiting for
/// its bytes, not time this server spends pacing or writing to clamd).
const PACE_WINDOW: Duration = Duration::from_secs(30);
/// Extra time an upload may take beyond its length at the lowest allowed pace.
const PACE_MARGIN: Duration = Duration::from_secs(60);
/// Bytes held between the agent's upload and clamd at most (plus one frame).
const WINDOW: usize = 64 * 1024;
/// What a busy server asks the agent to wait before trying again.
const BUSY_RETRY_S: u64 = 2;

pub fn routes() -> axum::Router<Arc<AppState>> {
    axum::Router::new().route("/agent/v1/relay/scan", post(scan))
}

/// Largest relayed file: RELAY_MAX_FILE_MB, never above CLAMD_MAX_STREAM_MB.
pub fn max_bytes(cfg: &Config) -> u64 {
    cfg.relay_max_file_mb
        .min(cfg.clamd_max_stream_mb.max(1))
        .saturating_mul(1024 * 1024)
}

/// Bytes per second one agent may send; 0 is no limit.
fn rate(cfg: &Config) -> u64 {
    cfg.relay_agent_rate_mb.saturating_mul(1024 * 1024)
}

/// Bytes per second an upload must keep up at least (RELAY_MIN_KBPS, never above the rate cap).
fn min_rate(cfg: &Config) -> u64 {
    let m = cfg.relay_min_kbps.max(1).saturating_mul(1024);
    match rate(cfg) {
        0 => m,
        r => m.min(r),
    }
}

/// Why an upload is cut off, checked as its bytes come in: too slow on average over a
/// window, or longer in all than its length allows at the lowest pace. A slow trickle
/// would otherwise hold a relay slot (and a clamd connection) for the whole timeout.
#[derive(Debug)]
struct Pace {
    min: u64,
    len: u64,
    /// Time spent waiting for the agent's bytes, in all and in this window.
    waited: Duration,
    window: Duration,
    /// Bytes in all, and when this window began.
    got: u64,
    window_start: u64,
}

impl Pace {
    fn new(min: u64, len: u64) -> Self {
        Self {
            min: min.max(1),
            len,
            waited: Duration::ZERO,
            window: Duration::ZERO,
            got: 0,
            window_start: 0,
        }
    }

    /// The most waiting the whole upload may take.
    fn budget(&self) -> Duration {
        Duration::from_secs(self.len / self.min)
            .saturating_add(PACE_MARGIN)
            .min(TIMEOUT)
    }

    /// How long to wait for the next piece before judging the pace.
    fn next_wait(&self) -> Duration {
        PACE_WINDOW
            .saturating_sub(self.window)
            .min(self.budget().saturating_sub(self.waited))
            .max(Duration::from_millis(1))
    }

    /// Count `waited` spent waiting and `n` bytes that came; an error ends the upload.
    fn record(&mut self, waited: Duration, n: u64) -> Result<(), &'static str> {
        self.waited += waited;
        self.window += waited;
        self.got += n;
        if self.waited >= self.budget() && self.got < self.len {
            return Err("too slow in all");
        }
        if self.window >= PACE_WINDOW {
            let secs = self.window.as_secs_f64();
            // A small rest of a file is due in full within the window.
            let due =
                ((self.min as f64 * secs) as u64).min(self.len.saturating_sub(self.window_start));
            if self.got - self.window_start < due {
                return Err("too slow");
            }
            self.window = Duration::ZERO;
            self.window_start = self.got;
        }
        Ok(())
    }
}

/// Whether this request reached the server encrypted: its own TLS, or HTTPS at a trusted proxy.
pub fn secure(st: &AppState, h: &HeaderMap) -> bool {
    st.cfg.tls_enabled() || crate::web::session::forwarded_https(st, h)
}

/// What a relay agent hears on each poll. The server checks every file again.
pub fn grant(st: &AppState, a: &crate::db::agents::Agent, secure: bool) -> RelayGrant {
    let code = if !secure {
        Some(scan::RELAY_PLAINTEXT)
    } else if !a.relay_allowed {
        Some(scan::RELAY_NOT_ALLOWED)
    } else {
        None
    };
    st.agents.relay.set_state(a.id, code);
    RelayGrant {
        allowed: code.is_none(),
        code: code.map(str::to_owned),
        max_bytes: max_bytes(&st.live()),
        concurrency: st.cfg.relay_agent_concurrency.max(1),
    }
}

/// Relayed files and bytes, and refusals by reason, for one agent since start.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    pub files: u64,
    pub bytes: u64,
    pub refused: BTreeMap<&'static str, u64>,
}

/// One agent's share: its own slots and byte pace.
struct Gate {
    slots: Arc<Semaphore>,
    /// When the next byte may go, so all of this agent's files together keep to the rate.
    next: Mutex<Instant>,
}

impl Gate {
    /// Wait so this agent stays at or under `rate` bytes per second over all its files.
    async fn pace(&self, n: usize, rate: u64) {
        if rate == 0 || n == 0 {
            return;
        }
        let wait = {
            let Ok(mut next) = self.next.lock() else {
                return;
            };
            let now = Instant::now();
            // Each chunk waits for its own share of time, so even one large chunk keeps to the rate.
            let start = (*next).max(now);
            *next = start + Duration::from_secs_f64(n as f64 / rate as f64);
            (*next).saturating_duration_since(now)
        };
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

/// Relay caps and counters, shared by every request.
#[derive(Default)]
pub struct Relay {
    global: OnceLock<Arc<Semaphore>>,
    gates: Mutex<HashMap<i64, Arc<Gate>>>,
    counts: Mutex<HashMap<i64, Counts>>,
    /// Why each agent's relay was last refused as a whole (`RELAY_PLAINTEXT`,
    /// `RELAY_NOT_ALLOWED`); absent once it was granted.
    state: Mutex<HashMap<i64, &'static str>>,
    /// Bumped to stop an agent's relays in flight: disabled, relay off, new token, removed.
    stops: Mutex<HashMap<i64, tokio::sync::watch::Sender<u64>>>,
}

impl Relay {
    fn global(&self, cfg: &Config) -> Arc<Semaphore> {
        self.global
            .get_or_init(|| Arc::new(Semaphore::new(cfg.relay_concurrency.max(1) as usize)))
            .clone()
    }

    fn gate(&self, cfg: &Config, agent: i64) -> Option<Arc<Gate>> {
        let mut g = self.gates.lock().ok()?;
        Some(
            g.entry(agent)
                .or_insert_with(|| {
                    Arc::new(Gate {
                        slots: Arc::new(
                            Semaphore::new(cfg.relay_agent_concurrency.max(1) as usize),
                        ),
                        next: Mutex::new(Instant::now()),
                    })
                })
                .clone(),
        )
    }

    fn scanned(&self, agent: i64, bytes: u64) {
        if let Ok(mut g) = self.counts.lock() {
            let c = g.entry(agent).or_default();
            c.files += 1;
            c.bytes += bytes;
        }
    }

    fn refused(&self, agent: i64, code: &'static str) {
        if let Ok(mut g) = self.counts.lock() {
            *g.entry(agent).or_default().refused.entry(code).or_insert(0) += 1;
        }
    }

    /// Counters of one agent.
    pub fn counts(&self, agent: i64) -> Counts {
        self.counts
            .lock()
            .ok()
            .and_then(|g| g.get(&agent).cloned())
            .unwrap_or_default()
    }

    /// Keep why relay is refused for an agent as a whole (`None`: granted).
    pub fn set_state(&self, agent: i64, code: Option<&'static str>) {
        if let Ok(mut g) = self.state.lock() {
            match code {
                Some(c) => {
                    g.insert(agent, c);
                }
                None => {
                    g.remove(&agent);
                }
            }
        }
    }

    /// Why relay was last refused for this agent as a whole, if it was (since start).
    pub fn state(&self, agent: i64) -> Option<&'static str> {
        self.state.lock().ok().and_then(|g| g.get(&agent).copied())
    }

    fn stop_signal(&self, agent: i64) -> Option<tokio::sync::watch::Receiver<u64>> {
        let mut g = self.stops.lock().ok()?;
        Some(
            g.entry(agent)
                .or_insert_with(|| tokio::sync::watch::channel(0).0)
                .subscribe(),
        )
    }

    /// Stop this agent's relays in flight at once; each answers `RELAY_NOT_ALLOWED`.
    pub fn stop(&self, agent: i64) {
        if let Ok(g) = self.stops.lock()
            && let Some(tx) = g.get(&agent)
        {
            tx.send_modify(|n| *n += 1);
        }
    }

    /// Forget a removed agent, stopping its relays in flight.
    pub fn forget(&self, agent: i64) {
        self.stop(agent);
        if let Ok(mut g) = self.gates.lock() {
            g.remove(&agent);
        }
        if let Ok(mut g) = self.counts.lock() {
            g.remove(&agent);
        }
        if let Ok(mut g) = self.state.lock() {
            g.remove(&agent);
        }
        if let Ok(mut g) = self.stops.lock() {
            g.remove(&agent);
        }
    }
}

/// The endpoint relayed files go to: RELAY_ENDPOINT by name, else the default.
async fn endpoint(st: &AppState) -> Option<Endpoint> {
    match &st.cfg.relay_endpoint {
        Some(name) if !name.trim().is_empty() => st
            .db
            .list_endpoints()
            .await
            .ok()?
            .into_iter()
            .find(|e| e.enabled && e.name == name.trim()),
        _ => st.db.default_endpoint().await.ok().flatten(),
    }
}

fn answer(status: StatusCode, reply: &RelayReply) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(reply)).into_response()
}

fn code(status: StatusCode, code: &str) -> Response {
    answer(
        status,
        &RelayReply {
            report: None,
            code: Some(code.to_owned()),
        },
    )
}

/// Refuse a file, counted and logged (never its contents).
fn refuse(st: &AppState, c: &Caller, status: StatusCode, why: &'static str) -> Response {
    st.agents.relay.refused(c.agent.id, why);
    if matches!(why, scan::RELAY_PLAINTEXT | scan::RELAY_NOT_ALLOWED) {
        st.agents.relay.set_state(c.agent.id, Some(why));
    }
    tracing::warn!(event = "relay.refused", agent = %c.agent.name, ip = %c.ip, code = why, "relayed file refused");
    code(status, why)
}

/// `POST /agent/v1/relay/scan`: the body is one file; the answer is clamd's verdict.
async fn scan(
    State(st): State<Arc<AppState>>,
    c: Caller,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let version = headers
        .get(RELAY_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u32>().ok());
    if version != Some(RELAY_VERSION) {
        return refuse(
            &st,
            &c,
            StatusCode::UPGRADE_REQUIRED,
            scan::RELAY_UNSUPPORTED,
        );
    }
    // File contents never travel unencrypted, whatever the agent was told to accept.
    if !secure(&st, &headers) {
        return refuse(&st, &c, StatusCode::FORBIDDEN, scan::RELAY_PLAINTEXT);
    }
    // Both sides: an admin allowed it, and the host said on its last poll that it relays.
    if !c.agent.relay_allowed || !c.agent.relay_mode {
        return refuse(&st, &c, StatusCode::FORBIDDEN, scan::RELAY_NOT_ALLOWED);
    }
    let max = max_bytes(&st.live());
    let Some(len) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
    else {
        return code(StatusCode::LENGTH_REQUIRED, scan::SCAN_FAILED);
    };
    if len > max {
        return refuse(
            &st,
            &c,
            StatusCode::PAYLOAD_TOO_LARGE,
            scan::RELAY_TOO_LARGE,
        );
    }
    let Some(ep) = endpoint(&st).await else {
        return code(
            StatusCode::SERVICE_UNAVAILABLE,
            scan::CONFIGURATION_UNAVAILABLE,
        );
    };
    let Ok(addr) = ep.parsed() else {
        return code(
            StatusCode::SERVICE_UNAVAILABLE,
            scan::CONFIGURATION_UNAVAILABLE,
        );
    };
    // An endpoint already known to be down is not tried again before its backoff ends.
    if let Some(o) = st.runner.health.outage(ep.id) {
        let mut r = code(StatusCode::SERVICE_UNAVAILABLE, o.reason);
        let secs = st.runner.health.wait_for(ep.id).as_secs().clamp(1, 600);
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            r.headers_mut().insert(header::RETRY_AFTER, v);
        }
        return r;
    }
    let Some(gate) = st.agents.relay.gate(&st.cfg, c.agent.id) else {
        return code(StatusCode::SERVICE_UNAVAILABLE, scan::SCAN_FAILED);
    };
    let busy = || {
        st.agents.relay.refused(c.agent.id, scan::RELAY_BUSY);
        let mut r = code(StatusCode::TOO_MANY_REQUESTS, scan::RELAY_BUSY);
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(BUSY_RETRY_S));
        r
    };
    let Ok(_mine) = gate.slots.clone().try_acquire_owned() else {
        return busy();
    };
    let Ok(_all) = st.agents.relay.global(&st.cfg).try_acquire_owned() else {
        return busy();
    };
    let Some(mut stop) = st.agents.relay.stop_signal(c.agent.id) else {
        return code(StatusCode::SERVICE_UNAVAILABLE, scan::SCAN_FAILED);
    };
    let started = Instant::now();
    let limits = clamd::Limits {
        max_stream_bytes: max,
        scan_timeout: st.live().clamd_scan_timeout().min(TIMEOUT),
        chunk_bytes: WINDOW,
        ..clamd::Limits::default()
    };
    let client = clamd::Client::new(addr, limits);
    let pace = rate(&st.cfg);
    let (mut w, r) = tokio::io::duplex(WINDOW);
    // The file's hash, for the detection's VirusTotal link; used only when every byte arrived.
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let feed = async {
        let mut body = body;
        let mut p = Pace::new(min_rate(&st.cfg), len);
        let mut sent: u64 = 0;
        let mut last = Instant::now();
        loop {
            let t = Instant::now();
            let wait = p.next_wait().min(STALL.saturating_sub(last.elapsed()));
            let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
            let frame = match tokio::time::timeout(wait.max(Duration::from_millis(1)), next).await {
                Err(_) => {
                    p.record(t.elapsed(), 0)?;
                    if last.elapsed() >= STALL {
                        return Err("stalled");
                    }
                    continue;
                }
                Ok(None) => break,
                Ok(Some(Err(_))) => return Err("broken"),
                Ok(Some(Ok(f))) => f,
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            p.record(t.elapsed(), data.len() as u64)?;
            last = Instant::now();
            gate.pace(data.len(), pace).await;
            sha2::Digest::update(&mut hasher, &data);
            sent += data.len() as u64;
            // clamd stopped reading (a limit or an error); its reply says why.
            if w.write_all(&data).await.is_err() {
                return Ok(sent);
            }
        }
        drop(w);
        Ok(sent)
    };
    let work = async { tokio::join!(feed, client.instream(r)) };
    let (fed, scanned) = tokio::select! {
        r = tokio::time::timeout(TIMEOUT, work) => match r {
            Ok(r) => r,
            Err(_) => {
                tracing::warn!(event = "relay.interrupted", agent = %c.agent.name, "relayed file took longer than the relay timeout");
                return code(StatusCode::GATEWAY_TIMEOUT, scan::CLAMD_TIMEOUT);
            }
        },
        // Disabled, relay turned off, a new token, or removed while this file was on its way.
        _ = stop.changed() => {
            tracing::warn!(event = "relay.stopped", agent = %c.agent.name, "relayed file stopped: the agent may no longer relay");
            return refuse(&st, &c, StatusCode::FORBIDDEN, scan::RELAY_NOT_ALLOWED);
        }
    };
    let ms = started.elapsed().as_millis();
    match (fed, scanned) {
        (_, Err(clamd::Error::StreamTooLarge(_))) => refuse(
            &st,
            &c,
            StatusCode::PAYLOAD_TOO_LARGE,
            scan::RELAY_TOO_LARGE,
        ),
        // Slower than RELAY_MIN_KBPS: dropped, so a trickle cannot hold a slot.
        (Err(why @ ("too slow" | "too slow in all")), _) => {
            tracing::warn!(event = "relay.too_slow", agent = %c.agent.name, why, min_kbps = st.cfg.relay_min_kbps, "relayed file upload was too slow; dropped");
            code(StatusCode::REQUEST_TIMEOUT, scan::SCAN_FAILED)
        }
        // A broken upload is never reported: clamd saw a truncated file.
        (Err(why), _) => {
            tracing::warn!(event = "relay.interrupted", agent = %c.agent.name, why, "relayed file upload broke off");
            code(StatusCode::BAD_REQUEST, scan::SCAN_FAILED)
        }
        (Ok(sent), Ok(_)) if sent != len => {
            tracing::warn!(event = "relay.interrupted", agent = %c.agent.name, sent, expected = len, "relayed file was shorter than announced");
            code(StatusCode::BAD_REQUEST, scan::SCAN_FAILED)
        }
        (Ok(sent), Ok(mut report)) => {
            st.runner.health.answered(ep.id);
            let sha = format!("{:x}", sha2::Digest::finalize(hasher));
            for d in &mut report.detections {
                d.sha256 = Some(sha.clone());
            }
            st.agents.relay.scanned(c.agent.id, sent);
            let found = report
                .detections
                .iter()
                .filter(|d| !d.is_limit_exceeded())
                .map(|d| d.signature.as_str())
                .collect::<Vec<_>>();
            if found.is_empty() {
                tracing::debug!(event = "relay.scanned", agent = %c.agent.name, endpoint = %ep.name, bytes = sent, ms, "relayed file scanned");
            } else {
                // The agent logs and reports the path; the server never learns it from the relay.
                tracing::warn!(event = "relay.detected", agent = %c.agent.name, endpoint = %ep.name, bytes = sent, signatures = ?found, "malware in a relayed file");
            }
            answer(
                StatusCode::OK,
                &RelayReply {
                    report: Some(Report::from_clamd(report)),
                    code: None,
                },
            )
        }
        // clamd cannot be reached at all: pause the endpoint for everyone, as for a local scan.
        (_, Err(e)) if e.is_transient() && crate::outage::connect_phase(&e) => {
            let reason = st.runner.health.failed(ep.id, &e);
            tracing::warn!(event = "relay.clamd_unreachable", agent = %c.agent.name, endpoint = %ep.name, reason, error = %e, "clamd unreachable for a relayed file");
            let mut r = code(StatusCode::SERVICE_UNAVAILABLE, reason);
            let secs = st.runner.health.wait_for(ep.id).as_secs().clamp(1, 600);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
            r
        }
        // clamd was reached but this one file broke off (a stall, a dropped connection):
        // the agent retries or gives up on it; the endpoint stays open for everyone else.
        (_, Err(e)) if e.is_transient() => {
            let reason = st.runner.health.reason(ep.id, &e);
            tracing::warn!(event = "relay.clamd_dropped", agent = %c.agent.name, endpoint = %ep.name, reason, error = %e, "clamd dropped a relayed file");
            let mut r = code(StatusCode::SERVICE_UNAVAILABLE, reason);
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(BUSY_RETRY_S));
            r
        }
        (_, Err(e)) => {
            if matches!(e, clamd::Error::Clamd(_) | clamd::Error::Protocol(_)) {
                st.runner.health.answered(ep.id);
            }
            let reason = scan::reason_of(&e);
            tracing::warn!(event = "relay.failed", agent = %c.agent.name, endpoint = %ep.name, reason, error = %e, "relayed file not scanned");
            code(StatusCode::BAD_GATEWAY, reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trickle_is_cut_off_and_a_fair_pace_is_not() {
        let s = Duration::from_secs;
        let kib = 1024u64;
        // 1 byte every 29 s: the first full window ends it.
        let mut p = Pace::new(64 * kib, 100 * 1024 * kib);
        assert!(p.record(s(29), 1).is_ok());
        assert_eq!(p.next_wait(), s(1));
        assert_eq!(p.record(s(29), 1), Err("too slow"));
        // 64 KiB/s or better goes on window after window.
        let mut p = Pace::new(64 * kib, 100 * 1024 * kib);
        for _ in 0..10 {
            assert!(p.record(s(10), 700 * kib).is_ok());
        }
        // A small file sent whole inside the window is never too slow.
        let mut p = Pace::new(64 * kib, 10 * kib);
        assert!(p.record(s(31), 10 * kib).is_ok());
        // The whole upload has a budget from its length: 1 MiB at 64 KiB/s is 16 s + margin.
        let p = Pace::new(64 * kib, 1024 * kib);
        assert_eq!(p.budget(), s(16) + PACE_MARGIN);
        assert_eq!(
            Pace::new(1, u64::MAX).budget(),
            TIMEOUT,
            "never above the timeout"
        );
        // Waiting in short pieces adds up to the same windows.
        let mut p = Pace::new(64 * kib, 1024 * kib);
        assert!(p.record(s(20), 100).is_ok());
        assert_eq!(p.record(s(10), 100), Err("too slow"));
    }

    #[tokio::test]
    async fn pace_keeps_one_agent_to_its_rate() {
        let g = Gate {
            slots: Arc::new(Semaphore::new(1)),
            next: Mutex::new(Instant::now()),
        };
        let t = Instant::now();
        // 4 chunks of 100 KB at 1 MB/s take about 0.4 s together.
        for _ in 0..4 {
            g.pace(100_000, 1_000_000).await;
        }
        let e = t.elapsed();
        assert!(e >= Duration::from_millis(380), "{e:?}");
        assert!(e < Duration::from_millis(1500), "{e:?}");
        let t = Instant::now();
        g.pace(10_000_000, 0).await;
        assert!(t.elapsed() < Duration::from_millis(50), "0 is no limit");
    }
}
