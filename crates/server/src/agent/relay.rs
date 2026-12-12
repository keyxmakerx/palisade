//! Relay mode (C5), server side: an agent host without its own clamd sends each
//! file over its authenticated HTTPS link, and the server streams it straight
//! into its clamd INSTREAM. Contents stay in memory, in small chunks: never on
//! disk, never in a log. Both sides opt in: the host with `AGENT_RELAY=true`, an
//! admin per agent in Admin > Agents. clamd's port is never exposed for this.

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
    RelayGrant {
        allowed: code.is_none(),
        code: code.map(str::to_owned),
        max_bytes: max_bytes(&st.cfg),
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

    /// Forget a removed agent.
    pub fn forget(&self, agent: i64) {
        if let Ok(mut g) = self.gates.lock() {
            g.remove(&agent);
        }
        if let Ok(mut g) = self.counts.lock() {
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
    let max = max_bytes(&st.cfg);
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
    let started = Instant::now();
    let limits = clamd::Limits {
        max_stream_bytes: max,
        scan_timeout: st.cfg.clamd_scan_timeout().min(TIMEOUT),
        chunk_bytes: WINDOW,
        ..clamd::Limits::default()
    };
    let client = clamd::Client::new(addr, limits);
    let pace = rate(&st.cfg);
    let (mut w, r) = tokio::io::duplex(WINDOW);
    let feed = async {
        let mut body = body;
        let mut sent: u64 = 0;
        loop {
            let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
            let frame = match tokio::time::timeout(STALL, next).await {
                Err(_) => return Err("stalled"),
                Ok(None) => break,
                Ok(Some(Err(_))) => return Err("broken"),
                Ok(Some(Ok(f))) => f,
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            gate.pace(data.len(), pace).await;
            sent += data.len() as u64;
            // clamd stopped reading (a limit or an error); its reply says why.
            if w.write_all(&data).await.is_err() {
                return Ok(sent);
            }
        }
        drop(w);
        Ok(sent)
    };
    let (fed, scanned) = tokio::join!(feed, client.instream(r));
    let ms = started.elapsed().as_millis();
    match (fed, scanned) {
        (_, Err(clamd::Error::StreamTooLarge(_))) => refuse(
            &st,
            &c,
            StatusCode::PAYLOAD_TOO_LARGE,
            scan::RELAY_TOO_LARGE,
        ),
        // A broken upload is never reported: clamd saw a truncated file.
        (Err(why), _) => {
            tracing::warn!(event = "relay.interrupted", agent = %c.agent.name, why, "relayed file upload broke off");
            code(StatusCode::BAD_REQUEST, scan::SCAN_FAILED)
        }
        (Ok(sent), Ok(_)) if sent != len => {
            tracing::warn!(event = "relay.interrupted", agent = %c.agent.name, sent, expected = len, "relayed file was shorter than announced");
            code(StatusCode::BAD_REQUEST, scan::SCAN_FAILED)
        }
        (Ok(sent), Ok(report)) => {
            st.runner.health.answered(ep.id);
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
        (_, Err(e)) if e.is_transient() => {
            let reason = st.runner.health.failed(ep.id, &e);
            tracing::warn!(event = "relay.clamd_unreachable", agent = %c.agent.name, endpoint = %ep.name, reason, error = %e, "clamd unreachable for a relayed file");
            let mut r = code(StatusCode::SERVICE_UNAVAILABLE, reason);
            let secs = st.runner.health.wait_for(ep.id).as_secs().clamp(1, 600);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, v);
            }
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
