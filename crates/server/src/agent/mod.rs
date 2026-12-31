//! Remote agents (server side).
//!
//! An agent is this same binary run with `agent` on another host, next to its
//! own clamd. It connects out to the server, so it needs no open port:
//! it long-polls `/agent/v1/poll` for jobs and posts each result back.
//! The agent enforces its own `SCAN_ROOTS`; the server only pre-checks paths
//! against the roots the agent reported, for a quick answer in the UI.

pub mod approval;
pub mod autoblock;
pub mod client;
pub mod enroll;
pub mod install;
pub mod outbox;
pub mod pins;
pub mod policy;
pub mod proto;
pub mod relay;
pub mod relay_client;
pub mod relay_fs;

use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{FromRequestParts, Path as UrlPath, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use tokio::sync::watch;

use crate::app::AppState;
use crate::db::agents::{Agent, Heartbeat};
use crate::db::jobs::{self, Job};
use crate::db::now_ms;
use crate::scan;
use proto::{AgentEvent, Assignment, Failure, PollRequest, PollResponse, ResultRequest};

/// An agent that has not polled for this long is offline.
pub const OFFLINE_AFTER_MS: i64 = 90_000;
/// A running job on an agent offline this long is failed.
const LOST_AFTER_MS: i64 = 10 * 60_000;
/// Queued jobs for an agent that stays offline expire after this.
const QUEUED_EXPIRE_MS: i64 = 24 * 3_600_000;
/// How long a poll waits for work before answering empty.
pub const POLL_HOLD: Duration = Duration::from_secs(25);
/// Most jobs handed out per poll.
const MAX_BATCH: u32 = 8;

/// Error code for a job the server gave up on while its agent was away; a late result may still finish it.
pub const AGENT_LOST: &str = "AGENT_LOST";
/// Error code for a job an operator cancelled.
pub const CANCELLED: &str = "CANCELLED";

/// Wakes waiting polls when a job is queued for any agent.
pub struct Hub {
    tx: watch::Sender<u64>,
    /// Agents refused for their protocol version: id to (their protocol, their version).
    mismatch: std::sync::Mutex<std::collections::HashMap<i64, (u32, String)>>,
    /// Whether any canary of an agent is armed, by agent id; `None` when it has none.
    canaries: std::sync::Mutex<std::collections::HashMap<i64, Option<bool>>>,
    /// The latest problem seen with each agent, for the Agents page: id to (when, what to do).
    problems: std::sync::Mutex<std::collections::HashMap<i64, (i64, String)>>,
    /// Refused connections that name no agent (unknown token, certificate, enrollment), newest first.
    rejections: std::sync::Mutex<std::collections::VecDeque<Rejection>>,
    /// Enrollment attempts per address, and from everywhere together.
    pub enroll_per_ip: crate::auth::ratelimit::RateLimit,
    pub enroll_all: crate::auth::ratelimit::RateLimit,
    /// Agents whose latest poll came in on the main port while there is an agent port.
    main_port: std::sync::Mutex<std::collections::HashSet<i64>>,
    /// Relay mode caps and counters.
    pub relay: relay::Relay,
    /// Approvals being signed: handle (passkey) or nonce (offline key) to what is signed.
    pub approvals: std::sync::Mutex<std::collections::HashMap<String, PendingApproval>>,
}

/// A payload handed out for signing, until it is signed or expires.
#[derive(Debug, Clone)]
pub struct PendingApproval {
    pub agent_id: i64,
    pub user_id: String,
    pub payload: Vec<u8>,
    pub expires: i64,
}

/// Payloads waiting to be signed, from all admins together.
const MAX_PENDING_APPROVALS: usize = 200;

/// Marks a request that came in on the agent port (AGENT_LISTEN).
#[derive(Debug, Clone, Copy)]
pub struct OwnPort;

impl Hub {
    fn note_port(&self, agent_id: i64, own: bool) {
        if let Ok(mut g) = self.main_port.lock() {
            if own {
                g.remove(&agent_id);
            } else {
                g.insert(agent_id);
            }
        }
    }

    /// Whether this agent's latest poll since the start came in on the main port.
    pub fn on_main_port(&self, agent_id: i64) -> bool {
        self.main_port.lock().is_ok_and(|g| g.contains(&agent_id))
    }

    /// Keep a payload until it is signed; false when too many are waiting.
    pub fn hold_approval(&self, key: String, p: PendingApproval) -> bool {
        let Ok(mut g) = self.approvals.lock() else {
            return false;
        };
        let now = now_ms();
        g.retain(|_, v| v.expires > now);
        if g.len() >= MAX_PENDING_APPROVALS {
            return false;
        }
        g.insert(key, p);
        true
    }

    /// The payload kept under `key`, if it is still valid; `take` removes it.
    pub fn pending_approval(&self, key: &str, take: bool) -> Option<PendingApproval> {
        let mut g = self.approvals.lock().ok()?;
        let p = if take {
            g.remove(key)?
        } else {
            g.get(key)?.clone()
        };
        (p.expires > now_ms()).then_some(p)
    }
}

/// A refused agent connection, kept in memory for the Agents page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub at: i64,
    pub ip: String,
    pub what: String,
    /// How many times this source was refused for this reason.
    pub count: u64,
}

/// Refused connections kept for the Agents page.
const MAX_REJECTIONS: usize = 20;
/// Entries one source (an IPv4 address or an IPv6 /64) may hold, so it cannot push the others out.
const MAX_REJECTIONS_PER_SOURCE: usize = 3;

/// Who a refusal is counted against: an IPv4 address, or the /64 of an IPv6 one.
fn rejection_source(ip: &str) -> String {
    ip.parse::<std::net::IpAddr>().map_or_else(
        |_| ip.to_owned(),
        |a| crate::auth::lockout::ip_key(a).to_string(),
    )
}

impl Default for Hub {
    fn default() -> Self {
        Self {
            tx: watch::channel(0).0,
            mismatch: std::sync::Mutex::default(),
            problems: std::sync::Mutex::default(),
            canaries: std::sync::Mutex::default(),
            rejections: std::sync::Mutex::default(),
            enroll_per_ip: crate::auth::ratelimit::RateLimit::new(
                enroll::PER_IP_PER_MIN,
                Duration::from_secs(60),
            ),
            main_port: std::sync::Mutex::default(),
            enroll_all: crate::auth::ratelimit::RateLimit::new(
                enroll::ALL_PER_MIN,
                Duration::from_secs(60),
            ),
            relay: relay::Relay::default(),
            approvals: std::sync::Mutex::default(),
        }
    }
}

impl Hub {
    pub fn poke(&self) {
        self.tx.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// What to tell the operator when this agent speaks another protocol version.
    pub fn version_hint(&self, agent_id: i64) -> Option<String> {
        let g = self.mismatch.lock().ok()?;
        let (theirs, version) = g.get(&agent_id)?;
        Some(if *theirs < proto::MIN_PROTOCOL {
            format!("Agent v{version} is too old for this server: update the agent.")
        } else {
            format!("Agent v{version} is newer than this server: update the server.")
        })
    }

    /// Remember the latest problem with an agent; it stays until replaced or cleared.
    pub fn note_problem(&self, agent_id: i64, what: impl Into<String>) {
        if let Ok(mut g) = self.problems.lock() {
            g.insert(agent_id, (now_ms(), what.into()));
        }
    }

    /// Remember what an agent's latest poll says of its canaries, those of its CANARY_FILES included.
    fn note_canaries(&self, agent_id: i64, list: &[proto::CanaryState]) {
        let any = (!list.is_empty()).then(|| list.iter().any(|c| c.armed));
        if let Ok(mut g) = self.canaries.lock() {
            g.insert(agent_id, any);
        }
    }

    /// Whether an agent's canaries are watched: `None` when it has not polled since this server
    /// started, `Some(None)` when it has none, else whether any is armed.
    pub fn canaries(&self, agent_id: i64) -> Option<Option<bool>> {
        self.canaries.lock().ok()?.get(&agent_id).copied()
    }

    pub fn clear_problem(&self, agent_id: i64) {
        if let Ok(mut g) = self.problems.lock() {
            g.remove(&agent_id);
        }
    }

    /// (when, what to do) for the latest problem with this agent.
    pub fn last_problem(&self, agent_id: i64) -> Option<(i64, String)> {
        self.problems.lock().ok()?.get(&agent_id).cloned()
    }

    /// Remember a refused connection.
    /// The same source and reason is counted and moves to the top; one source keeps a few entries at most.
    pub fn note_rejection(&self, ip: impl Into<String>, what: impl Into<String>) {
        let (ip, what) = (ip.into(), what.into());
        let source = rejection_source(&ip);
        if let Ok(mut g) = self.rejections.lock() {
            let mut count = 1;
            if let Some(i) = g
                .iter()
                .position(|r| r.what == what && rejection_source(&r.ip) == source)
            {
                count = g.remove(i).map_or(1, |r| r.count.saturating_add(1));
            } else {
                let mine: Vec<usize> = (0..g.len())
                    .filter(|&i| rejection_source(&g[i].ip) == source)
                    .collect();
                if mine.len() >= MAX_REJECTIONS_PER_SOURCE
                    && let Some(&oldest) = mine.last()
                {
                    g.remove(oldest);
                }
            }
            g.push_front(Rejection {
                at: now_ms(),
                ip,
                what,
                count,
            });
            g.truncate(MAX_REJECTIONS);
        }
    }

    /// Refused connections, newest first.
    pub fn rejections(&self) -> Vec<Rejection> {
        self.rejections
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn set_mismatch(&self, agent_id: i64, v: Option<(u32, String)>) {
        if let Ok(mut g) = self.mismatch.lock() {
            match v {
                Some(v) => g.insert(agent_id, v),
                None => g.remove(&agent_id),
            };
        }
    }
}

pub fn is_online(a: &Agent, now: i64) -> bool {
    a.enabled && a.last_seen_at.is_some_and(|t| now - t < OFFLINE_AFTER_MS)
}

/// Lexical check that `path` is absolute, has no `..`, and sits under one of `roots`.
pub fn path_in_roots(roots: &[String], path: &str) -> bool {
    let p = Path::new(path);
    if path.len() > 4096
        || path.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r'))
        || !p.is_absolute()
        || p.components().any(|c| matches!(c, Component::ParentDir))
    {
        return false;
    }
    roots
        .iter()
        .any(|r| Path::new(r).is_absolute() && p.starts_with(r))
}

/// Why a job cannot go to this agent, if it cannot.
pub fn refuse(a: &Agent, path: &str) -> Option<&'static str> {
    if !a.enabled {
        return Some("That agent is disabled.");
    }
    if a.last_seen_at.is_none() {
        return Some("That agent has not connected yet.");
    }
    if a.checks_only() {
        return Some("That host only runs host checks; it has no folders to scan.");
    }
    if !path_in_roots(&a.roots, path) {
        return Some(scan::PATH_REJECTED);
    }
    if a.relay_mode && !a.relay_allowed {
        return Some(scan::reason_text(scan::RELAY_NOT_ALLOWED));
    }
    None
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/agent/v1/poll", post(poll))
        .route("/agent/v1/jobs/{id}/result", post(result))
        .route("/agent/v1/events", post(events))
        .route("/agent/v1/enroll", post(enroll::enroll))
}

fn reply(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(proto::ErrorBody { error: msg }),
    )
        .into_response()
}

/// The calling agent, from `Authorization: Bearer pal_agent_...`.
pub struct Caller {
    agent: Agent,
    ip: std::net::IpAddr,
}

impl FromRequestParts<Arc<AppState>> for Caller {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, st: &Arc<AppState>) -> Result<Self, Response> {
        let ip = crate::web::session::client_ip(&parts.extensions);
        let secret = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .filter(|a| a.len() > 7 && a[..7].eq_ignore_ascii_case("bearer "))
            .map(|a| a[7..].trim());
        let Some(secret) = secret.filter(|s| s.starts_with(crate::db::agents::SECRET_PREFIX))
        else {
            tracing::warn!(event = "agent.auth_failed", ip = %ip, "agent request without an agent token");
            return Err(reply(StatusCode::UNAUTHORIZED, "invalid agent token"));
        };
        match st.db.agent_by_secret(secret).await {
            Ok(Some(agent)) if agent.enabled => Ok(Self { agent, ip }),
            Ok(Some(agent)) => {
                tracing::warn!(event = "agent.disabled", agent = %agent.name, ip = %ip, "disabled agent tried to connect");
                st.agents.note_problem(
                    agent.id,
                    format!("Tried to connect from {ip} while disabled: enable it, or stop the agent on that host."),
                );
                Err(reply(StatusCode::FORBIDDEN, "agent disabled"))
            }
            Ok(None) => {
                tracing::warn!(event = "agent.auth_failed", ip = %ip, "unknown agent token");
                let ua = parts
                    .headers
                    .get(header::USER_AGENT)
                    .and_then(|v| v.to_str().ok());
                // A honeytoken gets the same answer, but no "replace the token" hint for the admin.
                if st.decoys.token(secret, ip, ua, "AGENT_TOKEN") {
                    return Err(reply(StatusCode::UNAUTHORIZED, "invalid agent token"));
                }
                st.agents.note_rejection(
                    ip.to_string(),
                    format!(
                        "Refused an unknown agent token ({}…): it was replaced with New token, or its agent was removed. Put the current token in AGENT_TOKEN_FILE on that host.",
                        token_prefix(secret)
                    ),
                );
                Err(reply(StatusCode::UNAUTHORIZED, "invalid agent token"))
            }
            Err(_) => Err(reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
        }
    }
}

impl Caller {
    /// The agent this request comes from.
    pub fn agent(&self) -> &Agent {
        &self.agent
    }
}

/// The first characters of a presented token, as the Agents page shows them; never the whole token.
fn token_prefix(secret: &str) -> String {
    secret
        .chars()
        .take(crate::db::agents::SECRET_PREFIX.len() + 4)
        .filter(|c| c.is_ascii_alphanumeric() || "_-".contains(*c))
        .collect()
}

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

async fn poll(
    State(st): State<Arc<AppState>>,
    c: Caller,
    own_port: Option<axum::Extension<OwnPort>>,
    headers: axum::http::HeaderMap,
    Json(req): Json<PollRequest>,
) -> Response {
    st.agents.note_port(c.agent.id, own_port.is_some());
    if !(proto::MIN_PROTOCOL..=proto::PROTOCOL).contains(&req.protocol) {
        let version = clip(&req.version, 64);
        tracing::warn!(event = "agent.protocol_mismatch", agent = %c.agent.name, theirs = req.protocol, ours = proto::PROTOCOL, agent_version = %version, "agent speaks another protocol version; update the older side");
        st.agents
            .set_mismatch(c.agent.id, Some((req.protocol, version)));
        return reply(StatusCode::UPGRADE_REQUIRED, "protocol version mismatch");
    }
    st.agents.set_mismatch(c.agent.id, None);
    let kinds: Vec<String> = if req.protocol < 2 {
        proto::LEGACY_KINDS
            .iter()
            .map(|k| (*k).to_owned())
            .collect()
    } else {
        req.kinds.iter().take(64).map(|k| clip(k, 32)).collect()
    };
    let mut rx = st.agents.tx.subscribe();
    let roots: Vec<String> = req.roots.iter().take(64).map(|r| clip(r, 4096)).collect();
    let version = clip(&req.version, 64);
    let clamd_version = req.clamd_version.as_deref().map(|v| clip(v, 255));
    let ip = c.ip.to_string();
    let hb = Heartbeat {
        ip: &ip,
        version: &version,
        clamd_version: clamd_version.as_deref(),
        roots: &roots,
        slots: i64::from(req.slots.min(256)),
    };
    if st.db.heartbeat_agent(c.agent.id, &hb).await.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    if st
        .db
        .set_agent_online(c.agent.id, true)
        .await
        .unwrap_or(false)
    {
        tracing::info!(event = "agent.online", agent = %c.agent.name, ip = %ip, version = %version, clamd = clamd_version.as_deref().unwrap_or("-"), "agent connected");
    }
    if st
        .db
        .set_agent_relay_mode(c.agent.id, req.relay)
        .await
        .unwrap_or(false)
    {
        tracing::info!(event = "agent.relay_mode", agent = %c.agent.name, relay = req.relay, allowed = c.agent.relay_allowed, "agent changed relay mode (its AGENT_RELAY)");
        // Opting in is not sticky: a host that stops relaying needs an admin to allow it again.
        if !req.relay && c.agent.relay_allowed {
            let _ = st.db.set_agent_relay_allowed(c.agent.id, false).await;
            st.agents.relay.stop(c.agent.id);
            tracing::warn!(event = "agent.relay_changed", agent = %c.agent.name, allowed = false, by = "agent", "the host stopped relaying; relay stays off for it until an admin allows it again");
        }
    }
    let signing = req
        .signing
        .clone()
        .map(proto::SigningInfo::cleaned)
        .filter(|s| !s.kinds.is_empty());
    if st
        .db
        .set_agent_signing(c.agent.id, signing.as_ref())
        .await
        .unwrap_or(false)
    {
        let kinds = signing
            .as_ref()
            .map_or(String::new(), |s| s.kinds.join(","));
        tracing::info!(event = "agent.signing", agent = %c.agent.name, kinds = %kinds, "agent changed which jobs it runs only with a signed approval (its AGENT_TRUSTED_KEYS_FILE)");
    }
    // Which next server key this agent would accept, so a key change can say whom it cuts off.
    let next_pin = req.next_pin.as_deref().filter(|p| pins::valid(p));
    if c.agent.next_pin.as_deref() != next_pin
        && let Err(e) = st.db.set_agent_next_pin(c.agent.id, next_pin).await
    {
        tracing::warn!(error = %e, agent = %c.agent.name, "could not store which server key the agent knows");
    }
    let auto = crate::response::note_agent(&st, &c.agent, req.autoblock.clone()).await;
    // The list goes out only when the agent does not have it yet.
    let has = req.autoblock.as_ref().and_then(|r| r.list.clone());
    let mut blocks = agent_blocks(&st, c.agent.id, auto, has.as_deref()).await;
    // Relay hosts hear whether they may send files; refused relay work fails here with the reason.
    let secure = relay::secure(&st, &headers);
    let (mut grant, mut blocked) = relay_state(&st, &c.agent, req.relay, secure);
    reconcile(&st, &c.agent, &req.running).await;
    if let Some(u) = req.host_checks.clone() {
        st.host_units.set(Some(c.agent.id), u.cleaned());
    }
    if let Some(r) = req.signatures.clone() {
        st.sigsets.note_agent(c.agent.id, r);
    }
    if let Some(u) = req.updates.clone() {
        let u = u.cleaned();
        crate::updates::log(&u, Some(&c.agent.name));
        if let Err(e) = st.db.store_updates(Some(c.agent.id), &u, now_ms()).await {
            tracing::warn!(error = %e, agent = %c.agent.name, "could not store the agent's pending updates");
        }
    }
    st.agents.note_canaries(c.agent.id, &req.canaries);
    for cs in req
        .canaries
        .iter()
        .take(crate::db::canaries::MAX_PER_HOST * 2)
    {
        let path = clip(&cs.path, 1024);
        let _ = st
            .db
            .set_canary_armed(Some(c.agent.id), &path, cs.armed)
            .await;
        if cs.armed {
            // A kit file in place: its contents need not be kept any longer.
            let _ = st.db.clear_bait(Some(c.agent.id), &path).await;
        }
    }
    let bait = req.bait;
    let specs = |l: Vec<crate::db::canaries::Canary>| {
        l.into_iter()
            .map(|c| {
                let kit = c.kit_id.is_some();
                let mut s = crate::canary::spec(c, |b, ctx| st.sealer.open(b, ctx).ok());
                if kit && !bait {
                    // An older agent would write its stock decoy instead; it only watches.
                    s.create = false;
                    s.body = None;
                }
                s
            })
            .collect::<Vec<_>>()
    };
    let mut canaries = st.db.host_canaries(Some(c.agent.id)).await.ok().map(specs);
    // An agent that has not reported every canary yet gets the list at once.
    let current = canaries.as_ref().is_none_or(|l| {
        l.iter()
            .all(|s| req.canaries.iter().any(|r| r.path == s.path))
    });
    let free = req.free.min(MAX_BATCH);
    let mut jobs = Vec::new();
    if free > 0 {
        jobs = claim(&st, &c.agent, free, &kinds, blocked, signing.as_ref()).await;
        if jobs.is_empty() && req.wait && current && blocks.is_none() {
            let _ = tokio::time::timeout(POLL_HOLD, rx.changed()).await;
            // An admin may have changed relay while we waited.
            if req.relay
                && let Ok(Some(a)) = st.db.agent(c.agent.id).await
            {
                (grant, blocked) = relay_state(&st, &a, true, secure);
            }
            jobs = claim(&st, &c.agent, free, &kinds, blocked, signing.as_ref()).await;
            blocks = agent_blocks(&st, c.agent.id, auto, has.as_deref()).await;
            // Canaries may have changed while we waited.
            canaries = st.db.host_canaries(Some(c.agent.id)).await.ok().map(specs);
        }
    }
    let cancel = cancelled(&st, &c.agent, &req.running).await;
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(PollResponse {
            jobs,
            canaries,
            cancel,
            relay: grant,
            features: vec![
                proto::FEATURE_UPDATES.to_owned(),
                approval::FEATURE.to_owned(),
                proto::FEATURE_SIGNATURES.to_owned(),
            ],
            signatures: st.sigsets.current_hash(),
            server_pins: st.tls.pins(),
            blocks,
        }),
    )
        .into_response()
}

/// The automatic blocks this agent should hold, when they differ from the list it has.
/// Unreadable decisions send nothing, so the agent keeps what it holds.
async fn agent_blocks(
    st: &AppState,
    id: i64,
    accepts: autoblock::Autoblock,
    has: Option<&str>,
) -> Option<autoblock::BlockList> {
    if accepts == autoblock::Autoblock::Off {
        return None;
    }
    let now = now_ms();
    let active = st.db.active_decisions(now).await.ok()?;
    let l = autoblock::list_for(&active, id, accepts, now);
    (has != Some(l.id.as_str())).then_some(l)
}

/// The relay grant for a relay host, and the reason its clamd work is refused, if it is.
fn relay_state(
    st: &AppState,
    a: &Agent,
    relays: bool,
    secure: bool,
) -> (Option<proto::RelayGrant>, Option<&'static str>) {
    if !relays {
        return (None, None);
    }
    let g = relay::grant(st, a, secure);
    let blocked = match g.code.as_deref() {
        None => None,
        Some(scan::RELAY_PLAINTEXT) => Some(scan::RELAY_PLAINTEXT),
        Some(_) => Some(scan::RELAY_NOT_ALLOWED),
    };
    (Some(g), blocked)
}

/// Jobs the agent runs that were cancelled here; it stops them.
async fn cancelled(st: &AppState, a: &Agent, running: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for id in running.iter().take(256) {
        if let Ok(Some(j)) = st.db.job(&clip(id, 64)).await
            && j.agent_id == Some(a.id)
            && j.status == jobs::FINISHED
            && j.error_code.as_deref() == Some(CANCELLED)
        {
            out.push(j.id);
        }
    }
    out
}

/// Jobs that need clamd, so a relay agent cannot run them while relay is refused.
/// Of quarantine steps only a move scans (to check the file is still infected).
fn needs_clamd(kind: &str, target: &str) -> bool {
    match kind {
        scan::KIND_PATH | crate::schedule::KIND_CONTROL => true,
        crate::quarantine::KIND => !matches!(
            serde_json::from_str::<crate::quarantine::Op>(target),
            Ok(crate::quarantine::Op::Restore { .. } | crate::quarantine::Op::Delete { .. })
        ),
        _ => false,
    }
}

async fn claim(
    st: &AppState,
    a: &Agent,
    n: u32,
    kinds: &[String],
    relay_blocked: Option<&'static str>,
    signing: Option<&proto::SigningInfo>,
) -> Vec<Assignment> {
    // Jobs this host runs only with an approval wait here, queued, until someone signs one.
    let hold = |kind: &str, target: &str, approved: bool| {
        !approved && signing.is_some_and(|s| approval::needed(s, kind, target))
    };
    let held = signing.map(approval::held_kinds).unwrap_or_default();
    let list = match st
        .db
        .claim_agent_jobs_where(a.id, i64::from(n), &held, hold)
        .await
    {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!(error = %e, agent = %a.name, "could not claim agent jobs");
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(list.len());
    for j in list {
        if !kinds.contains(&j.kind) {
            let o = scan::failure(
                proto::UNSUPPORTED,
                "This agent is too old for this job type: update the agent.",
            );
            scan::finish(st, &j, &a.name, o).await;
            continue;
        }
        if let Some(code) = relay_blocked.filter(|_| needs_clamd(&j.kind, &j.target)) {
            tracing::warn!(event = "relay.refused", agent = %a.name, job_id = %j.id, code, "job not sent: this relay agent may not relay files now");
            scan::finish(
                st,
                &j,
                &a.name,
                scan::failure(code, scan::reason_text(code)),
            )
            .await;
            continue;
        }
        let approval = j
            .approval
            .as_deref()
            .and_then(|s| serde_json::from_str::<approval::Approval>(s).ok());
        tracing::info!(event = "agent.job_assigned", agent = %a.name, job_id = %j.id, kind = %j.kind, scan_target = %j.target, approved = approval.is_some(), "job sent to agent");
        let skip = crate::schedule::skip_plan(st, &j).await;
        out.push(Assignment {
            id: j.id,
            kind: j.kind,
            target: j.target,
            approval,
            skip,
        });
    }
    out
}

/// Jobs we think the agent runs but it does not: lost to an agent restart
/// or a dropped poll answer. A grace period covers answers still in flight.
async fn reconcile(st: &AppState, a: &Agent, running: &[String]) {
    let Ok(ours) = st.db.agent_jobs(a.id, jobs::RUNNING).await else {
        return;
    };
    let now = now_ms();
    for j in ours {
        if !running.iter().any(|r| r == &j.id) && j.started_at.is_some_and(|t| now - t > 60_000) {
            let o = scan::failure(
                AGENT_LOST,
                "The agent lost this job (it restarted or lost the connection); a late result still counts.",
            );
            scan::finish(st, &j, &a.name, o).await;
        }
    }
}

async fn result(
    State(st): State<Arc<AppState>>,
    c: Caller,
    UrlPath(id): UrlPath<String>,
    Json(req): Json<ResultRequest>,
) -> Response {
    let job = match st.db.job(&id).await {
        Ok(Some(j)) if j.agent_id == Some(c.agent.id) && j.status == jobs::RUNNING => j,
        // Given up on while the agent was away: take the result after all.
        Ok(Some(j))
            if j.agent_id == Some(c.agent.id)
                && j.status == jobs::FINISHED
                && j.error_code.as_deref() == Some(AGENT_LOST) =>
        {
            match st.db.reopen_lost_job(&j.id, c.agent.id).await {
                Ok(true) => {
                    tracing::info!(event = "agent.result_late", agent = %c.agent.name, job_id = %j.id, "late result accepted for a job given up on");
                    match st.db.job(&id).await {
                        Ok(Some(j)) => j,
                        _ => return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
                    }
                }
                Ok(false) => {
                    return reply(StatusCode::CONFLICT, "job is not running on this agent");
                }
                Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            }
        }
        Ok(_) => return reply(StatusCode::CONFLICT, "job is not running on this agent"),
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    if job.kind == crate::schedule::KIND_CONTROL {
        let report = req.report.map(|r| Ok(r.into_report()));
        crate::schedule::control_done(&st, &job, &c.agent.name, report).await;
        return StatusCode::NO_CONTENT.into_response();
    }
    if let Some(f) = &req.failure {
        note_refusal(&st, &c.agent, &job, &f.code);
    }
    if job.kind == crate::quarantine::KIND {
        crate::quarantine::agent_result(
            &st,
            c.agent.id,
            &job.target,
            req.quarantine.clone(),
            req.failure.as_ref().map(|f| f.code.as_str()),
        )
        .await;
    }
    let at = proto::claimed_time(req.at, now_ms());
    let mut o = match (req.report, req.failure) {
        // A permission problem on every file is named as such.
        (Some(r), f) if job.kind == scan::KIND_PATH => {
            let skipped = r.skipped.filter(|_| job.skip_cycle.is_some());
            let note = r
                .note
                .clone()
                .filter(|_| job.skip_cycle.is_some())
                .map(crate::skip::Note::cleaned);
            let mut o =
                relay_client::name_too_large(scan::path_outcome(r.into_report(), &job.target));
            o.files_skipped = skipped.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
            o.skip_note = note;
            o.incomplete = f.is_some();
            // A skipping scan that stopped early is never clean, whatever it found so far.
            if job.skip_cycle.is_some()
                && let Some(f) = &f
            {
                let why = failure_outcome(f, c.agent.relay_mode);
                if let Some(code) = why.error_code {
                    scan::cut_short(&mut o, code, why.error_message.unwrap_or_default());
                }
            }
            // A relayed walk that stopped early: what it found counts, the reason names the job.
            if let Some(f) = f.filter(|_| o.verdict == jobs::ERROR) {
                let why = failure_outcome(&f, c.agent.relay_mode);
                o.error_code = why.error_code;
                o.error_message = why.error_message;
            }
            o
        }
        (Some(r), _) => scan::outcome(r.into_report()),
        (None, Some(f)) => failure_outcome(&f, c.agent.relay_mode),
        (None, None) => scan::failure(scan::SCAN_FAILED, "The agent sent an empty result."),
    };
    o.happened_at = at;
    stored_reply(scan::finish(&st, &job, &c.agent.name, o).await)
}

/// Keep a refusal by the agent's own AGENT_ALLOW for the Agents page, naming what to add.
fn note_refusal(st: &AppState, a: &Agent, job: &Job, code: &str) {
    let perm = policy::classify(&job.kind, &job.target).map_or("it", policy::Perm::name);
    let what = match code {
        policy::REFUSED => format!(
            "Refused a {} job: add {perm} to AGENT_ALLOW on that host if you want to allow it.",
            job.kind
        ),
        policy::RATE_LIMITED => format!(
            "Refused a {} job: too many {perm} actions in the last hour; it allows more later.",
            job.kind
        ),
        approval::UNSIGNED => format!(
            "Refused a {} job without a signed approval: its AGENT_TRUSTED_KEYS_FILE requires one for {perm}.",
            job.kind
        ),
        approval::REFUSED | approval::EXPIRED => format!(
            "Refused the approval of a {} job; the agent's log (agent.approval_refused) says why.",
            job.kind
        ),
        _ => return,
    };
    st.agents.note_problem(a.id, what);
}

/// 503 when the result could not be stored, so the agent keeps it queued and sends it again.
fn stored_reply(stored: scan::Stored) -> Response {
    match stored {
        scan::Stored::Failed => reply(StatusCode::SERVICE_UNAVAILABLE, "result not stored; retry"),
        scan::Stored::Saved | scan::Stored::AlreadyFinished | scan::Stored::Requeued => {
            StatusCode::NO_CONTENT.into_response()
        }
    }
}

/// A real-time scan becomes a finished WATCH job; a canary raises an alert.
async fn events(
    State(st): State<Arc<AppState>>,
    c: Caller,
    Json(ev): Json<AgentEvent>,
) -> Response {
    // Real-time scans arrive one file at a time; cap them so a broken or
    // hostile agent cannot fill the job table.
    if !st.agent_events.allow(&c.agent.id.to_string()) {
        tracing::warn!(event = "agent.rate_limited", agent = %c.agent.name, ip = %c.ip, "agent sent too many events");
        return reply(StatusCode::TOO_MANY_REQUESTS, "too many events");
    }
    match ev {
        AgentEvent::Canary { path, what, at } => {
            let path = proto::clean(&path, 4096);
            let what = proto::clean(&what, 200);
            let _ = st.db.canary_tripped(Some(c.agent.id), &path).await;
            let at = proto::claimed_time(at, now_ms());
            crate::canary::tripped(&st, Some(c.agent.id), &c.agent.name, &path, &what, at).await;
        }
        AgentEvent::Falco { alerts } => {
            let alerts: Vec<_> = alerts
                .into_iter()
                .take(500)
                .map(crate::falco::Alert::cleaned)
                .collect();
            crate::falco::record(&st, Some(c.agent.id), &c.agent.name, alerts).await;
        }
        AgentEvent::Firewall { snapshot } => {
            st.firewalls.set(Some(c.agent.id), snapshot);
        }
        AgentEvent::Drift { snapshot, ran_at } => {
            if snapshot.len() <= crate::drift::MAX_REPORT && ran_at > 0 {
                crate::drift::record(&st, Some(c.agent.id), &c.agent.name, &snapshot, ran_at).await;
            }
        }
        AgentEvent::Mirror { snapshot, ran_at } => {
            if snapshot.len() <= crate::drift::MAX_REPORT && ran_at > 0 {
                // Fetching packages takes a while; the agent does not wait for it.
                let (st, id, name) = (st.clone(), c.agent.id, c.agent.name.clone());
                tokio::spawn(async move {
                    crate::mirror::record(&st, Some(id), &name, &snapshot, ran_at).await;
                });
            }
        }
        AgentEvent::Updates { notes, ran_at } => {
            if notes.len() <= crate::drift::MAX_REPORT && ran_at > 0 {
                let (st, id, name) = (st.clone(), c.agent.id, c.agent.name.clone());
                tokio::spawn(async move {
                    crate::update_notes::record(&st, Some(id), &name, &notes, ran_at).await;
                });
            }
        }
        AgentEvent::Integrity { report } => {
            if let Some(r) = report.cleaned() {
                crate::integrity::record(&st, Some(c.agent.id), &c.agent.name, r).await;
            }
        }
        AgentEvent::Scan {
            path,
            report,
            failure,
            at,
        } => {
            let path = proto::clean(&path, 4096);
            // Raw (non-UTF-8) keys carry the folder as readable text before the mark.
            let readable = path.split(crate::watch::RAW_MARK).next().unwrap_or(&path);
            if !path_in_roots(&c.agent.roots, readable) {
                return reply(StatusCode::BAD_REQUEST, "path outside this agent's roots");
            }
            let submitted = format!("agent:{}", c.agent.name);
            let job = match st
                .db
                .create_job(jobs::NewJob {
                    kind: scan::KIND_WATCH,
                    target: &path,
                    endpoint_id: None,
                    schedule_id: None,
                    agent_id: Some(c.agent.id),
                    submitted_by: Some(&submitted),
                    transport: "AGENT_REALTIME",
                    running: true,
                    skip: None,
                })
                .await
            {
                Ok(j) => j,
                Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
            };
            let mut o = match (report, failure) {
                (Some(r), _) => scan::outcome(r.into_report()),
                (None, Some(f)) if f.code == scan::LIMIT_EXCEEDED => scan::failure(
                    scan::LIMIT_EXCEEDED,
                    "The file is larger than the agent's CLAMD_MAX_STREAM_MB.",
                ),
                (None, Some(f)) => failure_outcome(&f, c.agent.relay_mode),
                (None, None) => scan::failure(scan::SCAN_FAILED, "The agent sent an empty result."),
            };
            o.happened_at = proto::claimed_time(at, now_ms());
            return stored_reply(scan::finish(&st, &job, &c.agent.name, o).await);
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

/// The outcome for a failure code an agent sent; `relay` when the host relays to this server.
fn failure_outcome(f: &Failure, relay: bool) -> jobs::Outcome {
    use crate::hostchecks as hc;
    match f.code.as_str() {
        hc::NO_BUS => scan::failure(hc::NO_BUS, hc::message(hc::NO_BUS)),
        hc::DENIED => scan::failure(hc::DENIED, hc::message(hc::DENIED)),
        hc::NOT_INSTALLED => scan::failure(hc::NOT_INSTALLED, hc::message(hc::NOT_INSTALLED)),
        hc::FAILED => scan::failure(hc::FAILED, hc::message(hc::FAILED)),
        scan::POLICY_REJECTED => scan::failure(scan::POLICY_REJECTED, scan::PATH_REJECTED),
        crate::firewall::PROTECTED => scan::failure(
            crate::firewall::PROTECTED,
            "The agent refused the plan: it would close the host's SSH port (from its sshd_config) to everyone or restrict a port in AGENT_FIREWALL_PROTECT. Nothing changed.",
        ),
        crate::firewall::NO_SSHD => scan::failure(
            crate::firewall::NO_SSHD,
            "The agent refused the plan: it cannot read its host's sshd_config, so it cannot tell which port SSH uses. Mount /etc/ssh/sshd_config and /etc/ssh/sshd_config.d into the agent read-only, or set AGENT_FIREWALL_PROTECT. Nothing changed.",
        ),
        // The agent checks the path against its own roots, so "missing" is only said inside them.
        scan::PATH_MISSING => scan::failure(scan::PATH_MISSING, scan::PATH_MISSING_TEXT),
        // The agent waited out CLAMD_RETRY_MAX_MINUTES itself; this is the last reason.
        c @ (scan::CLAMD_REFUSED
        | scan::CLAMD_UNREACHABLE
        | scan::CLAMD_TIMEOUT
        | scan::CLAMD_DISCONNECTED
        | scan::CLAMD_LOADING
        | scan::CLAMD_PATH_HIDDEN
        | scan::CLAMD_DENIED
        | scan::CLAMD_BAD_REPLY
        | scan::CLAMD_CRASHED) => {
            let c = [
                scan::CLAMD_REFUSED,
                scan::CLAMD_UNREACHABLE,
                scan::CLAMD_TIMEOUT,
                scan::CLAMD_DISCONNECTED,
                scan::CLAMD_LOADING,
                scan::CLAMD_PATH_HIDDEN,
                scan::CLAMD_DENIED,
                scan::CLAMD_BAD_REPLY,
                scan::CLAMD_CRASHED,
            ]
            .into_iter()
            .find(|k| *k == c)
            .unwrap_or(scan::SCAN_FAILED);
            scan::failure(c, scan::reason_text(c))
        }
        proto::UNSUPPORTED => scan::failure(
            proto::UNSUPPORTED,
            "This agent is too old for this job type: update the agent.",
        ),
        c @ (scan::RELAY_NOT_ALLOWED
        | scan::RELAY_PLAINTEXT
        | scan::RELAY_TOO_LARGE
        | scan::RELAY_UNSUPPORTED
        | scan::RELAY_BUSY
        | scan::CLAMD_GAVE_UP) => {
            let c = [
                scan::RELAY_NOT_ALLOWED,
                scan::RELAY_PLAINTEXT,
                scan::RELAY_TOO_LARGE,
                scan::RELAY_UNSUPPORTED,
                scan::RELAY_BUSY,
                scan::CLAMD_GAVE_UP,
            ]
            .into_iter()
            .find(|k| *k == c)
            .unwrap_or(scan::SCAN_FAILED);
            scan::failure(c, scan::reason_text(c))
        }
        c if c.starts_with("QUARANTINE_") => {
            use crate::quarantine as q;
            let code = [
                q::OFF,
                q::NOT_INFECTED,
                q::READ_ONLY,
                q::EXISTS,
                q::REJECTED,
            ]
            .into_iter()
            .find(|k| *k == c)
            .unwrap_or(q::FAILED);
            scan::failure(code, q::message(code))
        }
        approval::UNSIGNED => scan::failure(
            approval::UNSIGNED,
            "The agent runs this kind of job only with a signed approval, and none came with it. Run it again and approve it on the agent's Approvals page.",
        ),
        approval::REFUSED => scan::failure(
            approval::REFUSED,
            "The agent refused the approval: it did not verify against a key the agent trusts, was for another job or agent, or was used already. The agent's log says which. Nothing changed.",
        ),
        approval::EXPIRED => scan::failure(
            approval::EXPIRED,
            "The approval expired before the agent got the job. Run it again and approve it again. Nothing changed.",
        ),
        super::agent::policy::REFUSED => scan::failure(
            super::agent::policy::REFUSED,
            "This agent's host does not allow that action; add it to AGENT_ALLOW on the agent.",
        ),
        super::agent::policy::RATE_LIMITED => scan::failure(
            super::agent::policy::RATE_LIMITED,
            "This agent refused: too many actions of that kind in the last hour.",
        ),
        // A relay host has no clamd: the endpoint missing is this server's.
        scan::CONFIGURATION_UNAVAILABLE if relay => scan::failure(
            scan::CONFIGURATION_UNAVAILABLE,
            "This server has no usable clamd endpoint for relayed files: check RELAY_ENDPOINT, or the default endpoint in Scanners > clamd Endpoints.",
        ),
        scan::CONFIGURATION_UNAVAILABLE => scan::failure(
            scan::CONFIGURATION_UNAVAILABLE,
            "The agent's clamd is not configured correctly.",
        ),
        _ => scan::failure(
            scan::SCAN_FAILED,
            "clamd on the agent did not complete the scan.",
        ),
    }
}

/// Every 30 s: log online/offline changes, fail work stuck on agents that went away.
pub fn spawn_monitor(st: Arc<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        loop {
            tick.tick().await;
            monitor(&st).await;
        }
    });
}

pub async fn monitor(st: &AppState) {
    let Ok(list) = st.db.list_agents().await else {
        return;
    };
    let now = now_ms();
    for a in list {
        expire_unapproved(st, &a, now).await;
        let online = is_online(&a, now);
        if !online && st.db.set_agent_online(a.id, false).await.unwrap_or(false) {
            tracing::warn!(event = "agent.offline", agent = %a.name, last_ip = a.last_ip.as_deref().unwrap_or("-"), "agent stopped polling");
        }
        if online {
            continue;
        }
        let gone_for = a.last_seen_at.map_or(i64::MAX, |t| now - t);
        if gone_for > LOST_AFTER_MS {
            fail_where(
                st,
                &a,
                jobs::RUNNING,
                |j| j.started_at.unwrap_or(0),
                0,
                "The agent went offline during the scan; a late result still counts.",
            )
            .await;
        }
        fail_where(
            st,
            &a,
            jobs::QUEUED,
            |j| j.submitted_at,
            QUEUED_EXPIRE_MS,
            "The agent was offline for a day; the job expired.",
        )
        .await;
    }
}

/// Jobs held for an approval that nobody gave within a day are failed.
async fn expire_unapproved(st: &AppState, a: &Agent, now: i64) {
    let Ok(Some(signing)) = st.db.agent_signing(a.id).await else {
        return;
    };
    let Ok(list) = st.db.agent_jobs(a.id, jobs::QUEUED).await else {
        return;
    };
    for j in list.iter().filter(|j| {
        j.approval.is_none()
            && now - j.submitted_at > QUEUED_EXPIRE_MS
            && approval::needed(&signing, &j.kind, &j.target)
    }) {
        let o = scan::failure(
            approval::UNSIGNED,
            "Nobody approved this job within a day, so it was not sent to the agent.",
        );
        if st
            .db
            .finish_job_if(&j.id, jobs::QUEUED, &o)
            .await
            .unwrap_or(false)
        {
            tracing::warn!(event = "scan.failed", job_id = %j.id, agent = %a.name, "job not approved within a day; dropped");
        }
    }
}

async fn fail_where(
    st: &AppState,
    a: &Agent,
    status: &str,
    at: impl Fn(&Job) -> i64,
    older_than: i64,
    msg: &str,
) {
    let Ok(list) = st.db.agent_jobs(a.id, status).await else {
        return;
    };
    let now = now_ms();
    for j in list.iter().filter(|j| now - at(j) > older_than) {
        let code = if status == jobs::RUNNING {
            AGENT_LOST
        } else {
            scan::CONFIGURATION_UNAVAILABLE
        };
        let o = scan::failure(code, msg);
        if status == jobs::QUEUED {
            // Not RUNNING, so finish() would skip it; store directly.
            if st
                .db
                .finish_job_if(&j.id, jobs::QUEUED, &o)
                .await
                .unwrap_or(false)
            {
                tracing::warn!(event = "scan.failed", job_id = %j.id, agent = %a.name, reason = msg, "queued agent job expired");
            }
        } else {
            scan::finish(st, j, &a.name, o).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_quarantine_move_needs_clamd() {
        use crate::quarantine::{KIND, Op};
        let t = |op: Op| serde_json::to_string(&op).expect("json");
        let (id, path) = ("ab12".to_owned(), "/data/x".to_owned());
        assert!(needs_clamd(
            KIND,
            &t(Op::Move {
                id: id.clone(),
                path: path.clone()
            })
        ));
        assert!(!needs_clamd(
            KIND,
            &t(Op::Restore {
                id: id.clone(),
                path
            })
        ));
        assert!(!needs_clamd(KIND, &t(Op::Delete { id })));
        assert!(needs_clamd(KIND, "not json"), "unknown steps are held back");
        assert!(needs_clamd(scan::KIND_PATH, "/data"));
        assert!(!needs_clamd(crate::hostchecks::KIND, ""));
    }

    #[test]
    fn a_relay_hosts_missing_endpoint_is_the_servers() {
        let f = Failure {
            code: scan::CONFIGURATION_UNAVAILABLE.into(),
        };
        let relay = failure_outcome(&f, true).error_message.unwrap_or_default();
        assert!(relay.contains("RELAY_ENDPOINT"), "{relay}");
        let own = failure_outcome(&f, false).error_message.unwrap_or_default();
        assert!(own.contains("agent's clamd"), "{own}");
    }

    #[test]
    fn roots_are_checked_lexically() {
        let roots = vec!["/data".to_owned(), "/srv/media".to_owned()];
        assert!(path_in_roots(&roots, "/data"));
        assert!(path_in_roots(&roots, "/data/a/b"));
        assert!(path_in_roots(&roots, "/srv/media/x"));
        assert!(!path_in_roots(&roots, "/database"));
        assert!(!path_in_roots(&roots, "/data/../etc"));
        assert!(!path_in_roots(&roots, "data/x"));
        assert!(!path_in_roots(&roots, "/data/x\n"));
        assert!(!path_in_roots(&["rel".to_owned()], "rel/x"));
        assert!(!path_in_roots(&[], "/data"));
    }

    #[test]
    fn one_source_cannot_push_other_refusals_out() {
        let hub = Hub::default();
        hub.note_rejection("192.0.2.7", "unknown token");
        hub.note_rejection("192.0.2.7", "unknown token");
        assert_eq!(hub.rejections().len(), 1);
        assert_eq!(hub.rejections()[0].count, 2);
        hub.note_rejection("198.51.100.1", "bad certificate");
        // Many addresses in one IPv6 /64, each with its own reason.
        for i in 0..100 {
            hub.note_rejection(format!("2001:db8:1:2::{i:x}"), format!("reason {i}"));
            hub.note_rejection("2001:db8:1:2::ffff", "too many enrollment attempts");
        }
        let list = hub.rejections();
        let flood = list
            .iter()
            .filter(|r| r.ip.starts_with("2001:db8:1:2:"))
            .count();
        assert_eq!(flood, MAX_REJECTIONS_PER_SOURCE, "{list:?}");
        assert!(list.iter().any(|r| r.ip == "192.0.2.7" && r.count == 2));
        assert!(list.iter().any(|r| r.ip == "198.51.100.1"));
        let merged = list
            .iter()
            .find(|r| r.what == "too many enrollment attempts")
            .expect("merged entry");
        assert_eq!(merged.count, 100);
        // Another /64 is another source.
        hub.note_rejection("2001:db8:1:3::1", "unknown token");
        assert!(hub.rejections().iter().any(|r| r.ip == "2001:db8:1:3::1"));
    }
}
