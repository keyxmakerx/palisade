//! The decoy service, central side: decoyd's link, its preflight verdict and
//! what its events turn into.
//!
//! A decoy authenticates with its own `pal_decoy_` token. That token reaches
//! only `/decoy/v1/*`: its config (the persona seed, sealed at rest), its
//! events and its host preflight. Agent routes refuse it, so a decoy that is
//! taken over gets no jobs to run and no other host's data.
//!
//! Strong events (a planted credential used) go through the honeytoken
//! pipeline, so they alert, land on the Decoys page and get the passkey Ban
//! button. Palisade checks each one against the persona it derives from the
//! seed itself. Medium events alert; weak ones are only stored.
//! See docs/decoy-service.md.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use palisade_decoy::content;
use palisade_decoy::persona::{Cred, CredKind, Persona, Seed};
use palisade_decoy::proto::{self, Batch, Config, Facts, Preflight, Signal, Status, clean};
use rand::RngCore;

use crate::app::AppState;
use crate::auth::token::hash_secret;
use crate::db::audit::AuditEntry;
use crate::db::decoyd::{DecoyService, MazeHour, NewEvent};
use crate::db::honeytokens::NewHoneytoken;
use crate::web::decoys::{API_TOKEN, LOGIN, login_lookup};
use crate::webhook::Event;

/// gVisor releases before this have the December 2026 host-root escape chain.
pub const RUNSC_FLOOR: u32 = 20_261_130;
pub const RUNSC_FLOOR_NAME: &str = "release-20261130.0";
/// A preflight older than this shows as stale on the page.
pub const STALE_MS: i64 = 8 * 86_400_000;
/// A decoy not heard from for this long is offline.
pub const OFFLINE_MS: i64 = 10 * 60_000;

pub fn seed_context(id: &str) -> String {
    format!("decoy:{id}")
}

/// Batches per decoy per minute, alerts per decoy and address, and alerts overall.
pub struct Hub {
    batches: crate::auth::ratelimit::RateLimit,
    alerts: crate::auth::ratelimit::RateLimit,
    told: Mutex<HashMap<(String, IpAddr), Instant>>,
}

const ALERT_EVERY: Duration = Duration::from_secs(600);

impl Default for Hub {
    fn default() -> Self {
        Self {
            batches: crate::auth::ratelimit::RateLimit::new(30, Duration::from_secs(60)),
            alerts: crate::auth::ratelimit::RateLimit::new(30, Duration::from_secs(60)),
            told: Mutex::default(),
        }
    }
}

impl Hub {
    fn first(&self, decoy: &str, ip: IpAddr) -> bool {
        let mut g = self.told.lock().unwrap_or_else(|p| p.into_inner());
        if g.len() > 10_000 {
            g.retain(|_, t| t.elapsed() < ALERT_EVERY);
        }
        let k = (decoy.to_owned(), ip);
        if g.get(&k).is_some_and(|t| t.elapsed() < ALERT_EVERY) {
            return false;
        }
        g.insert(k, Instant::now());
        true
    }
}

// ---- seeds ----

pub fn new_seed() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    b
}

pub fn seal_seed(st: &AppState, id: &str, seed: &[u8; 32]) -> Result<String, String> {
    st.sealer.seal(seed, &seed_context(id))
}

pub fn open_seed(st: &AppState, svc: &DecoyService) -> Result<Seed, String> {
    let b = st.sealer.open(&svc.seed_sealed, &seed_context(&svc.id))?;
    Seed::from_slice(&b).ok_or_else(|| "the stored seed has the wrong length".into())
}

/// Where a credential was planted, for labels: the bait's path or the keys page.
pub fn source_label(p: &Persona, source: &str) -> String {
    if source == "dashboard" {
        return format!("{}/keys", p.home);
    }
    if source == "panel" {
        return format!("{}/", p.panel_root);
    }
    p.bait
        .iter()
        .find(|b| b.id.id() == source)
        .map_or_else(|| source.to_owned(), |b| b.path.clone())
}

/// Register a decoy's credentials as honeytokens (retiring any it had), so
/// a use anywhere Palisade checks, its own sign-in included, raises the alarm.
pub async fn plant(st: &AppState, svc: &DecoyService, by: &str) -> Result<usize, String> {
    let seed = open_seed(st, svc)?;
    let p = Persona::derive(&seed);
    st.db
        .retire_decoy_honeytokens(&svc.id)
        .await
        .map_err(|e| e.to_string())?;
    let mut n = 0;
    for c in &p.creds {
        n += usize::from(add_token(st, svc, &p, c, by).await?);
    }
    // Retiring the old ones may have uncovered a name another decoy shares.
    plant_missing(st).await?;
    crate::web::decoys::load(st).await;
    Ok(n)
}

/// The honeytoken kind, lookup and hint for one planted credential.
fn token_of(c: &Cred) -> (&'static str, String, String) {
    match c.kind {
        CredKind::Login => (LOGIN, login_lookup(&c.user), c.user.clone()),
        CredKind::Key => (
            API_TOKEN,
            hash_secret(&c.secret),
            c.secret.chars().take(10).collect(),
        ),
    }
}

async fn add_token(
    st: &AppState,
    svc: &DecoyService,
    p: &Persona,
    c: &Cred,
    by: &str,
) -> Result<bool, String> {
    let label = crate::web::decoys::clean_label(&format!(
        "Decoy {}: {}",
        svc.name,
        source_label(p, c.source)
    ));
    let (kind, lookup, hint) = token_of(c);
    st.db
        .add_decoy_honeytoken(
            NewHoneytoken {
                agent_id: svc.agent_id,
                kind,
                label: &label,
                lookup: &lookup,
                hint: &hint,
                by,
                kit_id: None,
            },
            &svc.id,
        )
        .await
        .map(|id| id.is_some())
        .map_err(|e| e.to_string())
}

/// Register credentials of existing decoys that no live honeytoken covers:
/// ones a newer Palisade adds (such as the puzzle's key), and user names that
/// were covered by another decoy until it was rerolled or removed. Runs at
/// start and after those. Ones an admin retired stay retired.
pub async fn plant_missing(st: &AppState) -> Result<usize, String> {
    let list = st
        .db
        .list_decoy_services()
        .await
        .map_err(|e| e.to_string())?;
    if list.is_empty() {
        return Ok(0);
    }
    let known = st.db.list_honeytokens().await.map_err(|e| e.to_string())?;
    let mut n = 0;
    for svc in &list {
        let seed = match open_seed(st, svc) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(event = "decoy.seed", decoy = %svc.name, error = %e, "cannot open a decoy's seed");
                continue;
            }
        };
        let p = Persona::derive(&seed);
        for c in &p.creds {
            let (_, lookup, _) = token_of(c);
            if known.iter().any(|t| {
                t.lookup == lookup
                    && (t.revoked_at.is_none() || t.decoy_id.as_deref() == Some(svc.id.as_str()))
            }) {
                continue;
            }
            n += usize::from(add_token(st, svc, &p, c, "palisade").await?);
        }
    }
    if n > 0 {
        crate::web::decoys::load(st).await;
        tracing::info!(
            event = "decoy.planted",
            added = n,
            "registered new decoy credentials"
        );
    }
    Ok(n)
}

/// The context bomb's text for a decoy, or "" when it is off.
pub fn bomb_text(svc: &DecoyService, seed: &Seed) -> String {
    match svc.bomb.as_str() {
        "stop" => content::stop_notice(seed),
        "custom" => content::clean_bomb(svc.bomb_text.as_deref().unwrap_or("")),
        _ => String::new(),
    }
}

// ---- preflight ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Recommended,
    Warn,
    NotAdvised,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Recommended => "recommended",
            Self::Warn => "warn",
            Self::NotAdvised => "not_advised",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "recommended" => Some(Self::Recommended),
            "warn" => Some(Self::Warn),
            "not_advised" => Some(Self::NotAdvised),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub level: Verdict,
    pub text: String,
}

/// `release-20261130.0` to its date number; None for anything else.
pub fn runsc_release(version: &str) -> Option<u32> {
    let r = version
        .split_whitespace()
        .find(|w| w.starts_with("release-"))?;
    let date = r.strip_prefix("release-")?.split('.').next()?;
    (date.len() == 8).then(|| date.parse().ok()).flatten()
}

fn kernel_old(release: &str) -> bool {
    let mut it = release.split(['.', '-']);
    let (Some(a), Some(b)) = (it.next(), it.next()) else {
        return false;
    };
    match (a.parse::<u32>(), b.parse::<u32>()) {
        (Ok(a), Ok(b)) => (a, b) < (5, 15),
        _ => false,
    }
}

/// The verdict for a host, with every reason. Missing facts count as unknown, not as bad.
pub fn evaluate(f: &Facts) -> (Verdict, Vec<Finding>) {
    let mut out = Vec::new();
    let mut say = |level, text: String| out.push(Finding { level, text });
    use Verdict::{NotAdvised as No, Recommended as Ok_, Warn};
    if let Some(c) = f.cores {
        if c < 2 {
            say(
                No,
                format!("Only {c} CPU core: the decoy would compete with your real services."),
            );
        }
        if let Some(l) = f.load15 {
            let cap = f64::from(c.max(1));
            if l > cap * 0.8 {
                say(
                    No,
                    format!("The 15-minute load ({l:.2}) is above 80% of the {c} cores."),
                );
            } else if l > cap * 0.5 {
                say(
                    Warn,
                    format!("The 15-minute load ({l:.2}) is above half of the {c} cores."),
                );
            }
        }
    }
    if let Some(m) = f.mem_available_mb {
        if m < 512 {
            say(
                No,
                format!(
                    "Only {m} MB of memory available; the decoy needs up to 128 MB plus gVisor's share."
                ),
            );
        } else if m < 1024 {
            say(Warn, format!("{m} MB of memory available: under 1 GB."));
        }
    }
    if let Some(a) = &f.arch
        && !matches!(a.as_str(), "x86_64" | "aarch64" | "arm64")
    {
        say(No, format!("{a} has no gVisor build and no decoy image."));
    }
    match (&f.runsc, f.runsc_runtime) {
        (Some(v), _) => match runsc_release(v) {
            Some(d) if d < RUNSC_FLOOR => say(
                No,
                format!("gVisor {v} is older than {RUNSC_FLOOR_NAME}, which fixes a published host-root escape. Update runsc."),
            ),
            Some(_) => {
                if f.runsc_runtime == Some(false) {
                    say(Warn, "runsc is installed but Docker has no runsc runtime: add it to /etc/docker/daemon.json.".into());
                }
                if f.directfs_off == Some(false) {
                    say(Warn, "Docker's runsc runtime does not pass --directfs=false; add it to runtimeArgs.".into());
                }
            }
            None => say(Warn, format!("Could not read the gVisor version from \"{}\".", clean(v, 60))),
        },
        (None, Some(true)) => say(Warn, "Docker has a runsc runtime, but its version could not be read.".into()),
        (None, _) => say(
            Warn,
            "gVisor (runsc) is not installed: the decoy would run under hardened runc, sharing the host's kernel.".into(),
        ),
    }
    if f.sandbox_ok == Some(false) {
        say(No, "A test gVisor sandbox failed to start.".into());
    }
    match (f.idle_pct, f.req_ms) {
        (None, None) if f.sandbox_ok == Some(true) => say(
            Warn,
            "The sandbox ran but its CPU could not be measured; run the preflight as root.".into(),
        ),
        (i, r) => {
            if let Some(i) = i {
                if i > 1.0 {
                    say(
                        No,
                        format!("An idle sandbox used {i:.2}% of a core (limit 1%)."),
                    );
                } else if i > 0.5 {
                    say(Warn, format!("An idle sandbox used {i:.2}% of a core."));
                }
            }
            if let Some(r) = r {
                if r > 5.0 {
                    say(
                        No,
                        format!(
                            "Each HTTP request cost {r:.1} ms of CPU in the sandbox (limit 5 ms)."
                        ),
                    );
                } else if r > 3.0 {
                    say(
                        Warn,
                        format!("Each HTTP request cost {r:.1} ms of CPU in the sandbox."),
                    );
                }
            }
        }
    }
    if f.seccomp == Some(false) {
        say(
            No,
            "The kernel has no seccomp, so the container cannot be confined.".into(),
        );
    }
    if f.limits == Some(false) {
        say(
            No,
            "No CPU or memory cgroup controller: the decoy's limits cannot be enforced.".into(),
        );
    }
    if let Some(k) = &f.kernel
        && kernel_old(k)
    {
        say(
            Warn,
            format!(
                "Kernel {} is older than 5.15 and likely past its upstream support.",
                clean(k, 40)
            ),
        );
    }
    if f.port_taken == Some(true) {
        say(
            No,
            "Something else already listens on the decoy's port. Pick another one.".into(),
        );
    }
    if f.shared_ip == Some(true) {
        say(Warn, "The host has one address, shared with real services. A spare address makes the decoy look more real.".into());
    }
    if let Some(d) = f.disk_free_mb {
        if d < 2048 {
            say(No, format!("Only {d} MB free on Docker's disk."));
        } else if d < 5120 {
            say(Warn, format!("{d} MB free on Docker's disk: under 5 GB."));
        }
    }
    if f.containers.is_some_and(|n| n >= 15) || f.nas.is_some() {
        let what = f.nas.as_deref().map_or_else(
            || format!("{} containers", f.containers.unwrap_or(0)),
            |n| clean(n, 40),
        );
        say(
            Warn,
            format!(
                "This host runs {what}: a spare host or a VM keeps a decoy further from what matters."
            ),
        );
    }
    if f.rootless == Some(true) {
        say(Warn, HIDDEN_SOURCE.into());
    }
    let v = out.iter().map(|f| f.level).max().unwrap_or(Ok_);
    (v, out)
}

/// Shown when client addresses are hidden from the decoy (preflight or live).
pub const HIDDEN_SOURCE: &str = "Clients reach the decoy through a proxy that hides their address (rootless Docker, Podman, docker-proxy or a reverse proxy), so LAN-only can't be enforced and those connections are refused. Publish the port on a LAN address (ports: \"192.168.x.y:8081:8080\") with rootful Docker, or allow the internet.";

/// Shown when a LAN-only decoy sees no default route in its container.
pub const NO_GATEWAY: &str = "The decoy sees no default route inside its container (gVisor can hide it), so it can't tell when a proxy hides client addresses. Check that the addresses under What visitors did are real LAN addresses, not one gateway address.";

/// Why the decoy may not serve now, or None.
pub fn refusal(svc: &DecoyService) -> Option<String> {
    if !svc.enabled {
        return Some("turned off in Palisade".into());
    }
    let Some(v) = svc.verdict.as_deref().and_then(Verdict::parse) else {
        return Some("waiting for the host preflight (decoy-preflight.sh > preflight.json)".into());
    };
    if v == Verdict::NotAdvised && svc.override_by.is_none() {
        return Some("the host preflight says Not advised; see Traps > Decoy service".into());
    }
    None
}

// ---- the link ----

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(proto::CONFIG_PATH, post(config))
        .route(proto::EVENTS_PATH, post(events))
        .route(proto::PREFLIGHT_PATH, post(preflight))
}

fn reply(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({ "error": msg })),
    )
        .into_response()
}

/// The calling decoy, from `Authorization: Bearer pal_decoy_...`.
pub struct Caller {
    svc: DecoyService,
    ip: IpAddr,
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
            .map(|a| a[7..].trim())
            .filter(|s| s.starts_with(proto::TOKEN_PREFIX) && s.len() <= 128);
        let Some(secret) = secret else {
            tracing::warn!(event = "decoy.auth_failed", ip = %ip, "decoy request without a decoy token");
            return Err(reply(StatusCode::UNAUTHORIZED, "invalid decoy token"));
        };
        match st.db.decoy_by_secret(secret).await {
            Ok(Some(svc)) => Ok(Self { svc, ip }),
            Ok(None) => {
                tracing::warn!(event = "decoy.auth_failed", ip = %ip, "unknown decoy token");
                Err(reply(StatusCode::UNAUTHORIZED, "invalid decoy token"))
            }
            Err(_) => Err(reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable")),
        }
    }
}

async fn config(State(st): State<Arc<AppState>>, c: Caller, Json(s): Json<Status>) -> Response {
    let runtime = if s.runtime == "gvisor" {
        "gvisor"
    } else {
        "runc"
    };
    let _ = st
        .db
        .decoy_seen(
            &c.svc.id,
            &c.ip.to_canonical().to_string(),
            &crate::db::decoyd::Seen {
                version: &clean(&s.version, 64),
                kernel: &clean(&s.kernel, 128),
                runtime,
                served: i64::try_from(s.served).unwrap_or(i64::MAX),
                hidden: i64::try_from(s.hidden).unwrap_or(i64::MAX),
                no_gateway: s.no_gateway && c.svc.exposure != "internet",
            },
        )
        .await;
    let mut cfg = Config {
        refresh: 60,
        exposure: c.svc.exposure.clone(),
        ..Default::default()
    };
    match refusal(&c.svc) {
        Some(why) => cfg.why = why,
        None => match open_seed(&st, &c.svc) {
            Ok(seed) => {
                cfg.run = true;
                cfg.puzzle = c.svc.puzzle;
                cfg.bomb = bomb_text(&c.svc, &seed);
                cfg.seed = base64::engine::general_purpose::STANDARD.encode(seed.as_bytes());
            }
            Err(e) => {
                tracing::error!(event = "decoy.seed", decoy = %c.svc.name, error = %e, "cannot open a decoy's seed");
                cfg.why = "Palisade cannot open this decoy's seed".into();
            }
        },
    }
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, "no-store")],
        Json(cfg),
    )
        .into_response()
}

async fn preflight(
    State(st): State<Arc<AppState>>,
    c: Caller,
    Json(p): Json<Preflight>,
) -> Response {
    let (verdict, findings) = evaluate(&p.facts);
    let now = crate::db::now_ms();
    let ran = p.ran_at.saturating_mul(1000);
    let ran = if ran <= 0 || ran > now + 86_400_000 {
        now
    } else {
        ran
    };
    let json = serde_json::to_string(&p.facts).unwrap_or_default();
    let old = c.svc.verdict.as_deref().and_then(Verdict::parse);
    if st
        .db
        .set_decoy_preflight(
            &c.svc.id,
            &json,
            ran,
            verdict.as_str(),
            old == Some(verdict),
        )
        .await
        .is_err()
    {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    tracing::info!(event = "decoy.preflight", decoy = %c.svc.name, verdict = verdict.as_str(), "host preflight received");
    if verdict == Verdict::NotAdvised && old != Some(Verdict::NotAdvised) && c.svc.enabled {
        let why: Vec<&str> = findings
            .iter()
            .filter(|f| f.level == Verdict::NotAdvised)
            .map(|f| f.text.as_str())
            .collect();
        alert(
            &st,
            &c.svc.name,
            "preflight: Not advised",
            &format!("The decoy stopped: {}", why.join(" ")),
        )
        .await;
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn alert(st: &AppState, decoy: &str, what: &str, detail: &str) {
    tracing::warn!(event = "decoy.alert", decoy = %decoy, what = %what, "decoy alert");
    st.db
        .audit(AuditEntry {
            action: "DECOY_ALERT",
            outcome: "ALERT",
            details: Some(format!("{decoy}: {what}. {detail}")),
            transport: Some("DECOY"),
            ..Default::default()
        })
        .await;
    st.notifier.notify(Event {
        event: "decoy.alert",
        job_id: String::new(),
        kind: "DECOY".into(),
        target: what.to_owned(),
        endpoint: decoy.to_owned(),
        submitted_by: None,
        verdict: "ALERT".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: Some(detail.to_owned()),
        finished_at: crate::timefmt::rfc3339(crate::db::now_ms()),
    });
}

/// The honeytoken lookup a strong event names, if it matches this decoy's persona.
pub fn verify(p: &Persona, e: &proto::Event) -> Option<(String, &'static str)> {
    match e.face.as_str() {
        "login" | "dashboard" => p
            .creds
            .iter()
            .find(|c| {
                c.kind == CredKind::Login
                    && c.source == e.source
                    && c.user.eq_ignore_ascii_case(&e.user)
            })
            .map(|c| {
                (
                    login_lookup(&c.user),
                    if e.face == "login" {
                        "DECOY_LOGIN"
                    } else {
                        "DECOY_PAGE"
                    },
                )
            }),
        "api" => p
            .creds
            .iter()
            .find(|c| {
                c.kind == CredKind::Key
                    && c.source == e.source
                    && !e.key.is_empty()
                    && (crate::auth::token::constant_time_eq(&c.secret, &e.key)
                        || crate::auth::token::constant_time_eq(&c.user, &e.key))
            })
            .map(|c| (hash_secret(&c.secret), "DECOY_API")),
        _ => None,
    }
}

async fn events(State(st): State<Arc<AppState>>, c: Caller, Json(b): Json<Batch>) -> Response {
    if !st.decoyd.batches.allow(&c.svc.id) {
        tracing::warn!(event = "decoy.rate_limited", decoy = %c.svc.name, "decoy sent too many batches");
        return reply(StatusCode::TOO_MANY_REQUESTS, "too many events");
    }
    if b.dropped > 0 {
        tracing::warn!(event = "decoy.dropped", decoy = %c.svc.name, dropped = b.dropped, "the decoy dropped events while its spool was full");
    }
    let persona = open_seed(&st, &c.svc).ok().map(|s| Persona::derive(&s));
    for e in b.events.into_iter().take(proto::MAX_BATCH) {
        let Ok(ip) = e.ip.parse::<IpAddr>().map(|i| i.to_canonical()) else {
            continue;
        };
        let ua = clean(&e.user_agent, 255);
        let mut strength = e.signal;
        let mut detail = clean(&e.detail, 200);
        if strength == Signal::Strong {
            match persona.as_ref().and_then(|p| verify(p, &e)) {
                Some((lookup, via)) => {
                    st.decoys
                        .lookup(&lookup, ip, (!ua.is_empty()).then_some(ua.as_str()), via);
                }
                None => {
                    // Not one of its planted credentials: keep it, but as a plain alert.
                    strength = Signal::Medium;
                    detail = clean(&format!("unverified: {detail}"), 200);
                }
            }
        }
        let face = match e.face.as_str() {
            f @ ("bait" | "login" | "dashboard" | "api" | "maze" | "panel" | "scan") => f,
            _ => "other",
        };
        let tags: Vec<String> = e.tags.iter().take(8).map(|t| clean(t, 16)).collect();
        let ev = st
            .db
            .add_decoy_event(NewEvent {
                decoy_id: &c.svc.id,
                ip: &ip.to_string(),
                face,
                strength: strength.as_str(),
                method: &clean(&e.method, 16),
                path: &clean(&e.path, 255),
                user_agent: &ua,
                detail: &detail,
                tags: &clean(&tags.join(","), 128),
            })
            .await;
        if strength == Signal::Medium
            && let Ok(ev) = &ev
        {
            st.response.submit(crate::response::Trip {
                source: crate::response::Source::Decoy,
                source_id: ev.clone(),
                decoy_id: Some(c.svc.id.clone()),
                agent_id: c.svc.agent_id,
                label: clean(&format!("{}: {detail}", c.svc.name), 200),
                ip,
                tier: crate::response::decoy_tier(strength.as_str(), face),
            });
        }
        if strength == Signal::Medium
            && st.decoyd.first(&c.svc.id, ip)
            && st.decoyd.alerts.allow("all")
        {
            alert(&st, &c.svc.name, &detail, &format!("{detail} from {ip}.")).await;
        }
    }
    for (hour, m) in maze_hours(&b.maze, crate::db::now_ms()) {
        let _ = st
            .db
            .add_maze_time(&c.svc.id, &MazeHour { hour, ..m })
            .await;
    }
    let _ = st.db.prune_decoy_events().await;
    StatusCode::NO_CONTENT.into_response()
}

/// Maze reports summed per UTC hour, with every number capped: a decoy can
/// claim at most an hour of time and 10 000 pages per report.
pub fn maze_hours(burns: &[proto::Burn], now: i64) -> Vec<(i64, MazeHour)> {
    const HOUR: i64 = 3_600_000;
    let mut out: Vec<(i64, MazeHour)> = Vec::new();
    for b in burns.iter().take(proto::MAX_BURNS) {
        if b.ip.parse::<IpAddr>().is_err() {
            continue;
        }
        // A clock far off (or a decoy lying about it) counts as now.
        let at = if b.at > now + HOUR || b.at < now - 7 * 86_400_000 {
            now
        } else {
            b.at
        };
        let hour = at - at.rem_euclid(HOUR);
        let add = MazeHour {
            hour,
            burned_ms: i64::try_from(b.ms.min(HOUR as u64)).unwrap_or(0),
            pages: i64::try_from(b.pages.min(10_000)).unwrap_or(0),
            visitors: i64::from(b.new),
        };
        match out.iter_mut().find(|(h, _)| *h == hour) {
            Some((_, m)) => {
                m.burned_ms += add.burned_ms;
                m.pages += add.pages;
                m.visitors += add.visitors;
            }
            None => out.push((hour, add)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts() -> Facts {
        Facts {
            cores: Some(4),
            load15: Some(0.4),
            mem_available_mb: Some(8000),
            arch: Some("x86_64".into()),
            kernel: Some("6.6.30".into()),
            cgroup: Some("v2".into()),
            seccomp: Some(true),
            limits: Some(true),
            runsc: Some("runsc version release-20261214.0".into()),
            runsc_runtime: Some(true),
            directfs_off: Some(true),
            sandbox_ok: Some(true),
            idle_pct: Some(0.05),
            req_ms: Some(1.7),
            file_us: Some(100.0),
            kvm: Some(false),
            virt: Some("kvm".into()),
            disk_free_mb: Some(50_000),
            port_taken: Some(false),
            shared_ip: Some(false),
            containers: Some(4),
            nas: None,
            rootless: Some(false),
        }
    }

    #[test]
    fn a_good_host_is_recommended() {
        let (v, f) = evaluate(&facts());
        assert_eq!(v, Verdict::Recommended, "{f:?}");
        assert!(f.is_empty());
    }

    #[test]
    fn old_gvisor_and_small_hosts_are_not_advised() {
        let mut f = facts();
        f.runsc = Some("runsc version release-20261116.0".into());
        let (v, why) = evaluate(&f);
        assert_eq!(v, Verdict::NotAdvised);
        assert!(why[0].text.contains("release-20261130.0"));
        let mut f = facts();
        f.cores = Some(1);
        assert_eq!(evaluate(&f).0, Verdict::NotAdvised);
        let mut f = facts();
        f.req_ms = Some(6.0);
        assert_eq!(evaluate(&f).0, Verdict::NotAdvised);
        let mut f = facts();
        f.port_taken = Some(true);
        assert_eq!(evaluate(&f).0, Verdict::NotAdvised);
    }

    #[test]
    fn no_gvisor_is_a_warning_and_unknowns_are_not_failures() {
        let mut f = facts();
        f.runsc = None;
        f.runsc_runtime = Some(false);
        f.sandbox_ok = None;
        f.idle_pct = None;
        f.req_ms = None;
        let (v, why) = evaluate(&f);
        assert_eq!(v, Verdict::Warn);
        assert!(why.iter().any(|w| w.text.contains("hardened runc")));
        assert_eq!(evaluate(&Facts::default()).0, Verdict::Warn);
        let mut f = facts();
        f.nas = Some("Synology DSM".into());
        assert_eq!(evaluate(&f).0, Verdict::Warn);
        let mut f = facts();
        f.rootless = Some(true);
        let (v, why) = evaluate(&f);
        assert_eq!(v, Verdict::Warn);
        assert!(why.iter().any(|w| w.text == HIDDEN_SOURCE));
    }

    #[test]
    fn runsc_versions_and_kernels() {
        assert_eq!(
            runsc_release("runsc version release-20261130.0"),
            Some(20_261_130)
        );
        assert_eq!(runsc_release("release-20261130.1"), Some(20_261_130));
        assert_eq!(runsc_release("runsc version 0.0.0"), None);
        assert!(kernel_old("5.10.0-28-amd64"));
        assert!(!kernel_old("6.1.0"));
        assert!(!kernel_old("weird"));
    }

    #[test]
    fn only_planted_credentials_verify() {
        let p = Persona::derive(&Seed::new([5; 32]));
        let login = p
            .creds
            .iter()
            .find(|c| c.kind == CredKind::Login)
            .expect("login");
        let mut e = proto::Event {
            at: 0,
            ip: "192.0.2.1".into(),
            face: "login".into(),
            signal: Signal::Strong,
            method: "POST".into(),
            path: p.login_path.into(),
            user_agent: String::new(),
            detail: String::new(),
            source: login.source.into(),
            user: login.user.to_uppercase(),
            key: String::new(),
            pw: String::new(),
            tags: Vec::new(),
        };
        assert_eq!(verify(&p, &e).map(|x| x.0), Some(login_lookup(&login.user)));
        e.user = "someone-else".into();
        assert!(verify(&p, &e).is_none());
        let key = p.keys_in("dashboard").next().expect("key");
        e.face = "api".into();
        e.source = "dashboard".into();
        e.key = key.secret.clone();
        assert_eq!(verify(&p, &e).map(|x| x.1), Some("DECOY_API"));
        e.key = "pal_fake".into();
        assert!(verify(&p, &e).is_none());
    }

    #[test]
    fn maze_reports_are_summed_per_hour_and_capped() {
        let now = 10 * 3_600_000 + 5;
        let b = |at: i64, ms: u64, pages: u64, new: bool| proto::Burn {
            at,
            ip: "192.0.2.1".into(),
            pages,
            ms,
            new,
        };
        let out = maze_hours(
            &[
                b(now, 1000, 3, true),
                b(now - 3, 500, 1, false),
                b(now - 3_600_000, u64::MAX, u64::MAX, true),
                b(now + 86_400_000, 7, 1, false),
                proto::Burn {
                    ip: "not an ip".into(),
                    ..b(now, 1, 1, true)
                },
            ],
            now,
        );
        assert_eq!(out.len(), 2);
        let this = &out[0].1;
        assert_eq!(out[0].0, 10 * 3_600_000);
        assert_eq!((this.burned_ms, this.pages, this.visitors), (1507, 5, 1));
        let last = &out[1].1;
        assert_eq!(
            (last.burned_ms, last.pages, last.visitors),
            (3_600_000, 10_000, 1)
        );
    }

    #[test]
    fn refusal_follows_switch_preflight_and_override() {
        let mut s = DecoyService {
            id: "d".into(),
            name: "n".into(),
            agent_id: None,
            prefix: String::new(),
            seed_sealed: String::new(),
            enabled: false,
            exposure: "lan".into(),
            internet_by: None,
            created_at: 0,
            created_by: None,
            last_seen_at: None,
            last_ip: None,
            version: None,
            kernel: None,
            runtime: None,
            served: 0,
            hidden: 0,
            no_gateway: false,
            preflight_json: None,
            preflight_at: None,
            verdict: None,
            override_by: None,
            override_at: None,
            puzzle: true,
            bomb: "off".into(),
            bomb_text: None,
        };
        assert!(refusal(&s).is_some_and(|w| w.contains("off")));
        s.enabled = true;
        assert!(refusal(&s).is_some_and(|w| w.contains("preflight")));
        s.verdict = Some("warn".into());
        assert!(refusal(&s).is_none());
        s.verdict = Some("not_advised".into());
        assert!(refusal(&s).is_some());
        s.override_by = Some("admin".into());
        assert!(refusal(&s).is_none());
    }
}
