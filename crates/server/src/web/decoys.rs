//! Honeytokens: fake API tokens, agent tokens, sign-ins and URLs that an admin
//! plants on a host and nobody honest ever uses. Palisade checks them in its own
//! auth path (no outside service sees them), so a use means the host leaked.
//! Each one is minted for one host, so the alert names where it leaked from.
//!
//! A use is answered exactly like any other wrong credential or unknown page;
//! recording happens off the request in a background worker, so a decoy can't be
//! told apart by its answer or its timing. From the alert an admin bans the
//! address for 4 hours with a passkey: through CrowdSec's LAPI where Palisade may
//! write to it, otherwise through Palisade's own nftables set on this server.
//! See docs/decisions/0001-honeytokens.md.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use rand::Rng;
use serde::Deserialize;
use tokio::sync::mpsc;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::auth::token::{hash_secret, random_secret};
use crate::db::audit::AuditEntry;
use crate::db::honeytokens::{MAX_PER_HOST, NewHoneytoken};
use crate::db::sessions::Session;
use crate::db::users::User;
use crate::webhook::Event;

pub const API_TOKEN: &str = "api_token";
pub const AGENT_TOKEN: &str = "agent_token";
pub const LOGIN: &str = "login";
pub const URL: &str = "url";
pub const KINDS: [&str; 4] = [API_TOKEN, AGENT_TOKEN, LOGIN, URL];

/// The step-up action for a ban taken from a trip.
pub const BAN: &str = "decoys.ban";
/// A trip ban is always this long; longer or wider bans are CrowdSec page work.
pub const BAN_DURATION: &str = "4h";
pub const BAN_SECS: u32 = 4 * 3600;

/// A second use from the same address within this is not recorded again.
const RECORD_EVERY: Duration = Duration::from_secs(60);
/// A second alert for the same token and address within this is not sent.
const NOTIFY_EVERY: Duration = Duration::from_secs(600);
/// Trips recorded per minute across all tokens, so a flood can't fill the database.
const RECORD_BUDGET: u32 = 120;
/// Uses waiting for the worker; more are dropped (the throttle would skip them anyway).
const QUEUE: usize = 256;

#[derive(Debug, Clone)]
struct Entry {
    id: String,
    agent_id: Option<i64>,
    kind: String,
    label: String,
    /// The decoy service that planted it, if any.
    decoy_id: Option<String>,
}

/// One use, as seen in the auth path.
#[derive(Debug)]
pub struct Hit {
    entry: Entry,
    ip: IpAddr,
    user_agent: Option<String>,
    via: &'static str,
    /// A sign-in decoy's user name: skipped if a real user has taken it since.
    username: Option<String>,
}

/// Live honeytokens by lookup hash, and the queue to the worker that records uses.
pub struct Registry {
    live: RwLock<HashMap<String, Entry>>,
    tx: mpsc::Sender<Hit>,
    rx: Mutex<Option<mpsc::Receiver<Hit>>>,
    seen: Mutex<HashMap<(String, IpAddr), Instant>>,
    told: Mutex<HashMap<(String, IpAddr), Instant>>,
    budget: crate::auth::ratelimit::RateLimit,
}

impl Default for Registry {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            live: RwLock::default(),
            tx,
            rx: Mutex::new(Some(rx)),
            seen: Mutex::default(),
            told: Mutex::default(),
            budget: crate::auth::ratelimit::RateLimit::new(RECORD_BUDGET, Duration::from_secs(60)),
        }
    }
}

/// Whether `key` was let through within `every`; marks it now if not.
fn first_in(
    m: &Mutex<HashMap<(String, IpAddr), Instant>>,
    key: (String, IpAddr),
    every: Duration,
) -> bool {
    let mut g = m.lock().unwrap_or_else(|p| p.into_inner());
    if g.len() > 10_000 {
        g.retain(|_, t| t.elapsed() < every);
    }
    if g.get(&key).is_some_and(|t| t.elapsed() < every) {
        return false;
    }
    g.insert(key, Instant::now());
    true
}

impl Registry {
    fn matched(&self, lookup: &str) -> Option<Entry> {
        self.live
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(lookup)
            .cloned()
    }

    fn hit(
        &self,
        lookup: &str,
        ip: IpAddr,
        ua: Option<&str>,
        via: &'static str,
        username: Option<&str>,
    ) -> bool {
        let Some(entry) = self.matched(lookup) else {
            return false;
        };
        // Full queue: drop, the auth path never waits.
        let _ = self.tx.try_send(Hit {
            entry,
            ip,
            user_agent: ua.map(|s| s.chars().take(255).collect()),
            via,
            username: username.map(str::to_owned),
        });
        true
    }

    /// A bearer secret Palisade did not know. True if it is a honeytoken.
    pub fn token(&self, secret: &str, ip: IpAddr, ua: Option<&str>, via: &'static str) -> bool {
        secret.len() <= 128 && self.hit(&hash_secret(secret), ip, ua, via, None)
    }

    /// A sign-in with this user name. True if it is a honeytoken.
    pub fn login(&self, username: &str, ip: IpAddr, ua: Option<&str>, via: &'static str) -> bool {
        username.len() <= 255 && self.hit(&login_lookup(username), ip, ua, via, Some(username))
    }

    /// A GET for a path nothing serves. True if it is a honeytoken.
    pub fn url(&self, path: &str, ip: IpAddr, ua: Option<&str>) -> bool {
        path.len() <= 512 && self.hit(&url_lookup(path), ip, ua, "URL", None)
    }

    /// A use of the honeytoken stored under `lookup`, seen somewhere else (a decoy service).
    pub fn lookup(&self, lookup: &str, ip: IpAddr, ua: Option<&str>, via: &'static str) -> bool {
        self.hit(lookup, ip, ua, via, None)
    }

    pub fn len(&self) -> usize {
        self.live.read().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn login_lookup(username: &str) -> String {
    hash_secret(&format!("login:{}", username.trim().to_lowercase()))
}

/// `path` without its leading `/`, as the router hands it over.
pub fn url_lookup(path: &str) -> String {
    hash_secret(&format!("url:/{}", path.trim_start_matches('/')))
}

/// Read the live honeytokens into memory; called at start and after each change.
pub async fn load(st: &AppState) {
    let Ok(list) = st.db.list_honeytokens().await else {
        tracing::warn!(
            event = "honeytoken.load_failed",
            "could not read honeytokens; keeping the old list"
        );
        return;
    };
    let live: HashMap<String, Entry> = list
        .into_iter()
        .filter(|t| t.revoked_at.is_none())
        .map(|t| {
            (
                t.lookup,
                Entry {
                    id: t.id,
                    agent_id: t.agent_id,
                    kind: t.kind,
                    label: t.label,
                    decoy_id: t.decoy_id,
                },
            )
        })
        .collect();
    *st.decoys.live.write().unwrap_or_else(|p| p.into_inner()) = live;
}

/// Load the list and start the worker that records uses.
pub fn spawn(st: Arc<AppState>) {
    let Some(mut rx) = st.decoys.rx.lock().ok().and_then(|mut g| g.take()) else {
        return;
    };
    tokio::spawn(async move {
        load(&st).await;
        while let Some(h) = rx.recv().await {
            record(&st, h).await;
        }
    });
}

async fn host_name(st: &AppState, agent_id: Option<i64>) -> String {
    match agent_id {
        None => crate::canary::hostname(),
        Some(a) => match st.db.agent(a).await {
            Ok(Some(x)) => x.name,
            _ => format!("agent {a}"),
        },
    }
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        API_TOKEN => "API token",
        AGENT_TOKEN => "agent token",
        LOGIN => "sign-in",
        URL => "URL",
        _ => "decoy",
    }
}

async fn record(st: &AppState, h: Hit) {
    let key = (h.entry.id.clone(), h.ip);
    if !first_in(&st.decoys.seen, key.clone(), RECORD_EVERY) || !st.decoys.budget.allow("all") {
        return;
    }
    if let Some(u) = &h.username {
        // A real account took this name after the decoy was made: not a trip.
        if matches!(st.db.user_by_username(u).await, Ok(Some(_))) {
            return;
        }
    }
    let ip = h.ip.to_canonical().to_string();
    let trip = match st
        .db
        .add_trip(&h.entry.id, &ip, h.user_agent.as_deref(), h.via)
        .await
    {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "could not store a honeytoken use");
            String::new()
        }
    };
    let host = host_name(st, h.entry.agent_id).await;
    let what = kind_label(&h.entry.kind);
    if !trip.is_empty() {
        st.response.submit(crate::response::Trip {
            source: crate::response::Source::Honeytoken,
            source_id: trip.clone(),
            decoy_id: h.entry.decoy_id.clone(),
            agent_id: h.entry.agent_id,
            label: clean_label(&format!("{}: {}", host, h.entry.label)),
            ip: h.ip,
            tier: crate::response::honeytoken_tier(&h.entry.kind),
        });
    }
    tracing::error!(
        event = "honeytoken.tripped",
        host = %host,
        kind = %h.entry.kind,
        label = %h.entry.label,
        ip = %ip,
        via = h.via,
        "honeytoken used: someone has secrets from this host"
    );
    st.db
        .audit(AuditEntry {
            action: "HONEYTOKEN_TRIPPED",
            outcome: "ALERT",
            details: Some(format!("{host}: {} ({what}) from {ip}", h.entry.label)),
            transport: Some(h.via),
            ip: Some(ip.clone()),
            user_agent: h.user_agent.clone(),
            ..Default::default()
        })
        .await;
    let news = crate::cases::honeytoken(st, h.entry.agent_id, &host, &h.entry.label, what, &ip)
        .await
        .news;
    // The throttle never holds back something new to a case.
    if !first_in(&st.decoys.told, key, NOTIFY_EVERY) && !news {
        return;
    }
    let link = st.cfg.public_url.as_ref().map_or_else(String::new, |u| {
        format!(
            " Ban it for 4 hours: {}/admin/decoys#trip-{trip}",
            u.as_str().trim_end_matches('/')
        )
    });
    st.notifier.notify(Event {
        event: "honeytoken.tripped",
        job_id: String::new(),
        kind: "HONEYTOKEN".into(),
        target: h.entry.label.clone(),
        endpoint: host,
        submitted_by: None,
        verdict: "ALERT".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: Some(format!("{what} used from {ip}.{link}")),
        finished_at: crate::timefmt::rfc3339(crate::db::now_ms()),
    });
}

// ---- minting ----

/// What the admin plants, shown once.
pub struct Minted {
    pub kind: &'static str,
    pub label: String,
    /// Lines to copy onto the host.
    pub plant: String,
    pub hint: String,
    /// The value itself: the token, the sign-in user name or the path.
    pub secret: String,
    /// A sign-in decoy's password; empty for the other kinds.
    pub pass: String,
    lookup: String,
}

impl Minted {
    /// The hash Palisade matches on.
    pub fn lookup(&self) -> &str {
        &self.lookup
    }
}

fn pick<'a>(r: &mut impl Rng, list: &[&'a str]) -> &'a str {
    list[r.random_range(0..list.len())]
}

fn alnum(r: &mut impl Rng, n: usize) -> String {
    const A: &[u8] = b"abcdefghijkmnopqrstuvwxyz23456789";
    (0..n)
        .map(|_| A[r.random_range(0..A.len())] as char)
        .collect()
}

/// A fresh decoy of `kind`. Names vary per mint, so no two hosts share a fingerprint.
pub fn mint(kind: &str, base: &str) -> Option<Minted> {
    let mut r = rand::rng();
    let base = base.trim_end_matches('/');
    let m = match kind {
        API_TOKEN => {
            let secret = format!("{}{}", crate::db::tokens::SECRET_PREFIX, random_secret());
            Minted {
                kind: API_TOKEN,
                label: String::new(),
                plant: format!(
                    "# Palisade API (backup job)\nPALISADE_URL={base}\nPALISADE_API_TOKEN={secret}\n"
                ),
                hint: secret.chars().take(10).collect(),
                lookup: hash_secret(&secret),
                pass: String::new(),
                secret,
            }
        }
        AGENT_TOKEN => {
            let secret = format!("{}{}", crate::db::agents::SECRET_PREFIX, random_secret());
            Minted {
                kind: AGENT_TOKEN,
                label: String::new(),
                plant: format!(
                    "# AGENT_SERVER_URL={base}; this line goes in the file AGENT_TOKEN_FILE names\n{secret}\n"
                ),
                hint: secret.chars().take(16).collect(),
                lookup: hash_secret(&secret),
                pass: String::new(),
                secret,
            }
        }
        LOGIN => {
            let user = format!(
                "{}-{}",
                pick(
                    &mut r,
                    &[
                        "svc-backup",
                        "backup",
                        "ops",
                        "deploy",
                        "monitor",
                        "nas-admin",
                        "sysadmin",
                        "replica",
                        "restic",
                        "maint"
                    ]
                ),
                alnum(&mut r, 4)
            );
            let pass = random_secret().chars().take(20).collect::<String>();
            Minted {
                kind: LOGIN,
                label: String::new(),
                plant: format!("{base}/login\nuser: {user}\npassword: {pass}\n"),
                lookup: login_lookup(&user),
                hint: user.clone(),
                secret: user,
                pass,
            }
        }
        URL => {
            let path = format!(
                "/{}/{}-{}{}",
                pick(&mut r, &["backup", "exports", "share", "old", "files"]),
                pick(
                    &mut r,
                    &[
                        "db-dump",
                        "config-backup",
                        "keys",
                        "vault-export",
                        "credentials",
                        "users"
                    ]
                ),
                alnum(&mut r, 10),
                pick(&mut r, &[".tar.gz", ".sql.gz", ".zip", ".json", ".kdbx"])
            );
            Minted {
                kind: URL,
                label: String::new(),
                plant: format!("{base}{path}\n"),
                lookup: url_lookup(&path),
                hint: path.clone(),
                secret: path,
                pass: String::new(),
            }
        }
        _ => return None,
    };
    Some(m)
}

pub fn kind_name(kind: &str) -> &'static str {
    kind_label(kind)
}

fn default_label(kind: &str, host: &str) -> String {
    match kind {
        API_TOKEN => format!("API token in a .env on {host}"),
        AGENT_TOKEN => format!("agent token file on {host}"),
        LOGIN => format!("saved sign-in on {host}"),
        _ => format!("bookmarked URL on {host}"),
    }
}

/// Clean an admin's label: printable, one line, at most 120 characters.
pub fn clean_label(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !crate::webhook::is_bidi_control(*c))
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned()
}

// ---- bans ----

/// Why `ip` can't be banned from a trip, if it can't.
pub fn refuse(sh: &crate::response::Shield, ip: IpAddr, me: IpAddr) -> Option<String> {
    let ip = ip.to_canonical().to_string();
    crate::crowdsec::check_ban(&ip, "ban", BAN_DURATION, "honeytoken", Some(me))
        .err()
        .or_else(|| sh.manual_reason(&ip))
}

/// Where a trip ban goes right now: "crowdsec" or "nft".
pub fn ban_route(st: &AppState) -> &'static str {
    if st.crowdsec.configured() && !st.cfg.crowdsec_read_only {
        "crowdsec"
    } else {
        "nft"
    }
}

/// Check a trip ban before asking for the passkey, and again after it.
pub async fn check_trip_ban(st: &AppState, trip: &str, me: IpAddr) -> Result<IpAddr, String> {
    if trip.is_empty() || trip.len() > 64 {
        return Err("Unknown item.".into());
    }
    let t = st
        .db
        .trip(trip)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or("That use is no longer recorded.")?;
    let ip: IpAddr =
        t.ip.parse()
            .map_err(|_| "That use has no address.".to_owned())?;
    let sh = crate::response::manual_shield(st).await?;
    match refuse(&sh, ip, me) {
        Some(m) => Err(m),
        None => Ok(ip),
    }
}

/// Ban a trip's address for 4 hours; called after a passkey confirmation.
pub async fn confirm_ban(
    st: &Arc<AppState>,
    me: &User,
    info: &RequestInfo,
    trip: &str,
) -> Result<String, String> {
    let ip = check_trip_ban(st, trip, info.ip).await?;
    let label = match st.db.trip(trip).await {
        Ok(Some(t)) => match st.db.honeytoken(&t.token_id).await {
            Ok(Some(h)) => h.label,
            _ => "honeytoken".into(),
        },
        _ => "honeytoken".into(),
    };
    let reason = clean_label(&format!("used honeytoken: {label}"));
    let via = ban_route(st);
    // Until the ban is recorded, so the drift check can't take it for a stray one.
    let op = st.response.ops.lock().await;
    if via == "crowdsec" {
        let ban = crate::crowdsec::check_ban(
            &ip.to_string(),
            "ban",
            BAN_DURATION,
            &reason,
            Some(info.ip),
        )?;
        st.crowdsec
            .ban(&ban, &me.username)
            .await
            .map_err(|e| format!("CrowdSec refused: {e}"))?;
        crate::crowdsec::tick(st, false).await;
    } else {
        crate::firewall::ban(crate::firewall::dir(), ip, BAN_SECS)
            .await
            .map_err(|e| format!("Palisade's ban set refused: {}", e.message))?;
    }
    let ip_s = ip.to_string();
    let saved = st
        .db
        .add_decision(crate::db::response::NewDecision {
            source: "manual",
            source_id: Some(trip),
            label: Some(&reason),
            ip: &ip_s,
            tier: 1,
            planned: "button",
            action: "button",
            mode: "manual",
            outcome: "applied",
            secs: i64::from(BAN_SECS),
            via: Some(via),
            decided_by: Some(&me.username),
            ..Default::default()
        })
        .await;
    if saved.is_err() {
        return Err(crate::response::unrecorded(st, ip, via).await);
    }
    drop(op);
    let _ = st.db.trip_banned(trip, &me.username, via).await;
    tracing::warn!(event = "honeytoken.ban", user = %me.username, ip = %ip, via, "address that used a honeytoken banned for 4h with a passkey");
    audit(
        st,
        me,
        info,
        "HONEYTOKEN_BAN",
        format!("{ip} for {BAN_DURATION} via {via} ({label})"),
    )
    .await;
    let how = if via == "crowdsec" {
        "through CrowdSec; your bouncers pick it up on their next pull"
    } else {
        "in Palisade's own firewall set on this server"
    };
    Ok(format!("Banned {ip} for 4 hours {how}."))
}

// ---- the page ----

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/decoys", get(page).post(create))
        .route("/admin/decoys/{id}/revoke", post(revoke))
}

struct TokenRow {
    id: String,
    host: String,
    kind: String,
    label: String,
    hint: String,
    created: String,
    trips: i64,
    last: String,
    live: bool,
    /// Planted by a decoy service, which retires it itself.
    managed: bool,
}

struct TripRow {
    id: String,
    at: String,
    host: String,
    label: String,
    ip: String,
    via: String,
    user_agent: String,
    banned: String,
    /// Why it can't be banned, if it can't.
    refused: String,
}

#[derive(Template)]
#[template(path = "decoys.html")]
struct DecoysPage {
    nav: Nav,
    tokens: Vec<TokenRow>,
    trips: Vec<TripRow>,
    hosts: Vec<(String, String)>,
    minted: Vec<Minted>,
    route: &'static str,
    public_url: bool,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, info: RequestInfo) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(&st, Nav::new("decoys", &s, &u), &info, Vec::new()).await
}

async fn show(st: &AppState, nav: Nav, info: &RequestInfo, minted: Vec<Minted>) -> Response {
    let (Ok(list), Ok(agents), Ok(trips)) = (
        st.db.list_honeytokens().await,
        st.db.list_agents().await,
        st.db.recent_trips(100).await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let server = crate::canary::hostname();
    let host = |a: Option<i64>| match a {
        None => server.clone(),
        Some(id) => agents
            .iter()
            .find(|x| x.id == id)
            .map_or_else(|| format!("agent {id}"), |x| x.name.clone()),
    };
    let sh = if trips.is_empty() {
        Ok(crate::response::Shield::default())
    } else {
        crate::response::manual_shield(st).await
    };
    let trip_rows = trips
        .into_iter()
        .map(|t| {
            let tok = list.iter().find(|h| h.id == t.token_id);
            let refused = match (t.ip.parse::<IpAddr>(), &sh) {
                (Ok(ip), Ok(sh)) => refuse(sh, ip, info.ip).unwrap_or_default(),
                (Ok(_), Err(m)) => m.clone(),
                (Err(_), _) => "no address".into(),
            };
            TripRow {
                id: t.id,
                at: fmt_ts(t.at),
                host: tok.map(|h| host(h.agent_id)).unwrap_or_default(),
                label: tok.map(|h| h.label.clone()).unwrap_or_default(),
                ip: t.ip,
                via: t.via,
                user_agent: t.user_agent.unwrap_or_default(),
                banned: t.banned_at.map_or_else(String::new, |at| {
                    format!(
                        "{} · {} · {}",
                        fmt_ts(at),
                        t.banned_by.unwrap_or_default(),
                        t.ban_via.unwrap_or_default()
                    )
                }),
                refused,
            }
        })
        .collect();
    let tokens = list
        .iter()
        .map(|h| TokenRow {
            id: h.id.clone(),
            host: host(h.agent_id),
            kind: h.kind.clone(),
            label: h.label.clone(),
            hint: h.hint.clone(),
            created: fmt_ts(h.created_at),
            trips: h.trips,
            last: h.last_tripped_at.map(fmt_ts).unwrap_or_default(),
            live: h.revoked_at.is_none(),
            managed: h.decoy_id.is_some(),
        })
        .collect();
    let mut hosts = vec![(String::new(), format!("{server} (this server)"))];
    hosts.extend(agents.iter().map(|a| (a.id.to_string(), a.name.clone())));
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &DecoysPage {
            nav,
            tokens,
            trips: trip_rows,
            hosts,
            minted,
            route: ban_route(st),
            public_url: st.cfg.public_url.is_some(),
        },
    )
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    label: String,
}

fn back(s: &Session, error: Option<String>, ok: Option<String>) -> Response {
    super::ux::back(s, "/admin/decoys", error, ok)
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let agent = match f.host.trim() {
        "" => None,
        v => match v.parse::<i64>() {
            Ok(id) => match st.db.agent(id).await {
                Ok(Some(a)) => Some(a),
                _ => return back(&s, Some("Unknown agent.".into()), None),
            },
            Err(_) => return back(&s, Some("Unknown agent.".into()), None),
        },
    };
    let agent_id = agent.as_ref().map(|a| a.id);
    let host = agent
        .as_ref()
        .map_or_else(crate::canary::hostname, |a| a.name.clone());
    let kinds: Vec<&str> = match f.kind.trim() {
        "all" => KINDS.to_vec(),
        k if KINDS.contains(&k) => vec![k],
        _ => return back(&s, Some("Pick what kind of decoy to make.".into()), None),
    };
    let Ok(list) = st.db.list_honeytokens().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let live = list
        .iter()
        .filter(|t| t.agent_id == agent_id && t.revoked_at.is_none() && t.decoy_id.is_none())
        .count();
    if live + kinds.len() > MAX_PER_HOST {
        return back(
            &s,
            Some(format!("At most {MAX_PER_HOST} live decoys per host.")),
            None,
        );
    }
    let base = st.cfg.public_url.as_ref().map_or_else(
        || "https://palisade.lan".to_owned(),
        |u| u.as_str().to_owned(),
    );
    let label = clean_label(&f.label);
    let mut minted = Vec::new();
    for k in kinds {
        let Some(mut m) = mint(k, &base) else {
            continue;
        };
        if k == LOGIN && matches!(st.db.user_by_username(&m.hint).await, Ok(Some(_))) {
            // Vanishingly rare; never make a decoy out of a real account.
            continue;
        }
        m.label = if label.is_empty() {
            default_label(k, &host)
        } else {
            label.clone()
        };
        let added = st
            .db
            .add_honeytoken(NewHoneytoken {
                agent_id,
                kind: m.kind,
                label: &m.label,
                lookup: &m.lookup,
                hint: &m.hint,
                by: &me.username,
                kit_id: None,
            })
            .await;
        if added.is_err() {
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
        audit(
            &st,
            &me,
            &info,
            "HONEYTOKEN_CREATE",
            format!("{host}: {} ({})", m.label, kind_label(k)),
        )
        .await;
        minted.push(m);
    }
    load(&st).await;
    tracing::info!(event = "honeytoken.added", host = %host, count = minted.len(), by = %me.username, "honeytokens minted");
    // The secrets are shown once, on this response; never kept for a redirect.
    let mut nav = Nav::new("decoys", &s, &me);
    nav.success = Some(format!(
        "Made {} decoy(s) for {host}. Copy them onto that host now; they are not shown again.",
        minted.len()
    ));
    show(&st, nav, &info, minted).await
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn revoke(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(t)) = st.db.honeytoken(&id).await else {
        return back(&s, Some("No such decoy.".into()), None);
    };
    if t.decoy_id.is_some() {
        return back(
            &s,
            Some("That one belongs to a decoy service: reroll or remove the service under Decoy service.".into()),
            None,
        );
    }
    match st.db.revoke_honeytoken(&id).await {
        Ok(true) => {}
        Ok(false) => return back(&s, Some("That decoy is already retired.".into()), None),
        Err(_) => return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
    load(&st).await;
    audit(&st, &me, &info, "HONEYTOKEN_REVOKE", t.label.clone()).await;
    back(
        &s,
        None,
        Some(format!("Retired {}. Remove it from the host too.", t.label)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_decoys_look_real_and_differ() {
        let a = mint(API_TOKEN, "https://nas.example.com/").expect("api");
        let b = mint(API_TOKEN, "https://nas.example.com/").expect("api");
        assert_ne!(a.lookup, b.lookup);
        assert!(
            a.plant.contains("PALISADE_API_TOKEN=pal_")
                && a.plant.contains("https://nas.example.com\n")
        );
        let secret = a
            .plant
            .lines()
            .find_map(|l| l.strip_prefix("PALISADE_API_TOKEN="))
            .expect("secret");
        assert_eq!(hash_secret(secret), a.lookup);
        assert_eq!(secret.len(), 4 + 43);

        let g = mint(AGENT_TOKEN, "https://x").expect("agent");
        assert!(g.plant.contains("\npal_agent_") && g.hint.starts_with("pal_agent_"));

        let l = mint(LOGIN, "https://x").expect("login");
        assert_eq!(login_lookup(&l.hint.to_uppercase()), l.lookup);
        assert!(l.plant.contains(&format!("user: {}", l.hint)));

        let u = mint(URL, "https://x").expect("url");
        assert!(u.hint.starts_with('/') && u.plant.starts_with("https://x/"));
        // The router hands the path over without its leading slash.
        assert_eq!(url_lookup(&u.hint[1..]), u.lookup);
        assert!(mint("bogus", "https://x").is_none());
    }

    #[tokio::test]
    async fn the_throttle_lets_a_use_that_opens_a_case_through() {
        use clap::Parser;
        let url = "https://alerts.example.com/hook";
        let cli = crate::config::Cli::parse_from(["palisade", "--webhook-url", url]);
        let db = crate::db::Db::open("sqlite::memory:", 1).await.expect("db");
        let st = AppState::new(cli.config, db);
        // Uses more than RECORD_EVERY apart, but within NOTIFY_EVERY.
        let send = || async {
            st.decoys.seen.lock().expect("seen").clear();
            let hit = Hit {
                entry: Entry {
                    id: "t1".into(),
                    agent_id: None,
                    kind: URL.into(),
                    label: "backup link".into(),
                    decoy_id: None,
                },
                ip: "203.0.113.9".parse().expect("ip"),
                user_agent: None,
                via: "URL",
                username: None,
            };
            record(&st, hit).await;
            let sent = st.notifier.drain();
            sent.iter()
                .filter(|e| e.event == "honeytoken.tripped")
                .count()
        };
        assert_eq!(send().await, 1);
        assert_eq!(send().await, 0, "the same again is held back");
        let cases = st
            .db
            .list_cases(&Default::default(), 0, 10)
            .await
            .expect("q");
        let closing = crate::db::cases::Closing {
            outcome: "expected",
            evidence_enough: None,
            note: "",
            by: "op",
        };
        assert!(
            crate::cases::close(&st, &cases[0].id, &closing)
                .await
                .expect("close")
        );
        assert_eq!(send().await, 1, "it opened a new case");
        assert_eq!(st.db.count_cases(None).await.expect("q"), (1, 1));
    }

    #[test]
    fn registry_matches_only_live_lookups_and_never_blocks() {
        let r = Registry::default();
        let ip: IpAddr = "203.0.113.9".parse().expect("ip");
        assert!(!r.token("pal_nothing", ip, None, "API_TOKEN"));
        let entry = Entry {
            id: "t1".into(),
            agent_id: None,
            kind: URL.into(),
            label: "x".into(),
            decoy_id: None,
        };
        r.live
            .write()
            .expect("w")
            .insert(url_lookup("/backup/keys-abc.zip"), entry);
        assert!(r.url("backup/keys-abc.zip", ip, Some("curl/8")));
        assert!(!r.url("backup/keys-abd.zip", ip, None));
        // A full queue drops uses instead of waiting.
        for _ in 0..(QUEUE * 2) {
            assert!(r.url("backup/keys-abc.zip", ip, None));
        }
    }

    #[test]
    fn throttle_lets_one_through_per_window() {
        let m = Mutex::new(HashMap::new());
        let ip: IpAddr = "192.0.2.1".parse().expect("ip");
        assert!(first_in(&m, ("a".into(), ip), Duration::from_secs(60)));
        assert!(!first_in(&m, ("a".into(), ip), Duration::from_secs(60)));
        assert!(first_in(&m, ("b".into(), ip), Duration::from_secs(60)));
        assert!(first_in(&m, ("a".into(), ip), Duration::ZERO));
    }

    #[test]
    fn labels_are_one_clean_line() {
        assert_eq!(clean_label("  a\u{202E}b\nc  "), "abc");
        assert_eq!(clean_label(&"x".repeat(300)).len(), 120);
    }
}
