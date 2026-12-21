//! Traps > Response: the response engine's mode, policy, protected list and
//! every decision it made (or, in simulate, would have made), with undo.
//!
//! Turning the engine down (simulate, off, undo, the panic button) needs only
//! a normal admin sign-in, because it is the safe direction. Going live and
//! lifting the breaker early need a passkey; the policy can only be changed
//! while the engine is not live.

use std::net::IpAddr;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::agent::autoblock::Autoblock;
use crate::app::AppState;
use crate::auth::Role;
use crate::db::agents::Agent;
use crate::db::now_ms;
use crate::db::response::Decision;
use crate::db::sessions::Session;
use crate::db::users::User;
use crate::response::{self as engine, Act, BAN, LIVE, Mode, RESET_BREAKER};

const HERE: &str = "/admin/response";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(HERE, get(page))
        .route("/admin/response/mode", post(set_mode))
        .route("/admin/response/policy", post(set_policy))
        .route("/admin/response/protect", post(add_protect))
        .route("/admin/response/protect/{id}/remove", post(remove_protect))
        .route("/admin/response/panic", post(panic))
        .route("/admin/response/{id}/undo", post(undo))
}

fn back(s: &Session, r: Result<String, String>) -> Response {
    super::ux::back_with(s, HERE, r)
}

struct Row {
    id: String,
    at: String,
    ip: String,
    tier: i64,
    source: String,
    label: String,
    planned: String,
    action: String,
    mode: String,
    outcome: String,
    reason: String,
    span: String,
    expires: String,
    undone: String,
    can_undo: bool,
    can_ban: bool,
    /// "2/3": agent hosts that hold this block, of those that should.
    hosts: String,
    /// Agent hosts that still hold a block that was undone.
    still: usize,
}

/// One host's ban sets, for the Hosts table.
struct HostRow {
    name: String,
    mode: &'static str,
    held: usize,
    refused: Vec<crate::agent::autoblock::Refusal>,
    error: String,
    checked: String,
    drift: String,
    online: bool,
}

struct ProtRow {
    id: String,
    cidr: String,
    note: String,
    by: String,
    expires: String,
}

#[derive(Template)]
#[template(path = "response.html")]
struct ResponsePage {
    nav: Nav,
    mode: &'static str,
    days: i64,
    need: i64,
    live_ready: bool,
    live_why: String,
    breaker: String,
    tier1: &'static str,
    tier2: &'static str,
    private_ok: bool,
    ceiling_7d: bool,
    fleet: String,
    rows: Vec<Row>,
    protected: Vec<ProtRow>,
    would_block: usize,
    refused: usize,
    capped: usize,
    active: usize,
    hosts: Vec<HostRow>,
    /// Agents whose AUTOBLOCK is fleet.
    fleet_hosts: usize,
    /// This server's firewall units predate the last fix; `host-setup` replaces them.
    old_units: bool,
}

/// This server's sets, once checked, then every agent whose host turned AUTOBLOCK on.
fn host_rows(st: &AppState, agents: &[Agent], now: i64) -> Vec<HostRow> {
    let mut out = Vec::new();
    if let Some(h) = st.response.here() {
        out.push(HostRow {
            name: crate::canary::hostname(),
            mode: "server",
            held: h.held,
            refused: Vec::new(),
            error: h.error.unwrap_or_default(),
            checked: fmt_ts(h.at),
            drift: String::new(),
            online: true,
        });
    }
    for a in agents.iter().filter(|a| a.autoblock != Autoblock::Off) {
        let (r, at) = st.response.host_report(a.id).unwrap_or_default();
        out.push(HostRow {
            name: a.name.clone(),
            mode: a.autoblock.as_str(),
            held: r.held.len(),
            refused: r.refused,
            error: r.error.unwrap_or_default(),
            checked: r
                .checked
                .and_then(|s| i64::try_from(s).ok()?.checked_mul(1000))
                .map(|ago| fmt_ts(at.saturating_sub(ago).max(0)))
                .unwrap_or_default(),
            drift: r.drift.unwrap_or_default(),
            online: crate::agent::is_online(a, now),
        });
    }
    out
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let nav = Nav::new("response", &s, &u);
    let now = now_ms();
    let cfg = engine::config(&st).await;
    let (Ok(list), Ok(prot), Ok(agents)) = (
        st.db.recent_decisions(200).await,
        st.db.list_protected().await,
        st.db.list_agents().await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let since = if cfg.mode == Mode::Simulate {
        cfg.simulate_since
    } else {
        now - 14 * 86_400_000
    };
    let window: Vec<_> = list.iter().filter(|d| d.at >= since).collect();
    let would_block = window.iter().filter(|d| d.outcome == "simulated").count();
    let refused = window.iter().filter(|d| d.outcome == "refused").count();
    let capped = window.iter().filter(|d| d.outcome == "capped").count();
    let active = list
        .iter()
        .filter(|d| d.outcome == "applied" && d.active(now))
        .count();
    // Whether an agent said its kernel holds this net.
    let holds = |a: &Agent, net: &str| {
        st.response
            .host_report(a.id)
            .is_some_and(|(r, _)| r.held.iter().any(|h| h == net))
    };
    let spread = |d: &Decision| {
        let takes: Vec<&Agent> = agents
            .iter()
            .filter(|a| d.for_agent(a.id, a.autoblock))
            .collect();
        let net = d.net().map(|n| n.to_string()).unwrap_or_default();
        let on = takes.iter().filter(|a| holds(a, &net)).count();
        let wanted = list
            .iter()
            .any(|o| o.id != d.id && o.active(now) && o.net() == d.net());
        if d.active(now) && !takes.is_empty() {
            (format!("{on}/{}", takes.len()), 0)
        } else if d.undone_at.is_some() && !wanted && d.expires_at.is_some_and(|e| e > now) {
            (String::new(), on)
        } else {
            (String::new(), 0)
        }
    };
    let rows = list
        .iter()
        .map(|d| (d, spread(d)))
        .map(|(d, (hosts, still))| Row {
            id: d.id.clone(),
            at: fmt_ts(d.at),
            // A block shows what it covers; anything else the address seen.
            ip: match (d.secs > 0, &d.scope) {
                (true, Some(s)) => s.clone(),
                _ => d.ip.clone(),
            },
            tier: d.tier,
            source: d.source.clone(),
            label: d.label.clone().unwrap_or_default(),
            planned: d.planned.clone(),
            action: d.action.clone(),
            mode: d.mode.clone(),
            outcome: d.outcome.clone(),
            reason: d.reason.clone().unwrap_or_default(),
            span: if d.secs > 0 {
                engine::human(d.secs)
            } else {
                String::new()
            },
            expires: d.expires_at.map(fmt_ts).unwrap_or_default(),
            undone: d.undone_at.map_or_else(String::new, |at| {
                format!(
                    "{} · {}",
                    fmt_ts(at),
                    d.undone_by.clone().unwrap_or_default()
                )
            }),
            can_undo: d.active(now),
            can_ban: matches!(d.outcome.as_str(), "button" | "refused" | "capped")
                && d.undone_at.is_none()
                && now - d.at < 86_400_000,
            hosts,
            still,
        })
        .collect();
    let protected = prot
        .into_iter()
        .filter(|p| p.expires_at.is_none_or(|e| e > now))
        .map(|p| ProtRow {
            id: p.id,
            cidr: p.cidr,
            note: p.note,
            by: p.created_by.unwrap_or_default(),
            expires: p.expires_at.map(fmt_ts).unwrap_or_default(),
        })
        .collect();
    let until = engine::breaker_until(&st)
        .await
        // Unreadable holds the engine at the button too, so offer the reset.
        .unwrap_or(now + 60_000);
    let live = cfg.can_go_live(now);
    render(
        StatusCode::OK,
        &ResponsePage {
            nav,
            mode: cfg.mode.as_str(),
            days: cfg.simulated_days(now).min(engine::SIMULATE_DAYS),
            need: engine::SIMULATE_DAYS,
            live_ready: live.is_ok(),
            live_why: live.err().unwrap_or_default(),
            breaker: if until > now {
                fmt_ts(until)
            } else {
                String::new()
            },
            tier1: cfg.tier1.as_str(),
            tier2: cfg.tier2.as_str(),
            private_ok: cfg.private_ok,
            ceiling_7d: cfg.ceiling == engine::LADDER[2],
            fleet: engine::fleet_ready(&st)
                .err()
                .map(str::to_owned)
                .unwrap_or_default(),
            rows,
            protected,
            would_block,
            refused,
            capped,
            active,
            hosts: host_rows(&st, &agents, now),
            fleet_hosts: agents
                .iter()
                .filter(|a| a.enabled && a.autoblock == Autoblock::Fleet)
                .count(),
            old_units: st.host_units.get(None).is_some_and(|(u, _)| u.firewall_old),
        },
    )
}

#[derive(Deserialize)]
struct ModeForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    mode: String,
}

/// Simulate or off: both only ever turn blocking down, so no passkey.
async fn set_mode(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<ModeForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut cfg = match engine::try_config(&st).await {
        Ok(c) => c,
        Err(m) => return back(&s, Err(m)),
    };
    let now = now_ms();
    let to = match f.mode.as_str() {
        "simulate" => Mode::Simulate,
        "off" => Mode::Off,
        _ => return back(&s, Err("Going live needs your passkey.".into())),
    };
    if cfg.mode == to {
        return back(&s, Ok("No change.".into()));
    }
    // A run that reached the full period counts, even if it stops now.
    if cfg.can_go_live(now).is_ok() && cfg.mode == Mode::Simulate {
        cfg.simulate_done = true;
    }
    if to == Mode::Simulate {
        cfg.simulate_since = now;
    }
    cfg.mode = to;
    if let Err(m) = engine::save(&st, &cfg, Some(&me.username)).await {
        return back(&s, Err(m));
    }
    audit(&st, &me, &info, "RESPONSE_MODE", to.as_str().to_owned()).await;
    tracing::warn!(event = "response.mode", mode = to.as_str(), user = %me.username, "response engine mode changed");
    back(
        &s,
        Ok(match to {
            Mode::Simulate => "Simulating: the engine records what it would block and blocks nothing. Blocks it already made still lapse on their own.".into(),
            _ => "The engine is off. Blocks it already made still lapse on their own; undo them below to lift them now.".into(),
        }),
    )
}

#[derive(Deserialize)]
struct PolicyForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    tier1: String,
    #[serde(default)]
    tier2: String,
    #[serde(default)]
    private_ok: Option<String>,
    #[serde(default)]
    ceiling: String,
}

async fn set_policy(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<PolicyForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut cfg = match engine::try_config(&st).await {
        Ok(c) => c,
        Err(m) => return back(&s, Err(m)),
    };
    if cfg.mode == Mode::Live {
        return back(
            &s,
            Err(
                "Switch to simulate to change the policy, so a change is tried before it blocks."
                    .into(),
            ),
        );
    }
    let (Some(t1), Some(t2)) = (Act::parse(&f.tier1), Act::parse(&f.tier2)) else {
        return back(&s, Err("Pick an action for each tier.".into()));
    };
    if t2 == Act::Fleet {
        return back(&s, Err("Only tier 1 can block fleet-wide.".into()));
    }
    cfg.tier1 = t1;
    cfg.tier2 = t2;
    cfg.private_ok = f.private_ok.is_some();
    cfg.ceiling = if f.ceiling == "24h" {
        engine::LADDER[1]
    } else {
        engine::LADDER[2]
    };
    if let Err(m) = engine::save(&st, &cfg, Some(&me.username)).await {
        return back(&s, Err(m));
    }
    let what = format!(
        "tier 1 {}, tier 2 {}, private {}, ceiling {}",
        t1.as_str(),
        t2.as_str(),
        if cfg.private_ok {
            "allowed"
        } else {
            "protected"
        },
        engine::human(cfg.ceiling)
    );
    audit(&st, &me, &info, "RESPONSE_POLICY", what).await;
    back(&s, Ok("Policy saved.".into()))
}

#[derive(Deserialize)]
struct ProtectForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    cidr: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    days: String,
}

async fn add_protect(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<ProtectForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let cidr = match engine::check_protected(&f.cidr) {
        Ok(c) => c,
        Err(m) => return back(&s, Err(m)),
    };
    let note = super::decoys::clean_label(&f.note);
    if note.is_empty() {
        return back(&s, Err("Say what it is, so the next person knows.".into()));
    }
    let expires = match f.days.trim() {
        "" | "0" => None,
        d => match d.parse::<i64>() {
            Ok(n) if (1..=365).contains(&n) => Some(now_ms() + n * 86_400_000),
            _ => {
                return back(
                    &s,
                    Err("Expiry is 1 to 365 days, or empty for never.".into()),
                );
            }
        },
    };
    if st.db.list_protected().await.map(|l| l.len()).unwrap_or(0)
        >= crate::db::response::MAX_PROTECTED
    {
        return back(&s, Err("The protected list is full.".into()));
    }
    if st
        .db
        .add_protected(&cidr, &note, &me.username, expires)
        .await
        .is_err()
    {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(
        &st,
        &me,
        &info,
        "RESPONSE_PROTECT",
        format!("{cidr} ({note})"),
    )
    .await;
    back(
        &s,
        Ok(format!("{cidr} is protected from automatic blocks.")),
    )
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn remove_protect(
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
    match st.db.remove_protected(&id).await {
        Ok(Some(p)) => {
            audit(
                &st,
                &me,
                &info,
                "RESPONSE_UNPROTECT",
                format!("{} ({})", p.cidr, p.note),
            )
            .await;
            back(
                &s,
                Ok(format!("Removed {} from the protected list.", p.cidr)),
            )
        }
        Ok(None) => back(&s, Err("No such entry.".into())),
        Err(_) => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
}

async fn undo(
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
    let Ok(Some(d)) = st.db.decision(&id).await else {
        return back(&s, Err("No such decision.".into()));
    };
    let r = engine::undo(&st, &d, &me.username).await;
    if r.is_ok() {
        audit(
            &st,
            &me,
            &info,
            "RESPONSE_UNDO",
            format!("{} ({})", d.ip, d.outcome),
        )
        .await;
    }
    back(&s, r)
}

/// How long the page waits for "Undo the last hour" before it goes on in the background.
const PANIC_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

async fn panic(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Its own task: many lifts can outlast this request, and none may be skipped for that.
    let work = tokio::spawn(async move {
        let (n, problems) = engine::panic(&st, &me.username).await;
        audit(
            &st,
            &me,
            &info,
            "RESPONSE_PANIC",
            format!("{n} block(s) lifted, {} problem(s)", problems.len()),
        )
        .await;
        tracing::warn!(event = "response.panic", user = %me.username, lifted = n, problems = problems.len(), "automatic blocks from the last hour lifted");
        (n, problems)
    });
    let (n, problems) = match tokio::time::timeout(PANIC_WAIT, work).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) => return error_page(StatusCode::INTERNAL_SERVER_ERROR, "Undo failed."),
        Err(_) => {
            return back(
                &s,
                Ok(
                    "Still lifting blocks. Reload this page in a minute to see what is left."
                        .into(),
                ),
            );
        }
    };
    if problems.is_empty() {
        back(
            &s,
            Ok(format!("Lifted {n} automatic block(s) from the last hour.")),
        )
    } else {
        back(
            &s,
            Err(format!(
                "Lifted {n} block(s), {} left. {}",
                problems.len(),
                problems.first().map(String::as_str).unwrap_or_default()
            )),
        )
    }
}

// ---- passkey steps ----

/// Check a passkey step before asking for the passkey, and again after it.
pub async fn check_stepup(
    st: &AppState,
    action: &str,
    item: &str,
    me: IpAddr,
) -> Result<(), String> {
    match action {
        LIVE => engine::try_config(st).await?.can_go_live(now_ms()),
        RESET_BREAKER => {
            if engine::breaker_until(st)
                .await
                .is_ok_and(|until| until <= now_ms())
            {
                Err("The breaker is not on.".into())
            } else {
                Ok(())
            }
        }
        BAN => check_ban(st, item, me).await.map(|_| ()),
        _ => Err("Unknown action.".into()),
    }
}

async fn check_ban(st: &AppState, item: &str, me: IpAddr) -> Result<(Decision, IpAddr), String> {
    if item.is_empty() || item.len() > 64 {
        return Err("Unknown item.".into());
    }
    let d = st
        .db
        .decision(item)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or("That decision is no longer recorded.")?;
    if !matches!(d.outcome.as_str(), "button" | "refused" | "capped") || d.undone_at.is_some() {
        return Err("That decision has no Ban button.".into());
    }
    let ip: IpAddr =
        d.ip.parse()
            .map_err(|_| "That decision has no address.".to_owned())?;
    let agents: Vec<String> = st
        .db
        .list_agents()
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .into_iter()
        .filter_map(|a| a.last_ip)
        .collect();
    if let Some(m) = super::decoys::refuse(st, ip, me, &agents) {
        return Err(m);
    }
    Ok((d, ip))
}

pub async fn confirm(
    st: &Arc<AppState>,
    me: &User,
    info: &RequestInfo,
    action: &str,
    item: &str,
) -> Result<String, String> {
    check_stepup(st, action, item, info.ip).await?;
    match action {
        LIVE => {
            let mut cfg = engine::try_config(st).await?;
            cfg.can_go_live(now_ms())?;
            cfg.simulate_done = true;
            cfg.mode = Mode::Live;
            engine::save(st, &cfg, Some(&me.username)).await?;
            audit(st, me, info, "RESPONSE_MODE", "live (passkey)".into()).await;
            tracing::warn!(event = "response.mode", mode = "live", user = %me.username, "response engine is live");
            Ok("The engine is live: trips that pass every guard are now blocked.".into())
        }
        RESET_BREAKER => {
            engine::set_breaker(st, 0, Some(&me.username)).await?;
            audit(st, me, info, "RESPONSE_BREAKER_RESET", "passkey".into()).await;
            Ok("Breaker reset: automatic blocks resume with the next trip.".into())
        }
        _ => {
            let (d, ip) = check_ban(st, item, info.ip).await?;
            let via = super::decoys::ban_route(st);
            // Until the ban is recorded, so the drift check can't take it for a stray one.
            let op = st.response.ops.lock().await;
            let reason = super::decoys::clean_label(&format!(
                "decoy trip: {}",
                d.label.as_deref().unwrap_or("response engine")
            ));
            if via == "crowdsec" {
                let ban = crate::crowdsec::check_ban(
                    &ip.to_string(),
                    "ban",
                    super::decoys::BAN_DURATION,
                    &reason,
                    Some(info.ip),
                )?;
                st.crowdsec
                    .ban(&ban, &me.username)
                    .await
                    .map_err(|e| format!("CrowdSec refused: {e}"))?;
                crate::crowdsec::tick(st, false).await;
            } else {
                crate::firewall::ban(crate::firewall::dir(), ip, super::decoys::BAN_SECS)
                    .await
                    .map_err(|e| format!("Palisade's ban set refused: {}", e.message))?;
            }
            let saved = st
                .db
                .decision_banned(&d.id, &me.username, via, engine::BUTTON_SECS)
                .await;
            if !saved.unwrap_or(false) {
                return Err(engine::unrecorded(st, ip, via).await);
            }
            drop(op);
            if d.source == "honeytoken"
                && let Some(t) = &d.source_id
            {
                let _ = st.db.trip_banned(t, &me.username, via).await;
            }
            audit(
                st,
                me,
                info,
                "RESPONSE_BAN",
                format!("{ip} for {} via {via}", super::decoys::BAN_DURATION),
            )
            .await;
            Ok(format!("Banned {ip} for 4 hours."))
        }
    }
}
