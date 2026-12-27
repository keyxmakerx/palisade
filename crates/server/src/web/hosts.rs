//! One page per host: its protections, checks and drift, canaries, firewall
//! and recent events together. Changes that have their own page link there.
//! Viewers see what Coverage shows them; the rest needs the same role as the
//! page it comes from.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Redirect, Response};
use axum::routing::get;

use super::admin::fmt_ts;
use super::coverage::{self, Host};
use super::firewall::PortRow;
use super::integrity::Managed;
use super::session::Auth;
use super::{Nav, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::agents::Agent;
use crate::db::now_ms;

/// This server's id in the address; agents use their number.
const SERVER: &str = "server";
/// Runs read for "Earlier runs", events shown, and how far back events go.
const RUNS: i64 = 50;
const EVENTS: usize = 25;
const EVENTS_MS: i64 = 7 * 86_400_000;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/hosts", get(|| async { Redirect::to("/coverage") }))
        .route("/hosts/{id}", get(page))
}

/// The page for a host; `None` is this server.
pub fn href(host: Option<i64>) -> String {
    host.map_or_else(|| format!("/hosts/{SERVER}"), |id| format!("/hosts/{id}"))
}

pub struct Chip {
    label: String,
    href: String,
    active: bool,
}

pub struct RunRow {
    tool: String,
    ran: String,
    ok: bool,
    summary: String,
    findings: Vec<String>,
}

pub struct CanaryRow {
    path: String,
    /// "armed", "missing" or "waiting".
    state: &'static str,
    tripped: String,
    /// Set by CANARY_FILES rather than on the Canaries page.
    fixed: bool,
    kit: bool,
}

pub struct EventRow {
    at: String,
    sensor: &'static str,
    class: &'static str,
    title: String,
    detail: String,
    href: String,
}

pub struct FirewallView {
    read: String,
    backend: &'static str,
    status: String,
    status_at: String,
    status_ok: bool,
    /// Ports reachable from other hosts.
    ports: Vec<PortRow>,
    /// How many more only listen on this host itself.
    local: usize,
}

/// The agent behind the host, for admins.
pub struct AgentView {
    id: i64,
    state: &'static str,
    hint: String,
    problem: String,
    ip: String,
    clamd: String,
    /// It scans nothing, by its own setup.
    checks_only: bool,
    relay: bool,
    slots: i64,
    running: usize,
    queued: usize,
    waiting: usize,
    protect: bool,
}

#[derive(Template)]
#[template(path = "host.html")]
struct HostPage {
    nav: Nav,
    h: Host,
    chips: Vec<Chip>,
    enabled: bool,
    agent: Option<AgentView>,
    managed: Vec<Managed>,
    updates: Vec<super::integrity::Updates>,
    /// The newest run of each check, and the ones before.
    latest: Vec<RunRow>,
    earlier: Vec<RunRow>,
    canaries: Vec<CanaryRow>,
    firewall: Option<FirewallView>,
    firewall_href: String,
    events: Vec<EventRow>,
    more_events: usize,
    timeline_href: String,
    /// The id this server gave the host, and its open cases.
    host_id: String,
    open_cases: i64,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<String>) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(agents) = st.db.list_agents().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let agent = if id == SERVER {
        None
    } else {
        match agents.iter().find(|a| a.id.to_string() == id) {
            Some(a) => Some(a),
            None => return error_page(StatusCode::NOT_FOUND, "No such host."),
        }
    };
    let host = agent.map(|a| a.id);
    let enabled = agent.is_none_or(|a| a.enabled);
    let now = now_ms();
    let nav = Nav::new("coverage", &s, &u);
    let f = coverage::facts(&st, now, u.role).await;
    let h = match agent {
        None => coverage::this_server(&st, &f).await,
        Some(a) => coverage::agent_host(&st, &f, a).await,
    };

    let mut chips = vec![Chip {
        label: format!("{} (this server)", crate::canary::hostname()),
        href: href(None),
        active: host.is_none(),
    }];
    chips.extend(agents.iter().map(|a| Chip {
        label: a.name.clone(),
        href: href(Some(a.id)),
        active: host == Some(a.id),
    }));

    let mut p = HostPage {
        chips,
        enabled,
        agent: None,
        managed: Vec::new(),
        updates: Vec::new(),
        latest: Vec::new(),
        earlier: Vec::new(),
        canaries: Vec::new(),
        firewall: None,
        firewall_href: host.map_or_else(
            || "/admin/firewall".to_owned(),
            |id| format!("/admin/firewall?host={id}"),
        ),
        events: Vec::new(),
        more_events: 0,
        timeline_href: format!("/timeline?host={}", super::timeline::enc(&h.name)),
        nav,
        host_id: String::new(),
        open_cases: 0,
        h,
    };
    if p.nav.is_operator {
        if let Ok(id) = st.db.host_id(host, &p.h.name).await {
            p.open_cases = st.db.count_cases(Some(&id)).await.map_or(0, |(n, _)| n);
            p.host_id = id;
        }
        checks(&st, host, &mut p).await;
        events(&st, now, &mut p).await;
    }
    if p.nav.is_admin {
        p.canaries = canaries(&st, host).await;
        p.firewall = firewall(&st, host, now).await;
        if let Some(a) = agent {
            p.agent = Some(agent_view(&st, a, now).await);
        }
    }
    render(StatusCode::OK, &p)
}

/// The host's managed units, and its runs: the newest of each check, then the rest.
async fn checks(st: &AppState, host: Option<i64>, p: &mut HostPage) {
    if p.enabled {
        let pins = st.db.integrity_pins().await.unwrap_or_default();
        p.managed =
            vec![super::integrity::managed(st, &pins, host, p.h.name.clone()).on_host_page()];
    }
    p.updates = super::integrity::updates(st, &[(host, p.h.name.clone())]).await;
    for u in &mut p.updates {
        u.linked = false;
    }
    // Drift runs every few hours, so a weekly check's newest run may be far
    // down the list: the newest of each comes from its own query.
    let latest: Vec<_> = st
        .db
        .latest_integrity()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|r| r.agent_id == host)
        .map(|r| r.report)
        .collect();
    p.earlier = st
        .db
        .host_integrity(host, RUNS)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| r.report)
        .filter(|r| {
            !latest
                .iter()
                .any(|l| l.tool == r.tool && l.ran_at == r.ran_at)
        })
        .map(run_row)
        .collect();
    p.latest = latest.into_iter().map(run_row).collect();
}

fn run_row(r: crate::integrity::Report) -> RunRow {
    RunRow {
        tool: r.tool,
        ran: fmt_ts(r.ran_at),
        ok: r.ok,
        summary: r.summary,
        findings: r.findings,
    }
}

async fn events(st: &AppState, now: i64, p: &mut HostPage) {
    let mut items = crate::timeline::collect(st, now - EVENTS_MS).await;
    items.retain(|i| i.host == p.h.name);
    p.more_events = items.len().saturating_sub(EVENTS);
    p.events = items
        .into_iter()
        .take(EVENTS)
        .map(|i| EventRow {
            at: fmt_ts(i.at),
            sensor: i.sensor,
            class: super::timeline::sensor_class(i.sensor),
            title: i.title,
            detail: i.detail,
            href: i.href,
        })
        .collect();
}

async fn canaries(st: &AppState, host: Option<i64>) -> Vec<CanaryRow> {
    let mut out = Vec::new();
    if host.is_none() {
        out.extend(st.cfg.canary_files.iter().map(|p| {
            let path = p.display().to_string();
            CanaryRow {
                state: super::canaries::state(st.canaries.armed(&path)),
                path,
                tripped: String::new(),
                fixed: true,
                kit: false,
            }
        }));
    }
    for c in st.db.host_canaries(host).await.unwrap_or_default() {
        let armed = if host.is_none() {
            st.canaries.armed(&c.path)
        } else {
            c.armed
        };
        out.push(CanaryRow {
            state: super::canaries::state(armed),
            path: c.path,
            tripped: c.last_tripped_at.map(fmt_ts).unwrap_or_default(),
            fixed: false,
            kit: c.kit_id.is_some(),
        });
    }
    out
}

async fn firewall(st: &AppState, host: Option<i64>, now: i64) -> Option<FirewallView> {
    let (snap, at) = st.firewalls.get(host)?;
    let plan = st.db.firewall_plan(host).await.unwrap_or_default();
    let (ports, local): (Vec<_>, Vec<_>) = super::firewall::port_rows(&snap, &plan.rules)
        .into_iter()
        .partition(|r| r.exposed);
    let (status, status_at, status_ok) = super::firewall::last_apply(&snap);
    Some(FirewallView {
        read: super::crowdsec::span(now - at),
        backend: snap.backend(),
        status,
        status_at,
        status_ok,
        ports,
        local: local.len(),
    })
}

async fn agent_view(st: &AppState, a: &Agent, now: i64) -> AgentView {
    let jobs = |status: &'static str| async move {
        st.db.agent_jobs(a.id, status).await.map_or(0, |l| l.len())
    };
    let hint = st.agents.version_hint(a.id).unwrap_or_default();
    let schedules = st.db.list_schedules().await.unwrap_or_default();
    AgentView {
        id: a.id,
        state: super::agents::state(a, &hint, now),
        problem: super::agents::problem(st, a),
        ip: a.last_ip.clone().unwrap_or_default(),
        clamd: a.clamd_version.clone().unwrap_or_default(),
        checks_only: a.checks_only(),
        relay: a.relay_mode,
        slots: a.slots,
        running: jobs(crate::db::jobs::RUNNING).await,
        queued: jobs(crate::db::jobs::QUEUED).await,
        waiting: super::approvals::summary(st, a.id).await.1,
        protect: super::protect::offer_for_agent(a, &schedules),
        hint,
    }
}
