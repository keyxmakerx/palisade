//! AIDE and rkhunter runs from every host.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, State};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::users::User;
use crate::hostchecks::Action;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/integrity", get(page))
        .route("/integrity/run", post(run))
        .route("/integrity/timer", post(timer))
}

/// "" is this server, otherwise an enabled agent's id.
pub(super) async fn parse_host(st: &AppState, raw: &str) -> Result<Option<i64>, String> {
    match raw.trim() {
        "" => Ok(None),
        v => {
            let id: i64 = v.parse().map_err(|_| "Unknown host.".to_owned())?;
            match st.db.agent(id).await {
                Ok(Some(a)) if a.enabled => Ok(Some(id)),
                Ok(Some(_)) => Err("That agent is disabled.".into()),
                _ => Err("Unknown host.".into()),
            }
        }
    }
}

/// Whether the updates with this id are still the ones this server shows, and fit to accept.
pub(super) async fn check_updates(
    st: &AppState,
    host: Option<i64>,
    id: &str,
) -> Result<(), String> {
    let n = st
        .db
        .update_notes(host.unwrap_or(0))
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or_else(|| crate::update_notes::Hold::Nothing.message().to_owned())?
        .notes;
    if let Some(h) = n.hold() {
        return Err(h.message().into());
    }
    if n.id != id {
        return Err("A newer check has other changes. Reload the page and look at them.".into());
    }
    Ok(())
}

/// Start an allow-listed host check on a host. `confirmed` means a passkey was just used.
pub(super) async fn dispatch(
    st: &Arc<AppState>,
    me: &User,
    info: &RequestInfo,
    host: Option<i64>,
    act: &'static Action,
    item: &str,
    confirmed: bool,
) -> Result<String, String> {
    if act.name.starts_with("firewall.") {
        return Err("Unknown action.".into());
    }
    if act.passkey && !confirmed {
        return Err(format!("{} needs your passkey.", act.label));
    }
    let target = if act.name == crate::hostchecks::ACCEPT_UPDATES {
        check_updates(st, host, item).await?;
        crate::hostchecks::updates_target(item)
    } else {
        act.name.to_owned()
    };
    let name = match host {
        None => crate::canary::hostname(),
        Some(id) => st
            .db
            .agent(id)
            .await
            .ok()
            .flatten()
            .map_or_else(|| format!("agent {id}"), |a| a.name),
    };
    match host {
        None => {
            crate::hostchecks::run_here(st, act, &target, &me.username)
                .await
                .map_err(|_| "Service unavailable.".to_owned())?;
        }
        Some(id) => {
            st.db
                .create_job(crate::db::jobs::NewJob {
                    kind: crate::hostchecks::KIND,
                    target: &target,
                    endpoint_id: None,
                    schedule_id: None,
                    agent_id: Some(id),
                    submitted_by: Some(&me.username),
                    transport: "UI",
                    running: false,
                    skip: None,
                })
                .await
                .map_err(|_| "Service unavailable.".to_owned())?;
            st.agents.poke();
        }
    }
    // The server keeps the baseline's hash; only an accept from here may move it.
    if act.passkey
        && let Some(tool) = crate::integrity::accept_tool(act.name)
    {
        let until = crate::db::now_ms() + crate::integrity::ACCEPT_WINDOW_MS;
        if let Err(e) = st
            .db
            .open_integrity_accept(host.unwrap_or(0), tool, until, &me.username)
            .await
        {
            tracing::warn!(error = %e, "could not open the baseline accept");
        }
    }
    let what = if act.passkey {
        "HOSTCHECK_BASELINE"
    } else {
        "HOSTCHECK"
    };
    if act.passkey {
        tracing::warn!(event = "hostcheck.baseline", user = %me.username, host = %name, action = act.name, "baseline change confirmed with a passkey");
    }
    audit(st, me, info, what, format!("{target} on {name}")).await;
    Ok(format!(
        "{} sent to {name}. Results arrive with its next report.",
        act.label
    ))
}

#[derive(Deserialize)]
struct RunForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    back: String,
}

/// The page a check form came from: a host's own page, else Host Checks.
fn back_to(raw: &str) -> &str {
    super::menu::local_path(raw)
        .filter(|p| p.starts_with("/hosts/"))
        .unwrap_or("/integrity")
}

async fn run(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<RunForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let r = match (
        crate::hostchecks::check_action(&f.action),
        parse_host(&st, &f.host).await,
    ) {
        (None, _) => Err("Unknown action.".to_owned()),
        (_, Err(m)) => Err(m),
        (Some(act), Ok(host)) => dispatch(&st, &me, &info, host, act, "", false).await,
    };
    super::ux::back_with(&s, back_to(&f.back), r)
}

#[derive(Deserialize)]
struct TimerForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    host: String,
    #[serde(default)]
    tool: String,
    #[serde(default)]
    time: String,
    #[serde(default)]
    back: String,
}

/// Set when a host's daily AIDE or rkhunter timer fires; empty means systemd's random daily time.
async fn timer(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<TimerForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut nav = Nav::new("integrity", &s, &me);
    let time = match f.time.trim() {
        "" => "random".to_owned(),
        t => t.to_owned(),
    };
    let tool = match f.tool.as_str() {
        "aide" => "aide",
        "rkhunter" => "rkhunter",
        _ => "",
    };
    let r = match parse_host(&st, &f.host).await {
        _ if tool.is_empty() => Err("Unknown tool.".to_owned()),
        _ if !crate::hostchecks::valid_time(&time) => Err("Give the time as HH:MM.".to_owned()),
        Err(m) => Err(m),
        Ok(None) => crate::hostchecks::set_time(tool, &time)
            .await
            .map_err(|e| crate::hostchecks::message(e.code).to_owned()),
        Ok(Some(id)) => st
            .db
            .create_job(crate::db::jobs::NewJob {
                kind: crate::hostchecks::KIND,
                target: &crate::hostchecks::timer_target(tool, &time),
                endpoint_id: None,
                schedule_id: None,
                agent_id: Some(id),
                submitted_by: Some(&me.username),
                transport: "UI",
                running: false,
                skip: None,
            })
            .await
            .map(|_| st.agents.poke())
            .map_err(|_| "Service unavailable.".to_owned()),
    };
    if r.is_ok() {
        if f.host.is_empty() {
            st.host_units.set(None, crate::hostchecks::probe().await);
        }
        let shown = if time == "random" {
            "a random time".to_owned()
        } else {
            time.clone()
        };
        audit(
            &st,
            &me,
            &info,
            "HOSTCHECK_TIMER",
            format!(
                "{tool} daily at {shown} on host {}",
                if f.host.is_empty() {
                    "server"
                } else {
                    f.host.as_str()
                }
            ),
        )
        .await;
        nav.success = Some(format!("The daily {tool} run is set to {shown}."));
    }
    if let Err(m) = r {
        nav.error = Some(m);
    }
    super::ux::back(&s, back_to(&f.back), nav.error, nav.success)
}

pub struct Managed {
    pub host: String,
    /// The host's own page, and whether its name links there.
    pub href: String,
    pub linked: bool,
    /// Where its forms return to.
    pub back: String,
    pub value: String,
    pub known: bool,
    pub read: String,
    pub aide: bool,
    pub rkhunter: bool,
    pub packages: bool,
    pub drift: bool,
    pub mirror: bool,
    pub aide_timer: Option<bool>,
    pub rkhunter_timer: Option<bool>,
    pub packages_timer: Option<bool>,
    pub drift_timer: Option<bool>,
    /// The daily time, or "" for systemd's randomised daily run.
    pub aide_at: String,
    pub rkhunter_at: String,
    pub error: String,
    /// The baseline hashes this server keeps for the host, as short text.
    pub pins: Vec<PinRow>,
}

impl Managed {
    /// The same row on the host's own page: its forms come back there.
    pub(super) fn on_host_page(mut self) -> Self {
        self.linked = false;
        self.back = self.href.clone();
        self
    }
}

/// One host's changes since its AIDE baseline, sorted by whether a package update explains them.
pub struct Updates {
    pub host: String,
    pub href: String,
    pub linked: bool,
    pub value: String,
    pub ran: String,
    pub since: String,
    pub notes: crate::update_notes::Notes,
    /// Packages whose list of hashes is the distribution's own, and those that differ.
    pub same: usize,
    pub differ: usize,
    pub accepted: bool,
    pub accepted_by: String,
    pub refused: bool,
    /// Why there is no accept button.
    pub hold: Option<crate::update_notes::Hold>,
}

/// The newest notes of the given hosts, without those that have nothing to say.
pub(super) async fn updates(st: &AppState, hosts: &[(Option<i64>, String)]) -> Vec<Updates> {
    use crate::update_notes::{Archive, State};
    let mut all = st.db.all_update_notes().await.unwrap_or_default();
    hosts
        .iter()
        .filter_map(|(id, name)| {
            let i = all.iter().position(|(a, _)| *a == id.unwrap_or(0))?;
            let s = all.swap_remove(i).1;
            let mut n = s.notes;
            n.packages.sort_by_key(|p| p.archive != Archive::Differs);
            if n.is_empty() || n.packages.is_empty() {
                return None; // AIDE's own run lists changes that have nothing to do with updates
            }
            let count = |a: Archive| n.packages.iter().filter(|p| p.archive == a).count();
            Some(Updates {
                host: name.clone(),
                href: super::hosts::href(*id),
                linked: true,
                value: id.map(|h| h.to_string()).unwrap_or_default(),
                ran: fmt_ts(s.ran_at),
                since: n.since.replace('T', " ").trim_end_matches('Z').to_owned(),
                same: count(Archive::Same),
                differ: count(Archive::Differs),
                accepted: matches!(n.state, State::Accepted(_)),
                accepted_by: s.accepted_by.unwrap_or_default(),
                refused: n.state == State::Refused,
                hold: n.hold(),
                notes: n,
            })
        })
        .collect()
}

pub struct PinRow {
    pub tool: String,
    pub short: String,
    pub since: String,
    /// An accept from Palisade is open: the next new hash becomes the pin.
    pub accepting: bool,
}

fn pin_rows(
    pins: &[(i64, String, crate::db::integrity::Pin)],
    host: Option<i64>,
    now: i64,
) -> Vec<PinRow> {
    let key = host.unwrap_or(0);
    pins.iter()
        .filter(|(a, _, _)| *a == key)
        .map(|(_, tool, p)| PinRow {
            tool: tool.clone(),
            short: p.sha256.get(..12).unwrap_or(&p.sha256).to_owned(),
            since: fmt_ts(p.pinned_at),
            accepting: p.accept_until > now,
        })
        .collect()
}

pub(super) fn managed(
    st: &AppState,
    pins: &[(i64, String, crate::db::integrity::Pin)],
    host: Option<i64>,
    name: String,
) -> Managed {
    let now = crate::db::now_ms();
    let got = st.host_units.get(host);
    let (u, at) = got.clone().unwrap_or_default();
    Managed {
        host: name,
        href: super::hosts::href(host),
        linked: true,
        back: "/integrity".into(),
        value: host.map(|h| h.to_string()).unwrap_or_default(),
        known: got.is_some(),
        read: if at > 0 {
            super::crowdsec::span(now - at)
        } else {
            String::new()
        },
        aide: u.aide,
        rkhunter: u.rkhunter,
        packages: u.packages,
        drift: u.drift,
        mirror: u.mirror,
        aide_timer: u.aide_timer,
        rkhunter_timer: u.rkhunter_timer,
        packages_timer: u.packages_timer,
        drift_timer: u.drift_timer,
        aide_at: u.aide_at.filter(|t| t != "random").unwrap_or_default(),
        rkhunter_at: u.rkhunter_at.filter(|t| t != "random").unwrap_or_default(),
        error: u.error.unwrap_or_default(),
        pins: pin_rows(pins, host, now),
    }
}

pub struct FalcoRow {
    at: String,
    host: String,
    priority: String,
    loud: bool,
    rule: String,
    container: String,
    output: String,
}

pub struct Run {
    host: String,
    href: String,
    tool: String,
    ran: String,
    ok: bool,
    summary: String,
    findings: Vec<String>,
}

#[derive(Template)]
#[template(path = "integrity.html")]
struct IntegrityPage {
    nav: Nav,
    runs: Vec<Run>,
    aide: String,
    rkhunter: String,
    falco: Vec<FalcoRow>,
    falco_path: String,
    /// This server's Falco file is mounted (else the page explains how).
    falco_mounted: bool,
    managed: Vec<Managed>,
    updates: Vec<Updates>,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(&st, Nav::new("integrity", &s, &u)).await
}

async fn show(st: &AppState, nav: Nav) -> Response {
    let agents = st.db.list_agents().await.unwrap_or_default();
    let server = crate::canary::hostname();
    let runs = st
        .db
        .recent_integrity(100)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| Run {
            href: super::hosts::href(r.agent_id),
            host: r.agent_id.map_or_else(
                || server.clone(),
                |id| {
                    agents
                        .iter()
                        .find(|a| a.id == id)
                        .map_or_else(|| format!("agent {id}"), |a| a.name.clone())
                },
            ),
            tool: r.report.tool,
            ran: fmt_ts(r.report.ran_at),
            ok: r.report.ok,
            summary: r.report.summary,
            findings: r.report.findings,
        })
        .collect();
    let host_name = |id: Option<i64>| {
        id.map_or_else(
            || server.clone(),
            |id| {
                agents
                    .iter()
                    .find(|a| a.id == id)
                    .map_or_else(|| format!("agent {id}"), |a| a.name.clone())
            },
        )
    };
    let falco = st
        .db
        .falco_since(crate::db::now_ms() - 30 * 86_400_000, 200)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|s| FalcoRow {
            at: fmt_ts(s.alert.at),
            host: host_name(s.agent_id),
            loud: crate::falco::rank(&s.alert.priority) >= crate::falco::rank("error"),
            priority: s.alert.priority,
            rule: s.alert.rule,
            container: s.alert.container.unwrap_or_default(),
            output: s.alert.output,
        })
        .collect();
    let pins = st.db.integrity_pins().await.unwrap_or_default();
    let mut managed_rows = vec![managed(st, &pins, None, format!("{server} (this server)"))];
    managed_rows.extend(
        agents
            .iter()
            .filter(|a| a.enabled)
            .map(|a| managed(st, &pins, Some(a.id), a.name.clone())),
    );
    let mut hosts = vec![(None, server.clone())];
    hosts.extend(agents.iter().map(|a| (Some(a.id), a.name.clone())));
    let status = if nav.error.is_some() {
        axum::http::StatusCode::BAD_REQUEST
    } else {
        axum::http::StatusCode::OK
    };
    render(
        status,
        &IntegrityPage {
            managed: managed_rows,
            updates: updates(st, &hosts).await,
            nav,
            runs,
            aide: st.cfg.aide_log.display().to_string(),
            rkhunter: st.cfg.rkhunter_log.display().to_string(),
            falco,
            falco_path: st.cfg.falco_events.display().to_string(),
            falco_mounted: st.cfg.falco_events.exists(),
        },
    )
}
