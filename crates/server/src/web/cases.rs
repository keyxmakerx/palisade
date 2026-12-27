//! Cases: alarms on one host that belong together, and closing them with a verdict.

use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::get;
use serde::Deserialize;

use super::admin::{audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, csrf, error_page, render, ux};
use crate::app::AppState;
use crate::auth::Role;
use crate::cases::{LIMIT_ACTION, NOTE_MAX, OUTCOMES, PER_DAY};
use crate::db::cases::{Case, CaseFilter, Closing};
use crate::db::now_ms;

const PAGE_SIZE: i64 = 50;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/cases", get(list))
        .route("/cases/{id}", get(page).post(close))
}

struct Row {
    id: String,
    host: String,
    severity: i64,
    strong: bool,
    sensors: Vec<String>,
    last: String,
    /// Empty while open.
    outcome: String,
}

struct HostChoice {
    id: String,
    name: String,
}

#[derive(Template)]
#[template(path = "cases.html")]
struct ListPage {
    nav: Nav,
    rows: Vec<Row>,
    hosts: Vec<HostChoice>,
    host: String,
    /// `open`, `closed` or `all`.
    state: &'static str,
    open: i64,
    closed: i64,
    page: i64,
    pages: i64,
    /// Hosts that opened their daily number of cases.
    limited: String,
    per_day: i64,
}

impl ListPage {
    fn link(&self, state: &str, page: i64) -> String {
        let mut out = format!("/cases?state={state}");
        if !self.host.is_empty() {
            out.push_str(&format!("&host={}", super::timeline::enc(&self.host)));
        }
        if page > 0 {
            out.push_str(&format!("&page={page}"));
        }
        out
    }

    fn sensor_class(&self, s: &str) -> &'static str {
        super::timeline::sensor_class(s)
    }
}

struct EventView {
    at: String,
    /// The host's own time, when it is far from the time of arrival.
    claimed: String,
    sensor: String,
    title: String,
    detail: String,
    href: String,
    times: i64,
    last: String,
}

#[derive(Template)]
#[template(path = "case.html")]
struct CasePage {
    nav: Nav,
    c: Row,
    host_id: String,
    /// The host's page; empty once its agent is deleted.
    host_href: String,
    previous: String,
    opened: String,
    incomplete: bool,
    events: Vec<EventView>,
    closed_at: String,
    closed_by: String,
    note: String,
    /// `yes`, `no` or empty.
    enough: &'static str,
}

impl CasePage {
    fn sensor_class(&self, s: &str) -> &'static str {
        super::timeline::sensor_class(s)
    }
}

/// Each host id with the name the host has now.
async fn names(
    st: &AppState,
) -> Result<HashMap<String, (String, Option<i64>)>, crate::db::DbError> {
    let agents = st.db.list_agents().await?;
    Ok(st
        .db
        .host_ids()
        .await?
        .into_iter()
        .map(|h| {
            let name = match h.agent_id {
                Some(0) => crate::canary::hostname(),
                Some(a) => agents
                    .iter()
                    .find(|x| x.id == a)
                    .map_or(h.name, |x| x.name.clone()),
                None => h.name,
            };
            (h.id, (name, h.agent_id))
        })
        .collect())
}

fn row(c: Case, host: &str) -> Row {
    Row {
        id: c.id,
        host: host.to_owned(),
        severity: c.severity,
        strong: c.strong,
        sensors: c.sensors,
        last: fmt_ts(c.last_at),
        outcome: c.closed_at.map_or_else(String::new, |_| {
            c.outcome.unwrap_or_else(|| "unclear".to_owned())
        }),
    }
}

fn unavailable() -> Response {
    error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.")
}

#[derive(Deserialize, Default)]
struct Q {
    #[serde(default)]
    state: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    page: i64,
}

async fn list(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<Q>) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (state, open) = match q.state.as_str() {
        "closed" => ("closed", Some(false)),
        "all" => ("all", None),
        _ => ("open", Some(true)),
    };
    let Ok(names) = names(&st).await else {
        return unavailable();
    };
    let host = Some(q.host).filter(|h| names.contains_key(h));
    let Ok((n_open, n_closed)) = st.db.count_cases(host.as_deref()).await else {
        return unavailable();
    };
    let total = match open {
        Some(true) => n_open,
        Some(false) => n_closed,
        None => n_open + n_closed,
    };
    let pages = ((total + PAGE_SIZE - 1) / PAGE_SIZE).max(1);
    let page = q.page.clamp(0, pages - 1);
    let f = CaseFilter {
        open,
        host_id: host.clone(),
    };
    let Ok(cases) = st.db.list_cases(&f, page * PAGE_SIZE, PAGE_SIZE).await else {
        return unavailable();
    };
    let limited: Vec<String> = st
        .db
        .audit_by_action(LIMIT_ACTION, now_ms() - 86_400_000)
        .await
        .unwrap_or_default()
        .iter()
        .filter_map(|(_, d)| names.get(d.split(' ').next()?).map(|(n, _)| n.clone()))
        .collect();
    let mut hosts: Vec<HostChoice> = names
        .iter()
        .map(|(id, (name, _))| HostChoice {
            id: id.clone(),
            name: name.clone(),
        })
        .collect();
    hosts.sort_by(|a, b| (&a.name, &a.id).cmp(&(&b.name, &b.id)));
    let rows = cases
        .into_iter()
        .map(|c| {
            let host = names.get(&c.host_id).map_or("?", |(n, _)| n.as_str());
            row(c, host)
        })
        .collect();
    render(
        StatusCode::OK,
        &ListPage {
            nav: Nav::new("cases", &s, &u),
            rows,
            hosts,
            host: host.unwrap_or_default(),
            state,
            open: n_open,
            closed: n_closed,
            page,
            pages,
            limited: limited.join(", "),
            per_day: PER_DAY,
        },
    )
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<String>) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let c = match st.db.case(&id).await {
        Ok(Some(c)) => c,
        Ok(None) => return error_page(StatusCode::NOT_FOUND, "No such case."),
        Err(_) => return unavailable(),
    };
    let (Ok(names), Ok(events)) = (names(&st).await, st.db.case_events(&id).await) else {
        return unavailable();
    };
    // The case before may have been deleted for its age.
    let previous = match &c.previous_id {
        Some(p) => match st.db.case(p).await {
            Ok(p) => p.map(|p| p.id).unwrap_or_default(),
            Err(_) => return unavailable(),
        },
        None => String::new(),
    };
    let (host, agent) = names
        .get(&c.host_id)
        .cloned()
        .unwrap_or_else(|| ("?".to_owned(), None));
    let events = events
        .into_iter()
        .map(|e| {
            let (title, detail, href) = e
                .fact
                .as_ref()
                .map(crate::cases::Fact::shown)
                .unwrap_or_default();
            EventView {
                at: fmt_ts(e.received_at),
                claimed: if (e.received_at - e.happened_at).abs() > 300_000 {
                    fmt_ts(e.happened_at)
                } else {
                    String::new()
                },
                sensor: e.sensor,
                title,
                detail,
                href,
                times: e.times,
                last: fmt_ts(e.last_received_at),
            }
        })
        .collect();
    render(
        StatusCode::OK,
        &CasePage {
            nav: Nav::new("cases", &s, &u),
            host_id: c.host_id.clone(),
            host_href: agent.map_or_else(String::new, |a| {
                super::hosts::href(Some(a).filter(|a| *a != 0))
            }),
            previous,
            opened: fmt_ts(c.opened_at),
            incomplete: c.incomplete,
            events,
            closed_at: c.closed_at.map(fmt_ts).unwrap_or_default(),
            closed_by: c.closed_by.clone().unwrap_or_default(),
            note: c.note.clone().unwrap_or_default(),
            enough: match c.evidence_enough {
                Some(true) => "yes",
                Some(false) => "no",
                None => "",
            },
            c: row(c, &host),
        },
    )
}

#[derive(Deserialize)]
struct CloseForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    outcome: String,
    #[serde(default)]
    enough: String,
    #[serde(default)]
    note: String,
}

async fn close(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CloseForm>,
) -> Response {
    let (s, u) = match auth.require(Role::Operator) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    let was = match st.db.case(&id).await {
        Ok(Some(c)) => c,
        Ok(None) => return error_page(StatusCode::NOT_FOUND, "No such case."),
        Err(_) => return unavailable(),
    };
    let to = format!("/cases/{}", was.id);
    if !OUTCOMES.contains(&f.outcome.as_str()) {
        return ux::back(&s, &to, Some("Say what it was first.".into()), None);
    }
    let note: String = f.note.chars().filter(|c| !c.is_control()).collect();
    let note: String = note.trim().chars().take(NOTE_MAX).collect();
    let done = crate::cases::close(
        &st,
        &was.id,
        &Closing {
            outcome: &f.outcome,
            evidence_enough: match f.enough.as_str() {
                "yes" => Some(true),
                "no" => Some(false),
                _ => None,
            },
            note: &note,
            by: &u.username,
        },
    )
    .await;
    match done {
        Ok(true) => {}
        Ok(false) => return error_page(StatusCode::NOT_FOUND, "No such case."),
        Err(_) => return unavailable(),
    }
    let (action, said) = if was.closed_at.is_none() {
        (
            "CASE_CLOSED",
            "Case closed. New alarms on this host open a new one.",
        )
    } else {
        ("CASE_CORRECTED", "Saved.")
    };
    let mut text = format!("{} {}", was.id, f.outcome);
    if !note.is_empty() {
        text.push_str(&format!("; note: {note}"));
    }
    audit(&st, &u, &info, action, text).await;
    ux::back(&s, &to, None, Some(said.into()))
}
