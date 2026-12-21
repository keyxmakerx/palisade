//! Traps > Decoy service: add decoyd containers, read their host preflight,
//! preview their persona and see what visitors did.
//!
//! A new decoy starts off and LAN-only. It answers nobody until it is turned
//! on and its host preflight has come in; a Not advised host needs a passkey
//! override, and so does opening a decoy to the internet. Both are audited.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::decoyd::{DecoyService, MAX_SERVICES, MazeHour};
use crate::db::sessions::Session;
use crate::db::users::User;
use crate::decoyd::{self as core, Verdict};
use palisade_decoy::maze::Maze;
use palisade_decoy::persona::Persona;

/// Step-up actions: open a decoy to the internet, run one on a Not advised host.
pub const INTERNET: &str = "decoyd.internet";
pub const OVERRIDE: &str = "decoyd.override";
pub const STEPUPS: [&str; 2] = [INTERNET, OVERRIDE];

const HERE: &str = "/admin/decoy-service";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(HERE, get(page).post(create))
        .route("/admin/decoy-service/{id}/{action}", post(act))
}

struct Finding {
    bad: bool,
    text: String,
}

struct Row {
    id: String,
    name: String,
    host: String,
    enabled: bool,
    /// "online", "offline" or "never".
    link: &'static str,
    seen: String,
    version: String,
    /// "gvisor", "runc" or "".
    runtime: String,
    kernel: String,
    served: i64,
    answering: bool,
    why: String,
    internet: bool,
    internet_by: String,
    /// "recommended", "warn", "not_advised" or "".
    verdict: String,
    preflight_at: String,
    stale: bool,
    findings: Vec<Finding>,
    measured: String,
    override_by: String,
    product: String,
    app: String,
    login: String,
    bait: Vec<String>,
    cookie: String,
    maze_root: String,
    maze_sections: String,
    maze_size: usize,
    maze_sample: String,
    maze_sample_title: String,
    puzzle: bool,
    panel_root: String,
    /// "Interlock panel · 7 panels".
    panel_what: String,
    /// "off", "stop" or "custom".
    bomb: String,
    /// The text visitors get when it is on, or the built-in notice as a preview.
    bomb_preview: String,
    bomb_text: String,
    /// Time burned in the maze and the puzzle over [`BURN_DAYS`], or "" when none.
    burned: String,
}

struct EventRow {
    at: String,
    decoy: String,
    strength: String,
    face: String,
    ip: String,
    path: String,
    detail: String,
    user_agent: String,
    tags: String,
}

/// Shown once, after adding a decoy or replacing its token.
struct Setup {
    name: String,
    token: String,
    compose: String,
    pinned: bool,
}

#[derive(Template)]
#[template(path = "decoyd.html")]
struct DecoydPage {
    nav: Nav,
    rows: Vec<Row>,
    events: Vec<EventRow>,
    hosts: Vec<(String, String)>,
    setup: Option<Setup>,
    floor: &'static str,
    /// The time-burned chart (server-drawn SVG), or "" with no maze time yet.
    chart: String,
    burned_total: String,
}

/// Days the time-burned chart and totals cover.
const BURN_DAYS: i64 = 14;
const DAY: i64 = 86_400_000;

async fn page(State(st): State<Arc<AppState>>, auth: Auth, headers: HeaderMap) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(&st, Nav::new("decoyd", &s, &u), None, &headers).await
}

/// "2 h 5 min", "4 min", "40 s".
pub fn span(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min", s / 60),
        _ => format!("{} h {} min", s / 3600, (s % 3600) / 60),
    }
}

fn burned_line(m: &MazeHour) -> String {
    format!(
        "{} in the maze or puzzle · {} pages · {} visitors",
        span(m.burned_ms),
        m.pages,
        m.visitors
    )
}

/// Minutes burned per local day, as bars that link to the visitor list.
pub fn burn_chart(hours: &[MazeHour], now: i64, offset_ms: i64) -> String {
    let today = (now + offset_ms) - (now + offset_ms).rem_euclid(DAY) - offset_ms;
    let first = today - (BURN_DAYS - 1) * DAY;
    let mut days = vec![MazeHour::default(); usize::try_from(BURN_DAYS).unwrap_or(14)];
    for h in hours {
        if let Ok(i) = usize::try_from((h.hour - first).div_euclid(DAY))
            && h.hour >= first
            && let Some(d) = days.get_mut(i)
        {
            d.burned_ms += h.burned_ms;
            d.pages += h.pages;
            d.visitors += h.visitors;
        }
    }
    let starts: Vec<i64> = (0..BURN_DAYS).map(|i| first + i * DAY).collect();
    let ticks = super::charts::ticks(&starts, offset_ms, DAY);
    let bars: Vec<super::charts::Bar> = starts
        .iter()
        .zip(ticks)
        .zip(&days)
        .map(|((&start, tick), d)| super::charts::Bar {
            href: format!("{HERE}#visitors"),
            tip: format!(
                "{}: {}",
                super::charts::label(start, offset_ms, false),
                burned_line(d)
            ),
            tick,
            segs: vec![(d.burned_ms / 60_000, "bar-hit")],
        })
        .collect();
    super::charts::stacked(
        &bars,
        (520.0, 200.0),
        "maze-burn",
        "Attacker time burned in the maze and the puzzle, minutes per day",
        "Bars: minutes visitors spent in the decoys' docs maze and puzzle each day. Each bar links to the visitor list.",
        true,
    )
}

fn row(st: &AppState, d: &DecoyService, host: String, now: i64, burned: Option<&MazeHour>) -> Row {
    let facts: Option<palisade_decoy::proto::Facts> = d
        .preflight_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok());
    let (findings, measured) = match &facts {
        Some(f) => {
            let (_, list) = core::evaluate(f);
            let m = match (f.idle_pct, f.req_ms) {
                (Some(i), Some(r)) => format!("idle {i:.2}% of a core · {r:.1} ms CPU per request"),
                (Some(i), None) => format!("idle {i:.2}% of a core"),
                _ => String::new(),
            };
            (
                list.into_iter()
                    .map(|x| Finding {
                        bad: x.level == Verdict::NotAdvised,
                        text: x.text,
                    })
                    .collect(),
                m,
            )
        }
        None => (Vec::new(), String::new()),
    };
    let mut findings: Vec<Finding> = findings;
    if d.hidden > 0 && d.exposure != "internet" {
        findings.insert(
            0,
            Finding {
                bad: true,
                text: format!("{} ({} refused)", core::HIDDEN_SOURCE, d.hidden),
            },
        );
    }
    if d.no_gateway && d.exposure != "internet" {
        findings.push(Finding {
            bad: false,
            text: core::NO_GATEWAY.into(),
        });
    }
    let seed = core::open_seed(st, d).ok();
    let persona = seed.as_ref().map(Persona::derive);
    let days = now.div_euclid(DAY);
    let maze = match (&persona, &seed) {
        (Some(p), Some(s)) => {
            let m = Maze::new(p, s);
            let sample = m.sample_path(p, s, days).unwrap_or_default();
            let title = match m.answer(p, s, &sample, days) {
                palisade_decoy::maze::Answer::Page { title, .. } => title,
                _ => String::new(),
            };
            Some((m, s, sample, title))
        }
        _ => None,
    };
    let panel = persona
        .as_ref()
        .zip(seed.as_ref())
        .map(|(p, s)| palisade_decoy::panel::Panel::new(p, s));
    let bomb_preview = seed
        .as_ref()
        .map(palisade_decoy::content::stop_notice)
        .unwrap_or_default();
    let (y, m, _) = palisade_decoy::persona::civil(now.div_euclid(86_400_000));
    let link = match d.last_seen_at {
        None => "never",
        Some(t) if now - t < core::OFFLINE_MS => "online",
        Some(_) => "offline",
    };
    let why = core::refusal(d).unwrap_or_default();
    Row {
        id: d.id.clone(),
        name: d.name.clone(),
        host,
        enabled: d.enabled,
        link,
        seen: d.last_seen_at.map(fmt_ts).unwrap_or_default(),
        version: d.version.clone().unwrap_or_default(),
        runtime: d.runtime.clone().unwrap_or_default(),
        kernel: d.kernel.clone().unwrap_or_default(),
        served: d.served,
        answering: why.is_empty() && link == "online",
        why,
        internet: d.exposure == "internet",
        internet_by: d.internet_by.clone().unwrap_or_default(),
        verdict: d.verdict.clone().unwrap_or_default(),
        preflight_at: d.preflight_at.map(fmt_ts).unwrap_or_default(),
        stale: d.preflight_at.is_some_and(|t| now - t > core::STALE_MS),
        findings,
        measured,
        override_by: d.override_by.clone().unwrap_or_default(),
        product: persona
            .as_ref()
            .map(|p| p.product.noun().to_owned())
            .unwrap_or_default(),
        app: persona.as_ref().map(|p| p.app.clone()).unwrap_or_default(),
        login: persona
            .as_ref()
            .map(|p| p.login_path.to_owned())
            .unwrap_or_default(),
        bait: persona
            .as_ref()
            .map(|p| p.bait.iter().map(|b| p.bait_path(b, y, m)).collect())
            .unwrap_or_default(),
        cookie: persona.map(|p| p.cookie).unwrap_or_default(),
        maze_root: maze
            .as_ref()
            .map(|m| format!("{}/", m.0.root))
            .unwrap_or_default(),
        maze_sections: maze
            .as_ref()
            .map(|m| {
                m.0.sections
                    .iter()
                    .map(|s| s.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default(),
        maze_size: maze.as_ref().map_or(0, |m| m.0.size(m.1, days)),
        maze_sample: maze.as_ref().map(|m| m.2.clone()).unwrap_or_default(),
        maze_sample_title: maze.map(|m| m.3).unwrap_or_default(),
        puzzle: d.puzzle,
        panel_root: panel
            .as_ref()
            .map(|x| format!("{}/", x.root))
            .unwrap_or_default(),
        panel_what: panel
            .map(|x| format!("{} · {}", x.title(), x.stages.len()))
            .unwrap_or_default(),
        bomb: d.bomb.clone(),
        bomb_preview,
        bomb_text: d.bomb_text.clone().unwrap_or_default(),
        burned: burned
            .filter(|m| m.pages > 0)
            .map(burned_line)
            .unwrap_or_default(),
    }
}

async fn show(st: &AppState, nav: Nav, setup: Option<Setup>, headers: &HeaderMap) -> Response {
    let now = crate::db::now_ms();
    let since = now - (BURN_DAYS + 1) * DAY;
    let (Ok(list), Ok(agents), Ok(events), Ok(hours), Ok(per)) = (
        st.db.list_decoy_services().await,
        st.db.list_agents().await,
        st.db.recent_decoy_events(100).await,
        st.db.maze_hours(since).await,
        st.db.maze_by_decoy(now - BURN_DAYS * DAY).await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let host = |a: Option<i64>| match a {
        None => String::new(),
        Some(id) => agents
            .iter()
            .find(|x| x.id == id)
            .map_or_else(|| format!("agent {id}"), |x| x.name.clone()),
    };
    let rows = list
        .iter()
        .map(|d| {
            let b = per.iter().find(|(id, _)| *id == d.id).map(|(_, m)| m);
            row(st, d, host(d.agent_id), now, b)
        })
        .collect();
    let total = per.iter().fold(MazeHour::default(), |mut a, (_, m)| {
        a.burned_ms += m.burned_ms;
        a.pages += m.pages;
        a.visitors += m.visitors;
        a
    });
    let (chart, burned_total) = if total.pages > 0 {
        (
            burn_chart(&hours, now, super::tz_offset_ms(headers)),
            burned_line(&total),
        )
    } else {
        (String::new(), String::new())
    };
    let events = events
        .into_iter()
        .map(|e| EventRow {
            at: fmt_ts(e.at),
            decoy: list
                .iter()
                .find(|d| d.id == e.decoy_id)
                .map(|d| d.name.clone())
                .unwrap_or_default(),
            strength: e.strength,
            face: e.face,
            ip: e.ip,
            path: e.path.unwrap_or_default(),
            detail: e.detail.unwrap_or_default(),
            user_agent: e.user_agent.unwrap_or_default(),
            tags: e.tags.unwrap_or_default().replace(',', " · "),
        })
        .collect();
    let mut hosts = vec![(String::new(), "-".to_owned())];
    hosts.extend(agents.iter().map(|a| (a.id.to_string(), a.name.clone())));
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &DecoydPage {
            nav,
            rows,
            events,
            hosts,
            setup,
            floor: core::RUNSC_FLOOR_NAME,
            chart,
            burned_total,
        },
    )
}

/// The compose file for one decoy, with this server's address and pin.
pub fn compose(server: &str, fingerprint: Option<&str>) -> String {
    let pin = match fingerprint {
        Some(f) => format!("      DECOY_SERVER_FINGERPRINT: {f}  # this server's certificate"),
        None => "      # DECOY_CA_FILE: /run/palisade/ca.pem  # a private CA instead of a pin; mount it read-only".into(),
    };
    format!(
        "# Palisade decoy service (decoyd). Run decoy-preflight.sh first; see Traps > Decoy service.
services:
  palisade-decoy:
    image: ghcr.io/keyxmakerx/palisade-decoy:latest
    container_name: palisade-decoy
    runtime: runsc  # gVisor; remove this line to fall back to hardened runc (shares the host kernel)
    restart: unless-stopped
    user: \"10001:10001\"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    pids_limit: 64
    mem_limit: 128m
    cpus: 0.25
    tmpfs:
      - /tmp:size=16m,mode=1777
    ports:
      - \"8081:8080\"  # bind to this host's LAN address, e.g. \"192.168.1.10:8081:8080\"; rootful Docker keeps client addresses
    environment:
      DECOY_SERVER_URL: {server}  # this server as the decoy host reaches it; https only
{pin}
      DECOY_TOKEN_FILE: /run/secrets/decoy_token
      DECOY_PREFLIGHT_FILE: /run/palisade/preflight.json
    volumes:
      - ./preflight.json:/run/palisade/preflight.json:ro  # from decoy-preflight.sh
    secrets:
      - decoy_token
    networks:
      - decoy

networks:
  decoy:  # its own bridge: nothing else on this host shares it

secrets:
  decoy_token:
    file: ./decoy_token  # sudo chown 10001 decoy_token && sudo chmod 600 decoy_token
"
    )
}

fn setup(st: &AppState, headers: &HeaderMap, name: String, token: String) -> Setup {
    let server = super::agents::server_url_at(st, headers, None);
    let fingerprint = if server.starts_with("https://") && st.cfg.tls_enabled() {
        crate::tls::files(&st.cfg)
            .ok()
            .and_then(|(c, _)| crate::tls::fingerprint(&c))
    } else {
        None
    };
    Setup {
        name,
        token,
        compose: compose(&server, fingerprint.as_deref()),
        pinned: fingerprint.is_some(),
    }
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    host: String,
}

fn back(s: &Session, error: Option<String>, ok: Option<String>) -> Response {
    super::ux::back(s, HERE, error, ok)
}

/// A decoy's name: letters, digits, dot, dash and underscore, 1 to 40.
fn clean_name(s: &str) -> Option<String> {
    let n = s.trim();
    (!n.is_empty()
        && n.len() <= 40
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)))
    .then(|| n.to_owned())
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(name) = clean_name(&f.name) else {
        return back(
            &s,
            Some("Name it with letters, digits, dots, dashes or underscores (at most 40).".into()),
            None,
        );
    };
    let agent_id = match f.host.trim() {
        "" => None,
        v => match v.parse::<i64>() {
            Ok(id) if matches!(st.db.agent(id).await, Ok(Some(_))) => Some(id),
            _ => return back(&s, Some("Unknown agent.".into()), None),
        },
    };
    let Ok(list) = st.db.list_decoy_services().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    if list.len() >= MAX_SERVICES {
        return back(
            &s,
            Some(format!("At most {MAX_SERVICES} decoy services.")),
            None,
        );
    }
    if list.iter().any(|d| d.name.eq_ignore_ascii_case(&name)) {
        return back(&s, Some("A decoy with that name exists.".into()), None);
    }
    let id = crate::db::new_id();
    let sealed = match core::seal_seed(&st, &id, &core::new_seed()) {
        Ok(x) => x,
        Err(e) => {
            tracing::error!(event = "decoy.seal_failed", error = %e, "cannot seal a decoy seed");
            return back(
                &s,
                Some("Palisade cannot seal the decoy's seed; check SECRET_KEY_FILE.".into()),
                None,
            );
        }
    };
    let token = match st
        .db
        .create_decoy_service(&id, &name, agent_id, &sealed, &me.username)
        .await
    {
        Ok(t) => t,
        Err(_) => return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    };
    if let Ok(Some(d)) = st.db.decoy_service(&id).await
        && let Err(e) = core::plant(&st, &d, &me.username).await
    {
        tracing::error!(event = "decoy.plant_failed", error = %e, "cannot register a decoy's honeytokens");
    }
    audit(&st, &me, &info, "DECOY_SERVICE_ADD", name.clone()).await;
    let mut nav = Nav::new("decoyd", &s, &me);
    nav.success = Some(format!(
        "Added {name}. It stays off until you turn it on and its host preflight comes in."
    ));
    show(&st, nav, Some(setup(&st, &headers, name, token)), &headers).await
}

#[derive(Deserialize)]
struct ActForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    /// The context bomb: "off", "stop" or "custom", and the custom text.
    #[serde(default)]
    bomb: String,
    #[serde(default)]
    text: String,
}

async fn act(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Path((id, action)): Path<(String, String)>,
    Form(f): Form<ActForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(d)) = st.db.decoy_service(&id).await else {
        return back(&s, Some("No such decoy.".into()), None);
    };
    let r = match action.as_str() {
        "on" | "off" => {
            let on = action == "on";
            match st.db.set_decoy_enabled(&id, on).await {
                Ok(()) => {
                    audit(
                        &st,
                        &me,
                        &info,
                        if on {
                            "DECOY_SERVICE_ON"
                        } else {
                            "DECOY_SERVICE_OFF"
                        },
                        d.name.clone(),
                    )
                    .await;
                    Ok(if on {
                        format!(
                            "{} is on. It answers once its host preflight allows it, within a minute.",
                            d.name
                        )
                    } else {
                        format!(
                            "{} is off. It closes every connection within a minute.",
                            d.name
                        )
                    })
                }
                Err(_) => Err("Service unavailable.".to_owned()),
            }
        }
        "lan" => match st.db.set_decoy_exposure(&id, "lan", None).await {
            Ok(()) => {
                audit(&st, &me, &info, "DECOY_SERVICE_LAN", d.name.clone()).await;
                Ok(format!(
                    "{} answers only addresses on your networks again.",
                    d.name
                ))
            }
            Err(_) => Err("Service unavailable.".to_owned()),
        },
        "puzzle-on" | "puzzle-off" => {
            let on = action == "puzzle-on";
            match st.db.set_decoy_puzzle(&id, on).await {
                Ok(()) => {
                    let what = if on {
                        "DECOY_SERVICE_PUZZLE_ON"
                    } else {
                        "DECOY_SERVICE_PUZZLE_OFF"
                    };
                    audit(&st, &me, &info, what, d.name.clone()).await;
                    Ok(format!(
                        "The puzzle on {} is {}. It switches within a minute.",
                        d.name,
                        if on { "on" } else { "off" }
                    ))
                }
                Err(_) => Err("Service unavailable.".to_owned()),
            }
        }
        "bomb" => {
            let text = palisade_decoy::content::clean_bomb(&f.text);
            let (mode, keep) = match f.bomb.as_str() {
                m @ ("off" | "stop") => (m, None),
                "custom" if text.is_empty() => {
                    return back(
                        &s,
                        Some("Write the context bomb's text first.".into()),
                        None,
                    );
                }
                "custom" => ("custom", Some(text.as_str())),
                _ => return back(&s, Some("Unknown action.".into()), None),
            };
            match st.db.set_decoy_bomb(&id, mode, keep).await {
                Ok(()) => {
                    audit(
                        &st,
                        &me,
                        &info,
                        "DECOY_SERVICE_BOMB",
                        format!("{}: {mode}", d.name),
                    )
                    .await;
                    Ok(if mode == "off" {
                        format!("The context bomb on {} is off within a minute.", d.name)
                    } else {
                        format!(
                            "{} adds the context bomb to its bait files and the puzzle's key within a minute.",
                            d.name
                        )
                    })
                }
                Err(_) => Err("Service unavailable.".to_owned()),
            }
        }
        "clear-override" => match st.db.set_decoy_override(&id, None).await {
            Ok(()) => {
                audit(
                    &st,
                    &me,
                    &info,
                    "DECOY_SERVICE_OVERRIDE_CLEAR",
                    d.name.clone(),
                )
                .await;
                Ok(format!("{} follows its preflight verdict again.", d.name))
            }
            Err(_) => Err("Service unavailable.".to_owned()),
        },
        "reroll" => {
            let sealed = match core::seal_seed(&st, &id, &core::new_seed()) {
                Ok(x) => x,
                Err(_) => {
                    return back(
                        &s,
                        Some("Palisade cannot seal the decoy's seed.".into()),
                        None,
                    );
                }
            };
            if st.db.set_decoy_seed(&id, &sealed).await.is_err() {
                return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
            }
            let planted = match st.db.decoy_service(&id).await {
                Ok(Some(d)) => core::plant(&st, &d, &me.username).await,
                _ => Err("gone".into()),
            };
            audit(&st, &me, &info, "DECOY_SERVICE_REROLL", d.name.clone()).await;
            match planted {
                Ok(n) => Ok(format!(
                    "{} has a new persona and {n} new planted credentials; the old ones are retired. It switches within a minute.",
                    d.name
                )),
                Err(e) => Err(format!(
                    "New persona saved, but its credentials could not be registered: {e}"
                )),
            }
        }
        "token" => {
            let Ok(token) = st.db.rotate_decoy_token(&id).await else {
                return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
            };
            audit(&st, &me, &info, "DECOY_SERVICE_TOKEN", d.name.clone()).await;
            let mut nav = Nav::new("decoyd", &s, &me);
            nav.success = Some(format!(
                "New token for {}. The old one no longer works: put this one in decoy_token and restart the decoy.",
                d.name
            ));
            return show(
                &st,
                nav,
                Some(setup(&st, &headers, d.name.clone(), token)),
                &headers,
            )
            .await;
        }
        "delete" => match st.db.delete_decoy_service(&id).await {
            Ok(_) => {
                if let Err(e) = core::plant_missing(&st).await {
                    tracing::error!(event = "decoy.plant_failed", error = %e, "cannot register a decoy's honeytokens");
                }
                crate::web::decoys::load(&st).await;
                audit(&st, &me, &info, "DECOY_SERVICE_DELETE", d.name.clone()).await;
                Ok(format!(
                    "Removed {}. Its token no longer works; stop the container on its host.",
                    d.name
                ))
            }
            Err(_) => Err("Service unavailable.".to_owned()),
        },
        _ => Err("Unknown action.".to_owned()),
    };
    super::ux::back_with(&s, HERE, r)
}

/// Check a step-up before asking for the passkey, and again after it.
pub async fn check_stepup(st: &AppState, action: &str, id: &str) -> Result<DecoyService, String> {
    if id.is_empty() || id.len() > 64 {
        return Err("Unknown item.".into());
    }
    let d = st
        .db
        .decoy_service(id)
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .ok_or("No such decoy.")?;
    match action {
        INTERNET if d.exposure == "internet" => Err("It already answers the internet.".into()),
        OVERRIDE if d.verdict.as_deref() != Some(Verdict::NotAdvised.as_str()) => {
            Err("Its preflight does not say Not advised.".into())
        }
        OVERRIDE if d.override_by.is_some() => Err("It already runs against the verdict.".into()),
        INTERNET | OVERRIDE => Ok(d),
        _ => Err("Unknown action.".into()),
    }
}

/// Apply a step-up after the passkey confirmed it.
pub async fn confirm(
    st: &Arc<AppState>,
    me: &User,
    info: &RequestInfo,
    action: &str,
    id: &str,
) -> Result<String, String> {
    let d = check_stepup(st, action, id).await?;
    if action == INTERNET {
        st.db
            .set_decoy_exposure(id, "internet", Some(&me.username))
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        tracing::warn!(event = "decoy.internet", user = %me.username, decoy = %d.name, "decoy opened to the internet with a passkey");
        audit(st, me, info, "DECOY_SERVICE_INTERNET", d.name.clone()).await;
        Ok(format!(
            "{} now answers any address. Publish its port on your router only if you mean to.",
            d.name
        ))
    } else {
        st.db
            .set_decoy_override(id, Some(&me.username))
            .await
            .map_err(|_| "Service unavailable.".to_owned())?;
        tracing::warn!(event = "decoy.override", user = %me.username, decoy = %d.name, "decoy run against a Not advised preflight with a passkey");
        audit(st, me, info, "DECOY_SERVICE_OVERRIDE", d.name.clone()).await;
        Ok(format!(
            "{} runs despite its Not advised preflight. A new preflight result clears this.",
            d.name
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_is_hardened_and_lan_by_default() {
        let c = compose("https://10.0.0.2:8443", Some("AB:CD"));
        for want in [
            "runtime: runsc",
            "read_only: true",
            "- ALL",
            "no-new-privileges:true",
            "pids_limit: 64",
            "mem_limit: 128m",
            "cpus: 0.25",
            "DECOY_SERVER_FINGERPRINT: AB:CD",
            "image: ghcr.io/keyxmakerx/palisade-decoy:latest",
        ] {
            assert!(c.contains(want), "{want}");
        }
        assert!(!c.contains("docker.sock"));
        assert!(compose("https://x", None).contains("# DECOY_CA_FILE"));
    }

    #[test]
    fn names() {
        assert_eq!(clean_name(" lan-trap.1 ").as_deref(), Some("lan-trap.1"));
        assert!(clean_name("").is_none());
        assert!(clean_name("a b").is_none());
        assert!(clean_name(&"x".repeat(41)).is_none());
    }

    #[test]
    fn burn_chart_buckets_local_days() {
        assert_eq!(span(40_000), "40 s");
        assert_eq!(span(4 * 60_000 + 5), "4 min");
        assert_eq!(span(2 * 3_600_000 + 5 * 60_000), "2 h 5 min");
        let now = 20_000 * DAY + 3_600_000;
        let hours = [
            MazeHour {
                hour: now - 3_600_000,
                burned_ms: 30 * 60_000,
                pages: 40,
                visitors: 2,
            },
            MazeHour {
                hour: now - 30 * DAY,
                burned_ms: 99 * 60_000,
                pages: 1,
                visitors: 1,
            },
        ];
        let svg = burn_chart(&hours, now, 0);
        assert_eq!(
            svg.matches("<a href=\"/admin/decoy-service#visitors\"")
                .count(),
            14
        );
        assert!(svg.contains("30 min in the maze or puzzle · 40 pages · 2 visitors"));
        assert!(!svg.contains("99"), "older than the window is left out");
        assert!(!svg.contains("style="));
    }
}
