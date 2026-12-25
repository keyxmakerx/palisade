//! Scanners > Apps: the apps that use Palisade as their clamd (shared clamd for
//! apps), who they are by source address, their caps, and what they sent.
//! Adding, changing or removing an app needs a fresh "Confirm it's you":
//! listing a network is what lets it use the scanner.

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
use super::{Nav, RequestInfo, render};
use crate::app::AppState;
use crate::appscan::{self, MAX_APPS};
use crate::auth::Role;
use crate::db::apps::{App, AppScan, AppSettings, AppStats};
use crate::db::jobs;

const PAGE: &str = "/admin/apps";
const CONFIRM_FIRST: &str = "Confirm it's you first, then try again.";
const DAY: i64 = 86_400_000;
/// Rows on an app's own page.
const RECENT: i64 = 100;
/// The EICAR test file, built from two halves so this page never holds the whole string.
pub const EICAR_CMD: &str = r"printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.com.txt";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(PAGE, get(page).post(create))
        .route("/admin/apps/{id}", get(detail).post(update))
        .route("/admin/apps/{id}/delete", post(delete))
}

/// One app row. Holds no secret: the protocol has none.
pub struct AppView {
    id: i64,
    name: String,
    /// Shown on one line.
    sources: String,
    /// For the edit form, one per line.
    sources_text: String,
    max_file_mb: u64,
    per_minute: u32,
    connections: u32,
    enabled: bool,
    last_seen: String,
    last_ip: String,
    /// "12 days" when the app has been silent past APP_CLAMD_SILENT_DAYS.
    silent: Option<String>,
    day: i64,
    week: i64,
    detections: i64,
    errors: i64,
    /// Verdict, signature or reason, and when.
    last: Option<(String, String, String)>,
}

impl AppView {
    fn new(a: &App, s: Option<&AppStats>, silent_days: u64, now: i64) -> Self {
        let limit = i64::try_from(silent_days)
            .unwrap_or(365)
            .saturating_mul(DAY);
        let since = a.last_seen_at.unwrap_or(a.created_at);
        let silent = (a.enabled && limit > 0 && now - since > limit)
            .then(|| format!("{} days", (now - since) / DAY));
        let s = s.cloned().unwrap_or_default();
        Self {
            id: a.id,
            name: a.name.clone(),
            sources: a.sources.join(", "),
            sources_text: a.sources.join("\n"),
            max_file_mb: a.max_file_mb,
            per_minute: a.requests_per_minute,
            connections: a.max_connections,
            enabled: a.enabled,
            last_seen: a.last_seen_at.map(fmt_ts).unwrap_or_default(),
            last_ip: a.last_ip.clone().unwrap_or_default(),
            silent,
            day: s.day,
            week: s.week,
            detections: s.detections_week,
            errors: s.errors_week,
            last: s.last.map(|l| {
                let what = l
                    .signature
                    .clone()
                    .or(l
                        .error_code
                        .map(|c| crate::scan::reason_text(&c).to_owned()))
                    .unwrap_or_default();
                (l.verdict, what, fmt_ts(l.at))
            }),
        }
    }
}

/// One scan on an app's page.
struct ScanView {
    at: String,
    size: String,
    verdict: String,
    what: String,
    ms: i64,
    job_id: Option<String>,
}

impl ScanView {
    fn new(s: AppScan) -> Self {
        Self {
            at: fmt_ts(s.at),
            size: super::scan::fmt_size(Some(s.size_bytes)),
            what: s
                .signature
                .or(s
                    .error_code
                    .map(|c| crate::scan::reason_text(&c).to_owned()))
                .unwrap_or_default(),
            verdict: s.verdict,
            ms: s.duration_ms,
            job_id: s.job_id,
        }
    }
}

/// What an app's settings in the app itself must say.
struct Target {
    /// Where the listener is, as configured.
    listen: Option<String>,
    port: u16,
}

fn target(st: &AppState) -> Target {
    let a = st.apps.bound().or(st.cfg.app_clamd_listen);
    Target {
        listen: a.map(|a| a.to_string()),
        port: a.map_or(3310, |a| a.port()),
    }
}

#[derive(Template)]
#[template(path = "admin_apps.html")]
struct Page {
    nav: Nav,
    apps: Vec<AppView>,
    listen: Option<String>,
    port: u16,
    can_add: bool,
    max_stream_mb: u64,
    max_connections: u32,
    default_mb: u64,
    default_per_minute: u32,
    default_connections: u32,
    silent_days: u64,
    eicar: &'static str,
    confirm: super::mfa::ConfirmView,
}

#[derive(Template)]
#[template(path = "admin_app.html")]
struct DetailPage {
    nav: Nav,
    a: AppView,
    scans: Vec<ScanView>,
    listen: Option<String>,
    port: u16,
    eicar: &'static str,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let now = crate::db::now_ms();
    let (Ok(list), Ok(stats)) = (
        st.db.list_apps().await,
        st.db.app_stats(now - DAY, now - 7 * DAY).await,
    ) else {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let apps: Vec<AppView> = list
        .iter()
        .map(|a| AppView::new(a, stats.get(&a.id), st.live().app_clamd_silent_days, now))
        .collect();
    let t = target(&st);
    let nav = Nav::new("apps", &s, &u);
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &Page {
            can_add: (apps.len() as i64) < MAX_APPS,
            apps,
            listen: t.listen,
            port: t.port,
            max_stream_mb: st.live().clamd_max_stream_mb.max(1),
            max_connections: st.cfg.app_clamd_max_connections,
            default_mb: appscan::DEFAULT_MAX_FILE_MB.min(st.live().clamd_max_stream_mb.max(1)),
            default_per_minute: appscan::DEFAULT_PER_MINUTE,
            default_connections: appscan::DEFAULT_CONNECTIONS.min(st.cfg.app_clamd_max_connections),
            silent_days: st.live().app_clamd_silent_days,
            eicar: EICAR_CMD,
            confirm: super::mfa::confirm_view(&st, &s, &u, PAGE).await,
            nav,
        },
    )
}

async fn detail(State(st): State<Arc<AppState>>, auth: Auth, Path(id): Path<i64>) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let now = crate::db::now_ms();
    let a = match st.db.app(id).await {
        Ok(Some(a)) => a,
        Ok(None) => return super::error_page(StatusCode::NOT_FOUND, "No such app."),
        Err(_) => {
            return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
    };
    let (Ok(stats), Ok(scans)) = (
        st.db.app_stats(now - DAY, now - 7 * DAY).await,
        st.db.app_scans(id, RECENT).await,
    ) else {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let t = target(&st);
    render(
        StatusCode::OK,
        &DetailPage {
            a: AppView::new(&a, stats.get(&id), st.live().app_clamd_silent_days, now),
            scans: scans.into_iter().map(ScanView::new).collect(),
            listen: t.listen,
            port: t.port,
            eicar: EICAR_CMD,
            nav: Nav::new("apps", &s, &u),
        },
    )
}

#[derive(Deserialize)]
struct AppForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    sources: String,
    #[serde(default)]
    max_file_mb: String,
    #[serde(default)]
    per_minute: String,
    #[serde(default)]
    connections: String,
    enabled: Option<String>,
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// Checked settings, written back in canonical form.
struct Checked {
    name: String,
    sources: Vec<String>,
    max_file_mb: u64,
    per_minute: u32,
    connections: u32,
    enabled: bool,
}

fn number<T>(raw: &str, lo: T, hi: T, what: &str) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display + Copy,
{
    raw.trim()
        .parse::<T>()
        .ok()
        .filter(|v| *v >= lo && *v <= hi)
        .ok_or_else(|| format!("{what} must be a whole number from {lo} to {hi}."))
}

async fn check(st: &AppState, f: &AppForm, except: Option<i64>) -> Result<Checked, String> {
    let name = f.name.trim().to_owned();
    if !appscan::valid_name(&name) {
        return Err(
            "Name the app with letters, digits, spaces, dots, dashes or underscores (up to 64)."
                .into(),
        );
    }
    let nets = appscan::parse_sources(&f.sources)?;
    let apps = st
        .db
        .list_apps()
        .await
        .map_err(|_| "Service unavailable.".to_owned())?;
    if apps
        .iter()
        .any(|a| Some(a.id) != except && a.name.eq_ignore_ascii_case(&name))
    {
        return Err(format!("An app named {name} exists already."));
    }
    if let Some((other, n)) = appscan::clash(&apps, &nets, except) {
        return Err(format!(
            "{other} lists {n} already; one network can name only one app."
        ));
    }
    let max_mb = st.live().clamd_max_stream_mb.max(1);
    Ok(Checked {
        name,
        sources: nets.iter().map(ToString::to_string).collect(),
        max_file_mb: number(&f.max_file_mb, 1, max_mb, "Largest file (MiB)")?,
        per_minute: number(&f.per_minute, 1, 100_000, "Requests per minute")?,
        connections: number(
            &f.connections,
            1,
            st.cfg.app_clamd_max_connections,
            "Connections at once",
        )?,
        enabled: f.enabled.is_some(),
    })
}

fn settings(c: &Checked) -> AppSettings<'_> {
    AppSettings {
        name: &c.name,
        sources: &c.sources,
        max_file_mb: c.max_file_mb,
        requests_per_minute: c.per_minute,
        max_connections: c.connections,
        enabled: c.enabled,
    }
}

fn describe(c: &Checked) -> String {
    format!(
        "{} from {}; {} MiB, {}/min, {} at once{}",
        c.name,
        c.sources.join(", "),
        c.max_file_mb,
        c.per_minute,
        c.connections,
        if c.enabled { "" } else { " (off)" }
    )
}

/// A note for the flash when the listener will refuse a listed network's first
/// address (see [`appscan::gateway`]); empty otherwise.
async fn gateway_note(st: &AppState, sources: &[String], id: i64) -> String {
    let nets: Vec<appscan::Net> = sources
        .iter()
        .filter_map(|s| appscan::Net::parse(s).ok())
        .collect();
    let others: Vec<_> = st
        .db
        .list_apps()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|a| a.id != id)
        .collect();
    let g = appscan::gateways(&nets, &others);
    if g.is_empty() {
        return String::new();
    }
    let list: Vec<String> = g.iter().map(ToString::to_string).collect();
    format!(
        " Connections from {} are refused: a network's first address is usually its Docker bridge gateway, which forwards published ports for any client. If the app really connects from it, list that address alone.",
        list.join(", ")
    )
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<AppForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Listing a network lets whatever runs there use the scanner: a stolen session alone must not.
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    if st.db.count_apps().await.map_or(true, |n| n >= MAX_APPS) {
        return super::ux::back(&s, PAGE, Some(format!("At most {MAX_APPS} apps.")), None);
    }
    let c = match check(&st, &f, None).await {
        Ok(c) => c,
        Err(m) => return super::ux::back(&s, PAGE, Some(m), None),
    };
    let app = match st.db.create_app(&settings(&c), &me.username).await {
        Ok(a) => a,
        Err(_) => {
            return super::ux::back(
                &s,
                PAGE,
                Some("Could not add the app; is the name taken?".into()),
                None,
            );
        }
    };
    st.apps.reload(&st.db).await;
    audit(&st, &me, &info, "APP_CREATE", describe(&c)).await;
    tracing::info!(event = "appscan.app_added", app = %app.name, sources = %c.sources.join(","), by = %me.username, "app added for the shared clamd");
    let note = if st.cfg.app_clamd_listen.is_none() {
        " The listener is off until APP_CLAMD_LISTEN is set."
    } else {
        ""
    };
    let gw = gateway_note(&st, &c.sources, app.id).await;
    super::ux::back(
        &s,
        &format!("/admin/apps/{}", app.id),
        None,
        Some(format!(
            "Added {}. Point its clamd setting at this server, then try the EICAR test below.{note}{gw}",
            app.name
        )),
    )
}

async fn update(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<AppForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let c = match check(&st, &f, Some(id)).await {
        Ok(c) => c,
        Err(m) => return super::ux::back(&s, PAGE, Some(m), None),
    };
    match st.db.update_app(id, &settings(&c)).await {
        Ok(true) => {}
        Ok(false) => return super::ux::back(&s, PAGE, Some("No such app.".into()), None),
        Err(_) => {
            return super::ux::back(
                &s,
                PAGE,
                Some("Could not save the app; is the name taken?".into()),
                None,
            );
        }
    }
    st.apps.reload(&st.db).await;
    audit(&st, &me, &info, "APP_UPDATE", describe(&c)).await;
    let gw = gateway_note(&st, &c.sources, id).await;
    super::ux::back(
        &s,
        PAGE,
        None,
        Some(format!("Saved {}. The change applies now.{gw}", c.name)),
    )
}

async fn delete(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let Ok(Some(old)) = st.db.app(id).await else {
        return super::ux::back(&s, PAGE, Some("No such app.".into()), None);
    };
    if st.db.delete_app(id).await.is_err() {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    st.apps.reload(&st.db).await;
    st.apps.forget(id, &old.name);
    audit(
        &st,
        &me,
        &info,
        "APP_DELETE",
        format!("{} from {}", old.name, old.sources.join(", ")),
    )
    .await;
    super::ux::back(
        &s,
        PAGE,
        None,
        Some(format!(
            "Removed {}. Its addresses are refused from now on.",
            old.name
        )),
    )
}

/// Badge class for a verdict.
pub fn verdict_badge(v: &str) -> &'static str {
    match v {
        jobs::OK => "badge-ok",
        jobs::VIRUS_FOUND => "badge-danger",
        jobs::ERROR => "badge-warn",
        _ => "badge-muted",
    }
}
