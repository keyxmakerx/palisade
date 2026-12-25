//! Admin page for outgoing integrations: alert destinations (from the
//! environment, read-only, or added here and stored sealed) and metrics files.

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
use crate::auth::Role;
use crate::config::WebhookEvents;
use crate::db::alerts::{AlertDest, token_context, url_context};
use crate::db::sessions::Session;
use crate::webhook::{Format, MAX_TARGETS, Target};

const PAGE: &str = "/admin/integrations";
const CONFIRM_FIRST: &str = "Confirm it's you first, then try again.";
const ENV_LOCKED: &str = "WEBHOOK_URL or WEBHOOK_URL_FILE is set, so alert destinations come from the environment. Remove it to manage them here.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(PAGE, get(page))
        .route("/admin/integrations/webhook/test", post(test))
        .route("/admin/integrations/alerts", post(create))
        .route("/admin/integrations/alerts/{id}", post(update))
        .route("/admin/integrations/alerts/{id}/delete", post(delete))
        .route("/admin/integrations/alerts/{id}/test", post(test_one))
        .route("/admin/integrations/files/{name}", get(file))
        .route("/admin/integrations/digest", post(save_digest))
        .route("/admin/integrations/digest/send", post(send_digest))
}

/// Time, delivered, detail (HTTP status or failure reason).
type LastSend = (String, bool, String);

/// One destination row. Never holds a URL or token.
struct DestView {
    id: String,
    name: String,
    host: String,
    kind: &'static str,
    format: &'static str,
    env: bool,
    enabled: bool,
    /// Events go here now.
    in_use: bool,
    has_token: bool,
    /// Why it cannot be used, if it cannot.
    problem: Option<String>,
    scans: bool,
    clean: bool,
    intrusion: bool,
    health: bool,
    last: Option<LastSend>,
}

#[derive(Template)]
#[template(path = "admin_integrations.html")]
struct Page {
    nav: Nav,
    env_set: bool,
    env: Vec<DestView>,
    ui: Vec<DestView>,
    /// (key, label) for the kind select.
    formats: Vec<(&'static str, &'static str)>,
    can_add: bool,
    max: usize,
    all: bool,
    ignored: String,
    metrics: bool,
    confirm: super::mfa::ConfirmView,
    digest: DigestView,
    heartbeat: crate::heartbeat::Status,
    /// The last good heartbeat, formatted, or empty.
    heartbeat_ok: String,
}

impl Page {
    fn any(&self) -> bool {
        !self.env.is_empty() || !self.ui.is_empty()
    }

    /// Any digest field pinned by the environment.
    fn digest_locked(&self) -> bool {
        let l = &self.digest.locks;
        l.enabled || l.day || l.hour || l.zone
    }
}

const FILES: [(&str, &str, &str); 3] = [
    (
        "grafana-palisade.json",
        "application/json",
        include_str!("../../../../dashboards/grafana-palisade.json"),
    ),
    (
        "clamav-alerts.yml",
        "text/yaml; charset=utf-8",
        include_str!("../../../../dashboards/clamav-alerts.yml"),
    ),
    (
        "prometheus.yml.example",
        "text/yaml; charset=utf-8",
        include_str!("../../../../dashboards/prometheus.yml.example"),
    ),
];

async fn file(auth: Auth, axum::extract::Path(name): axum::extract::Path<String>) -> Response {
    use axum::response::IntoResponse;
    if let Err(r) = auth.require(Role::Admin) {
        return r;
    }
    match FILES.iter().find(|(n, _, _)| *n == name) {
        Some((n, ct, body)) => (
            [
                (axum::http::header::CONTENT_TYPE, (*ct).to_owned()),
                (
                    axum::http::header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{n}\""),
                ),
            ],
            *body,
        )
            .into_response(),
        None => super::error_page(StatusCode::NOT_FOUND, "Not found."),
    }
}

fn last(st: &AppState, id: &str) -> Option<LastSend> {
    st.notifier
        .last_for(id)
        .map(|d| (fmt_ts(d.at), d.ok, d.detail))
}

async fn show(st: &AppState, s: &Session, u: &crate::db::users::User, nav: Nav) -> Response {
    let n = &st.notifier;
    let env: Vec<DestView> = n
        .env_dests()
        .iter()
        .map(|d| DestView {
            id: d.id.clone(),
            name: d.name.clone(),
            host: d.target.host(),
            kind: d.target.format().label(),
            format: d.target.format().key(),
            env: true,
            enabled: true,
            in_use: true,
            has_token: false,
            problem: None,
            scans: d.filter.scans,
            clean: d.filter.clean,
            intrusion: d.filter.intrusion,
            health: d.filter.health,
            last: last(st, &d.id),
        })
        .collect();
    let rows = st.db.list_alert_dests().await.unwrap_or_default();
    let usable = n.ui_dests();
    let ui: Vec<DestView> = rows
        .iter()
        .map(|r| {
            let f = Format::from_key(&r.format);
            let problem = n.problem(&r.id).or_else(|| {
                (!usable.iter().any(|d| d.id == r.id))
                    .then(|| "not loaded; save it again".to_owned())
            });
            DestView {
                id: r.id.clone(),
                name: r.name.clone(),
                host: r.host.clone(),
                kind: f.map_or("?", Format::label),
                format: f.map_or("", Format::key),
                env: false,
                enabled: r.enabled,
                in_use: !n.env_set() && r.enabled && problem.is_none(),
                has_token: r.token_sealed.is_some(),
                problem,
                scans: r.send_scans,
                clean: r.send_clean,
                intrusion: r.send_intrusion,
                health: r.send_health,
                last: last(st, &r.id),
            }
        })
        .collect();
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let hb = st.heartbeat.status();
    render(
        status,
        &Page {
            confirm: super::mfa::confirm_view(st, s, u, PAGE).await,
            nav,
            env_set: n.env_set(),
            can_add: !n.env_set() && ui.len() < MAX_TARGETS,
            env,
            ui,
            formats: Format::ALL.iter().map(|f| (f.key(), f.label())).collect(),
            max: MAX_TARGETS,
            all: n.events() == WebhookEvents::All,
            ignored: n.ignored().join(", "),
            metrics: st.cfg.metrics_token().is_some(),
            digest: digest_view(st).await,
            heartbeat_ok: hb.last_ok.map(fmt_ts).unwrap_or_default(),
            heartbeat: hb,
        },
    )
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    match auth.require(Role::Admin) {
        Ok((s, u)) => show(&st, &s, &u, Nav::new("integrations", &s, &u)).await,
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

const TOO_MANY_TESTS: &str = "Too many test messages; wait a minute and try again.";

/// Test every destination in use (one try each, bounded).
async fn test(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !st.notifier.allow_test(&me.id) {
        return super::ux::back(&s, PAGE, Some(TOO_MANY_TESTS.into()), None);
    }
    let r = st.notifier.test().await;
    audit(
        &st,
        &me,
        &info,
        "WEBHOOK_TEST",
        if r.is_ok() { "ok" } else { "failed" }.to_owned(),
    )
    .await;
    super::ux::back_with(
        &s,
        PAGE,
        r.map(|()| "Test message delivered.".to_owned())
            .map_err(|m| format!("Test message failed: {m}")),
    )
}

/// Test one destination and show its answer.
async fn test_one(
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
    if let Some(p) = st.notifier.problem(&id) {
        return super::ux::back(
            &s,
            PAGE,
            Some(format!("This destination cannot be used: {p}")),
            None,
        );
    }
    if !st.notifier.allow_test(&me.id) {
        return super::ux::back(&s, PAGE, Some(TOO_MANY_TESTS.into()), None);
    }
    let Some((d, r)) = st.notifier.test_one(&id).await else {
        return super::ux::back(&s, PAGE, Some("No such destination.".into()), None);
    };
    let outcome = match &r {
        Ok(code) => format!("HTTP {code}"),
        Err(m) => format!("failed: {m}"),
    };
    audit(
        &st,
        &me,
        &info,
        "ALERT_DEST_TEST",
        format!("{} ({}): {outcome}", d.name, d.target.host()),
    )
    .await;
    super::ux::back_with(
        &s,
        PAGE,
        r.map(|code| format!("Test message sent to {}: HTTP {code}.", d.name))
            .map_err(|m| format!("Test message to {} failed: {m}", d.name)),
    )
}

#[derive(Deserialize)]
struct DestForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    format: String,
    /// Empty when editing keeps the stored URL.
    #[serde(default)]
    url: String,
    /// Empty keeps the stored token (or none).
    #[serde(default)]
    token: String,
    clear_token: Option<String>,
    scans: Option<String>,
    clean: Option<String>,
    intrusion: Option<String>,
    health: Option<String>,
    enabled: Option<String>,
}

/// Audit note (and flash hint) when a URL change dropped the stored token.
const TOKEN_DROPPED: &str = "token removed (the URL now points elsewhere)";

/// Whether two URLs reach the same receiver: same scheme, host and port.
/// Anything that does not parse counts as another receiver.
pub fn same_receiver(a: &str, b: &str) -> bool {
    match (url::Url::parse(a), url::Url::parse(b)) {
        (Ok(a), Ok(b)) => {
            a.scheme() == b.scheme()
                && a.host_str().map(str::to_ascii_lowercase)
                    == b.host_str().map(str::to_ascii_lowercase)
                && a.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

fn open_sealed(st: &AppState, sealed: &str, context: &str) -> Result<String, String> {
    st.sealer
        .open(sealed, context)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .ok_or_else(|| {
            "The stored value cannot be decrypted; enter the URL and token again.".into()
        })
}

/// Check the form and build the row to store. Errors are shown to the admin and
/// never quote the URL or token.
async fn checked_row(
    st: &AppState,
    f: &DestForm,
    old: Option<&AlertDest>,
    by: &str,
) -> Result<(AlertDest, Vec<&'static str>), String> {
    let name = f.name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return Err("Give the destination a name of 1 to 64 characters.".into());
    }
    let format = Format::from_key(f.format.trim()).ok_or("Pick a kind.")?;
    let mut changes = Vec::new();
    let new_url = f.url.trim();
    if new_url.len() > 2048 {
        return Err("The URL is too long (2048 characters at most).".into());
    }
    let url = match (new_url.is_empty(), old) {
        (false, _) => {
            if old.is_some() {
                changes.push("URL replaced");
            }
            new_url.to_owned()
        }
        (true, Some(o)) => open_sealed(st, &o.url_sealed, &url_context(&o.id))?,
        (true, None) => return Err("Enter the URL.".into()),
    };
    let new_token = f.token.trim();
    // A stored token belongs to the receiver it was entered for: a new URL that
    // points elsewhere must not get it unless the admin enters it again.
    let moved = match old {
        Some(o) if !new_url.is_empty() && o.token_sealed.is_some() => {
            match open_sealed(st, &o.url_sealed, &url_context(&o.id)) {
                Ok(before) => !same_receiver(&before, &url),
                Err(_) => true,
            }
        }
        _ => false,
    };
    let token = if f.clear_token.is_some() || (moved && new_token.is_empty()) {
        if moved && f.clear_token.is_none() {
            changes.push(TOKEN_DROPPED);
        }
        if old.is_some_and(|o| o.token_sealed.is_some()) {
            changes.push("token removed");
        }
        None
    } else if !new_token.is_empty() {
        changes.push(if old.is_some_and(|o| o.token_sealed.is_some()) {
            "token replaced"
        } else {
            "token set"
        });
        Some(new_token.to_owned())
    } else {
        match old.and_then(|o| o.token_sealed.as_ref().map(|t| (o, t))) {
            Some((o, t)) => Some(open_sealed(st, t, &token_context(&o.id))?),
            None => None,
        }
    };
    let target = Target::build(
        Some(format),
        &url,
        token.clone(),
        st.notifier.policy().clone(),
    )
    .map_err(|e| format!("This destination is not valid: {e}."))?;
    // The same address checks as every send: private and metadata addresses
    // stay refused unless WEBHOOK_ALLOWED_CIDRS or WEBHOOK_ALLOW_PRIVATE says so.
    target
        .check_addrs()
        .await
        .map_err(|e| format!("This destination cannot be used: {e}."))?;
    let id = old.map_or_else(crate::db::new_id, |o| o.id.clone());
    let url_sealed = st
        .sealer
        .seal(url.as_bytes(), &url_context(&id))
        .map_err(|_| "Cannot encrypt the URL; check SECRET_KEY_FILE.".to_owned())?;
    let token_sealed = match &token {
        Some(t) => Some(
            st.sealer
                .seal(t.as_bytes(), &token_context(&id))
                .map_err(|_| "Cannot encrypt the token; check SECRET_KEY_FILE.".to_owned())?,
        ),
        None => None,
    };
    Ok((
        AlertDest {
            id,
            name: name.to_owned(),
            format: format.key().to_owned(),
            host: target.host(),
            url_sealed,
            token_sealed,
            send_scans: f.scans.is_some(),
            send_clean: f.clean.is_some(),
            send_intrusion: f.intrusion.is_some(),
            send_health: f.health.is_some(),
            enabled: f.enabled.is_some(),
            created_at: old.map_or(0, |o| o.created_at),
            updated_at: 0,
            updated_by: Some(by.to_owned()),
        },
        changes,
    ))
}

fn describe(d: &AlertDest, changes: &[&str]) -> String {
    let mut s = format!("{}: {} to {}", d.name, d.format, d.host);
    if !d.enabled {
        s.push_str(" (off)");
    }
    for c in changes {
        s.push_str("; ");
        s.push_str(c);
    }
    s
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<DestForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // A destination receives detection details, so a stolen session alone must not add one.
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    if st.notifier.env_set() {
        return super::ux::back(&s, PAGE, Some(ENV_LOCKED.into()), None);
    }
    if st
        .db
        .count_alert_dests()
        .await
        .map_or(true, |n| n >= MAX_TARGETS as i64)
    {
        return super::ux::back(
            &s,
            PAGE,
            Some(format!("At most {MAX_TARGETS} alert destinations.")),
            None,
        );
    }
    let (row, _) = match checked_row(&st, &f, None, &me.username).await {
        Ok(x) => x,
        Err(m) => return super::ux::back(&s, PAGE, Some(m), None),
    };
    if st.db.create_alert_dest(&row).await.is_err() {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    crate::webhook::reload(&st).await;
    audit(&st, &me, &info, "ALERT_DEST_CREATE", describe(&row, &[])).await;
    super::ux::back(
        &s,
        PAGE,
        None,
        Some(format!("Added {}. Alerts go there from now on.", row.name)),
    )
}

async fn update(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<DestForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    if st.notifier.env_set() {
        return super::ux::back(&s, PAGE, Some(ENV_LOCKED.into()), None);
    }
    let Ok(Some(old)) = st.db.alert_dest(&id).await else {
        return super::ux::back(&s, PAGE, Some("No such destination.".into()), None);
    };
    let (row, changes) = match checked_row(&st, &f, Some(&old), &me.username).await {
        Ok(x) => x,
        Err(m) => return super::ux::back(&s, PAGE, Some(m), None),
    };
    match st.db.update_alert_dest(&row).await {
        Ok(true) => {}
        Ok(false) => {
            return super::ux::back(&s, PAGE, Some("No such destination.".into()), None);
        }
        Err(_) => {
            return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
    }
    crate::webhook::reload(&st).await;
    audit(
        &st,
        &me,
        &info,
        "ALERT_DEST_UPDATE",
        describe(&row, &changes),
    )
    .await;
    let note = if changes.contains(&TOKEN_DROPPED) {
        " Its token was removed because the URL now points to another receiver; enter it again if that one needs it."
    } else {
        ""
    };
    super::ux::back(
        &s,
        PAGE,
        None,
        Some(format!("Saved {}. The change applies now.{note}", row.name)),
    )
}

async fn delete(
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
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let Ok(Some(old)) = st.db.alert_dest(&id).await else {
        return super::ux::back(&s, PAGE, Some("No such destination.".into()), None);
    };
    if st.db.delete_alert_dest(&id).await.is_err() {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    crate::webhook::reload(&st).await;
    audit(&st, &me, &info, "ALERT_DEST_DELETE", describe(&old, &[])).await;
    super::ux::back(&s, PAGE, None, Some(format!("Removed {}.", old.name)))
}

// ---- weekly digest ----

/// The weekly digest card. Never holds a destination's URL or token.
struct DigestView {
    enabled: bool,
    day: u8,
    hour: u8,
    /// The stored zone, empty for the server default.
    zone: String,
    /// The server default zone's name.
    default_zone: String,
    locks: crate::digest::Locks,
    /// Next scheduled time, local to the digest's zone, or empty while off.
    next: String,
    /// When the last scheduled digest went out (UTC, shown in the browser's zone) and what happened.
    last: Option<(String, String)>,
    /// Destinations that would get it now.
    dests: usize,
    /// (hour, "07:00").
    hours: Vec<(u8, String)>,
}

async fn digest_view(st: &AppState) -> DigestView {
    let row = st.db.digest_settings().await.unwrap_or_default();
    let s = crate::digest::effective(&st.live(), &row);
    let now = crate::db::now_ms();
    DigestView {
        enabled: s.enabled,
        day: s.day,
        hour: s.hour,
        zone: row.time_zone.clone().unwrap_or_default(),
        default_zone: crate::schedule::default_zone(&st.live()).0,
        next: if s.enabled {
            s.next_slot(now)
                .map(|t| format!("{} ({})", crate::digest::local(t, &s.zone), s.zone_name))
                .unwrap_or_default()
        } else {
            String::new()
        },
        locks: s.locks,
        last: row
            .last_sent_at
            .map(|t| (fmt_ts(t), row.last_result.clone().unwrap_or_default())),
        dests: st.notifier.summary_dests().len(),
        hours: (0..24).map(|h| (h, format!("{h:02}:00"))).collect(),
    }
}

#[derive(Deserialize)]
struct DigestForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    enabled: Option<String>,
    #[serde(default)]
    day: String,
    #[serde(default)]
    hour: String,
    #[serde(default)]
    zone: String,
}

/// Save the digest settings. A field the environment pins keeps its stored value.
async fn save_digest(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<DigestForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Same step-up as the destinations the digest goes to.
    if !super::mfa::is_confirmed(&st, &s) {
        return super::ux::back(&s, PAGE, Some(CONFIRM_FIRST.into()), None);
    }
    let Ok(old) = st.db.digest_settings().await else {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let locks = crate::digest::effective(&st.live(), &old).locks;
    let mut row = old.clone();
    if !locks.enabled {
        row.enabled = f.enabled.is_some();
    }
    if !locks.day {
        match f.day.trim().parse::<u8>() {
            Ok(d) if d < 7 => row.day = d,
            _ => return super::ux::back(&s, PAGE, Some("Pick a weekday.".into()), None),
        }
    }
    if !locks.hour {
        match f.hour.trim().parse::<u8>() {
            Ok(h) if h < 24 => row.hour = h,
            _ => return super::ux::back(&s, PAGE, Some("Pick an hour from 0 to 23.".into()), None),
        }
    }
    if !locks.zone {
        let z = f.zone.trim();
        row.time_zone = if z.is_empty() {
            None
        } else {
            if let Err(e) = crate::cron::zone(z) {
                return super::ux::back(&s, PAGE, Some(format!("Time zone: {e}.")), None);
            }
            Some(z.to_owned())
        };
    }
    let new = crate::digest::effective(&st.live(), &row);
    let key = new.key();
    // A changed schedule starts from its next time: nothing is sent at once.
    let rebase = (key != old.schedule_key).then(|| {
        (
            key.as_deref(),
            key.as_ref()
                .and_then(|_| new.latest_slot(crate::db::now_ms())),
        )
    });
    if st
        .db
        .save_digest_settings(&row, rebase, &me.username)
        .await
        .is_err()
    {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    let what = if new.enabled {
        format!(
            "on, {} {:02}:00 {}",
            crate::digest::day_name(new.day),
            new.hour,
            new.zone_name
        )
    } else {
        "off".to_owned()
    };
    audit(&st, &me, &info, "DIGEST_SETTINGS", what).await;
    let msg = match new.next_slot(crate::db::now_ms()).filter(|_| new.enabled) {
        Some(t) => format!(
            "Saved. The next weekly digest goes out {} ({}).",
            crate::digest::local(t, &new.zone),
            new.zone_name
        ),
        None => "Saved. The weekly digest is off.".to_owned(),
    };
    super::ux::back(&s, PAGE, None, Some(msg))
}

/// "Send a digest now": the last 7 days, to every destination that would get the weekly one.
async fn send_digest(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if st.notifier.summary_dests().is_empty() {
        return super::ux::back(
            &s,
            PAGE,
            Some("No destination sends service health, so there is nowhere to send the digest. Tick \"Service health\" on a destination first.".into()),
            None,
        );
    }
    if !st.notifier.allow_test(&me.id) {
        return super::ux::back(&s, PAGE, Some(TOO_MANY_TESTS.into()), None);
    }
    let out = crate::digest::send_now(&st).await;
    let text = out.describe();
    audit(&st, &me, &info, "DIGEST_SEND_NOW", text.clone()).await;
    super::ux::back_with(
        &s,
        PAGE,
        if out.errors.is_empty() {
            Ok(format!("Digest sent. {text}"))
        } else {
            Err(format!("Digest not delivered everywhere. {text}"))
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn receivers_differ_by_scheme_host_or_port() {
        use super::same_receiver;
        assert!(same_receiver(
            "https://ntfy.sh/a",
            "https://NTFY.sh:443/b?x=1"
        ));
        assert!(!same_receiver("https://ntfy.sh/a", "http://ntfy.sh/a"));
        assert!(!same_receiver(
            "https://ntfy.sh/a",
            "https://evil.example/a"
        ));
        assert!(!same_receiver(
            "http://10.0.0.1:8080/",
            "http://10.0.0.1:8081/"
        ));
        assert!(!same_receiver("not a url", "not a url"));
    }
}
