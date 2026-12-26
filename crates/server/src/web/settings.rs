//! Admin settings: edit, review the diff, apply. Saved values apply at once.
//! Changes that lower protection or delete data need a fresh proof of who asks.

use std::collections::BTreeMap;
use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::{get, post};

use super::admin::{admin_post, audit};
use super::mfa::{is_confirmed, proof_kind, prove};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::config::Config;
use crate::db::sessions::Session;
use crate::db::settings::{Setting, revision};
use crate::db::users::User;
use crate::settings::{FIELDS, Field, Kind, field, locked, normalize, overlay, weakens};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/settings", get(page))
        .route("/admin/settings/review", post(review))
        .route("/admin/settings/apply", post(apply))
}

pub struct Row {
    env: &'static str,
    label: &'static str,
    help: &'static str,
    kind: &'static str,
    min: i64,
    max: i64,
    options: Vec<&'static str>,
    value: String,
    default: String,
    locked: Option<String>,
    pending: bool,
}

pub struct Section {
    name: &'static str,
    rows: Vec<Row>,
}

#[derive(Template)]
#[template(path = "admin_settings.html")]
struct SettingsPage {
    nav: Nav,
    sections: Vec<Section>,
    deployment: Vec<(&'static str, String)>,
}

pub struct Change {
    env: &'static str,
    label: &'static str,
    old: String,
    new: String,
    value: String,
    /// Why this change needs a fresh confirmation.
    risk: Option<&'static str>,
}

/// Asks for a password or code on the review page itself, so the changes are not lost.
struct Proof {
    kind: &'static str,
    sso_label: String,
}

#[derive(Template)]
#[template(path = "admin_settings_review.html")]
struct ReviewPage {
    nav: Nav,
    changes: Vec<Change>,
    revision: String,
    proof: Option<Proof>,
}

fn stored_map(rows: &[Setting]) -> BTreeMap<String, String> {
    rows.iter()
        .filter(|s| field(&s.name).is_some())
        .map(|s| (s.name.clone(), s.value.clone()))
        .collect()
}

/// What the field is without a UI value: env if pinned, else the default.
fn default_of(st: &AppState, f: &Field) -> String {
    (f.current)(&st.cfg)
}

/// What pins this field: its variable or flag, or HTTPS for the Secure cookie.
fn lock_of(st: &AppState, f: &Field) -> Option<String> {
    locked(f).or_else(|| (f.env == "COOKIE_SECURE" && st.cfg.tls_enabled()).then(|| "true".into()))
}

fn show_value(f: &Field, v: &str) -> String {
    match (f.kind, v) {
        (_, "") => "(empty)".into(),
        (Kind::Bool, "true") => "yes".into(),
        (Kind::Bool, "false") => "no".into(),
        _ => v.to_owned(),
    }
}

fn deployment(st: &AppState) -> Vec<(&'static str, String)> {
    let c = &st.cfg;
    let set = |b: bool| if b { "set" } else { "not set" }.to_owned();
    let tls = if c.tls_self_signed {
        "self-signed".to_owned()
    } else if c.tls_cert_file.is_some() {
        "certificate files".to_owned()
    } else {
        "off (plain HTTP)".to_owned()
    };
    let db = c
        .database_url()
        .ok()
        .and_then(|u| u.split(':').next().map(str::to_owned))
        .unwrap_or_default();
    let roots: Vec<String> = c
        .scan_roots
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    vec![
        ("Listen address", c.listen.to_string()),
        (
            "Agent port",
            c.agent_listen.map_or_else(
                || "none; agents use the main port".into(),
                |a| {
                    let only = if c.agent_port_only {
                        " (main port refuses agents)"
                    } else {
                        ""
                    };
                    format!("{a}{only}")
                },
            ),
        ),
        ("TLS", tls),
        ("Database", db),
        ("Data directory", c.data_dir.display().to_string()),
        (
            "Scan roots",
            if roots.is_empty() {
                "none (path scans off)".into()
            } else {
                roots.join(", ")
            },
        ),
        (
            "clamd host allowlist",
            if c.clamd_host_allowlist.iter().all(|h| h.trim().is_empty()) {
                format!("only CLAMD_ENDPOINT ({})", c.clamd_endpoint)
            } else {
                c.clamd_host_allowlist.join(", ")
            },
        ),
        (
            "Webhook URL",
            set(c.webhook_url.is_some() || c.webhook_url_file.is_some()),
        ),
        ("Metrics token", set(c.metrics_token().is_some())),
        ("Version", env!("CARGO_PKG_VERSION").to_owned()),
    ]
}

async fn show(st: &AppState, nav: Nav) -> Response {
    let Ok(rows) = st.db.list_settings().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let stored = stored_map(&rows);
    let live = st.live();
    let mut sections: Vec<Section> = Vec::new();
    for f in FIELDS {
        let value = stored.get(f.env).cloned().unwrap_or_default();
        let lock = lock_of(st, f);
        let running = (f.current)(&live);
        let (kind, min, max, options) = match f.kind {
            Kind::Bool => ("bool", 0, 0, Vec::new()),
            Kind::Number { min, max } => ("number", min, max, Vec::new()),
            Kind::Select(o) => ("select", 0, 0, o.to_vec()),
            Kind::Cidrs | Kind::List | Kind::Zone => ("text", 0, 0, Vec::new()),
        };
        let row = Row {
            env: f.env,
            label: f.label,
            help: f.help,
            kind,
            min,
            max,
            options,
            pending: lock.is_none() && !value.is_empty() && value != running,
            default: default_of(st, f),
            value,
            locked: lock,
        };
        match sections.iter_mut().find(|s| s.name == f.section) {
            Some(s) => s.rows.push(row),
            None => sections.push(Section {
                name: f.section,
                rows: vec![row],
            }),
        }
    }
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &SettingsPage {
            nav,
            sections,
            deployment: deployment(st),
        },
    )
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    match auth.require(Role::Admin) {
        Ok((s, u)) => show(&st, Nav::new("settings", &s, &u)).await,
        Err(r) => r,
    }
}

/// Validated changes from a submitted form: (field, new stored value or None).
fn changes(
    st: &AppState,
    form: &[(String, String)],
    stored: &BTreeMap<String, String>,
) -> Result<Vec<(&'static Field, Option<String>)>, String> {
    let mut out = Vec::new();
    let mut errors = Vec::new();
    for f in FIELDS {
        if lock_of(st, f).is_some() {
            continue;
        }
        let Some((_, raw)) = form.iter().find(|(k, _)| k == f.env) else {
            continue;
        };
        match normalize(f, raw) {
            Ok(v) if v.as_deref() != stored.get(f.env).map(String::as_str) => out.push((f, v)),
            Ok(_) => {}
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors.join(" "))
    }
}

fn csrf_of(form: &[(String, String)]) -> Option<&str> {
    form.iter()
        .find(|(k, _)| k == "_csrf")
        .map(|(_, v)| v.as_str())
}

fn merged(
    stored: &BTreeMap<String, String>,
    ch: &[(&'static Field, Option<String>)],
) -> Vec<(String, String)> {
    let mut m = stored.clone();
    for (f, v) in ch {
        match v {
            Some(v) => m.insert(f.env.to_owned(), v.clone()),
            None => m.remove(f.env),
        };
    }
    m.into_iter().collect()
}

/// A submitted form, checked against what is stored now.
struct Checked {
    changes: Vec<(&'static Field, Option<String>)>,
    stored: BTreeMap<String, String>,
    revision: String,
    /// The configuration in force before and after.
    old: Arc<Config>,
    new: Config,
}

impl Checked {
    fn risk(&self, f: &Field) -> Option<&'static str> {
        weakens(f.env, &self.old, &self.new)
    }

    fn risky(&self) -> bool {
        self.changes.iter().any(|(f, _)| self.risk(f).is_some())
    }
}

/// The settings page with an error on top.
async fn refuse(st: &AppState, s: &Session, me: &User, m: String) -> Response {
    let mut nav = Nav::new("settings", s, me);
    nav.error = Some(m);
    show(st, nav).await
}

/// Validate a form. `Err` is the settings page with the reason, or an error page.
async fn checked(
    st: &AppState,
    form: &[(String, String)],
    headers: &HeaderMap,
    s: &Session,
    me: &User,
) -> Result<Checked, Response> {
    let Ok(rows) = st.db.list_settings().await else {
        return Err(error_page(
            StatusCode::SERVICE_UNAVAILABLE,
            "Service unavailable.",
        ));
    };
    let stored = stored_map(&rows);
    let ch = match changes(st, form, &stored) {
        Ok(c) => c,
        Err(e) => return Err(refuse(st, s, me, e).await),
    };
    if ch.is_empty() {
        let mut nav = Nav::new("settings", s, me);
        nav.success = Some("Nothing changed.".into());
        return Err(show(st, nav).await);
    }
    let pairs = merged(&stored, &ch);
    if let Err(e) = crate::settings::check(&pairs) {
        return Err(refuse(
            st,
            s,
            me,
            format!("These settings do not fit together: {e}."),
        )
        .await);
    }
    let after: Vec<Setting> = pairs
        .into_iter()
        .map(|(name, value)| Setting {
            name,
            value,
            updated_at: 0,
            updated_by: None,
        })
        .collect();
    let c = Checked {
        changes: ch,
        stored,
        revision: revision(&rows),
        old: st.live(),
        new: overlay(st.cfg.clone(), &after),
    };
    // Browsers never send a Secure cookie over HTTP: nobody on this address could sign in again.
    let plain = headers
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| o.starts_with("http://"));
    if plain && c.new.cookie_secure && !c.old.cookie_secure {
        return Err(refuse(st, s, me, "Secure cookies: you opened Palisade over plain HTTP, so this would lock you out. Open it over https:// and turn it on there.".into(),
        )
        .await);
    }
    Ok(c)
}

async fn show_review(st: &AppState, s: &Session, me: &User, nav: Nav, c: &Checked) -> Response {
    let changes = c
        .changes
        .iter()
        .map(|(f, v)| {
            let name = |v: Option<&String>| {
                v.map_or_else(
                    || {
                        let d = show_value(f, &default_of(st, f));
                        format!("default ({})", d.trim_matches(['(', ')']))
                    },
                    |v| show_value(f, v),
                )
            };
            Change {
                env: f.env,
                label: f.label,
                old: name(c.stored.get(f.env)),
                new: name(v.as_ref()),
                value: v.clone().unwrap_or_default(),
                risk: c.risk(f),
            }
        })
        .collect();
    let proof = if c.risky() && !is_confirmed(st, s) {
        Some(Proof {
            kind: proof_kind(st, me).await,
            sso_label: st
                .oidc
                .as_ref()
                .map_or_else(|| "your provider".to_owned(), |o| o.label().to_owned()),
        })
    } else {
        None
    };
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &ReviewPage {
            nav,
            changes,
            revision: c.revision.clone(),
            proof,
        },
    )
}

async fn review(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (s, me) = match admin_post(auth, csrf_of(&form)) {
        Ok(x) => x,
        Err(r) => return r,
    };
    match checked(&st, &form, &headers, &s, &me).await {
        Ok(c) => show_review(&st, &s, &me, Nav::new("settings", &s, &me), &c).await,
        Err(r) => r,
    }
}

async fn apply(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Form(form): Form<Vec<(String, String)>>,
) -> Response {
    let (s, me) = match admin_post(auth, csrf_of(&form)) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let c = match checked(&st, &form, &headers, &s, &me).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let sent = |name: &str| {
        form.iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    };
    let mut nav = Nav::new("settings", &s, &me);
    if sent("_revision") != Some(c.revision.as_str()) {
        nav.error = Some(STALE.into());
        return show(&st, nav).await;
    }
    // A stolen session alone must not lower protection or erase history.
    if c.risky() {
        let proven = match sent("_proof") {
            Some(p) => prove(&st, &s, &me, &info, p).await,
            None if is_confirmed(&st, &s) => Ok(()),
            None => Err("Confirm it's you before saving this."),
        };
        if let Err(m) = proven {
            nav.error = Some(m.to_owned());
            return show_review(&st, &s, &me, nav, &c).await;
        }
    }
    let writes: Vec<(String, Option<String>)> = c
        .changes
        .iter()
        .map(|(f, v)| (f.env.to_owned(), v.clone()))
        .collect();
    let saved = {
        // Two admins saving at once: the second one sees the first one's revision.
        let _g = st.settings_seen.lock().await;
        st.db
            .apply_settings(&writes, &me.username, &c.revision)
            .await
    };
    match saved {
        Ok(true) => {}
        Ok(false) => {
            nav.error = Some(STALE.into());
            return show(&st, nav).await;
        }
        Err(_) => return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
    for (f, _) in &c.changes {
        audit(
            &st,
            &me,
            &info,
            "SETTINGS_UPDATE",
            format!(
                "{}: {} -> {}",
                f.env,
                show_value(f, &(f.current)(&c.old)),
                show_value(f, &(f.current)(&c.new))
            ),
        )
        .await;
    }
    tracing::info!(event = "settings.saved", count = c.changes.len(), by = %me.username, "settings saved");
    let live = crate::settings::reload(&st).await;
    let (local, external) = (c.new.session_max_ms(), c.new.external_session_ms());
    if (local < c.old.session_max_ms() || external < c.old.external_session_ms())
        && let Err(e) = st.db.cap_sessions(local, external).await
    {
        tracing::warn!(error = %e, "older sessions keep their earlier end");
    }
    nav.success = Some(if live {
        format!("Saved {} setting(s). In force now.", c.changes.len())
    } else {
        format!(
            "Saved {} setting(s). The database did not answer just now, so they apply within a minute.",
            c.changes.len()
        )
    });
    show(&st, nav).await
}

const STALE: &str = "Settings were changed by someone else since your review. Review again.";

/// Firewall writes and CrowdSec ban editing are refused while "Advanced features" is off.
pub const ADVANCED_OFF: &str = "Firewall changes and CrowdSec ban editing are Advanced features, which are off. An admin can turn them on under Settings > Advanced features.";

/// A 403 page when "Advanced features" is off, else None.
pub fn advanced_refusal(st: &AppState) -> Option<Response> {
    (!st.advanced()).then(|| error_page(StatusCode::FORBIDDEN, ADVANCED_OFF))
}
