//! Browser UI: pages, login, static assets.

pub mod admin;
pub mod agents;
pub mod approvals;
pub mod apps;
pub mod baitkits;
pub mod canaries;
pub mod cases;
pub mod charts;
pub mod clamdconf;
pub mod coverage;
pub mod crowdsec;
pub mod crowdsec_connect;
pub mod csrf;
pub mod decoyd;
pub mod decoys;
pub mod detections;
pub mod endpoints;
pub mod firewall;
pub mod hosts;
pub mod install;
pub mod integrations;
pub mod integrity;
pub mod jobcancel;
pub mod menu;
pub mod mfa;
pub mod oidc;
pub mod passkeys;
pub mod protect;
pub mod proxy;
pub mod quarantine;
pub mod response;
pub mod scan;
pub mod schedules;
pub mod search;
pub mod session;
pub mod sessions;
pub mod settings;
pub mod setup;
pub mod signatures;
pub mod since;
pub mod timeline;
pub mod tokens;
pub mod triage;
pub mod ux;
pub mod watch;

pub use ux::wbr;

use endpoints::Status;

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use serde::Deserialize;

use crate::app::AppState;
use crate::auth::login::Failure;
use crate::auth::{Role, password};
use crate::db::audit::AuditEntry;
use crate::db::users::User;
use session::{Auth, clear_cookie, client_ip, set_cookie};

#[derive(rust_embed::Embed)]
#[folder = "static/"]
struct Assets;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/", get(|| async { Redirect::to("/dashboard") }))
        .route("/login", get(login_page).post(login))
        .route("/logout", axum::routing::post(logout))
        .route(
            "/account/password",
            get(password_page).post(change_password),
        )
        .route("/dashboard", get(dashboard))
        .route("/clamd", get(clamd_status))
        .merge(admin::routes())
        .merge(endpoints::routes())
        .merge(scan::routes())
        .merge(jobcancel::routes())
        .merge(tokens::routes())
        .merge(agents::routes())
        .merge(install::routes())
        .merge(clamdconf::routes())
        .merge(schedules::routes())
        .merge(watch::routes())
        .merge(integrations::routes())
        .merge(settings::routes())
        .merge(oidc::routes())
        .merge(mfa::routes())
        .merge(passkeys::routes())
        .merge(sessions::routes())
        .merge(detections::routes())
        .merge(triage::routes())
        .merge(canaries::routes())
        .merge(decoys::routes())
        .merge(baitkits::routes())
        .merge(decoyd::routes())
        .merge(response::routes())
        .merge(coverage::routes())
        .merge(hosts::routes())
        .merge(integrity::routes())
        .merge(timeline::routes())
        .merge(cases::routes())
        .merge(crowdsec::routes())
        .merge(crowdsec_connect::routes())
        .merge(firewall::routes())
        .merge(quarantine::routes())
        .merge(setup::routes())
        .merge(protect::routes())
        .merge(proxy::routes())
        .merge(apps::routes())
        .merge(since::routes())
        .merge(approvals::routes())
        .merge(signatures::routes())
        .merge(menu::routes())
        .route(
            "/{*path}",
            get(asset).layer(tower_http::compression::CompressionLayer::new()),
        )
}

/// Short hash over every static file, appended as `?v=` so browsers can keep
/// assets for a year and still pick up a new image at once.
pub fn asset_v() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| {
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut names: Vec<_> = Assets::iter().collect();
        names.sort();
        for n in names {
            if let Some(f) = Assets::get(&n) {
                ctx.update(n.as_bytes());
                ctx.update(&f.metadata.sha256_hash());
            }
        }
        ctx.finish().as_ref()[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    })
}

/// Shared data for the page shell.
pub struct Nav {
    pub page: &'static str,
    pub username: String,
    pub role: Role,
    pub is_admin: bool,
    pub is_operator: bool,
    pub csrf: String,
    pub error: Option<String>,
    pub success: Option<String>,
    pub lang: &'static str,
    /// Page keys this user pinned, known pages only.
    pub pins: Vec<&'static str>,
    /// Detections this user has not seen yet (counted up to 100).
    pub new_detections: i64,
}

/// One link in the sidebar, the section tabs or the command palette.
pub struct MenuItem {
    pub label: &'static str,
    pub href: &'static str,
    pub icon: &'static str,
    pub current: bool,
    /// Shows how many detections are new to this user.
    pub counts_new: bool,
    /// The section's name, for the palette.
    pub group: &'static str,
}

impl Nav {
    /// `s` in this user's language.
    pub fn t<'a>(&self, s: &'a str) -> &'a str {
        crate::i18n::t(self.lang, s)
    }

    /// A count with this language's thousands separator.
    pub fn n(&self, v: impl std::fmt::Display) -> String {
        crate::i18n::num(self.lang, v)
    }

    /// The menu's count of new detections: empty for none, "99+" past the cap.
    pub fn new_label(&self) -> String {
        match self.new_detections {
            i64::MIN..=0 => String::new(),
            n if n > menu::MAX_NEW => format!("{}+", menu::MAX_NEW),
            n => n.to_string(),
        }
    }

    /// The current page's name for the top bar, as the menu labels it.
    pub fn title(&self) -> &'static str {
        match (menu::page(self.page), self.page) {
            (Some(p), _) => self.t(p.label),
            (None, "security") => self.t("Account"),
            _ => "Palisade",
        }
    }

    /// The menu section the current page sits in, for the top bar's breadcrumb.
    pub fn section(&self) -> &'static str {
        match menu::section_of(self.page) {
            Some(s) => self.t(s.label),
            None => self.title(),
        }
    }

    fn item(&self, p: &'static menu::Page, current: bool) -> MenuItem {
        MenuItem {
            label: self.t(p.label),
            href: p.href,
            icon: p.icon,
            current,
            counts_new: p.key == "detections",
            group: menu::section_of(p.key).map_or("", |s| self.t(s.label)),
        }
    }

    /// Sidebar entries of one group: each section links to the first page in
    /// it this user may open, and sections with none are left out.
    pub fn menu(&self, admin_group: bool) -> Vec<MenuItem> {
        let here = menu::section_of(self.page).map(|s| s.key);
        menu::SECTIONS
            .iter()
            .filter(|s| s.admin_group == admin_group)
            .filter_map(|s| {
                let first = s.pages.iter().find(|p| menu::visible(p, self.role))?;
                Some(MenuItem {
                    label: self.t(s.label),
                    href: first.href,
                    icon: s.icon,
                    current: here == Some(s.key),
                    counts_new: first.key == "detections",
                    group: "",
                })
            })
            .collect()
    }

    /// The current section's pages as tabs; empty when it has only one page
    /// this user may open.
    pub fn tabs(&self) -> Vec<MenuItem> {
        let Some(s) = menu::section_of(self.page) else {
            return Vec::new();
        };
        let v: Vec<_> = s
            .pages
            .iter()
            .filter(|p| menu::visible(p, self.role))
            .map(|p| self.item(p, p.key == self.page))
            .collect();
        if v.len() > 1 { v } else { Vec::new() }
    }

    /// This user's pinned pages they may still open.
    pub fn pinned(&self) -> Vec<MenuItem> {
        self.pins
            .iter()
            .filter_map(|k| menu::page(k))
            .filter(|p| menu::visible(p, self.role))
            .map(|p| self.item(p, p.key == self.page))
            .collect()
    }

    /// Every page this user may open, for the command palette.
    pub fn pages(&self) -> Vec<MenuItem> {
        menu::SECTIONS
            .iter()
            .flat_map(|s| s.pages)
            .filter(|p| menu::visible(p, self.role))
            .map(|p| self.item(p, p.key == self.page))
            .collect()
    }

    /// Whether the current page can be pinned (it is in the menu and the
    /// list has room, or it is pinned already).
    pub fn pinnable(&self) -> bool {
        menu::page(self.page).is_some() && (self.is_pinned() || self.pins.len() < menu::MAX_PINS)
    }

    pub fn is_pinned(&self) -> bool {
        self.pins.contains(&self.page)
    }

    /// First letter of the user name, for the user menu's avatar.
    pub fn initial(&self) -> String {
        self.username
            .chars()
            .next()
            .map(|c| c.to_uppercase().collect())
            .unwrap_or_default()
    }

    pub fn new(page: &'static str, s: &crate::db::sessions::Session, u: &User) -> Self {
        let (error, success) = ux::take(s);
        Self {
            page,
            username: u.username.clone(),
            role: u.role,
            is_admin: u.role.allows(Role::Admin),
            is_operator: u.role.allows(Role::Operator),
            csrf: s.csrf_token.clone(),
            error,
            success,
            lang: s.lang,
            pins: menu::parse_pins(u.nav_pins.as_deref()),
            new_detections: s.new_detections,
        }
    }
}

pub fn render<T: Template>(status: StatusCode, t: &T) -> Response {
    match t.render() {
        Ok(html) => (status, [(header::CACHE_CONTROL, "no-store")], Html(html)).into_response(),
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    status: u16,
    message: &'a str,
}

/// Generic error page; details belong in the log, not here.
pub fn error_page(status: StatusCode, message: &str) -> Response {
    render(
        status,
        &ErrorPage {
            status: status.as_u16(),
            message,
        },
    )
}

async fn asset(
    State(st): State<Arc<AppState>>,
    info: RequestInfo,
    Path(path): Path<String>,
    uri: axum::http::Uri,
    headers: HeaderMap,
) -> Response {
    match Assets::get(&path) {
        Some(file) => {
            let etag: String = file.metadata.sha256_hash()[..16]
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let etag = format!("\"{etag}\"");
            // A matching ?v= means this exact content, so it never changes.
            let versioned = uri
                .query()
                .is_some_and(|q| q.split('&').any(|p| p == format!("v={}", asset_v())));
            let cache = if versioned {
                "public, max-age=31536000, immutable"
            } else {
                "public, max-age=3600"
            };
            let fresh = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|t| t.trim() == etag));
            let mut res = if fresh {
                StatusCode::NOT_MODIFIED.into_response()
            } else {
                let mut r = file.data.into_owned().into_response();
                if let Ok(v) = HeaderValue::from_str(file.metadata.mimetype()) {
                    r.headers_mut().insert(header::CONTENT_TYPE, v);
                }
                r
            };
            let h = res.headers_mut();
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            if let Ok(v) = HeaderValue::from_str(&etag) {
                h.insert(header::ETAG, v);
            }
            res
        }
        None => {
            // A honeytoken URL gets the same 404 as any other unknown page.
            st.decoys.url(&path, info.ip, info.user_agent.as_deref());
            error_page(StatusCode::NOT_FOUND, "Page not found.")
        }
    }
}

// ---- login ----

#[derive(Template)]
#[template(path = "login.html")]
pub(crate) struct LoginPage {
    pub error: Option<&'static str>,
    pub info: Option<&'static str>,
    pub username: String,
    pub sso: Option<String>,
    pub ldap: bool,
    pub source: String,
    /// Where the one-time admin password file is, while it still exists (never its content).
    pub first_run: Option<FirstRun>,
}

/// First-start sign-in hint: where to find the one-time admin password.
pub(crate) struct FirstRun {
    /// The file inside the container.
    pub file: String,
}

/// Set only while the generated password file is still there.
pub(crate) fn first_run(st: &AppState) -> Option<FirstRun> {
    st.setup_fs
        .get()
        .bootstrap_file
        .map(|file| FirstRun { file })
}

#[derive(Deserialize)]
struct LoginQuery {
    logout: Option<String>,
    everywhere: Option<String>,
    changed: Option<String>,
}

async fn login_page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    Query(q): Query<LoginQuery>,
) -> Response {
    if auth.0.is_some() {
        return Redirect::to("/dashboard").into_response();
    }
    let info = if q.everywhere.is_some() {
        Some("You are signed out on every device.")
    } else if q.logout.is_some() {
        Some("You have signed out.")
    } else if q.changed.is_some() {
        Some("Password changed. Sign in again.")
    } else {
        None
    };
    render(
        StatusCode::OK,
        &LoginPage {
            error: None,
            info,
            username: String::new(),
            sso: st.oidc.as_ref().map(|o| o.label().to_owned()),
            ldap: st.ldap.is_some(),
            source: String::new(),
            first_run: first_run(&st),
        },
    )
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    source: String,
}

const BAD_LOGIN: &str = "Invalid username or password.";

async fn login(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    req_parts: RequestInfo,
    Form(f): Form<LoginForm>,
) -> Response {
    let username: String = f.username.trim().chars().take(64).collect();
    let ip = req_parts.ip;
    let source = if f.source == "ldap" && st.ldap.is_some() {
        "ldap"
    } else {
        ""
    }
    .to_owned();
    let page = |status, error| {
        render(
            status,
            &LoginPage {
                error: Some(error),
                info: None,
                username: username.clone(),
                sso: st.oidc.as_ref().map(|o| o.label().to_owned()),
                ldap: st.ldap.is_some(),
                source: source.clone(),
                first_run: first_run(&st),
            },
        )
    };
    if source == "ldap" {
        use crate::auth::login::DirectoryFailure as D;
        let ua = req_parts.user_agent.as_deref();
        let user = match crate::auth::login::authenticate_ldap(&st, &username, &f.password, ip, ua)
            .await
        {
            Ok(u) => u,
            Err(D::Locked) => {
                return page(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many login attempts. Try again later.",
                );
            }
            Err(D::Bad) => return page(StatusCode::UNAUTHORIZED, BAD_LOGIN),
            Err(D::Denied) => {
                return page(
                    StatusCode::FORBIDDEN,
                    "Your account is not in a group that may use this app.",
                );
            }
            Err(D::Disabled) => {
                return page(StatusCode::FORBIDDEN, "Your account is disabled here.");
            }
            Err(D::Unavailable) => {
                return page(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "The directory (LDAP) did not answer. Try again, or sign in with a local account.",
                );
            }
        };
        return mfa::after_password(&st, auth, &user, &req_parts, "LDAP").await;
    }
    let user = match crate::auth::login::authenticate(
        &st,
        &username,
        &f.password,
        ip,
        req_parts.user_agent.as_deref(),
        "UI",
    )
    .await
    {
        Ok(u) => u,
        Err(Failure::Locked) => {
            return page(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many login attempts. Try again later.",
            );
        }
        Err(Failure::Bad) => return page(StatusCode::UNAUTHORIZED, BAD_LOGIN),
        Err(Failure::Busy) => {
            return page(
                StatusCode::SERVICE_UNAVAILABLE,
                "The server is busy. Try again in a moment.",
            );
        }
        Err(Failure::Unavailable) => {
            return page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable: the database did not answer. Try again in a minute; if it keeps failing, check the server log.",
            );
        }
    };
    mfa::after_password(&st, auth, &user, &req_parts, "UI").await
}

/// Create a fresh session (no fixation), audit the login, and return the cookie and landing page.
pub(crate) async fn begin_session(
    st: &AppState,
    auth: Auth,
    user: &User,
    info: &RequestInfo,
    transport: &'static str,
) -> Result<(String, &'static str), Response> {
    if let Some((old, _)) = auth.0 {
        let _ = st.db.delete_session_by_hash(&old.id_hash).await;
    }
    let ip_s = info.ip.to_string();
    // SSO and LDAP roles are re-read at sign-in, so those sessions are kept short (sa4).
    let ttl = if user.is_external() {
        st.live().external_session_ms()
    } else {
        st.live().session_max_ms()
    };
    let (raw, _) = match st
        .db
        .create_session(&user.id, ttl, Some(&ip_s), info.user_agent.as_deref())
        .await
    {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "session create failed");
            return Err(error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "Signed in, but the session could not be saved: the database did not answer. Try again in a minute.",
            ));
        }
    };
    let _ = st.db.touch_login(&user.id).await;
    st.db
        .audit(AuditEntry {
            username: Some(user.username.clone()),
            action: "LOGIN",
            outcome: "OK",
            transport: Some(transport),
            ip: Some(ip_s),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
    tracing::info!(event = "auth.login", user = %user.username, ip = %info.ip, transport, "signed in");
    // An admin lands on Setup while it is not done (and not hidden), instead of an empty dashboard.
    let to = if user.must_change_password {
        "/account/password"
    } else if setup::land_on_setup(st, user).await {
        "/admin/setup"
    } else {
        "/dashboard"
    };
    Ok((set_cookie(&raw, ttl / 1000, st.live().cookie_secure), to))
}

#[derive(Deserialize)]
struct CsrfOnly {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn logout(State(st): State<Arc<AppState>>, auth: Auth, Form(f): Form<CsrfOnly>) -> Response {
    if let Some((s, u)) = auth.0 {
        if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
            return error_page(
                StatusCode::FORBIDDEN,
                "Your session form expired. Reload and try again.",
            );
        }
        let _ = st.db.delete_session_by_hash(&s.id_hash).await;
        tracing::info!(event = "auth.logout", user = %u.username, "signed out");
        return signed_out(&st, &u, "/login?logout").await;
    }
    (
        [(header::SET_COOKIE, clear_cookie(st.live().cookie_secure))],
        Redirect::to("/login?logout"),
    )
        .into_response()
}

/// Clear the cookie and go to `to`, or to the sign-in provider's own sign-out for SSO users.
async fn signed_out(st: &AppState, u: &User, to: &str) -> Response {
    let provider = match &st.oidc {
        Some(o) if u.is_external() => o.logout_url().await,
        _ => None,
    };
    (
        [(header::SET_COOKIE, clear_cookie(st.live().cookie_secure))],
        Redirect::to(provider.as_deref().unwrap_or(to)),
    )
        .into_response()
}

// ---- password change ----

#[derive(Template)]
#[template(path = "password.html")]
struct PasswordPage {
    csrf: String,
    must_change: bool,
    error: Option<String>,
    /// Signing in with the generated one-time password for the first time.
    first_admin: bool,
}

async fn password_page(auth: Auth) -> Response {
    let Some((s, u)) = auth.0 else {
        return Redirect::to("/login").into_response();
    };
    let error = u
        .is_external()
        .then(|| "Your password is managed by your sign-in provider.".to_owned());
    render(
        StatusCode::OK,
        &PasswordPage {
            csrf: s.csrf_token,
            must_change: u.must_change_password,
            error,
            first_admin: u.must_change_password && u.username == "admin",
        },
    )
}

#[derive(Deserialize)]
struct PasswordForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    current: String,
    new: String,
    confirm: String,
}

async fn change_password(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<PasswordForm>,
) -> Response {
    let Some((s, u)) = auth.0 else {
        return Redirect::to("/login").into_response();
    };
    if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    let fail = |msg: &str| {
        render(
            StatusCode::BAD_REQUEST,
            &PasswordPage {
                csrf: s.csrf_token.clone(),
                must_change: u.must_change_password,
                error: Some(msg.to_owned()),
                first_admin: u.must_change_password && u.username == "admin",
            },
        )
    };
    match crate::auth::login::authenticate(
        &st,
        &u.username,
        &f.current,
        info.ip,
        info.user_agent.as_deref(),
        "UI",
    )
    .await
    {
        Ok(_) => {}
        Err(Failure::Locked) => {
            return fail("Too many wrong attempts. Wait 15 minutes, then try again.");
        }
        Err(Failure::Bad) => {
            return fail(if u.must_change_password && u.username == "admin" {
                "Current password is wrong. It is the one-time password you just signed in with."
            } else {
                "Current password is wrong."
            });
        }
        Err(Failure::Busy) => return fail("The server is busy. Try again in a moment."),
        Err(Failure::Unavailable) => {
            return fail("The database did not answer. Try again in a minute.");
        }
    }
    if f.new != f.confirm {
        return fail("The new passwords do not match.");
    }
    if f.new == f.current {
        return fail("Choose a password different from the current one.");
    }
    let new_pw = f.new.clone();
    let hash = match tokio::task::spawn_blocking(move || password::hash(&new_pw)).await {
        Ok(Ok(h)) => h,
        Ok(Err(password::PasswordError::Length)) => {
            return fail(&format!(
                "The new password must be {} to {} characters.",
                password::MIN_LEN,
                password::MAX_LEN
            ));
        }
        Ok(Err(_)) | Err(_) => {
            return fail("The new password could not be saved. Try again in a moment.");
        }
    };
    if let Err(e) = st.db.set_password(&u.id, &hash, false, true).await {
        tracing::error!(error = %e, "password update failed");
        return fail("The new password could not be saved: the database did not answer.");
    }
    // The generated password no longer works; do not leave it on disk.
    if u.must_change_password && u.username == "admin" {
        crate::auth::bootstrap::forget(&st.cfg.data_dir);
        st.setup_fs.bootstrap_removed();
    }
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action: "PASSWORD_CHANGE",
            outcome: "OK",
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            ..Default::default()
        })
        .await;
    tracing::info!(event = "auth.password_changed", user = %u.username, ip = %info.ip, "password changed; sessions ended");
    (
        [(header::SET_COOKIE, clear_cookie(st.live().cookie_secure))],
        Redirect::to("/login?changed"),
    )
        .into_response()
}

// ---- dashboard ----

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardPage {
    nav: Nav,
    range: String,
    kpis: Vec<Kpi>,
    chart: String,
    top_sigs: Vec<Top>,
    top_folders: Vec<Top>,
    top_hosts: Vec<Top>,
    recent_hits: Vec<DetView>,
    endpoints: Vec<(endpoints::EndpointView, String, bool)>,
    recent: Vec<scan::JobRow>,
    controls: Vec<(String, String, bool)>,
    update: Option<crate::update::Release>,
    /// Admins only: required or recommended setup that needs attention.
    setup: Option<setup::Banner>,
    /// Infected files and failed scans in the range, for the status summary.
    hits: i64,
    /// Of `hits`, those nobody has dealt with; `attention` is the same for all time.
    hits_open: i64,
    attention: i64,
    failed: i64,
    /// Agents: online now, enabled, registered.
    agents_online: usize,
    agents_enabled: usize,
    agents_total: usize,
    /// The protection status headline and its checks.
    health: crate::health::Report,
    /// Admins, while nothing is protected: what "Protect this server" would add.
    protect: Option<protect::Plan>,
    /// What changed since the user's last visit (full page loads only).
    since: Option<since::Panel>,
}

impl DashboardPage {
    fn badge(&self, v: &str) -> &'static str {
        scan::badge(v)
    }

    /// Enabled endpoints, and how many of them answered.
    fn scanners(&self) -> (usize, usize) {
        let up = self
            .endpoints
            .iter()
            .filter(|(e, _, _)| matches!(e.status, Status::Up(_)))
            .count();
        let enabled = self
            .endpoints
            .iter()
            .filter(|(e, _, _)| !matches!(e.status, Status::Disabled))
            .count();
        (up, enabled)
    }

    fn stale(&self) -> usize {
        self.endpoints.iter().filter(|(_, _, s)| *s).count()
    }

    fn controls_failed(&self) -> usize {
        self.controls.iter().filter(|(_, _, ok)| !*ok).count()
    }

    // Tone per status tile: "ok", "warn", "danger" or "muted".
    fn scanner_tone(&self) -> &'static str {
        let (up, enabled) = self.scanners();
        if enabled == 0 {
            "warn"
        } else if up < enabled {
            "danger"
        } else if self.stale() > 0 {
            "warn"
        } else {
            "ok"
        }
    }

    fn hits_tone(&self) -> &'static str {
        if self.hits_open > 0 { "danger" } else { "ok" }
    }

    fn failed_tone(&self) -> &'static str {
        if self.failed > 0 { "warn" } else { "ok" }
    }

    fn control_tone(&self) -> &'static str {
        if self.controls.is_empty() {
            "muted"
        } else if self.controls_failed() > 0 {
            "danger"
        } else {
            "ok"
        }
    }

    fn agents_tone(&self) -> &'static str {
        if self.agents_online < self.agents_enabled {
            "warn"
        } else {
            "ok"
        }
    }
}

/// Signature age from a clamd VERSION reply, and whether it is over a week.
fn signature_age(version: &str) -> (String, bool) {
    let (_, _, time) = crate::api::split_version(version);
    match time.as_deref().and_then(crate::timefmt::parse_clamd_date) {
        Some(t) => {
            let h = (crate::db::now_ms() - t).max(0) / 3_600_000;
            let text = if h < 48 {
                format!("signatures {h} h old")
            } else {
                format!("signatures {} days old", h / 24)
            };
            (text, h > 168)
        }
        None => (String::new(), false),
    }
}

#[derive(Template)]
#[template(path = "clamd.html")]
struct ClamdPage {
    nav: Nav,
    rows: Vec<crate::metrics::ClamdStatus>,
}

async fn clamd_status(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    render(
        StatusCode::OK,
        &ClamdPage {
            nav: Nav::new("clamd", &s, &u),
            rows: st.metrics.clamd_status(),
        },
    )
}

#[derive(Deserialize)]
struct DashQuery {
    range: Option<String>,
}

pub struct Kpi {
    pub label: &'static str,
    pub value: String,
    pub delta: String,
    pub tone: &'static str,
    pub href: String,
}

pub struct Top {
    pub label: String,
    pub count: i64,
    pub max: i64,
    pub href: String,
}

pub struct DetView {
    pub at: String,
    pub path: String,
    pub signature: String,
    pub host: String,
    pub job_id: String,
}

fn enc(v: &str) -> String {
    url::form_urlencoded::byte_serialize(v.as_bytes()).collect()
}

fn delta(now: i64, before: i64) -> String {
    if before == 0 {
        // No earlier data to compare with.
        return String::new();
    }
    let pct = (now - before) * 100 / before;
    match pct {
        0 => "same as before".into(),
        p if p > 0 => format!("+{p}% vs previous"),
        p => format!("{p}% vs previous"),
    }
}

/// Parent folders of detections, counted, most first.
pub(crate) fn folders(paths: &[String], n: usize) -> Vec<(String, i64)> {
    let mut m: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
    for p in paths {
        let readable = p.split(crate::watch::RAW_MARK).next().unwrap_or(p);
        let dir = std::path::Path::new(readable)
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "(upload)".into());
        *m.entry(dir).or_default() += 1;
    }
    let mut v: Vec<_> = m.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

fn tops(v: Vec<(String, i64)>, href: impl Fn(&str) -> String) -> Vec<Top> {
    let max = v.iter().map(|x| x.1).max().unwrap_or(1).max(1);
    v.into_iter()
        .map(|(label, count)| Top {
            href: href(&label),
            label,
            count,
            max,
        })
        .collect()
}

async fn dashboard(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Query(q): Query<DashQuery>,
) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // The banner sits outside the refreshed region, so background refreshes skip the checks.
    let setup = if ux::is_refresh(&headers) {
        None
    } else {
        setup::banner(&st, &u, &setup::ctx_of(&st, &headers, true)).await
    };
    let list = match st.db.list_endpoints().await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "list endpoints failed");
            return error_page(
                StatusCode::SERVICE_UNAVAILABLE,
                "The dashboard could not load: the database did not answer. Try again in a minute; if it keeps failing, check the server log.",
            );
        }
    };
    // Raw clamd errors go to the log; the page shows a short reason.
    let mut endpoints = endpoints::probe_all(&st, list).await;
    for e in &mut endpoints {
        if let Status::Down(m) = &mut e.status {
            *m = "no response".to_owned();
        }
    }
    let endpoints = endpoints
        .into_iter()
        .map(|e| {
            let (age, stale) = match &e.status {
                Status::Up(v) => signature_age(v),
                _ => (String::new(), false),
            };
            (e, age, stale)
        })
        .collect();
    let now = crate::db::now_ms();
    let offset = tz_offset_ms(&headers);
    let range = match q.range.as_deref() {
        Some("7d") => "7d",
        Some("30d") => "30d",
        _ => "24h",
    };
    let (span, bucket, hourly) = match range {
        "7d" => (7 * 86_400_000, 6 * 3_600_000, true),
        "30d" => (30 * 86_400_000, 86_400_000, false),
        _ => (86_400_000, 3_600_000, true),
    };
    let since = now - span;
    let cur = st.db.job_counts_since(since).await.unwrap_or_default();
    let all = st
        .db
        .job_counts_since(since - span)
        .await
        .unwrap_or_default();
    let prev = (all.0 - cur.0, all.1 - cur.1, all.2 - cur.2);
    let files = st.db.files_scanned_since(since).await.unwrap_or(0);
    let hits = st
        .db
        .count_detections(&crate::db::stats::DetectionFilter {
            since: Some(since),
            ..Default::default()
        })
        .await
        .unwrap_or(0);
    let open = |since| crate::db::stats::DetectionFilter {
        since,
        state: Some(crate::db::triage::OPEN.into()),
        ..Default::default()
    };
    // Unknown counts as all of them: a failing query must not look like "all handled".
    let hits_open = st
        .db
        .count_detections(&open(Some(since)))
        .await
        .unwrap_or(hits);
    let attention = st.db.count_detections(&open(None)).await.unwrap_or(0);
    let active = st.db.count_active_jobs().await.unwrap_or_default();
    let agents = st.db.list_agents().await.unwrap_or_default();
    let online = agents
        .iter()
        .filter(|a| crate::agent::is_online(a, now))
        .count();
    let is_op = u.role.allows(Role::Operator);
    let jl = |extra: &str| {
        if is_op {
            format!("/jobs?range={range}{extra}")
        } else {
            String::new()
        }
    };
    let num = |n: i64| crate::i18n::num(s.lang, n);
    // Infected files and agents are in the status summary above the trends row.
    let kpis = vec![
        Kpi {
            label: "Scans",
            value: num(cur.0),
            delta: delta(cur.0, prev.0),
            tone: "",
            href: jl(""),
        },
        Kpi {
            label: "Scans with detections",
            value: num(cur.1),
            delta: delta(cur.1, prev.1),
            tone: if cur.1 > 0 { "danger" } else { "ok" },
            href: jl("&verdict=VIRUS_FOUND"),
        },
        Kpi {
            label: "Failed scans",
            value: num(cur.2),
            delta: delta(cur.2, prev.2),
            tone: if cur.2 > 0 { "warn" } else { "" },
            href: jl("&verdict=ERROR"),
        },
        Kpi {
            label: "Files scanned",
            value: num(files),
            delta: String::new(),
            tone: "",
            href: String::new(),
        },
        Kpi {
            label: "Queued · running",
            value: format!("{} · {}", num(active.0), num(active.1)),
            delta: String::new(),
            tone: "",
            href: if is_op {
                "/jobs?status=QUEUED".into()
            } else {
                String::new()
            },
        },
    ];
    let buckets = st
        .db
        .activity(since, bucket, offset)
        .await
        .unwrap_or_default();
    let count = usize::try_from(span / bucket).unwrap_or(24) + 1;
    // Bars grow once on a full page load, not on every background refresh.
    let chart = charts::activity(
        &buckets,
        since,
        bucket,
        count,
        offset,
        hourly,
        !ux::is_refresh(&headers),
    );

    let names = scan::endpoint_names(&st).await;
    let f = crate::db::stats::DetectionFilter {
        since: Some(since),
        ..Default::default()
    };
    let (top_sigs, top_folders, top_hosts, recent_hits, recent) = if is_op {
        let sigs = st.db.detection_signatures(&f, 8).await.unwrap_or_default();
        let paths = st.db.detection_paths(&f, 5000).await.unwrap_or_default();
        let hosts: Vec<(String, i64)> = st
            .db
            .detection_sources(&f)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|(e, a, n)| (names.label(e, a), n))
            .take(8)
            .collect();
        let recent_hits = st
            .db
            .list_detections(&crate::db::stats::DetectionFilter::default(), 0, 6)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|d| DetView {
                at: admin::fmt_ts(d.found_at),
                host: names.label(d.endpoint_id, d.agent_id),
                path: d.path,
                signature: d.signature,
                job_id: d.job_id,
            })
            .collect();
        let recent = st
            .db
            .list_jobs(&crate::db::jobs::JobFilter::default(), 0, 8)
            .await
            .map(|(j, _)| j.iter().map(|j| scan::row(j, &names)).collect())
            .unwrap_or_default();
        (
            tops(sigs, |l| {
                format!("/detections?range={range}&signature={}", enc(l))
            }),
            tops(folders(&paths, 8), |l| {
                format!(
                    "/detections?range={range}&q={}",
                    enc(&format!("path:\"{l}\""))
                )
            }),
            tops(hosts, |l| {
                format!(
                    "/detections?range={range}&q={}",
                    enc(&format!("host=\"{l}\""))
                )
            }),
            recent_hits,
            recent,
        )
    } else {
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new())
    };
    let mut controls = Vec::new();
    for sc in st.db.list_schedules().await.unwrap_or_default() {
        if !sc.eicar_check {
            continue;
        }
        if let Ok(Some(j)) = st.db.last_control_job(&sc.id).await {
            let ok = j.verdict.as_deref() == Some(crate::db::jobs::OK);
            controls.push((sc.name.clone(), admin::fmt_ts(j.submitted_at), ok));
        }
    }
    let health = crate::health::evaluate(&st).await;
    // Outside the refreshed region, like the setup banner.
    let since = if ux::is_refresh(&headers) {
        None
    } else {
        since::panel(&st, &u).await
    };
    let protect = if u.role.allows(Role::Admin) && !health.protected() {
        Some(protect::plan_server(&st).await)
    } else {
        None
    };
    render(
        StatusCode::OK,
        &DashboardPage {
            nav: Nav::new("dashboard", &s, &u),
            range: range.to_owned(),
            kpis,
            chart,
            top_sigs,
            top_folders,
            top_hosts,
            recent_hits,
            endpoints,
            recent,
            controls,
            update: u
                .role
                .allows(Role::Admin)
                .then(|| st.updates.available())
                .flatten(),
            setup,
            hits,
            hits_open,
            attention,
            failed: cur.2,
            agents_online: online,
            agents_enabled: agents.iter().filter(|a| a.enabled).count(),
            agents_total: agents.len(),
            health,
            protect,
            since,
        },
    )
}

/// Browser time-zone offset (minutes east of UTC) from the `palisade_tz` cookie, in ms.
pub fn tz_offset_ms(h: &HeaderMap) -> i64 {
    session::cookie(h, "palisade_tz")
        .and_then(|v| v.parse::<i64>().ok())
        .map_or(0, |m| m.clamp(-14 * 60, 14 * 60) * 60_000)
}

// ---- request info ----

/// Client IP (socket peer only) and user agent.
pub struct RequestInfo {
    pub ip: std::net::IpAddr,
    pub user_agent: Option<String>,
}

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for RequestInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> Result<Self, Self::Rejection> {
        Ok(Self {
            ip: client_ip(&parts.extensions),
            user_agent: header_str(&parts.headers, header::USER_AGENT),
        })
    }
}

fn header_str(h: &HeaderMap, name: header::HeaderName) -> Option<String> {
    h.get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(255).collect())
}
