//! Admin pages: users and audit log. Every route requires ADMIN.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use super::session::Auth;
use super::{Nav, RequestInfo, csrf, error_page, render};
use crate::app::AppState;
use crate::auth::{Role, password};
use crate::db::audit::AuditEntry;
use crate::db::sessions::Session;
use crate::db::users::User;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/users", get(users_page).post(create_user))
        .route("/admin/users/{id}/role", post(update_user))
        .route("/admin/users/{id}/password", post(reset_password))
        .route("/admin/users/{id}/delete", post(delete_user))
        .route("/admin/audit", get(audit_page))
        .route("/admin/audit.csv", get(audit_csv))
        .route("/admin/audit/verify", post(audit_verify))
}

/// Admin + valid CSRF token, or an error response.
pub(super) fn admin_post(auth: Auth, token: Option<&str>) -> Result<(Session, User), Response> {
    let (s, u) = auth.require(Role::Admin)?;
    if !csrf::token_ok(&s.csrf_token, token) {
        return Err(error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        ));
    }
    Ok((s, u))
}

pub fn fmt_ts(ms: i64) -> String {
    crate::timefmt::display(ms)
}

// ---- users ----

struct UserView {
    id: String,
    username: String,
    role: Role,
    enabled: bool,
    must_change: bool,
    sso: bool,
    last_login: String,
    is_self: bool,
    mfa: String,
}

#[derive(Template)]
#[template(path = "admin_users.html")]
struct UsersPage {
    nav: Nav,
    users: Vec<UserView>,
    roles: [Role; 3],
    confirm: super::mfa::ConfirmView,
}

async fn users_page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show_users(&st, Nav::new("users", &s, &u), &s, &u).await
}

async fn show_users(st: &AppState, nav: Nav, s: &Session, me: &User) -> Response {
    let list = match st.db.list_users().await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "list users failed");
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
    };
    let mut users = Vec::with_capacity(list.len());
    for x in list {
        let (totp, keys) = st.db.mfa_methods(&x.id).await.unwrap_or_default();
        let mfa = match (totp, keys) {
            (false, 0) => String::new(),
            (true, 0) => "app".to_owned(),
            (false, n) => format!("{n} passkey(s)"),
            (true, n) => format!("app, {n} passkey(s)"),
        };
        users.push(UserView {
            mfa,
            is_self: x.id == me.id,
            id: x.id,
            username: x.username,
            role: x.role,
            enabled: x.enabled,
            must_change: x.must_change_password,
            sso: x.password_hash == crate::db::users::NO_PASSWORD,
            last_login: x.last_login_at.map_or_else(|| "never".to_owned(), fmt_ts),
        });
    }
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &UsersPage {
            nav,
            users,
            roles: [Role::Viewer, Role::Operator, Role::Admin],
            confirm: super::mfa::confirm_view(st, s, me, "/admin/users").await,
        },
    )
}

pub(super) async fn users_result(
    _st: &AppState,
    s: &Session,
    _me: &User,
    error: Option<String>,
    success: Option<String>,
) -> Response {
    super::ux::back(s, "/admin/users", error, success)
}

const CONFIRM_FIRST: &str = "Confirm it's you first, then try again.";

/// Access a change grants: none while disabled, else the role.
fn access(role: Role, enabled: bool) -> Option<Role> {
    enabled.then_some(role)
}

fn valid_username(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'))
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    username: String,
    role: String,
    password: String,
}

async fn create_user(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let name = f.username.trim();
    if !valid_username(name) {
        return users_result(
            &st,
            &s,
            &me,
            Some("Usernames are 1 to 64 letters, digits, '.', '_', '-' or '@'.".into()),
            None,
        )
        .await;
    }
    let Ok(role) = f.role.parse::<Role>() else {
        return users_result(&st, &s, &me, Some("Unknown role.".into()), None).await;
    };
    // A new admin could approve anything, so a stolen session alone must not make one (sa2).
    if role == Role::Admin && !super::mfa::is_confirmed(&st, &s) {
        return users_result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None).await;
    }
    let hash = match password::hash(&f.password) {
        Ok(h) => h,
        Err(e) => return users_result(&st, &s, &me, Some(e.to_string()), None).await,
    };
    match st.db.create_user(name, &hash, role, true).await {
        Ok(_) => {
            audit(&st, &me, &info, "USER_CREATE", format!("{name} as {role}")).await;
            users_result(
                &st,
                &s,
                &me,
                None,
                Some(format!(
                    "Created {name}. They must change the password at first login."
                )),
            )
            .await
        }
        Err(_) => {
            users_result(
                &st,
                &s,
                &me,
                Some("That username is already taken.".into()),
                None,
            )
            .await
        }
    }
}

#[derive(Deserialize)]
struct RoleForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    role: String,
    enabled: Option<String>,
}

async fn update_user(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<RoleForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(role) = f.role.parse::<Role>() else {
        return users_result(&st, &s, &me, Some("Unknown role.".into()), None).await;
    };
    let enabled = f.enabled.is_some();
    let Ok(Some(target)) = st.db.user_by_id(&id).await else {
        return users_result(&st, &s, &me, Some("No such user.".into()), None).await;
    };
    if access(role, enabled) > access(target.role, target.enabled)
        && !super::mfa::is_confirmed(&st, &s)
    {
        return users_result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None).await;
    }
    if let Err(msg) = keeps_an_admin(&st, &target, role, enabled).await {
        return users_result(&st, &s, &me, Some(msg), None).await;
    }
    if st.db.set_role_enabled(&id, role, enabled).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(
        &st,
        &me,
        &info,
        "USER_UPDATE",
        format!("{} role={role} enabled={enabled}", target.username),
    )
    .await;
    if target.id == me.id {
        // Own sessions just ended.
        return Redirect::to("/login").into_response();
    }
    users_result(
        &st,
        &s,
        &me,
        None,
        Some(format!(
            "Updated {}; their sessions were ended.",
            target.username
        )),
    )
    .await
}

/// Refuse a change that would leave no enabled admin.
async fn keeps_an_admin(
    st: &AppState,
    target: &User,
    role: Role,
    enabled: bool,
) -> Result<(), String> {
    let was_admin = target.enabled && target.role == Role::Admin;
    let stays_admin = enabled && role == Role::Admin;
    if was_admin && !stays_admin && st.db.count_enabled_admins().await.unwrap_or(0) <= 1 {
        return Err("At least one enabled admin must remain.".into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct ResetForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    password: String,
}

async fn reset_password(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<ResetForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return users_result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None).await;
    }
    let Ok(Some(target)) = st.db.user_by_id(&id).await else {
        return users_result(&st, &s, &me, Some("No such user.".into()), None).await;
    };
    if target.is_external() {
        return users_result(
            &st,
            &s,
            &me,
            Some("This user signs in through SSO and has no password here.".into()),
            None,
        )
        .await;
    }
    let hash = match password::hash(&f.password) {
        Ok(h) => h,
        Err(e) => return users_result(&st, &s, &me, Some(e.to_string()), None).await,
    };
    if st.db.set_password(&id, &hash, true, true).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(
        &st,
        &me,
        &info,
        "USER_PASSWORD_RESET",
        target.username.clone(),
    )
    .await;
    if target.id == me.id {
        return Redirect::to("/login").into_response();
    }
    users_result(
        &st,
        &s,
        &me,
        None,
        Some(format!(
            "Password reset for {}. They must change it at next login.",
            target.username
        )),
    )
    .await
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

async fn delete_user(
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
    if id == me.id {
        return users_result(
            &st,
            &s,
            &me,
            Some("You cannot delete your own account.".into()),
            None,
        )
        .await;
    }
    let Ok(Some(target)) = st.db.user_by_id(&id).await else {
        return users_result(&st, &s, &me, Some("No such user.".into()), None).await;
    };
    if let Err(msg) = keeps_an_admin(&st, &target, Role::Viewer, false).await {
        return users_result(&st, &s, &me, Some(msg), None).await;
    }
    if st.db.delete_user(&id).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit(&st, &me, &info, "USER_DELETE", target.username.clone()).await;
    users_result(
        &st,
        &s,
        &me,
        None,
        Some(format!("Deleted {}.", target.username)),
    )
    .await
}

pub(super) async fn audit(
    st: &AppState,
    me: &User,
    info: &RequestInfo,
    action: &'static str,
    details: String,
) {
    st.db
        .audit(AuditEntry {
            username: Some(me.username.clone()),
            action,
            outcome: "OK",
            details: Some(details),
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
}

// ---- audit log ----

struct AuditView {
    at: String,
    user: String,
    action: String,
    outcome: String,
    details: String,
    ip: String,
}

/// One audit forwarding destination's counters.
struct SinkView {
    name: &'static str,
    sent: u64,
    dropped: u64,
    queued: usize,
    error: String,
}

/// The hash chain card.
struct ChainView {
    /// ok, broken or unknown (not verified since this server started).
    status: &'static str,
    checked_at: String,
    checked: i64,
    unchecked: i64,
    first_broken: String,
    reason: String,
    head_seq: i64,
    head_hash: String,
    sinks: Vec<SinkView>,
}

async fn chain_view(st: &AppState) -> ChainView {
    use std::sync::atomic::Ordering;
    let sinks = st
        .audit
        .forwarder()
        .map(|f| {
            f.lanes
                .iter()
                .map(|l| SinkView {
                    name: l.name,
                    sent: l.stats.sent.load(Ordering::Relaxed),
                    dropped: l.stats.dropped_full.load(Ordering::Relaxed)
                        + l.stats.dropped_failed.load(Ordering::Relaxed),
                    queued: l.queued(),
                    error: l.stats.last_error().unwrap_or_default(),
                })
                .collect()
        })
        .unwrap_or_default();
    match st.audit.last() {
        Some(v) => ChainView {
            status: if v.ok { "ok" } else { "broken" },
            checked_at: fmt_ts(v.at),
            checked: v.checked,
            unchecked: v.unchecked,
            first_broken: v.first_broken.map(|i| i.to_string()).unwrap_or_default(),
            reason: v.reason.unwrap_or_default(),
            head_seq: v.head_seq,
            head_hash: v.head_hash,
            sinks,
        },
        None => {
            let (head_seq, head_hash) = st
                .db
                .audit_chain_head()
                .await
                .ok()
                .flatten()
                .unwrap_or_default();
            ChainView {
                status: "unknown",
                checked_at: String::new(),
                checked: 0,
                unchecked: 0,
                first_broken: String::new(),
                reason: String::new(),
                head_seq,
                head_hash,
                sinks,
            }
        }
    }
}

#[derive(Template)]
#[template(path = "admin_audit.html")]
struct AuditPage {
    nav: Nav,
    chain: ChainView,
    rows: Vec<AuditView>,
    q: AuditQuery,
    actions: Vec<String>,
    total: i64,
    page: i64,
    pages: i64,
}

const AUDIT_PAGE: i64 = 50;
const AUDIT_CSV_MAX: i64 = 10_000;

/// The audit log filters, as they appear in the address.
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub(super) struct AuditQuery {
    q: String,
    user: String,
    action: String,
    outcome: String,
    range: String,
    page: i64,
}

impl AuditQuery {
    fn filter(&self, now: i64) -> crate::db::audit::AuditFilter {
        fn some(v: &str) -> Option<String> {
            let v: String = v.trim().chars().take(256).collect();
            (!v.is_empty()).then_some(v)
        }
        let since = match self.range.as_str() {
            "1h" => Some(3_600_000),
            "24h" => Some(86_400_000),
            "7d" => Some(7 * 86_400_000),
            "30d" => Some(30 * 86_400_000),
            _ => None,
        }
        .map(|d: i64| now - d);
        crate::db::audit::AuditFilter {
            text: some(&self.q),
            user: some(&self.user),
            action: some(&self.action),
            outcome: some(&self.outcome),
            since,
        }
    }

    /// The query string for `page`, keeping the filters.
    fn link(&self, page: i64) -> String {
        let mut p = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in [
            ("q", &self.q),
            ("user", &self.user),
            ("action", &self.action),
            ("outcome", &self.outcome),
            ("range", &self.range),
        ] {
            if !v.is_empty() {
                p.append_pair(k, v);
            }
        }
        if page > 0 {
            p.append_pair("page", &page.to_string());
        }
        p.finish()
    }
}

impl AuditPage {
    fn link(&self, page: i64) -> String {
        format!("/admin/audit?{}", self.q.link(page))
    }
    fn csv_link(&self) -> String {
        format!("/admin/audit.csv?{}", self.q.link(0))
    }
    /// Badge tone for an outcome column value.
    fn outcome_badge(&self, outcome: &str) -> &'static str {
        match outcome {
            "OK" => "badge-ok",
            "FAILED" | "FAIL" | "ALERT" => "badge-danger",
            "DENIED" => "badge-warn",
            _ => "badge-muted",
        }
    }
}

fn audit_view(r: crate::db::audit::AuditRow) -> AuditView {
    AuditView {
        at: fmt_ts(r.at),
        user: r.username.unwrap_or_default(),
        action: r.action,
        outcome: r.outcome.unwrap_or_default(),
        details: [r.details, r.job_id.map(|j| format!("job {j}"))]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · "),
        ip: r.ip.unwrap_or_default(),
    }
}

async fn audit_page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    Query(q): Query<AuditQuery>,
) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = q.filter(crate::db::now_ms());
    let page = q.page.clamp(0, 100_000);
    let (rows, total) = match st.db.search_audit(&f, page * AUDIT_PAGE, AUDIT_PAGE).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %e, "audit list failed");
            return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
        }
    };
    render(
        StatusCode::OK,
        &AuditPage {
            nav: Nav::new("audit", &s, &u),
            chain: chain_view(&st).await,
            rows: rows.into_iter().map(audit_view).collect(),
            actions: st.db.audit_actions().await.unwrap_or_default(),
            pages: ((total + AUDIT_PAGE - 1) / AUDIT_PAGE).max(1),
            total,
            page,
            q,
        },
    )
}

/// "Verify audit log": check the hash chain now and show the result on the page.
async fn audit_verify(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, u) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (outcome, details) = match crate::auditlog::verify_now(&st).await {
        // Another check is running; its result shows on the page.
        None => return Redirect::to("/admin/audit").into_response(),
        Some(Err(_)) => {
            return super::ux::back(
                &s,
                "/admin/audit",
                Some("Could not read the audit log to verify it.".into()),
                None,
            );
        }
        Some(Ok(v)) if v.ok => (
            "OK",
            format!(
                "{} chained event(s) verified; head {} {}",
                v.checked, v.head_seq, v.head_hash
            ),
        ),
        Some(Ok(v)) => (
            "ALERT",
            format!(
                "broken at row {}: {}",
                v.first_broken.unwrap_or(0),
                v.reason.unwrap_or_default()
            ),
        ),
    };
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action: "AUDIT_VERIFY",
            outcome,
            details: Some(details),
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
    Redirect::to("/admin/audit").into_response()
}

async fn audit_csv(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Query(q): Query<AuditQuery>,
) -> Response {
    let (_s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = q.filter(crate::db::now_ms());
    let Ok((rows, _)) = st.db.search_audit(&f, 0, AUDIT_CSV_MAX).await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    audit(
        &st,
        &u,
        &info,
        "AUDIT_EXPORT",
        format!("{} event(s)", rows.len()),
    )
    .await;
    let cell = super::detections::cell;
    let mut out = String::from("at,user,action,outcome,details,job_id,ip\n");
    for r in rows {
        out.push_str(&format!(
            "{},{},{},{},{},{},{}\n",
            cell(&crate::timefmt::rfc3339(r.at)),
            cell(r.username.as_deref().unwrap_or("")),
            cell(&r.action),
            cell(r.outcome.as_deref().unwrap_or("")),
            cell(r.details.as_deref().unwrap_or("")),
            cell(r.job_id.as_deref().unwrap_or("")),
            cell(r.ip.as_deref().unwrap_or(""))
        ));
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"audit.csv\"",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        out,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_timestamps() {
        assert_eq!(fmt_ts(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(fmt_ts(1_794_536_660_000), "2026-11-13 02:24:20 UTC");
        assert_eq!(fmt_ts(951_782_400_000), "2000-02-29 00:00:00 UTC");
    }

    #[test]
    fn raising_access_is_detected() {
        assert!(access(Role::Admin, true) > access(Role::Operator, true));
        assert!(access(Role::Viewer, true) > access(Role::Admin, false));
        assert!(access(Role::Admin, false) <= access(Role::Viewer, true));
        assert!(access(Role::Operator, true) <= access(Role::Operator, true));
    }

    #[test]
    fn username_rules() {
        assert!(valid_username("jane.doe@nas"));
        assert!(!valid_username(""));
        assert!(!valid_username("a b"));
        assert!(!valid_username("<script>"));
    }
}
