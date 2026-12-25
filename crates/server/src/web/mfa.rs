//! Second sign-in step (TOTP or recovery code; passkeys in `passkeys`) and the
//! account page where users manage their second factors.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use super::session::{Auth, cookie};
use super::{Nav, RequestInfo, csrf, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::auth::token::hash_secret;
use crate::auth::totp;
use crate::db::audit::AuditEntry;
use crate::db::sessions::Session;
use crate::db::users::User;

pub const MFA_COOKIE: &str = "palisade_mfa";
const ISSUER: &str = "Palisade";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/login/2fa", get(second_page).post(second_submit))
        .route("/account/security", get(security_page))
        .route("/account/language", post(set_language))
        .route("/account/2fa/setup", post(setup))
        .route("/account/2fa/enable", post(enable))
        .route("/account/2fa/disable", post(disable))
        .route("/account/2fa/recovery", post(new_recovery))
        .route("/account/confirm", post(confirm))
        .route("/admin/users/{id}/mfa-reset", post(admin_reset))
}

fn mfa_cookie(value: &str, max_age: i64, secure: bool) -> String {
    format!(
        "{MFA_COOKIE}={value}; Path=/login; HttpOnly; SameSite=Strict; Max-Age={max_age}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn transport_name(t: &str) -> &'static str {
    match t {
        "LDAP" => "LDAP",
        "OIDC" => "OIDC",
        _ => "UI",
    }
}

/// After a correct password: a session, or the second step when the user has one.
pub(crate) async fn after_password(
    st: &AppState,
    auth: Auth,
    user: &User,
    info: &RequestInfo,
    transport: &'static str,
) -> Response {
    match st.db.mfa_methods(&user.id).await {
        Ok((false, 0)) => match super::begin_session(st, auth, user, info, transport).await {
            Ok((c, to)) => ([(header::SET_COOKIE, c)], Redirect::to(to)).into_response(),
            Err(r) => r,
        },
        Ok(_) => match st.db.create_mfa_pending(&user.id, transport).await {
            Ok(raw) => {
                tracing::info!(event = "auth.second_factor_required", user = %user.username, ip = %info.ip, "password accepted; second factor next");
                let ttl = crate::db::mfa::PENDING_TTL_MS / 1000;
                (
                    [(
                        header::SET_COOKIE,
                        mfa_cookie(&raw, ttl, st.live().cookie_secure),
                    )],
                    Redirect::to("/login/2fa"),
                )
                    .into_response()
            }
            Err(_) => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
        },
        Err(_) => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
}

#[derive(Template)]
#[template(path = "login_2fa.html")]
struct SecondPage {
    error: Option<String>,
    totp: bool,
    passkeys: bool,
}

async fn pending(st: &AppState, h: &HeaderMap) -> Option<(crate::db::mfa::Pending, User)> {
    let raw = cookie(h, MFA_COOKIE)?;
    let p = st.db.mfa_pending(&raw).await.ok()??;
    let u = st.db.user_by_id(&p.user_id).await.ok()??;
    u.enabled.then_some((p, u))
}

async fn second_page(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some((_, u)) = pending(&st, &headers).await else {
        return Redirect::to("/login").into_response();
    };
    let (totp, keys) = st.db.mfa_methods(&u.id).await.unwrap_or_default();
    render(
        StatusCode::OK,
        &SecondPage {
            error: None,
            totp,
            passkeys: keys > 0,
        },
    )
}

/// Check a TOTP or recovery code. Returns which one matched.
async fn check_code(st: &AppState, user_id: &str, input: &str) -> Option<&'static str> {
    let input = input.trim();
    if input.is_empty() || input.len() > 64 {
        return None;
    }
    if let Ok(Some(t)) = st.db.totp(user_id).await {
        match st.sealer.open(&t.secret, &format!("totp:{user_id}")) {
            Ok(secret) => {
                let now = crate::db::now_ms() / 1000;
                if let Some(step) = totp::verify(&secret, input, t.last_step, now)
                    && st.db.use_totp_step(user_id, step).await.unwrap_or(false)
                {
                    return Some("totp");
                }
            }
            Err(e) => {
                tracing::error!(event = "auth.totp_unreadable", error = %e, "stored 2FA seed cannot be decrypted (SECRET_KEY_FILE changed?)");
            }
        }
    }
    let norm = totp::normalize_recovery(input);
    if norm.len() == 12
        && st
            .db
            .use_recovery_code(user_id, &hash_secret(&norm))
            .await
            .unwrap_or(false)
    {
        return Some("recovery code");
    }
    None
}

/// How long one confirmation covers sensitive changes in the same session.
const CONFIRM_TTL_MS: i64 = 5 * 60 * 1000;

/// Whether this session confirmed its user within the last few minutes.
pub(crate) fn is_confirmed(st: &AppState, s: &Session) -> bool {
    let now = crate::db::now_ms();
    st.confirmed
        .lock()
        .map(|g| g.get(&s.id_hash).is_some_and(|t| *t > now))
        .unwrap_or(false)
}

/// Remember a confirmation for this session (memory only; a restart forgets it).
pub(crate) fn mark_confirmed(st: &AppState, session_hash: &str) {
    if let Ok(mut g) = st.confirmed.lock() {
        let now = crate::db::now_ms();
        g.retain(|_, t| *t > now);
        if g.len() < 10_000 {
            g.insert(session_hash.to_owned(), now + CONFIRM_TTL_MS);
        }
    }
}

/// What a signed-in user must show again before sign-in methods or other
/// users change, so a stolen session alone cannot add its own factor (sa2):
/// "totp" (a current code), "password" (local), "ldap" (directory password)
/// or "sso" (a fresh sign-in at the provider).
pub(crate) async fn proof_kind(st: &AppState, u: &User) -> &'static str {
    if st.db.totp(&u.id).await.ok().flatten().is_some() {
        "totp"
    } else if !u.is_external() {
        "password"
    } else if st.ldap.is_some() && u.username.starts_with("ldap:") {
        "ldap"
    } else {
        "sso"
    }
}

/// Check that proof, or a confirmation from the last few minutes. A correct
/// answer confirms the session. Wrong answers count toward the same lockouts as sign-in.
pub(crate) async fn prove(
    st: &AppState,
    s: &Session,
    u: &User,
    info: &RequestInfo,
    input: &str,
) -> Result<(), &'static str> {
    if is_confirmed(st, s) {
        return Ok(());
    }
    let r = match proof_kind(st, u).await {
        "totp" => checked_code(st, u, info, input)
            .await
            .map(|_| ())
            .ok_or("Enter a current code from your authenticator app, or a recovery code."),
        "password" => crate::auth::login::authenticate(
            st,
            &u.username,
            input,
            info.ip,
            info.user_agent.as_deref(),
            "UI",
        )
        .await
        .map(|_| ())
        .map_err(|_| "Enter your current password to confirm."),
        "ldap" => {
            let name = u.username.trim_start_matches("ldap:");
            match crate::auth::login::authenticate_ldap(
                st,
                name,
                input,
                info.ip,
                info.user_agent.as_deref(),
            )
            .await
            {
                Ok(x) if x.id == u.id => Ok(()),
                _ => Err("Enter your directory password to confirm."),
            }
        }
        _ => Err("Confirm with a fresh sign-in at your provider first (Confirm it's you)."),
    };
    if r.is_ok() {
        mark_confirmed(st, &s.id_hash);
        tracing::info!(event = "auth.confirmed", user = %u.username, ip = %info.ip, "user confirmed their identity");
    }
    r
}

/// The "Confirm it's you" box shown above sensitive actions.
pub struct ConfirmView {
    pub kind: &'static str,
    pub active: bool,
    /// Where to come back to: a fixed path, never user input.
    pub next: &'static str,
    pub sso_label: String,
}

pub(crate) async fn confirm_view(
    st: &AppState,
    s: &Session,
    u: &User,
    next: &'static str,
) -> ConfirmView {
    ConfirmView {
        kind: proof_kind(st, u).await,
        active: is_confirmed(st, s),
        next,
        sso_label: st
            .oidc
            .as_ref()
            .map_or_else(|| "your provider".to_owned(), |o| o.label().to_owned()),
    }
}

/// Only these pages may be returned to after a confirmation.
pub(crate) fn confirm_next(raw: &str) -> &'static str {
    match raw {
        "/admin/users" => "/admin/users",
        "/admin/api-tokens" => "/admin/api-tokens",
        "/admin/agents" => "/admin/agents",
        "/admin/agents/install" => "/admin/agents/install",
        "/admin/integrations" => "/admin/integrations",
        "/admin/apps" => "/admin/apps",
        "/admin/signatures" => "/admin/signatures",
        "/admin/settings" => "/admin/settings",
        _ => "/account/security",
    }
}

#[derive(Deserialize)]
struct ConfirmForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    proof: String,
    #[serde(default)]
    next: String,
}

async fn confirm(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<ConfirmForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let next = confirm_next(&f.next);
    match prove(&st, &s, &u, &info, &f.proof).await {
        Ok(()) => {
            audit_user(&st, &u, &info, "REAUTH", None).await;
            Redirect::to(next).into_response()
        }
        Err(m) if next == "/admin/users" => {
            super::admin::users_result(&st, &s, &u, Some(m.to_owned()), None).await
        }
        Err(m) if next != "/account/security" => {
            super::ux::back(&s, next, Some(m.to_owned()), None)
        }
        Err(m) => security(&st, &s, &u, Some(m.to_owned()), None, None, Vec::new()).await,
    }
}

/// `check_code` for a signed-in user, throttled like the second sign-in step.
async fn checked_code(
    st: &AppState,
    u: &User,
    info: &RequestInfo,
    input: &str,
) -> Option<&'static str> {
    if input.trim().is_empty() {
        return None;
    }
    let key = format!("2fa:{}", u.id);
    // Counted before the check, so parallel guesses cannot all get past the limit.
    let Ok(reservation) = st.mfa_lockout.reserve(&key, info.ip) else {
        tracing::warn!(event = "auth.locked", user = %u.username, ip = %info.ip, transport = "2FA", "code refused while locked");
        return None;
    };
    let how = check_code(st, &u.id, input).await;
    if how.is_some() {
        st.mfa_lockout.release(&key, info.ip, reservation);
    } else {
        tracing::warn!(event = "auth.second_factor_failed", user = %u.username, ip = %info.ip, reason = "wrong code on the account page", "second factor rejected");
    }
    how
}

#[derive(Deserialize)]
struct CodeForm {
    #[serde(default)]
    code: String,
}

async fn second_submit(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Form(f): Form<CodeForm>,
) -> Response {
    let Some((p, u)) = pending(&st, &headers).await else {
        return Redirect::to("/login").into_response();
    };
    let (has_totp, keys) = st.db.mfa_methods(&u.id).await.unwrap_or_default();
    // Signing in again starts a fresh pending step, so wrong codes are also
    // counted per account; a correct password does not reset this counter.
    let lock_key = format!("2fa:{}", u.id);
    let Ok(reservation) = st.mfa_lockout.reserve(&lock_key, info.ip) else {
        let _ = st.db.delete_mfa_pending(&p.id_hash).await;
        tracing::warn!(event = "auth.locked", user = %u.username, ip = %info.ip, transport = "2FA", "second factor refused while locked");
        return (
            [(
                header::SET_COOKIE,
                mfa_cookie("", 0, st.live().cookie_secure),
            )],
            render(
                StatusCode::TOO_MANY_REQUESTS,
                &SecondPage {
                    error: Some("Too many wrong codes. Try again later.".into()),
                    totp: false,
                    passkeys: false,
                },
            ),
        )
            .into_response();
    };
    if !st.db.count_mfa_attempt(&p.id_hash).await.unwrap_or(false) {
        st.mfa_lockout.refund(&lock_key, info.ip, reservation);
        let _ = st.db.delete_mfa_pending(&p.id_hash).await;
        fail_audit(&st, &u, &info, "too many codes").await;
        return (
            [(
                header::SET_COOKIE,
                mfa_cookie("", 0, st.live().cookie_secure),
            )],
            render(
                StatusCode::TOO_MANY_REQUESTS,
                &SecondPage {
                    error: Some("Too many wrong codes. Sign in again.".into()),
                    totp: false,
                    passkeys: false,
                },
            ),
        )
            .into_response();
    }
    match check_code(&st, &u.id, &f.code).await {
        Some(how) => {
            st.mfa_lockout.release(&lock_key, info.ip, reservation);
            finish(&st, auth, &u, &info, &p, how).await
        }
        None => {
            if let Some(scope) = reservation.scope() {
                tracing::warn!(event = "auth.locked", user = %u.username, ip = %info.ip, scope = ?scope, transport = "2FA", "second factor locked");
            }
            fail_audit(&st, &u, &info, "wrong code").await;
            let left = crate::db::mfa::PENDING_MAX_ATTEMPTS - p.attempts - 1;
            render(
                StatusCode::UNAUTHORIZED,
                &SecondPage {
                    error: Some(format!("That code is not valid. {left} attempt(s) left.")),
                    totp: has_totp,
                    passkeys: keys > 0,
                },
            )
        }
    }
}

/// Second factor passed: end the pending step and start the session.
pub(crate) async fn finish(
    st: &AppState,
    auth: Auth,
    u: &User,
    info: &RequestInfo,
    p: &crate::db::mfa::Pending,
    how: &'static str,
) -> Response {
    let _ = st.db.delete_mfa_pending(&p.id_hash).await;
    if how == "recovery code" {
        let left = st.db.recovery_codes_left(&u.id).await.unwrap_or(0);
        tracing::warn!(event = "auth.recovery_code_used", user = %u.username, ip = %info.ip, left, "signed in with a recovery code");
    }
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action: "LOGIN_2FA",
            outcome: "OK",
            details: Some(how.into()),
            transport: Some(transport_name(&p.transport)),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
    match super::begin_session(st, auth, u, info, transport_name(&p.transport)).await {
        Ok((c, to)) => (
            axum::response::AppendHeaders([
                (header::SET_COOKIE, c),
                (
                    header::SET_COOKIE,
                    mfa_cookie("", 0, st.live().cookie_secure),
                ),
            ]),
            Redirect::to(to),
        )
            .into_response(),
        Err(r) => r,
    }
}

async fn fail_audit(st: &AppState, u: &User, info: &RequestInfo, why: &str) {
    tracing::warn!(event = "auth.second_factor_failed", user = %u.username, ip = %info.ip, reason = why, "second factor rejected");
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action: "LOGIN_2FA",
            outcome: "FAIL",
            details: Some(why.into()),
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
}

// ---- account page ----

pub struct PasskeyRow {
    pub id: String,
    pub name: String,
    pub created: String,
    pub last_used: String,
}

pub struct Enrolment {
    sealed: String,
    qr: String,
    key: String,
}

#[derive(Template)]
#[template(path = "account_security.html")]
struct SecurityPage {
    nav: Nav,
    totp_since: Option<String>,
    recovery_left: i64,
    passkeys: Vec<PasskeyRow>,
    enrol: Option<Enrolment>,
    codes: Vec<String>,
    sso: bool,
    /// "totp", "password", "ldap" or "sso": what changing passkeys asks for
    /// again; "" while a recent confirmation covers it.
    proof: &'static str,
    confirm: ConfirmView,
    sessions: Vec<super::sessions::Row>,
}

pub(crate) async fn security(
    st: &AppState,
    s: &Session,
    u: &User,
    error: Option<String>,
    success: Option<String>,
    enrol: Option<Enrolment>,
    codes: Vec<String>,
) -> Response {
    let mut nav = Nav::new("security", s, u);
    nav.error = error.or(nav.error);
    nav.success = success.or(nav.success);
    let totp = st.db.totp(&u.id).await.ok().flatten();
    let recovery_left = st.db.recovery_codes_left(&u.id).await.unwrap_or(0);
    let passkeys = st
        .db
        .list_passkeys(&u.id)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|k| PasskeyRow {
            id: k.id,
            name: k.name,
            created: super::admin::fmt_ts(k.created_at),
            last_used: k
                .last_used_at
                .map_or_else(|| "never".into(), super::admin::fmt_ts),
        })
        .collect();
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &SecurityPage {
            nav,
            totp_since: totp.map(|t| super::admin::fmt_ts(t.created_at)),
            recovery_left,
            passkeys,
            enrol,
            codes,
            sso: u.is_external() && st.ldap.is_none(),
            proof: if is_confirmed(st, s) {
                ""
            } else {
                proof_kind(st, u).await
            },
            confirm: confirm_view(st, s, u, "/account/security").await,
            sessions: super::sessions::rows(st, s).await,
        },
    )
}

#[derive(Deserialize)]
struct SecurityQuery {
    enrol: Option<String>,
}

async fn security_page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    axum::extract::Query(q): axum::extract::Query<SecurityQuery>,
) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let error = q.enrol.is_some().then(|| {
        "Admins must use two-factor sign-in here. Set up an authenticator app or a passkey to continue.".to_owned()
    });
    security(&st, &s, &u, error, None, None, Vec::new()).await
}

const CONFIRM_FIRST: &str = "Confirm it's you first, then try again.";

#[derive(Deserialize)]
struct LangForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    lang: String,
}

/// Remembers the language in a cookie; an empty or unknown choice goes back to the browser's.
async fn set_language(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    Form(f): Form<LangForm>,
) -> Response {
    if let Err(r) = signed_in(auth, f.csrf.as_deref()) {
        return r;
    }
    let (value, age) = match crate::i18n::known(&f.lang) {
        Some(code) => (code, 31_536_000),
        None => ("", 0),
    };
    let cookie = format!(
        "{}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={age}{}",
        crate::i18n::COOKIE,
        if st.live().cookie_secure {
            "; Secure"
        } else {
            ""
        }
    );
    (
        [(header::SET_COOKIE, cookie)],
        Redirect::to("/account/security"),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CsrfForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    code: String,
    #[serde(default)]
    sealed: String,
}

pub(super) fn signed_in(auth: Auth, csrf_value: Option<&str>) -> Result<(Session, User), Response> {
    let (s, u) = auth.require(Role::Viewer)?;
    if !csrf::token_ok(&s.csrf_token, csrf_value) {
        return Err(error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        ));
    }
    Ok((s, u))
}

async fn setup(State(st): State<Arc<AppState>>, auth: Auth, Form(f): Form<CsrfForm>) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // A stolen session must not enrol its own seed (sa2).
    if !is_confirmed(&st, &s) {
        return security(
            &st,
            &s,
            &u,
            Some(CONFIRM_FIRST.into()),
            None,
            None,
            Vec::new(),
        )
        .await;
    }
    let secret = totp::new_secret();
    // The candidate seed rides in the form, sealed to this user, until confirmed.
    let sealed = match st.sealer.seal(&secret, &format!("enrol:{}", u.id)) {
        Ok(x) => x,
        Err(e) => {
            tracing::error!(event = "secret_key.unavailable", error = %e, "cannot use the secret key");
            return security(&st, &s, &u, Some("The server cannot store secrets: check SECRET_KEY_FILE or that DATA_DIR is writable.".into()), None, None, Vec::new()).await;
        }
    };
    let uri = totp::otpauth_uri(ISSUER, &u.username, &secret);
    let enrol = Enrolment {
        sealed,
        qr: totp::qr_data_uri(&uri).unwrap_or_default(),
        key: totp::base32(&secret)
            .as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(" "),
    };
    security(&st, &s, &u, None, None, Some(enrol), Vec::new()).await
}

async fn audit_user(
    st: &AppState,
    u: &User,
    info: &RequestInfo,
    action: &'static str,
    details: Option<String>,
) {
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action,
            outcome: "OK",
            details,
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
}

fn recovery_set() -> (Vec<String>, Vec<String>) {
    let codes = totp::new_recovery_codes();
    let hashes = codes
        .iter()
        .map(|c| hash_secret(&totp::normalize_recovery(c)))
        .collect();
    (codes, hashes)
}

async fn enable(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // A second seed would replace the first without proving it; turn the old one off first.
    if st.db.totp(&u.id).await.ok().flatten().is_some() {
        return security(
            &st,
            &s,
            &u,
            Some("An authenticator app is already set up. Turn it off first.".into()),
            None,
            None,
            Vec::new(),
        )
        .await;
    }
    if !is_confirmed(&st, &s) {
        return security(
            &st,
            &s,
            &u,
            Some(CONFIRM_FIRST.into()),
            None,
            None,
            Vec::new(),
        )
        .await;
    }
    let Ok(secret) = st.sealer.open(&f.sealed, &format!("enrol:{}", u.id)) else {
        return security(
            &st,
            &s,
            &u,
            Some("Setup expired. Start again.".into()),
            None,
            None,
            Vec::new(),
        )
        .await;
    };
    let now = crate::db::now_ms() / 1000;
    let Some(step) = totp::verify(&secret, &f.code, 0, now) else {
        // Show the same QR again so the user can retry.
        let uri = totp::otpauth_uri(ISSUER, &u.username, &secret);
        let enrol = Enrolment {
            sealed: f.sealed.clone(),
            qr: totp::qr_data_uri(&uri).unwrap_or_default(),
            key: totp::base32(&secret),
        };
        return security(
            &st,
            &s,
            &u,
            Some("That code did not match. Check the time on your phone and try again.".into()),
            None,
            Some(enrol),
            Vec::new(),
        )
        .await;
    };
    let Ok(stored) = st.sealer.seal(&secret, &format!("totp:{}", u.id)) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let (codes, hashes) = recovery_set();
    if st
        .db
        .enable_totp(&u.id, &stored, step, &hashes)
        .await
        .is_err()
    {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    tracing::info!(event = "auth.totp_enabled", user = %u.username, "two-factor sign-in turned on");
    audit_user(&st, &u, &info, "MFA_ENABLE", Some("totp".into())).await;
    security(
        &st,
        &s,
        &u,
        None,
        Some(
            "Two-factor sign-in is on. Save these recovery codes now; they are shown once.".into(),
        ),
        None,
        codes,
    )
    .await
}

async fn disable(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if checked_code(&st, &u, &info, &f.code).await.is_none() {
        return security(
            &st,
            &s,
            &u,
            Some(
                "Enter a current code from your app, or a recovery code, to turn this off.".into(),
            ),
            None,
            None,
            Vec::new(),
        )
        .await;
    }
    if st.db.disable_totp(&u.id).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    tracing::warn!(event = "auth.totp_disabled", user = %u.username, "two-factor sign-in turned off");
    audit_user(&st, &u, &info, "MFA_DISABLE", Some("totp".into())).await;
    security(
        &st,
        &s,
        &u,
        None,
        Some("Authenticator app removed.".into()),
        None,
        Vec::new(),
    )
    .await
}

async fn new_recovery(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if st.db.totp(&u.id).await.ok().flatten().is_none()
        || checked_code(&st, &u, &info, &f.code).await != Some("totp")
    {
        return security(
            &st,
            &s,
            &u,
            Some("Enter a current code from your authenticator app.".into()),
            None,
            None,
            Vec::new(),
        )
        .await;
    }
    let (codes, hashes) = recovery_set();
    if st.db.replace_recovery_codes(&u.id, &hashes).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    audit_user(&st, &u, &info, "MFA_RECOVERY_CODES", None).await;
    security(
        &st,
        &s,
        &u,
        None,
        Some("New recovery codes; the old ones no longer work.".into()),
        None,
        codes,
    )
    .await
}

async fn admin_reset(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<CsrfForm>,
) -> Response {
    let (s, me) = match super::admin::admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !is_confirmed(&st, &s) {
        return super::admin::users_result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None).await;
    }
    let Ok(Some(target)) = st.db.user_by_id(&id).await else {
        return Redirect::to("/admin/users").into_response();
    };
    if st.db.clear_mfa(&target.id).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    let _ = st.db.delete_user_sessions(&target.id).await;
    tracing::warn!(event = "auth.mfa_reset", user = %target.username, by = %me.username, "second factors removed by an admin");
    super::admin::audit(&st, &me, &info, "MFA_RESET", target.username.clone()).await;
    Redirect::to("/admin/users").into_response()
}
