//! Passkey ceremonies: add one on the account page, sign in with one
//! (no password), or use one as the second step after a password.

use std::sync::Arc;

use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use super::session::{Auth, cookie};
use super::{RequestInfo, csrf};
use crate::app::AppState;
use crate::auth::Role;
use crate::auth::webauthn::{self, b64u, unb64u};
use crate::db::audit::AuditEntry;
use crate::db::passkeys::MAX_PASSKEYS;
use crate::db::users::User;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/account/passkeys/options", post(register_options))
        .route("/account/passkeys", post(register))
        .route("/account/passkeys/{id}/delete", post(remove))
        .route("/login/passkey/options", post(login_options))
        .route("/login/passkey", post(login))
        .route("/integrity/confirm/options", post(stepup_options))
        .route("/integrity/confirm", post(stepup))
}

/// (origin, relying-party id): PUBLIC_URL when set, otherwise the Host the browser used.
pub fn relying_party(st: &AppState, h: &HeaderMap) -> Option<(String, String)> {
    if let Some(u) = &st.cfg.public_url {
        let host = u.host_str()?.to_owned();
        return Some((u.origin().ascii_serialization(), host));
    }
    let host = h.get(header::HOST)?.to_str().ok()?;
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
    {
        return None;
    }
    let scheme = if st.cfg.tls_enabled() || super::session::forwarded_https(st, h) {
        "https"
    } else {
        "http"
    };
    let name = if host.starts_with('[') {
        host.split(']').next().map(|s| format!("{s}]"))?
    } else {
        host.rsplit_once(':').map_or(host, |(n, _)| n).to_owned()
    };
    Some((format!("{scheme}://{host}"), name))
}

pub(super) fn jerr(status: StatusCode, msg: &str) -> Response {
    (
        status,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "error": msg })),
    )
        .into_response()
}

pub(super) fn jok(v: serde_json::Value) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], Json(v)).into_response()
}

#[derive(Deserialize)]
struct CsrfJson {
    #[serde(default)]
    csrf: String,
    /// Current password or authenticator code; see `mfa::prove`.
    #[serde(default)]
    proof: String,
}

async fn register_options(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Json(b): Json<CsrfJson>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Viewer) else {
        return jerr(StatusCode::UNAUTHORIZED, "Sign in again.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let Some((_, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let existing = st.db.list_passkeys(&u.id).await.unwrap_or_default();
    if i64::try_from(existing.len()).unwrap_or(i64::MAX) >= MAX_PASSKEYS {
        return jerr(StatusCode::BAD_REQUEST, "At most 10 passkeys per account.");
    }
    // The challenge is only handed out after this, so a stolen session cannot enrol its own key.
    if let Err(m) = super::mfa::prove(&st, &s, &u, &info, &b.proof).await {
        return jerr(StatusCode::FORBIDDEN, m);
    }
    let Ok((handle, challenge)) = st.db.create_challenge("register", Some(&u.id)).await else {
        return jerr(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    jok(json!({
        "handle": handle,
        "publicKey": {
            "challenge": challenge,
            "rp": { "id": rp_id, "name": "Palisade" },
            "user": { "id": b64u(u.id.as_bytes()), "name": u.username, "displayName": u.username },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": webauthn::ALG_ES256 },
                { "type": "public-key", "alg": webauthn::ALG_EDDSA },
                { "type": "public-key", "alg": webauthn::ALG_RS256 }
            ],
            "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
            "excludeCredentials": existing.iter().map(|k| json!({ "type": "public-key", "id": k.cred_id })).collect::<Vec<_>>(),
            "attestation": "none",
            "timeout": 120000
        }
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterBody {
    #[serde(default)]
    csrf: String,
    handle: String,
    #[serde(default)]
    name: String,
    client_data_json: String,
    attestation_object: String,
}

async fn register(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Json(b): Json<RegisterBody>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Viewer) else {
        return jerr(StatusCode::UNAUTHORIZED, "Sign in again.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let Ok(Some(ch)) = st.db.take_challenge(&b.handle).await else {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    };
    if ch.purpose != "register" || ch.user_id.as_deref() != Some(u.id.as_str()) {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    }
    let Some((origin, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let (Ok(cd), Ok(att)) = (unb64u(&b.client_data_json), unb64u(&b.attestation_object)) else {
        return jerr(
            StatusCode::BAD_REQUEST,
            "The browser sent an unreadable answer.",
        );
    };
    let reg = match webauthn::verify_registration(&cd, &att, &ch.challenge, &origin, &rp_id) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(event = "auth.passkey_rejected", user = %u.username, reason = %e, "passkey registration rejected");
            return jerr(
                StatusCode::BAD_REQUEST,
                "The passkey could not be verified.",
            );
        }
    };
    let name: String = b
        .name
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let name = if name.is_empty() {
        "Passkey".to_owned()
    } else {
        name
    };
    if st
        .db
        .add_passkey(&u.id, &reg.cred_id, &name, &reg.public_key, reg.sign_count)
        .await
        .is_err()
    {
        return jerr(StatusCode::CONFLICT, "That passkey is already registered.");
    }
    tracing::info!(event = "auth.passkey_added", user = %u.username, name = %name, "passkey added");
    st.db
        .audit(AuditEntry {
            username: Some(u.username.clone()),
            action: "PASSKEY_ADD",
            outcome: "OK",
            details: Some(name),
            transport: Some("UI"),
            ip: Some(info.ip.to_string()),
            user_agent: info.user_agent.clone(),
            ..Default::default()
        })
        .await;
    jok(json!({ "redirect": "/account/security" }))
}

#[derive(Deserialize)]
struct RemoveForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    proof: String,
}

async fn remove(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<RemoveForm>,
) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return super::error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    if let Err(m) = super::mfa::prove(&st, &s, &u, &info, &f.proof).await {
        return super::mfa::security(&st, &s, &u, Some(m.to_owned()), None, None, Vec::new()).await;
    }
    let removed = st.db.delete_passkey(&u.id, &id).await.unwrap_or(false);
    if removed {
        tracing::warn!(event = "auth.passkey_removed", user = %u.username, "passkey removed");
        st.db
            .audit(AuditEntry {
                username: Some(u.username.clone()),
                action: "PASSKEY_DELETE",
                outcome: "OK",
                transport: Some("UI"),
                ip: Some(info.ip.to_string()),
                user_agent: info.user_agent.clone(),
                ..Default::default()
            })
            .await;
    }
    let msg = if removed {
        "Passkey removed."
    } else {
        "Unknown passkey."
    };
    super::mfa::security(
        &st,
        &s,
        &u,
        (!removed).then(|| msg.to_owned()),
        removed.then(|| msg.to_owned()),
        None,
        Vec::new(),
    )
    .await
}

#[derive(Deserialize)]
struct LoginOptionsBody {
    /// "login" (no password) or "second" (after a password).
    #[serde(default)]
    mode: String,
}

async fn login_options(
    State(st): State<Arc<AppState>>,
    info: RequestInfo,
    headers: HeaderMap,
    Json(b): Json<LoginOptionsBody>,
) -> Response {
    if !st
        .passkey_challenges
        .allow(&crate::auth::lockout::ip_key(info.ip).to_string())
    {
        return jerr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again in a minute.",
        );
    }
    let Some((_, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let (purpose, user_id, allow) = if b.mode == "second" {
        let Some(p) = pending(&st, &headers).await else {
            return jerr(StatusCode::UNAUTHORIZED, "Sign in again.");
        };
        let keys = st.db.list_passkeys(&p.user_id).await.unwrap_or_default();
        let allow: Vec<_> = keys
            .iter()
            .map(|k| json!({ "type": "public-key", "id": k.cred_id }))
            .collect();
        ("second", Some(p.user_id), allow)
    } else {
        ("login", None, Vec::new())
    };
    let Ok((handle, challenge)) = st.db.create_challenge(purpose, user_id.as_deref()).await else {
        return jerr(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    jok(json!({
        "handle": handle,
        "publicKey": {
            "challenge": challenge,
            "rpId": rp_id,
            "allowCredentials": allow,
            "userVerification": "required",
            "timeout": 120000
        }
    }))
}

async fn pending(st: &AppState, h: &HeaderMap) -> Option<crate::db::mfa::Pending> {
    let raw = cookie(h, super::mfa::MFA_COOKIE)?;
    st.db.mfa_pending(&raw).await.ok()?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LoginBody {
    handle: String,
    id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    #[serde(default)]
    user_handle: Option<String>,
}

async fn login(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Json(b): Json<LoginBody>,
) -> Response {
    let fail = |why: &'static str| {
        let ip = info.ip;
        async move {
            tracing::warn!(event = "auth.passkey_failed", ip = %ip, reason = why, "passkey sign-in rejected");
            jerr(StatusCode::UNAUTHORIZED, "That passkey was not accepted.")
        }
    };
    // A passkey sign-in names no account, so failures count against the address only (sa3).
    if st.lockout.check_ip(info.ip).is_err() {
        return jerr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again later.",
        );
    }
    let Ok(Some(ch)) = st.db.take_challenge(&b.handle).await else {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    };
    let Some((origin, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let Ok(Some(key)) = st.db.passkey_by_cred(&b.id).await else {
        let _ = st.lockout.fail_ip(info.ip);
        return fail("unknown credential").await;
    };
    if let Some(h) = &b.user_handle
        && unb64u(h).ok().as_deref() != Some(key.user_id.as_bytes())
    {
        let _ = st.lockout.fail_ip(info.ip);
        return fail("user handle mismatch").await;
    }
    let second = ch.purpose == "second";
    if second && ch.user_id.as_deref() != Some(key.user_id.as_str()) {
        return fail("passkey of another user").await;
    }
    if !second && ch.purpose != "login" {
        return fail("wrong challenge").await;
    }
    let (Ok(cd), Ok(ad), Ok(sig)) = (
        unb64u(&b.client_data_json),
        unb64u(&b.authenticator_data),
        unb64u(&b.signature),
    ) else {
        return jerr(
            StatusCode::BAD_REQUEST,
            "The browser sent an unreadable answer.",
        );
    };
    let count = match webauthn::verify_assertion(
        &cd,
        &ad,
        &sig,
        &ch.challenge,
        &origin,
        &rp_id,
        &key.public_key,
    ) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(event = "auth.passkey_failed", ip = %info.ip, reason = %e, "passkey signature rejected");
            let _ = st.lockout.fail_ip(info.ip);
            return jerr(StatusCode::UNAUTHORIZED, "That passkey was not accepted.");
        }
    };
    if !st
        .db
        .use_passkey(&key.id, key.sign_count, count)
        .await
        .unwrap_or(false)
    {
        tracing::error!(event = "auth.passkey_cloned", user_id = %key.user_id, "passkey counter went backwards: it may have been copied");
        return jerr(StatusCode::UNAUTHORIZED, "That passkey was not accepted.");
    }
    let Ok(Some(u)) = st.db.user_by_id(&key.user_id).await else {
        return fail("user gone").await;
    };
    if !u.enabled {
        return jerr(StatusCode::FORBIDDEN, "Your account is disabled.");
    }
    // A passwordless sign-in by an SSO or LDAP user asks the provider again,
    // so an account removed, disabled or moved out of its groups there loses
    // access here too (v1-sso-passkey). After a provider sign-in (`second`)
    // that check has just happened.
    let u = if second {
        u
    } else {
        match recheck_external(&st, u, &info).await {
            Ok(u) => u,
            Err(r) => return r,
        }
    };
    let resp = if second {
        let Some(p) = pending(&st, &headers).await else {
            return jerr(StatusCode::UNAUTHORIZED, "Sign in again.");
        };
        if p.user_id != u.id {
            return fail("pending sign-in of another user").await;
        }
        super::mfa::finish(&st, auth, &u, &info, &p, "passkey").await
    } else {
        st.db
            .audit(AuditEntry {
                username: Some(u.username.clone()),
                action: "LOGIN_PASSKEY",
                outcome: "OK",
                transport: Some("UI"),
                ip: Some(info.ip.to_string()),
                user_agent: info.user_agent.clone(),
                ..Default::default()
            })
            .await;
        match super::begin_session(&st, auth, &u, &info, "PASSKEY").await {
            Ok((c, to)) => ([(header::SET_COOKIE, c)], Redirect303(to)).into_response(),
            Err(r) => r,
        }
    };
    // Hand the redirect to the script as JSON, keeping the cookies.
    let (mut parts, _) = resp.into_parts();
    let to = parts
        .headers
        .remove(header::LOCATION)
        .and_then(|v| v.to_str().ok().map(str::to_owned))
        .unwrap_or_else(|| "/dashboard".into());
    parts.status = StatusCode::OK;
    parts.headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    Response::from_parts(
        parts,
        axum::body::Body::from(json!({ "redirect": to }).to_string()),
    )
}

struct Redirect303(&'static str);

impl IntoResponse for Redirect303 {
    fn into_response(self) -> Response {
        axum::response::Redirect::to(self.0).into_response()
    }
}

// ---- step-up: a fresh passkey assertion before a host check that changes a baseline ----

#[derive(Deserialize)]
struct StepupOptionsBody {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    item: String,
    /// The CrowdSec ban form, for `crowdsec.ban`.
    #[serde(default)]
    ban: Option<BanBody>,
}

#[derive(Deserialize, Default)]
struct BanBody {
    #[serde(default)]
    value: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    duration: String,
    #[serde(default)]
    custom: String,
    #[serde(default)]
    reason: String,
}

async fn stepup_options(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Json(mut b): Json<StepupOptionsBody>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Admin) else {
        return jerr(StatusCode::FORBIDDEN, "Admins only.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let quarantine = [crate::quarantine::RESTORE, crate::quarantine::DELETE]
        .into_iter()
        .find(|a| *a == b.action);
    use crate::crowdsec::{BAN, UNBAN, UNBAN_ALL};
    let crowdsec = [BAN, UNBAN, UNBAN_ALL].into_iter().find(|a| *a == b.action);
    let connect = super::crowdsec_connect::STEPUPS
        .into_iter()
        .find(|a| *a == b.action);
    let decoy = (b.action == super::decoys::BAN).then_some(super::decoys::BAN);
    let decoyd = super::decoyd::STEPUPS.into_iter().find(|a| *a == b.action);
    let response = crate::response::STEPUPS
        .into_iter()
        .find(|a| *a == b.action);
    let Some(act_name) = crate::hostchecks::action(&b.action)
        .filter(|a| a.passkey)
        .map(|a| a.name)
        .or(quarantine)
        .or(crowdsec)
        .or(connect)
        .or(decoy)
        .or(decoyd)
        .or(response)
    else {
        return jerr(StatusCode::BAD_REQUEST, "Unknown action.");
    };
    if quarantine.is_some() && (b.item.is_empty() || b.item.len() > 64) {
        return jerr(StatusCode::BAD_REQUEST, "Unknown item.");
    }
    let mut ban = None;
    if let Some(a) = crowdsec {
        if let Err(m) = super::crowdsec::editable(&st) {
            return jerr(StatusCode::FORBIDDEN, &m);
        }
        match a {
            BAN => {
                let f = b.ban.take().unwrap_or_default();
                let duration = if f.custom.trim().is_empty() {
                    &f.duration
                } else {
                    &f.custom
                };
                match crate::crowdsec::check_ban(
                    &f.value,
                    &f.kind,
                    duration,
                    &f.reason,
                    Some(info.ip),
                ) {
                    Ok(x) => {
                        if let Err(m) = super::crowdsec::guard(&st, &x).await {
                            return jerr(StatusCode::BAD_REQUEST, &m);
                        }
                        ban = Some(x);
                    }
                    Err(m) => return jerr(StatusCode::BAD_REQUEST, &m),
                }
            }
            UNBAN if b.item.parse::<i64>().is_err() => {
                return jerr(StatusCode::BAD_REQUEST, "Unknown item.");
            }
            UNBAN_ALL if b.item.trim().is_empty() || b.item.len() > 64 => {
                return jerr(StatusCode::BAD_REQUEST, "Unknown item.");
            }
            _ => {}
        }
    }
    if let Some(a) = connect {
        // The address comes from a form, as a ban's does.
        b.item = b.ban.take().unwrap_or_default().value;
        if let Err(m) = super::crowdsec_connect::check_stepup(&st, a, &b.item) {
            return jerr(StatusCode::BAD_REQUEST, &m);
        }
    }
    if decoy.is_some()
        && let Err(m) = super::decoys::check_trip_ban(&st, &b.item, info.ip).await
    {
        return jerr(StatusCode::BAD_REQUEST, &m);
    }
    if let Some(a) = decoyd
        && let Err(m) = super::decoyd::check_stepup(&st, a, &b.item).await
    {
        return jerr(StatusCode::BAD_REQUEST, &m);
    }
    if let Some(a) = response
        && let Err(m) = super::response::check_stepup(&st, a, &b.item, info.ip).await
    {
        return jerr(StatusCode::BAD_REQUEST, &m);
    }
    if act_name.starts_with("firewall.") && !st.advanced() {
        return jerr(StatusCode::FORBIDDEN, super::settings::ADVANCED_OFF);
    }
    let host = match super::integrity::parse_host(&st, &b.host).await {
        Ok(h) => h,
        Err(m) => return jerr(StatusCode::BAD_REQUEST, &m),
    };
    if act_name == crate::hostchecks::ACCEPT_UPDATES
        && let Err(m) = super::integrity::check_updates(&st, host, &b.item).await
    {
        return jerr(StatusCode::BAD_REQUEST, &m);
    }
    let Some((_, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let keys = st.db.list_passkeys(&u.id).await.unwrap_or_default();
    if keys.is_empty() {
        return jerr(
            StatusCode::BAD_REQUEST,
            "This needs a passkey. Add one under Account first.",
        );
    }
    let Ok((handle, challenge)) = st.db.create_challenge("stepup", Some(&u.id)).await else {
        return jerr(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    if let Ok(mut g) = st.stepups.lock() {
        let now = crate::db::now_ms();
        g.retain(|_, v| v.expires > now);
        if g.len() > 1000 {
            return jerr(StatusCode::TOO_MANY_REQUESTS, "Try again in a minute.");
        }
        g.insert(
            handle.clone(),
            crate::app::Stepup {
                user_id: u.id.clone(),
                host,
                action: act_name,
                item: b.item.clone(),
                ban,
                expires: now + 120_000,
            },
        );
    }
    jok(json!({
        "handle": handle,
        "publicKey": {
            "challenge": challenge,
            "rpId": rp_id,
            "allowCredentials": keys.iter().map(|k| json!({ "type": "public-key", "id": k.cred_id })).collect::<Vec<_>>(),
            "userVerification": "required",
            "timeout": 120000
        }
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StepupBody {
    #[serde(default)]
    csrf: String,
    handle: String,
    id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

async fn stepup(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Json(b): Json<StepupBody>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Admin) else {
        return jerr(StatusCode::FORBIDDEN, "Admins only.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let key = format!("2fa:{}", u.id);
    if st.mfa_lockout.check(&key, info.ip).is_err() {
        return jerr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again later.",
        );
    }
    let pending = st.stepups.lock().ok().and_then(|mut g| g.remove(&b.handle));
    let (Ok(Some(ch)), Some(p)) = (st.db.take_challenge(&b.handle).await, pending) else {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    };
    if ch.purpose != "stepup"
        || ch.user_id.as_deref() != Some(u.id.as_str())
        || p.user_id != u.id
        || p.expires <= crate::db::now_ms()
    {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    }
    let Some((origin, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let reject = |why: String| {
        tracing::warn!(event = "auth.stepup_failed", user = %u.username, ip = %info.ip, reason = %why, "passkey confirmation rejected");
        let _ = st.mfa_lockout.fail(&key, info.ip);
        jerr(StatusCode::UNAUTHORIZED, "That passkey was not accepted.")
    };
    let pk = match st.db.passkey_by_cred(&b.id).await {
        Ok(Some(k)) if k.user_id == u.id => k,
        _ => return reject("not one of this user's passkeys".into()),
    };
    let (Ok(cd), Ok(ad), Ok(sig)) = (
        unb64u(&b.client_data_json),
        unb64u(&b.authenticator_data),
        unb64u(&b.signature),
    ) else {
        return jerr(
            StatusCode::BAD_REQUEST,
            "The browser sent an unreadable answer.",
        );
    };
    let count = match webauthn::verify_assertion(
        &cd,
        &ad,
        &sig,
        &ch.challenge,
        &origin,
        &rp_id,
        &pk.public_key,
    ) {
        Ok(c) => c,
        Err(e) => return reject(e.to_string()),
    };
    if !st
        .db
        .use_passkey(&pk.id, pk.sign_count, count)
        .await
        .unwrap_or(false)
    {
        tracing::error!(event = "auth.passkey_cloned", user_id = %u.id, "passkey counter went backwards: it may have been copied");
        return reject("counter went backwards".into());
    }
    st.mfa_lockout.success(&key, info.ip);
    if p.action == crate::quarantine::RESTORE || p.action == crate::quarantine::DELETE {
        let r = crate::quarantine::confirm(&st, p.action, &p.item, &u.username).await;
        if r.is_ok() {
            let what = if p.action == crate::quarantine::RESTORE {
                "QUARANTINE_RESTORE"
            } else {
                "QUARANTINE_DELETE"
            };
            super::admin::audit(&st, &u, &info, what, p.item.clone()).await;
        }
        return match r {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if super::decoyd::STEPUPS.contains(&p.action) {
        return match super::decoyd::confirm(&st, &u, &info, p.action, &p.item).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if crate::response::STEPUPS.contains(&p.action) {
        return match super::response::confirm(&st, &u, &info, p.action, &p.item).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if p.action == super::decoys::BAN {
        return match super::decoys::confirm_ban(&st, &u, &info, &p.item).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if super::crowdsec_connect::STEPUPS.contains(&p.action) {
        return match super::crowdsec_connect::confirm(&st, &u, &info, p.action, &p.item).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if p.action.starts_with("crowdsec.") {
        return match super::crowdsec::confirm(&st, &u, &info, p.action, &p.item, p.ban).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    let Some(act) = crate::hostchecks::action(p.action) else {
        return jerr(StatusCode::BAD_REQUEST, "Unknown action.");
    };
    // Checked again here: the switch may have gone off since the options call.
    if act.name.starts_with("firewall.") && !st.advanced() {
        return jerr(StatusCode::FORBIDDEN, super::settings::ADVANCED_OFF);
    }
    if act.name == "firewall.apply" {
        return match super::firewall::apply_plan(
            &st,
            &u,
            &info,
            p.host,
            super::firewall::request_port(&headers),
        )
        .await
        {
            Ok(msg) => {
                let mut r = jok(json!({ "ok": true, "message": msg, "reload": p.host.is_none() }));
                // The browser's next request must open a new connection to prove it still gets through.
                r.headers_mut().insert(
                    axum::http::header::CONNECTION,
                    axum::http::HeaderValue::from_static("close"),
                );
                r
            }
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    if act.name == "firewall.remove" {
        return match super::firewall::remove_table(&st, &u, &info, p.host).await {
            Ok(msg) => jok(json!({ "ok": true, "message": msg })),
            Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
        };
    }
    match super::integrity::dispatch(&st, &u, &info, p.host, act, &p.item, true).await {
        Ok(msg) => jok(json!({ "ok": true, "message": msg })),
        Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
    }
}

/// For a passwordless passkey sign-in: local users pass as they are; LDAP
/// users are looked up again (role refreshed, refused if gone); SSO users,
/// whose provider cannot be asked without them, sign in there first.
async fn recheck_external(st: &AppState, u: User, info: &RequestInfo) -> Result<User, Response> {
    use crate::auth::external::{ProvisionError, provision};
    let ids = match st.db.identities_of(&u.id).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(event = "auth.passkey_recheck_failed", error = %e, "could not read linked identities");
            return Err(jerr(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in is unavailable right now. Try again shortly.",
            ));
        }
    };
    if ids.is_empty() && !u.is_external() {
        return Ok(u);
    }
    let deny = |why: &'static str, msg: &'static str, status: StatusCode| {
        let username = u.username.clone();
        async move {
            tracing::warn!(event = "auth.passkey_denied", user = %username, ip = %info.ip, reason = why, "passkey sign-in refused after provider check");
            st.db
                .audit(AuditEntry {
                    username: Some(username),
                    action: "LOGIN_PASSKEY",
                    outcome: "DENIED",
                    transport: Some("UI"),
                    ip: Some(info.ip.to_string()),
                    user_agent: info.user_agent.clone(),
                    details: Some(why.into()),
                    ..Default::default()
                })
                .await;
            Err(jerr(status, msg))
        }
    };
    let ldap = ids.iter().find(|(source, _, _)| source == "LDAP");
    let (Some(dir), Some((_, issuer, subject))) = (&st.ldap, ldap) else {
        return deny(
            "provider sign-in required",
            "Sign in with single sign-on first; your passkey is asked for next.",
            StatusCode::FORBIDDEN,
        )
        .await;
    };
    let id = match dir.lookup(issuer, subject).await {
        Ok(Some(id)) => id,
        Ok(None) => {
            return deny(
                "not found in directory",
                "Your directory account was not found. Ask an admin.",
                StatusCode::FORBIDDEN,
            )
            .await;
        }
        Err(e) => {
            tracing::error!(event = "ldap.unavailable", error = ?e, "passkey sign-in could not reach the directory");
            return Err(jerr(
                StatusCode::SERVICE_UNAVAILABLE,
                "The directory could not be reached. Try again shortly.",
            ));
        }
    };
    let Some(role) = dir.role_for(&id.groups) else {
        return deny(
            "no matching group",
            "Your directory account no longer has access. Ask an admin.",
            StatusCode::FORBIDDEN,
        )
        .await;
    };
    match provision(st, &id, role).await {
        Ok(fresh) if fresh.id == u.id => Ok(fresh),
        Ok(_) => {
            deny(
                "directory identity changed",
                "Your directory account changed. Sign in with your directory password.",
                StatusCode::FORBIDDEN,
            )
            .await
        }
        Err(ProvisionError::Disabled) => {
            Err(jerr(StatusCode::FORBIDDEN, "Your account is disabled."))
        }
        Err(ProvisionError::Unavailable) => Err(jerr(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in is unavailable right now. Try again shortly.",
        )),
    }
}
