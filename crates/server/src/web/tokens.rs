//! Admin page for API tokens. The secret is shown once, right after creation.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post};

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::cases::HostId;
use crate::db::endpoints::Endpoint;
use crate::db::now_ms;
use crate::db::sessions::Session;
use crate::db::tokens::{ASSISTANT_SCOPES, INCIDENTS, INCIDENTS_DAYS, NewToken, SCOPES};
use crate::db::users::User;

const CONFIRM_FIRST: &str = "Confirm it's you first, then issue the token.";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/api-tokens", get(page).post(create))
        .route("/admin/api-tokens/{id}/revoke", post(revoke))
}

pub struct TokenRow {
    id: i64,
    label: String,
    prefix: String,
    scopes: String,
    limits: String,
    created: String,
    expires: String,
    last_used: String,
    state: &'static str,
    /// Why an unexpired token is refused (its creator), or empty.
    why: &'static str,
}

#[derive(Template)]
#[template(path = "admin_tokens.html")]
struct TokensPage {
    nav: Nav,
    tokens: Vec<TokenRow>,
    endpoints: Vec<Endpoint>,
    scopes: [&'static str; 10],
    hosts: Vec<HostId>,
    roots: String,
    secret: Option<String>,
    confirm: super::mfa::ConfirmView,
    idle_days: u32,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(&st, &s, &u, Nav::new("tokens", &s, &u), None).await
}

/// Every host under the id and name it has now, this server first; deleted agents last.
async fn hosts(st: &AppState) -> Result<Vec<HostId>, crate::db::DbError> {
    let here = crate::canary::hostname();
    let mut out = vec![HostId {
        id: st.db.host_id(None, &here).await?,
        agent_id: Some(0),
        name: here,
    }];
    for a in st.db.list_agents().await? {
        out.push(HostId {
            id: st.db.host_id(Some(a.id), &a.name).await?,
            agent_id: Some(a.id),
            name: a.name,
        });
    }
    let gone = st.db.host_ids().await?;
    out.extend(gone.into_iter().filter(|h| h.agent_id.is_none()));
    Ok(out)
}

async fn show(st: &AppState, s: &Session, u: &User, nav: Nav, secret: Option<String>) -> Response {
    let (Ok(list), Ok(endpoints), Ok(hosts)) = (
        st.db.list_tokens().await,
        st.db.list_endpoints().await,
        hosts(st).await,
    ) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let now = now_ms();
    let names = |ids: &[i64]| {
        ids.iter()
            .map(|id| {
                endpoints
                    .iter()
                    .find(|e| e.id == *id)
                    .map_or_else(|| format!("#{id}"), |e| e.name.clone())
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut tokens = Vec::with_capacity(list.len());
    for t in &list {
        // A live token whose creator no longer vouches for it is refused; say why.
        let stale = if t.active(now) {
            crate::api::creator_problem(st, t).await
        } else {
            None
        };
        tokens.push({
            let mut limits = Vec::new();
            if let Some(ids) = &t.endpoint_ids {
                limits.push(format!("endpoints: {}", names(ids)));
            }
            if let Some(r) = &t.path_roots {
                limits.push(format!("paths: {}", r.join(", ")));
            }
            if let Some(ids) = &t.host_ids {
                let l: Vec<&str> = ids
                    .iter()
                    .map(|id| {
                        hosts
                            .iter()
                            .find(|h| h.id == *id)
                            .map_or(id.as_str(), |h| h.name.as_str())
                    })
                    .collect();
                limits.push(format!("hosts: {}", l.join(", ")));
            }
            if let Some(l) = &t.allow_from {
                limits.push(format!("only from: {}", l.join(", ")));
            }
            TokenRow {
                id: t.id,
                label: t.label.clone(),
                prefix: t.prefix.clone(),
                scopes: t.scopes.join(" "),
                limits: limits.join("; "),
                created: format!(
                    "{} by {}",
                    fmt_ts(t.created_at),
                    t.created_by.as_deref().unwrap_or("?")
                ),
                expires: t.expires_at.map_or_else(|| "never".into(), fmt_ts),
                last_used: t.last_used_at.map_or_else(|| "never".into(), fmt_ts),
                state: if t.revoked_at.is_some() {
                    "revoked"
                } else if !t.active(now) {
                    "expired"
                } else if stale.is_some() {
                    "inactive"
                } else {
                    "active"
                },
                why: stale.unwrap_or_default(),
            }
        });
    }
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &TokensPage {
            nav,
            tokens,
            endpoints,
            scopes: SCOPES,
            hosts: hosts.into_iter().filter(|h| h.agent_id.is_some()).collect(),
            roots: st
                .cfg
                .scan_roots
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            secret,
            confirm: super::mfa::confirm_view(st, s, u, "/admin/api-tokens").await,
            idle_days: st.live().sso_token_idle_days,
        },
    )
}

async fn result(
    st: &AppState,
    s: &Session,
    me: &User,
    error: Option<String>,
    success: Option<String>,
    secret: Option<String>,
) -> Response {
    // A new secret is shown once, on this response; it is never kept for a redirect.
    if secret.is_none() {
        return super::ux::back(s, "/admin/api-tokens", error, success);
    }
    let mut nav = Nav::new("tokens", s, me);
    nav.error = error;
    nav.success = success;
    show(st, s, me, nav, secret).await
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    // A list of pairs keeps repeated keys (`scope=a&scope=b`).
    Form(f): Form<Vec<(String, String)>>,
) -> Response {
    let get1 = |k: &str| f.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let (s, me) = match admin_post(auth, get1("_csrf").as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // A new credential needs a fresh "Confirm it's you" (step-up).
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    // The assistant preset ignores the ticked scopes and path roots: read-only, nothing else.
    let assistant = get1("preset").as_deref() == Some("assistant");
    // The Responder preset too: it reads cases, always expires, and can do nothing else.
    let responder = get1("preset").as_deref() == Some("responder");
    let mut label = get1("label").unwrap_or_default();
    if (assistant || responder) && label.trim().is_empty() {
        label = if assistant { "assistant" } else { "responder" }.into();
    }
    let scopes: Vec<String> = if assistant {
        ASSISTANT_SCOPES.iter().map(|s| (*s).to_owned()).collect()
    } else if responder {
        vec![INCIDENTS.to_owned()]
    } else {
        f.iter()
            .filter(|(k, _)| k == "scope")
            .map(|(_, v)| v.clone())
            .collect()
    };
    let mut endpoint_ids = Vec::new();
    for (_, v) in f.iter().filter(|(k, _)| k == "endpoint" && !responder) {
        match v.parse::<i64>() {
            Ok(id) => endpoint_ids.push(id),
            Err(_) => {
                return result(&st, &s, &me, Some("Unknown endpoint.".into()), None, None).await;
            }
        }
    }
    let list = |k: &str| -> Vec<String> {
        get1(k)
            .unwrap_or_default()
            .split([',', '\n'])
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect()
    };
    let roots = if assistant || responder {
        Vec::new()
    } else {
        list("roots")
    };
    let from = list("from");
    let host_ids: Vec<String> = f
        .iter()
        .filter(|(k, _)| k == "host" && !assistant)
        .map(|(_, v)| v.clone())
        .collect();
    let expires_at = match get1("days").as_deref().map(str::trim) {
        None | Some("") | Some("0") if responder => Some(now_ms() + INCIDENTS_DAYS * 86_400_000),
        None | Some("") | Some("0") => None,
        Some(d) => match d.parse::<i64>() {
            Ok(n) if (1..=3650).contains(&n) => Some(now_ms() + n * 86_400_000),
            _ => {
                return result(
                    &st,
                    &s,
                    &me,
                    Some("Expiry is 1 to 3650 days, or empty for never.".into()),
                    None,
                    None,
                )
                .await;
            }
        },
    };
    let some = |l: &'_ [String]| (!l.is_empty()).then(|| l.to_vec());
    let (roots, from, host_ids) = (some(&roots), some(&from), some(&host_ids));
    let new = NewToken {
        label: label.trim(),
        scopes: &scopes,
        endpoint_ids: (!endpoint_ids.is_empty()).then_some(endpoint_ids.as_slice()),
        path_roots: roots.as_deref(),
        host_ids: host_ids.as_deref(),
        allow_from: from.as_deref(),
        created_by: &me.username,
        expires_at,
    };
    if let Err(m) = crate::api::validate_token(&st, &new).await {
        return result(&st, &s, &me, Some(m), None, None).await;
    }
    match st.db.create_token(new).await {
        Ok((secret, t)) => {
            audit(
                &st,
                &me,
                &info,
                "TOKEN_CREATE",
                format!("{} ({})", t.label, t.prefix),
            )
            .await;
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!(
                    "Created {}. Copy the secret now; it is not shown again.",
                    t.label
                )),
                Some(secret),
            )
            .await
        }
        Err(e) => {
            tracing::error!(error = %e, "token create failed");
            error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.")
        }
    }
}

async fn revoke(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    // A list of pairs keeps repeated keys (`scope=a&scope=b`).
    Form(f): Form<Vec<(String, String)>>,
) -> Response {
    let csrf = f
        .iter()
        .find(|(k, _)| k == "_csrf")
        .map(|(_, v)| v.as_str());
    let (s, me) = match admin_post(auth, csrf) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let revoked = match id.parse::<i64>() {
        Ok(n) => st.db.revoke_token(n).await.unwrap_or(false),
        Err(_) => false,
    };
    if !revoked {
        return result(
            &st,
            &s,
            &me,
            Some("No such active token.".into()),
            None,
            None,
        )
        .await;
    }
    audit(&st, &me, &info, "TOKEN_REVOKE", id.clone()).await;
    result(&st, &s, &me, None, Some("Token revoked.".into()), None).await
}
