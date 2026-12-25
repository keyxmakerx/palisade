//! Where the user is signed in (Account page): end one session, every other
//! one, or all of them. Users only ever see and end their own.

use std::sync::Arc;

use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::post;
use serde::Deserialize;

use super::admin::{audit, fmt_ts};
use super::mfa::signed_in;
use super::session::Auth;
use super::{RequestInfo, error_page, signed_out, ux};
use crate::app::AppState;
use crate::db::sessions::{Session, SessionInfo};

const ACCOUNT: &str = "/account/security#sessions";
/// Characters of a session's id hash used to name it in the form.
const HANDLE: usize = 16;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/account/sessions/end", post(end_one))
        .route("/account/sessions/end-others", post(end_others))
        .route("/account/sessions/end-all", post(end_all))
}

/// One row of "Where you're signed in".
pub struct Row {
    pub handle: String,
    pub device: String,
    /// The full user agent, as a tooltip.
    pub agent: String,
    pub ip: String,
    pub signed_in: String,
    pub last_seen: String,
    pub current: bool,
}

fn handle(id_hash: &str) -> &str {
    id_hash.get(..HANDLE).unwrap_or(id_hash)
}

/// "Firefox on Linux" from a user agent, or empty when neither part is known.
fn device(ua: &str) -> String {
    let has = |s: &str| ua.contains(s);
    // Order matters: Edge and Opera also say Chrome, and Chrome also says Safari.
    let browser = [
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
        ("curl/", "curl"),
    ]
    .iter()
    .find(|(k, _)| has(k))
    .map(|(_, n)| *n);
    let os = [
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Windows", "Windows"),
        ("CrOS", "ChromeOS"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(k, _)| has(k))
    .map(|(_, n)| *n);
    match (browser, os) {
        (Some(b), Some(o)) => format!("{b} on {o}"),
        (Some(x), None) | (None, Some(x)) => x.to_owned(),
        (None, None) => String::new(),
    }
}

fn row(i: SessionInfo, me: &Session) -> Row {
    let agent = i.user_agent.unwrap_or_default();
    Row {
        handle: handle(&i.id_hash).to_owned(),
        device: device(&agent),
        agent,
        ip: i.ip.unwrap_or_default(),
        signed_in: fmt_ts(i.created_at),
        last_seen: fmt_ts(i.last_seen_at),
        current: i.id_hash == me.id_hash,
    }
}

/// This user's sessions, this browser's first.
pub async fn rows(st: &AppState, s: &Session) -> Vec<Row> {
    let mut v: Vec<Row> = st
        .db
        .list_user_sessions(&s.user_id, st.live().session_idle_ms())
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|i| row(i, s))
        .collect();
    v.sort_by_key(|r| !r.current);
    v
}

fn failed(e: &crate::db::DbError) -> Response {
    tracing::error!(error = %e, "ending sessions failed");
    error_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Nothing was signed out: the database did not answer. Try again in a minute.",
    )
}

#[derive(Deserialize)]
struct EndForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    session: String,
}

async fn end_one(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<EndForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let list = match st
        .db
        .list_user_sessions(&u.id, st.live().session_idle_ms())
        .await
    {
        Ok(l) => l,
        Err(e) => return failed(&e),
    };
    // Looked up among the user's own sessions, so nobody else's can be named.
    let Some(x) = list
        .into_iter()
        .find(|i| handle(&i.id_hash) == f.session && i.id_hash != s.id_hash)
    else {
        return ux::back(
            &s,
            ACCOUNT,
            None,
            Some("That session had already ended.".into()),
        );
    };
    if let Err(e) = st.db.delete_session_by_hash(&x.id_hash).await {
        return failed(&e);
    }
    let r = row(x, &s);
    let what = [r.device, r.ip]
        .into_iter()
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>()
        .join(", ");
    audit(
        &st,
        &u,
        &info,
        "SESSION_END",
        format!("one session: {what}"),
    )
    .await;
    ux::back(&s, ACCOUNT, None, Some("Signed out that session.".into()))
}

async fn end_others(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<EndForm>,
) -> Response {
    let (s, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let n = match st.db.delete_other_sessions(&u.id, &s.id_hash).await {
        Ok(n) => n,
        Err(e) => return failed(&e),
    };
    audit(
        &st,
        &u,
        &info,
        "SESSION_END",
        format!("{n} other session(s)"),
    )
    .await;
    ux::back(
        &s,
        ACCOUNT,
        None,
        Some("Signed out everywhere else. This browser stays signed in.".into()),
    )
}

async fn end_all(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<EndForm>,
) -> Response {
    let (_, u) = match signed_in(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let n = match st.db.delete_user_sessions(&u.id).await {
        Ok(n) => n,
        Err(e) => return failed(&e),
    };
    audit(&st, &u, &info, "SESSION_END", format!("all {n} session(s)")).await;
    tracing::info!(event = "auth.logout_everywhere", user = %u.username, ip = %info.ip, sessions = n, "signed out everywhere");
    signed_out(&st, &u, "/login?everywhere").await
}

#[cfg(test)]
mod tests {
    use super::device;

    #[test]
    fn devices_are_named_in_plain_words() {
        for (ua, want) in [
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                "Firefox on Linux",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0",
                "Edge on Windows",
            ),
            (
                "Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile/15E148 Safari/604.1",
                "Safari on iPhone",
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Safari/605.1.15",
                "Safari on macOS",
            ),
            ("curl/8.9.1", "curl"),
            ("something else", ""),
        ] {
            assert_eq!(device(ua), want, "{ua}");
        }
    }
}
