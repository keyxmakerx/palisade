//! CrowdSec > Connect: Palisade registers itself with a CrowdSec that already runs, and shows
//! the one command that approves it. Connecting and disconnecting need a passkey, because this
//! server calls the address and would otherwise show what answers there.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit};
use super::session::Auth;
use super::{Nav, RequestInfo, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::crowdsec::{Forward, Status};
use crate::db::users::User;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/crowdsec/connect", get(page))
        .route("/crowdsec/connect/test", post(test))
}

pub const CONNECT: &str = "crowdsec.connect";
pub const DISCONNECT: &str = "crowdsec.disconnect";
/// Actions of this page that need a fresh passkey.
pub const STEPUPS: [&str; 2] = [CONNECT, DISCONNECT];

/// Before the passkey prompt.
pub fn check_stepup(st: &AppState, action: &str, url: &str) -> Result<(), String> {
    match action {
        CONNECT => crate::crowdsec::check_url(st, url).map(|_| ()),
        _ if crate::crowdsec::from_env(&st.cfg) => {
            Err("CROWDSEC_LAPI_URL is set in the environment; remove it there.".into())
        }
        _ => Ok(()),
    }
}

/// After it.
pub async fn confirm(
    st: &AppState,
    me: &User,
    info: &RequestInfo,
    action: &'static str,
    url: &str,
) -> Result<String, String> {
    if action == CONNECT {
        let base = crate::crowdsec::check_url(st, url)?;
        let at = base.as_str().trim_end_matches('/').to_owned();
        let machine = crate::crowdsec::connect(st, base, &me.username).await?;
        audit(
            st,
            me,
            info,
            "CROWDSEC_CONNECT",
            format!("{at} as {machine}"),
        )
        .await;
        return Ok(format!(
            "Registered as {machine}. Now approve it on the CrowdSec host."
        ));
    }
    let machine = crate::crowdsec::disconnect(st).await?;
    audit(st, me, info, "CROWDSEC_DISCONNECT", machine.clone()).await;
    Ok(if machine.is_empty() {
        "Disconnected.".into()
    } else {
        format!(
            "Disconnected. On the CrowdSec host, also run: sudo cscli machines delete {machine}"
        )
    })
}

#[derive(Template)]
#[template(path = "crowdsec_connect.html")]
struct ConnectPage {
    nav: Nav,
    status: Status,
    /// The environment names the LAPI, so this page only tests it.
    from_env: bool,
    alerts: usize,
    active: usize,
    /// The outcome of the test just run: (passed, words).
    tested: Option<(bool, String)>,
    /// For a CrowdSec on the host, when Palisade is in Docker.
    forward: Option<Forward>,
}

#[derive(Deserialize)]
struct PageQuery {
    /// Set by the test's redirect.
    test: Option<String>,
}

/// What the test found, as long as it still holds: the page refreshes itself.
fn tested(now: &Status) -> Option<(bool, String)> {
    if !now.configured {
        return None;
    }
    if now.waiting {
        let t = "CrowdSec answers and knows Palisade, but nobody approved it yet.";
        return Some((false, t.into()));
    }
    Some(match &now.error {
        Some(e) => (false, format!("The test failed: {e}")),
        None if now.up => (
            true,
            "The test passed: Palisade signed in and read the alerts.".into(),
        ),
        None => return None,
    })
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, Query(q): Query<PageQuery>) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let c = &st.crowdsec;
    // The page refreshes itself while it waits, so the approval shows at once.
    if c.status().waiting {
        crate::crowdsec::tick(&st, false).await;
    }
    let status = c.status();
    render(
        StatusCode::OK,
        &ConnectPage {
            nav: Nav::new("crowdsec", &s, &u),
            tested: q.test.and_then(|_| tested(&status)),
            forward: (!status.configured).then(Forward::here).flatten(),
            status,
            from_env: crate::crowdsec::from_env(&st.cfg),
            alerts: c.alerts(0, |_| true).len(),
            active: c.active().len(),
        },
    )
}

#[derive(Deserialize)]
struct TestForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// The connection test: sign in and read, now. The page shows the outcome.
async fn test(State(st): State<Arc<AppState>>, auth: Auth, Form(f): Form<TestForm>) -> Response {
    if let Err(r) = admin_post(auth, f.csrf.as_deref()) {
        return r;
    }
    st.crowdsec.drop_session();
    crate::crowdsec::tick(&st, true).await;
    // A redirect, so that the page can refresh and reload itself afterwards.
    Redirect::to("/crowdsec/connect?test=1").into_response()
}
