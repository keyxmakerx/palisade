//! "Since your last visit": a compact dashboard panel of what changed while the
//! user was away. Each signed-in page view records the user as seen, at most
//! once every few minutes per user; after a long enough gap a new visit starts
//! and the panel compares against the end of the previous one. It only counts
//! what the dashboard already shows to that role, and links only where the
//! role may go. Dismissing hides it until the next visit.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use axum::Router;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::post;
use serde::Deserialize;

use super::session::Auth;
use crate::app::AppState;
use crate::auth::Role;
use crate::db::users::User;

/// At most one write per user this often.
pub const THROTTLE_MS: i64 = 5 * 60_000;
/// A visit ends after this long without a page view.
pub const GAP_MS: i64 = 30 * 60_000;
/// Users remembered for the in-memory throttle before it is cleared.
const MAX_USERS: usize = 10_000;
/// Health changes listed by name.
const LIST: usize = 5;

/// When this process last wrote each user's visit.
static WRITTEN: LazyLock<Mutex<HashMap<String, i64>>> = LazyLock::new(Default::default);

/// Whether this process should write `user_id`'s visit at `now`; notes the write.
fn due(user_id: &str, now: i64) -> bool {
    let Ok(mut m) = WRITTEN.lock() else {
        return false;
    };
    if m.get(user_id).is_some_and(|t| now - t < THROTTLE_MS) {
        return false;
    }
    if m.len() >= MAX_USERS {
        m.retain(|_, t| now - *t < THROTTLE_MS);
        if m.len() >= MAX_USERS {
            m.clear();
        }
    }
    m.insert(user_id.to_owned(), now);
    true
}

/// Record a page view by `u` (not background refreshes).
pub async fn touch(st: &AppState, u: &User) {
    let now = crate::db::now_ms();
    if !due(&u.id, now) {
        return;
    }
    if let Err(e) = st.db.touch_visit(&u.id, now, GAP_MS, THROTTLE_MS).await {
        tracing::debug!(error = %e, "visit not recorded");
    }
}

/// One health change in the panel.
pub struct ChangeView {
    pub at: String,
    pub event: String,
    pub subject: String,
}

pub struct Panel {
    /// The end of the previous visit (UTC; the browser shows its own zone).
    pub since: String,
    pub detections: i64,
    pub failed: i64,
    /// Agents whose latest change while away was going offline, or coming back.
    pub offline: Vec<String>,
    pub online: Vec<String>,
    pub problems: usize,
    pub recoveries: usize,
    /// Health changes other than agents going on- or offline, newest first.
    pub changes: Vec<ChangeView>,
    /// Detections and jobs pages are for operators.
    pub links: bool,
}

impl Panel {
    pub fn is_empty(&self) -> bool {
        self.detections == 0
            && self.failed == 0
            && self.offline.is_empty()
            && self.online.is_empty()
            && self.changes.is_empty()
    }
}

/// What changed since `since`, as `role` may see it.
pub async fn changes(st: &AppState, role: Role, since: i64) -> Panel {
    let db = &st.db;
    let detections = db
        .count_detections(&crate::db::stats::DetectionFilter {
            since: Some(since),
            ..Default::default()
        })
        .await
        .unwrap_or(0);
    let failed = db.job_counts_since(since).await.unwrap_or_default().2;
    let events = db.health_events_since(since, 500).await.unwrap_or_default();
    // Newest first: the first event per agent is its state now.
    let mut agents: Vec<(&str, bool)> = Vec::new();
    let mut changes = Vec::new();
    let mut problems = 0;
    for e in &events {
        match e.event.as_str() {
            "health.agent_offline" | "health.agent_online" => {
                if !agents.iter().any(|(n, _)| *n == e.subject) {
                    agents.push((&e.subject, e.event == "health.agent_offline"));
                }
            }
            _ => {
                if changes.len() < LIST {
                    changes.push(ChangeView {
                        at: crate::timefmt::display(e.at),
                        event: e.event.clone(),
                        subject: e.subject.clone(),
                    });
                }
            }
        }
        if crate::health::is_problem(&e.event) {
            problems += 1;
        }
    }
    let pick = |off: bool| {
        let mut v: Vec<String> = agents
            .iter()
            .filter(|(_, o)| *o == off)
            .map(|(n, _)| (*n).to_owned())
            .collect();
        v.sort();
        v
    };
    Panel {
        since: crate::timefmt::display(since),
        detections,
        failed,
        offline: pick(true),
        online: pick(false),
        problems,
        recoveries: events.len() - problems,
        changes,
        links: role.allows(Role::Operator),
    }
}

/// The panel for `u`, if a previous visit is known and something changed.
pub async fn panel(st: &AppState, u: &User) -> Option<Panel> {
    let since = st.db.visit(&u.id).await.ok()?.prev_at?;
    let p = changes(st, u.role, since).await;
    (!p.is_empty()).then_some(p)
}

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/dashboard/since/dismiss", post(dismiss))
}

#[derive(Deserialize)]
struct DismissForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

/// Hide the panel until the next visit. Any signed-in role, for itself only.
async fn dismiss(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    Form(f): Form<DismissForm>,
) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::csrf::token_ok(&s.csrf_token, f.csrf.as_deref()) {
        return super::error_page(
            StatusCode::FORBIDDEN,
            "Your session form expired. Reload and try again.",
        );
    }
    if st.db.dismiss_visit(&u.id).await.is_err() {
        return super::error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    Redirect::to("/dashboard").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_in_memory_throttle_allows_one_write_per_window() {
        let id = crate::db::new_id();
        assert!(due(&id, 1_000_000));
        assert!(!due(&id, 1_000_000 + THROTTLE_MS - 1));
        assert!(due(&id, 1_000_000 + THROTTLE_MS));
        assert!(due(&crate::db::new_id(), 1_000_000));
    }
}
