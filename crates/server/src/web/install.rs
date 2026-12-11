//! Admin > Agents > Set up a host: tick what a host should run and get one script that
//! installs it and enrolls the host. The script is fetched once, by a one-time link or a
//! download, and is kept only in memory until then.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Deserialize;

use super::admin::{admin_post, audit};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::audit::AuditEntry;
use crate::db::now_ms;
use crate::install::{self, Plan};

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/agents/install", get(page).post(generate))
        .route("/admin/agents/install/{code}/script", get(download))
        .route("/install/{code}", get(fetch))
}

/// Shown once, after the script is made.
pub struct Ready {
    name: String,
    /// `curl … | sudo bash`, when the host can fetch it over HTTPS.
    command: Option<String>,
    download: String,
    minutes: i64,
}

#[derive(Template)]
#[template(path = "admin_install.html")]
struct InstallPage {
    nav: Nav,
    f: install::Form,
    /// Whether this server serves its own certificate, so agents can pin it.
    can_pin: bool,
    existing: bool,
    preview: Option<String>,
    ready: Option<Ready>,
}

fn cert(st: &AppState) -> Option<std::path::PathBuf> {
    if !st.cfg.tls_enabled() {
        return None;
    }
    crate::tls::files(&st.cfg).ok().map(|(c, _)| c)
}

async fn page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let can_pin = cert(&st).is_some();
    let mut f = install::Form::defaults(super::agents::server_url(&st, &headers, &uri));
    if !can_pin {
        f.pin = None;
    }
    render(
        StatusCode::OK,
        &InstallPage {
            nav: Nav::new("agents", &s, &u),
            f,
            can_pin,
            existing: false,
            preview: None,
            ready: None,
        },
    )
}

#[derive(Deserialize)]
struct Posted {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    action: String,
    #[serde(flatten)]
    f: install::Form,
}

async fn generate(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(p): Form<Posted>,
) -> Response {
    let (s, me) = match admin_post(auth, p.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let crt = cert(&st);
    let can_pin = crt.is_some();
    let mut nav = Nav::new("agents", &s, &me);
    let show = |nav: Nav, f: install::Form, existing, preview, ready, status| {
        render(
            status,
            &InstallPage {
                nav,
                f,
                can_pin,
                existing,
                preview,
                ready,
            },
        )
    };
    let fingerprint = crt.as_deref().and_then(crate::tls::fingerprint);
    let plan = match Plan::from_form(&p.f, fingerprint) {
        Ok(plan) => plan,
        Err(e) => {
            nav.error = Some(e);
            return show(nav, p.f, false, None, None, StatusCode::BAD_REQUEST);
        }
    };
    let Ok(agents) = st.db.list_agents().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let existing = agents.iter().find(|a| a.name == plan.name);
    if p.action != "create" {
        let preview = Some(plan.script(None));
        return show(nav, p.f, existing.is_some(), preview, None, StatusCode::OK);
    }
    let secret = match existing {
        Some(a) if p.f.replace.is_some() => match st.db.rotate_agent_secret(a.id).await {
            Ok(Some(secret)) => {
                audit(
                    &st,
                    &me,
                    &info,
                    "AGENT_ROTATE",
                    format!("{} (installer)", a.name),
                )
                .await;
                secret
            }
            _ => return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
        },
        Some(_) => {
            nav.error = Some(format!(
                "{} already exists. Tick Replace its token to set it up again, or pick another name.",
                plan.name
            ));
            return show(nav, p.f, true, None, None, StatusCode::BAD_REQUEST);
        }
        None => {
            if agents.len() >= super::agents::MAX_AGENTS {
                nav.error = Some(format!("At most {} agents.", super::agents::MAX_AGENTS));
                return show(nav, p.f, false, None, None, StatusCode::BAD_REQUEST);
            }
            match st.db.create_agent(&plan.name, &me.username).await {
                Ok((a, secret)) => {
                    audit(
                        &st,
                        &me,
                        &info,
                        "AGENT_CREATE",
                        format!("{} (installer)", a.name),
                    )
                    .await;
                    secret
                }
                Err(_) => {
                    nav.error = Some("That name is already taken.".into());
                    return show(nav, p.f, true, None, None, StatusCode::BAD_REQUEST);
                }
            }
        }
    };
    let script = plan.script(Some(&secret));
    drop(secret);
    let code = st.installs.add(&plan.name, script, now_ms());
    tracing::info!(event = "agent.install_script", agent = %plan.name, by = %me.username, "install script made");
    let link = format!("{}/install/{code}", plan.server);
    let command = if plan.server.starts_with("https://") {
        let pin = match (
            &plan.fingerprint,
            crt.as_deref().and_then(crate::tls::spki_pin),
        ) {
            (Some(_), Some(pin)) => Some(pin),
            _ => None,
        };
        Some(match pin {
            Some(pin) => format!("curl -fsSk --pinnedpubkey '{pin}' '{link}' | sudo bash"),
            None => format!("curl -fsS '{link}' | sudo bash"),
        })
    } else {
        None
    };
    nav.success = Some(format!("{} is ready to install.", plan.name));
    let ready = Ready {
        name: plan.name.clone(),
        command,
        download: format!("/admin/agents/install/{code}/script"),
        minutes: install::TTL_MS / 60_000,
    };
    show(nav, p.f, false, None, Some(ready), StatusCode::OK)
}

fn script_response(name: &str, script: String, attachment: bool) -> Response {
    let mut r = (StatusCode::OK, script).into_response();
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/x-shellscript; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if attachment
        && let Ok(v) = HeaderValue::from_str(&format!(
            "attachment; filename=\"palisade-install-{name}.sh\""
        ))
    {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    r
}

/// The admin's download; uses up the link.
async fn download(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(code): Path<String>,
) -> Response {
    let (_, me) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    match st.installs.take(&code, now_ms()) {
        Some((name, script)) => {
            audit(
                &st,
                &me,
                &info,
                "AGENT_INSTALL_FETCH",
                format!("{name} (download)"),
            )
            .await;
            script_response(&name, script, true)
        }
        None => gone(),
    }
}

/// The host's one-time fetch. The code is the credential, so this needs no session.
async fn fetch(
    State(st): State<Arc<AppState>>,
    info: RequestInfo,
    Path(code): Path<String>,
) -> Response {
    match st.installs.take(&code, now_ms()) {
        Some((name, script)) => {
            st.db
                .audit(AuditEntry {
                    username: None,
                    action: "AGENT_INSTALL_FETCH",
                    outcome: "OK",
                    details: Some(format!("{name} (one-time link)")),
                    transport: Some("UI"),
                    ip: Some(info.ip.to_string()),
                    user_agent: info.user_agent.clone(),
                    ..Default::default()
                })
                .await;
            tracing::info!(event = "agent.install_fetched", agent = %name, ip = %info.ip, "install script fetched");
            script_response(&name, script, false)
        }
        None => gone(),
    }
}

/// Plain text, since `curl | bash` runs whatever comes back.
fn gone() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        "echo 'This install link was already used or has expired. Make a new one under Admin > Agents.' >&2; exit 1\n",
    )
        .into_response()
}
