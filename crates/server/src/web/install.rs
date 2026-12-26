//! Hosts > Agents > Set up a host: tick what a host should run and get one script that
//! installs it and enrolls the host. The script is fetched once, by a one-time link or a
//! download, and is kept only in memory until then. Setup > Set up this server does the
//! same for the host Palisade itself runs on, with a script that holds no secret.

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
use crate::install::{self, Cred, Plan, server};

/// Where "Confirm it's you" returns to.
const NEXT: &str = "/admin/agents/install";

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/agents/install", get(page).post(generate))
        .route("/admin/agents/install/{code}/script", get(download))
        .route(
            "/admin/setup/server",
            get(server_page).post(server_generate),
        )
}

/// The host's one-time fetch, on the ports agents use.
pub fn fetch_routes() -> Router<Arc<AppState>> {
    // POST only: link previewers and mail scanners fetch with GET and would use it up.
    Router::new().route("/install/{code}", axum::routing::post(fetch))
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
    confirm: super::mfa::ConfirmView,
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
    let mut f = install::Form::defaults(super::agents::server_url_at(&st, &headers, Some(&uri)));
    if !can_pin {
        f.pin = None;
    }
    render(
        StatusCode::OK,
        &InstallPage {
            confirm: super::mfa::confirm_view(&st, &s, &u, NEXT).await,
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
    let show = |nav: Nav,
                confirm: super::mfa::ConfirmView,
                f: install::Form,
                existing,
                preview,
                ready,
                status| {
        render(
            status,
            &InstallPage {
                nav,
                confirm,
                f,
                can_pin,
                existing,
                preview,
                ready,
            },
        )
    };
    let confirm = super::mfa::confirm_view(&st, &s, &me, NEXT).await;
    let fingerprint = crt.as_deref().and_then(crate::tls::fingerprint);
    let plan = match Plan::from_form(&p.f, fingerprint) {
        Ok(plan) => plan,
        Err(e) => {
            nav.error = Some(e);
            return show(
                nav,
                confirm,
                p.f,
                false,
                None,
                None,
                StatusCode::BAD_REQUEST,
            );
        }
    };
    let Ok(agents) = st.db.list_agents().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let existing = agents.iter().find(|a| a.name == plan.name);
    if p.action != "create" {
        let cred = if existing.is_some() && p.f.update.is_some() {
            Cred::Keep
        } else {
            Cred::Preview
        };
        let preview = Some(plan.script(&cred));
        return show(
            nav,
            confirm,
            p.f,
            existing.is_some(),
            preview,
            None,
            StatusCode::OK,
        );
    }
    let cred = match existing {
        // Changing what an enrolled host runs mints nothing: it keeps its own token.
        Some(a) if p.f.update.is_some() => {
            audit(
                &st,
                &me,
                &info,
                "AGENT_INSTALL_SCRIPT",
                format!("{} (update, no new credential)", a.name),
            )
            .await;
            Cred::Keep
        }
        Some(_) => {
            nav.error = Some(format!(
                "{} already exists. Tick Update this agent to change what its host runs, or pick another name.",
                plan.name
            ));
            return show(nav, confirm, p.f, true, None, None, StatusCode::BAD_REQUEST);
        }
        None => {
            // A new agent gets a one-use code, which needs the same fresh confirmation as any code.
            if !super::mfa::is_confirmed(&st, &s) {
                nav.error = Some(
                    "Confirm it's you first (at the top of this page), then create the script."
                        .into(),
                );
                return show(
                    nav,
                    confirm,
                    p.f,
                    false,
                    None,
                    None,
                    StatusCode::BAD_REQUEST,
                );
            }
            let allow = plan.allow();
            let made = crate::agent::enroll::create_code(
                &st,
                crate::agent::enroll::CodeRequest {
                    uses: Some(1),
                    ttl_minutes: Some(install::CODE_TTL_MIN),
                    name: Some(&plan.name),
                    allow: Some(&allow),
                    created_by: &me.username,
                    created_by_id: Some(&me.id),
                    agent_id: None,
                },
            )
            .await;
            match made {
                Ok((code, e)) => {
                    audit(
                        &st,
                        &me,
                        &info,
                        "AGENT_ENROLL_CODE_CREATE",
                        format!("{}… for {} (installer script)", e.prefix, plan.name),
                    )
                    .await;
                    // Unpinned (a reverse proxy serves HTTPS): drop the certificate part.
                    let code = if plan.fingerprint.is_some() {
                        code
                    } else {
                        code.split('.').next().unwrap_or_default().to_owned()
                    };
                    if !install::valid_code(&code) {
                        return error_page(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "The enrollment code has an unexpected shape.",
                        );
                    }
                    Cred::Code(code)
                }
                Err(m) => {
                    nav.error = Some(m);
                    return show(
                        nav,
                        confirm,
                        p.f,
                        false,
                        None,
                        None,
                        StatusCode::BAD_REQUEST,
                    );
                }
            }
        }
    };
    audit(
        &st,
        &me,
        &info,
        "AGENT_INSTALL_SCRIPT",
        format!(
            "{}: allow {}; {}",
            plan.name,
            plan.allow(),
            plan.components()
        ),
    )
    .await;
    let script = plan.script(&cred);
    drop(cred);
    let code = st.installs.add(&plan.name, script, now_ms());
    tracing::info!(event = "agent.install_script", agent = %plan.name, by = %me.username, "install script made");
    let command = one_liner(
        &plan.server,
        &code,
        plan.fingerprint
            .is_some()
            .then_some(crt.as_deref())
            .flatten(),
    );
    nav.success = Some(format!("{} is ready to install.", plan.name));
    let ready = Ready {
        name: plan.name.clone(),
        command,
        download: format!("/admin/agents/install/{code}/script"),
        minutes: install::TTL_MS / 60_000,
    };
    show(nav, confirm, p.f, false, None, Some(ready), StatusCode::OK)
}

/// `curl … | sudo bash` for a one-time link; `None` over plain HTTP. `cert` pins this server's key.
fn one_liner(server: &str, code: &str, cert: Option<&std::path::Path>) -> Option<String> {
    let link = format!("{server}/install/{code}");
    if !server.starts_with("https://") {
        return None;
    }
    Some(match cert.and_then(crate::tls::spki_pin) {
        Some(pin) => format!("curl -fsSk -X POST --pinnedpubkey '{pin}' '{link}' | sudo bash"),
        None => format!("curl -fsS -X POST '{link}' | sudo bash"),
    })
}

#[derive(Template)]
#[template(path = "setup_server.html")]
struct ServerPage {
    nav: Nav,
    f: server::Form,
    preview: Option<String>,
    ready: Option<Ready>,
}

#[derive(Deserialize)]
struct ServerPosted {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    action: String,
    #[serde(flatten)]
    f: server::Form,
}

async fn server_page(auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    render(
        StatusCode::OK,
        &ServerPage {
            nav: Nav::new("setup", &s, &u),
            f: server::Form::defaults(),
            preview: None,
            ready: None,
        },
    )
}

/// The script installs things on this server's host but carries no credential, so it needs no
/// fresh confirmation; root on that host is what runs it.
async fn server_generate(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    uri: Uri,
    Form(p): Form<ServerPosted>,
) -> Response {
    let (s, me) = match admin_post(auth, p.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut page = ServerPage {
        nav: Nav::new("setup", &s, &me),
        f: p.f,
        preview: None,
        ready: None,
    };
    let plan = match server::Plan::from_form(&page.f) {
        Ok(plan) => plan,
        Err(e) => {
            page.nav.error = Some(e);
            return render(StatusCode::BAD_REQUEST, &page);
        }
    };
    if p.action != "create" {
        page.preview = Some(plan.script());
        return render(StatusCode::OK, &page);
    }
    audit(&st, &me, &info, "SERVER_SETUP_SCRIPT", plan.components()).await;
    let code = st.installs.add(server::NAME, plan.script(), now_ms());
    let own = install::server_url(&super::agents::server_url_at(&st, &headers, Some(&uri)));
    page.ready = Some(Ready {
        name: server::NAME.into(),
        command: own
            .ok()
            .and_then(|own| one_liner(&own, &code, cert(&st).as_deref())),
        download: format!("/admin/agents/install/{code}/script"),
        minutes: install::TTL_MS / 60_000,
    });
    render(StatusCode::OK, &page)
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
        "echo 'This install link was already used or has expired. Make a new one in Palisade.' >&2; exit 1\n",
    )
        .into_response()
}
