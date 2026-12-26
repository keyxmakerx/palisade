//! Admin page for remote agents. A token is shown once, with steps and a ready compose file.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::Response;
use axum::routing::{get, post};
use serde::Deserialize;

use super::admin::{admin_post, audit, fmt_ts};
use super::session::Auth;
use super::{Nav, RequestInfo, error_page, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::now_ms;
use crate::db::sessions::Session;
use crate::db::users::User;

const MAX_AGENTS: usize = 100;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/agents", get(page).post(create))
        .route("/admin/agents/{id}/enabled", post(toggle))
        .route("/admin/agents/{id}/rotate", post(rotate))
        .route("/admin/agents/{id}/delete", post(delete))
        .route("/admin/agents/{id}/rename", post(rename))
        .route("/admin/agents/{id}/relay", post(relay))
        .route("/admin/agents/{id}/reenroll-code", post(reenroll_code))
        .route("/admin/agents/server-key", post(change_server_key))
        .route("/admin/agents/enrollments", post(create_code))
        .route("/admin/agents/enrollments/{id}/revoke", post(revoke_code))
}

pub struct AgentRow {
    id: i64,
    name: String,
    prefix: String,
    enabled: bool,
    state: &'static str,
    last_seen: String,
    ip: String,
    version: String,
    /// Its version is older, or newer, than this server's.
    old: bool,
    ahead: bool,
    /// It still connects on the main port, though there is an agent port.
    main_port: bool,
    clamd: String,
    roots: Vec<String>,
    slots: i64,
    queued: usize,
    running: usize,
    /// Why the agent is refused, e.g. "update the agent".
    hint: String,
    /// The latest problem seen with it (when, then what to do), or empty.
    problem: String,
    /// Connected, but nothing is scheduled on it yet: offer "Protect this host".
    protect: bool,
    /// It scans nothing, by its own setup.
    checks_only: bool,
    /// The host has no clamd and relays its files here (its AGENT_RELAY).
    relay: bool,
    /// An admin lets it relay.
    relay_allowed: bool,
    /// Actions its host runs only with a signed approval (AGENT_ALLOW names), or empty.
    signed: String,
    /// Jobs held for an approval.
    waiting: usize,
}

/// Shown once after creating an agent or rotating its token.
pub struct Enroll {
    name: String,
    secret: String,
    /// True after "New token": only the token file changes on the agent host.
    rotated: bool,
    /// The agent's AGENT_SERVER_URL is https://; plain http:// fails unless the host allows it.
    https: bool,
    /// The compose file for the agent host, ready to save.
    compose: String,
    /// The same with AGENT_ALLOW_PLAINTEXT, offered only when the address is plain http://.
    plaintext_compose: String,
    /// The compose pins this server's own certificate.
    pinned: bool,
}

/// What an agent host can let the server do (AGENT_ALLOW), in form order:
/// (name, what it allows, on by default). The defaults match the agent's own.
pub const ALLOW_CHOICES: [(&str, &str, bool); 7] = [
    (
        "scan",
        "Scan folders (path scans, schedules, real-time)",
        true,
    ),
    (
        "canaries",
        "Watch canary files and write decoys inside CANARY_DIRS",
        true,
    ),
    (
        "checks",
        "Read-only checks: run AIDE, rkhunter or the package check, read the firewall",
        true,
    ),
    (
        "timers",
        "Switch the daily AIDE, rkhunter and package timers",
        false,
    ),
    (
        "baseline",
        "Accept a new AIDE baseline or rkhunter properties",
        false,
    ),
    (
        "firewall",
        "Apply or remove Palisade's firewall table",
        false,
    ),
    ("quarantine", "Move infected files into quarantine", false),
];

const CONFIRM_FIRST: &str = "Confirm it's you first (at the top of this page), then try again.";

/// The folder an agent scans unless the form names another.
const DEFAULT_FOLDER: &str = "/data";

#[derive(Template)]
#[template(path = "admin_agents.html")]
struct AgentsPage {
    nav: Nav,
    rows: Vec<AgentRow>,
    /// Agents older than this server, by name.
    old: Vec<String>,
    /// Agents still on the main port, by name, when there is an agent port.
    to_move: Vec<String>,
    enroll: Option<Enroll>,
    /// Set when the self-signed certificate was replaced recently: pinned agents need the new fingerprint.
    cert_changed: Option<crate::tls::Replaced>,
    /// Who would keep working if this server's own key changed now.
    server_key: Option<ServerKey>,
    /// Prefilled address agents use to reach this server.
    server: String,
    /// Neither this server nor PUBLIC_URL is HTTPS, so agents cannot connect as they are.
    no_https: bool,
    allow_choices: &'static [(&'static str, &'static str, bool)],
    default_folder: &'static str,
    /// Enrollment codes from the last week.
    codes: Vec<CodeRow>,
    /// A code just made, shown once.
    code: Option<CodeReveal>,
    /// "Confirm it's you" before making a code.
    confirm: super::mfa::ConfirmView,
    /// Refused connections no agent row can show (unknown token, certificate, enrollment).
    rejections: Vec<RejectionRow>,
    max_uses: i64,
    max_ttl: i64,
}

/// The "Server key" card, when this server has a next key ready.
pub struct ServerKey {
    ready: usize,
    total: usize,
    /// Agents that do not know the next key yet.
    behind: Vec<String>,
}

impl ServerKey {
    fn new(next: &str, agents: &[crate::db::agents::Agent]) -> Self {
        let behind: Vec<String> = agents
            .iter()
            .filter(|a| a.next_pin.as_deref() != Some(next))
            .map(|a| a.name.clone())
            .collect();
        Self {
            ready: agents.len() - behind.len(),
            total: agents.len(),
            behind,
        }
    }
}

pub struct CodeRow {
    id: i64,
    prefix: String,
    state: &'static str,
    uses: String,
    expires: String,
    name: String,
    created_by: String,
}

pub struct RejectionRow {
    at: String,
    ip: String,
    what: String,
    count: u64,
}

/// A new enrollment code with ready commands; shown once, never kept for a redirect.
pub struct CodeReveal {
    code: String,
    expires: String,
    uses: i64,
    /// The address in the commands, and whether it is https://.
    server: String,
    https: bool,
    pinned: bool,
    /// Compose that enrolls on first start and keeps its token in the data volume.
    compose: String,
    /// One line for a host without Docker.
    install: String,
    /// One line that only fetches a token.
    enroll: String,
    /// Made from an agent's row: re-enrolls only that agent.
    for_agent: Option<String>,
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth, headers: HeaderMap) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    show(
        &st,
        &headers,
        Nav::new("agents", &s, &u),
        &s,
        &u,
        None,
        None,
    )
    .await
}

/// An agent's state in one word or two; `hint` is its version problem, if any.
pub(super) fn state(a: &crate::db::agents::Agent, hint: &str, now: i64) -> &'static str {
    if !a.enabled {
        "disabled"
    } else if !hint.is_empty() {
        "version mismatch"
    } else if a.last_seen_at.is_none() {
        "never connected"
    } else if crate::agent::is_online(a, now) {
        "online"
    } else {
        "offline"
    }
}

/// The latest problem seen with an agent (when: what to do), or empty.
pub(super) fn problem(st: &AppState, a: &crate::db::agents::Agent) -> String {
    // A refusal from the address this agent last used is most likely about it; the newer one wins.
    let refused = st
        .agents
        .rejections()
        .into_iter()
        .find(|r| {
            a.last_ip.as_deref() == Some(r.ip.as_str()) && a.last_seen_at.is_none_or(|t| r.at > t)
        })
        .map(|r| (r.at, r.what));
    let p = match (st.agents.last_problem(a.id), refused) {
        (Some(p), Some(r)) => Some(if r.0 > p.0 { r } else { p }),
        (p, r) => p.or(r),
    };
    p.map(|(at, what)| format!("{}: {what}", fmt_ts(at)))
        .unwrap_or_default()
}

fn names(rows: &[AgentRow], pick: impl Fn(&AgentRow) -> bool) -> Vec<String> {
    rows.iter()
        .filter(|r| pick(r))
        .map(|r| r.name.clone())
        .collect()
}

async fn show(
    st: &AppState,
    h: &HeaderMap,
    nav: Nav,
    sess: &Session,
    me: &User,
    enroll: Option<Enroll>,
    code: Option<CodeReveal>,
) -> Response {
    let Ok(list) = st.db.list_agents().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let now = now_ms();
    let schedules = st.db.list_schedules().await.unwrap_or_default();
    let rejections = st.agents.rejections();
    let server_key = st
        .tls
        .pins()
        .and_then(|p| p.next)
        .map(|n| ServerKey::new(&n, &list));
    let mut rows = Vec::with_capacity(list.len());
    for a in list {
        let protect = super::protect::offer_for_agent(&a, &schedules);
        let queued = st
            .db
            .agent_jobs(a.id, crate::db::jobs::QUEUED)
            .await
            .map_or(0, |l| l.len());
        let running = st
            .db
            .agent_jobs(a.id, crate::db::jobs::RUNNING)
            .await
            .map_or(0, |l| l.len());
        let hint = st.agents.version_hint(a.id).unwrap_or_default();
        let (signed, waiting) = super::approvals::summary(st, a.id).await;
        let state = state(&a, &hint, now);
        let problem = problem(st, &a);
        let checks_only = a.checks_only();
        let version = a.version.unwrap_or_default();
        rows.push(AgentRow {
            id: a.id,
            name: a.name,
            prefix: a.prefix,
            enabled: a.enabled,
            state,
            last_seen: a.last_seen_at.map_or_else(|| "never".into(), fmt_ts),
            problem,
            ip: a.last_ip.unwrap_or_default(),
            old: a.enabled && crate::update::newer(crate::VERSION, &version),
            ahead: a.enabled && crate::update::newer(&version, crate::VERSION),
            main_port: a.enabled && st.cfg.agent_listen.is_some() && st.agents.on_main_port(a.id),
            version,
            checks_only,
            clamd: a.clamd_version.unwrap_or_else(|| "unknown".into()),
            roots: a.roots,
            slots: a.slots,
            queued,
            running,
            hint,
            protect,
            relay: a.relay_mode,
            relay_allowed: a.relay_allowed,
            signed,
            waiting,
        });
    }
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    let cert_changed = if st.cfg.tls_enabled() {
        crate::tls::recently_replaced(&st.cfg)
    } else {
        None
    };
    let server = server_url(st, h);
    let codes = st
        .db
        .list_enrollments()
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|e| CodeRow {
            id: e.id,
            state: e.state(now),
            uses: format!("{}/{}", e.uses_total - e.uses_left, e.uses_total),
            expires: fmt_ts(e.expires_at),
            name: e.name.unwrap_or_default(),
            created_by: e.created_by,
            prefix: e.prefix,
        })
        .collect();
    render(
        status,
        &AgentsPage {
            confirm: super::mfa::confirm_view(st, sess, me, "/admin/agents").await,
            nav,
            old: names(&rows, |r| r.old),
            to_move: names(&rows, |r| r.main_port),
            rows,
            enroll,
            cert_changed,
            server_key,
            no_https: !server.starts_with("https://"),
            server,
            allow_choices: &ALLOW_CHOICES,
            default_folder: DEFAULT_FOLDER,
            codes,
            code,
            rejections: rejections
                .into_iter()
                .map(|r| RejectionRow {
                    at: fmt_ts(r.at),
                    ip: r.ip,
                    what: r.what,
                    count: r.count,
                })
                .collect(),
            max_uses: crate::db::enrollments::MAX_USES,
            max_ttl: crate::db::enrollments::MAX_TTL_MIN,
        },
    )
}

async fn result(
    st: &AppState,
    s: &Session,
    me: &User,
    error: Option<String>,
    success: Option<String>,
    enroll: Option<(Enroll, &HeaderMap)>,
) -> Response {
    // A new token is shown once, on this response; it is never kept for a redirect.
    let Some((enroll, h)) = enroll else {
        return super::ux::back(s, "/admin/agents", error, success);
    };
    let mut nav = Nav::new("agents", s, me);
    nav.error = error;
    nav.success = success;
    show(st, h, nav, s, me, Some(enroll), None).await
}

/// A server address that drops into the agent's compose file as is: http(s),
/// a host, no credentials, query or fragment, and only plain URL characters.
fn clean_server_url(raw: &str) -> Option<String> {
    let u = url::Url::parse(raw.trim()).ok()?;
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none_or(str::is_empty)
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return None;
    }
    let s = if u.path() == "/" {
        u.as_str().trim_end_matches('/')
    } else {
        u.as_str()
    };
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || ".-:[]/_~".contains(c))
        .then(|| s.to_owned())
}

/// The address agents should use: AGENT_PUBLIC_URL or PUBLIC_URL when set, else what the browser used to reach us.
fn server_url(st: &AppState, h: &HeaderMap) -> String {
    server_url_at(st, h, None)
}

/// `server_url`, also reading the URI's authority, which HTTP/2 sends instead of a Host header.
pub(super) fn server_url_at(st: &AppState, h: &HeaderMap, uri: Option<&Uri>) -> String {
    let tls = st.cfg.tls_enabled();
    if let Some(u) = crate::agent::enroll::configured_url(&st.cfg)
        && let Some(s) = clean_server_url(u.as_str())
    {
        return s;
    }
    let scheme = if tls { "https" } else { "http" };
    let host = h
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| uri.and_then(|u| u.authority()).map(|a| a.as_str()))
        .filter(|v| {
            !v.is_empty()
                && v.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
        })
        .unwrap_or("SERVER:8080");
    if let Some(a) = st.cfg.agent_listen
        && let Ok(mut u) = url::Url::parse(&format!("{scheme}://{host}"))
        && u.set_port(Some(a.port())).is_ok()
    {
        return u.as_str().trim_end_matches('/').to_owned();
    }
    format!("{scheme}://{host}")
}

/// A folder for SCAN_ROOTS and the volume lines: absolute, plain characters only.
fn clean_folder(raw: &str) -> Option<String> {
    let f = raw.trim();
    let f = if f.len() > 1 {
        f.trim_end_matches('/')
    } else {
        f
    };
    let ok = f.starts_with('/')
        && f.len() > 1
        && f.len() <= 255
        && !f.split('/').any(|p| p == "..")
        && f.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c));
    ok.then(|| f.to_owned())
}

/// What the operator picked in the Add agent form.
pub struct Choices {
    server: String,
    folder: String,
    allow: Vec<&'static str>,
}

impl Choices {
    fn defaults(server: String) -> Self {
        Self {
            server,
            folder: DEFAULT_FOLDER.to_owned(),
            allow: ALLOW_CHOICES.iter().filter(|c| c.2).map(|c| c.0).collect(),
        }
    }

    fn allows(&self, name: &str) -> bool {
        self.allow.contains(&name)
    }
}

/// How the agent gets its token: pasted into a file, or enrolled with a code on first start.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cred {
    Token,
    Code,
}

/// The agent host's compose file: the agent, and a clamd that sees the same folder.
fn compose(c: &Choices, cred: Cred, fingerprint: Option<&str>, plaintext: bool) -> String {
    let folder = &c.folder;
    let mut env = vec![format!(
        "      AGENT_SERVER_URL: {}  # how this host reaches the server",
        c.server
    )];
    match (cred, fingerprint) {
        (Cred::Token, Some(fp)) => env.push(format!(
            "      AGENT_SERVER_FINGERPRINT: {fp}  # pins the server's certificate"
        )),
        (Cred::Code, Some(_)) => env.push(
            "      AGENT_SERVER_FINGERPRINT_FILE: /app/data/server_fingerprint  # pin from the code, kept here"
                .to_owned(),
        ),
        (_, None) => {}
    }
    if plaintext {
        env.push(
            "      AGENT_ALLOW_PLAINTEXT: \"true\"  # token and results unencrypted; private VPN or mesh only"
                .to_owned(),
        );
    }
    let secret = match cred {
        Cred::Token => {
            env.push("      AGENT_TOKEN_FILE: /run/secrets/agent_token".to_owned());
            "agent_token"
        }
        Cred::Code => {
            env.push(
                "      AGENT_ENROLL_CODE_FILE: /run/secrets/enroll_code  # used once, on first start"
                    .to_owned(),
            );
            env.push(
                "      AGENT_TOKEN_FILE: /app/data/agent_token  # written by the enrollment"
                    .to_owned(),
            );
            "enroll_code"
        }
    };
    env.push(format!(
        "      AGENT_ALLOW: {}  # what this host lets the server do",
        c.allow.join(",")
    ));
    env.push(
        "      AGENT_QUEUE_DIR: /app/data/queue  # unsent results survive restarts".to_owned(),
    );
    env.push("      CLAMD_ENDPOINT: tcp://clamav:3310  # the clamd below".to_owned());
    env.push(format!(
        "      SCAN_ROOTS: {folder}  # folders the agent may scan; clamd sees the same path"
    ));
    let quarantine = c.allows("quarantine");
    if quarantine {
        env.push("      QUARANTINE_DIR: /quarantine  # where infected files are moved".to_owned());
    }
    let mut vols = vec![
        "      - agent-data:/app/data  # queue and agent state".to_owned(),
        if quarantine {
            format!("      - {folder}:{folder}  # read-write so infected files can be moved")
        } else {
            format!("      - {folder}:{folder}:ro")
        },
    ];
    if quarantine {
        vols.push("      - ./quarantine:/quarantine  # mkdir quarantine; chown 10001".to_owned());
    }
    if c.allows("checks") {
        vols.push(
            "      # - /var/log/aide:/var/log/aide:ro  # if AIDE runs on this host".to_owned(),
        );
        vols.push(
            "      # - /var/log/rkhunter.log:/var/log/rkhunter.log:ro  # if rkhunter runs on this host"
                .to_owned(),
        );
        vols.push(
            "      # - /var/log/palisade:/var/log/palisade:ro  # AIDE, rkhunter, package and drift check reports, after host-setup"
                .to_owned(),
        );
    }
    let bus = c.allows("timers") || c.allows("baseline") || c.allows("firewall");
    if bus {
        vols.push(
            "      - /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro  # run host-setup on this host first"
                .to_owned(),
        );
    }
    if c.allows("firewall") {
        vols.push("      - /var/lib/palisade/firewall:/var/lib/palisade/firewall".to_owned());
        // Without it the agent cannot tell the SSH port and refuses every plan.
        vols.push(
            "      - /etc/ssh/sshd_config:/etc/ssh/sshd_config:ro  # the agent keeps this host's SSH port open"
                .to_owned(),
        );
        vols.push(
            "      - /etc/ssh/sshd_config.d:/etc/ssh/sshd_config.d:ro  # Port lines in drop-ins"
                .to_owned(),
        );
    }
    if c.allows("timers") {
        vols.push("      - /var/lib/palisade/timers:/var/lib/palisade/timers".to_owned());
    }
    let secret_file = match cred {
        Cred::Token => "    file: ./agent_token  # made in the steps above",
        Cred::Code => {
            "    file: ./enroll-code  # made in the steps above; delete it once the agent is online"
        }
    };
    format!(
        "services:
  palisade-agent:
    image: ghcr.io/keyxmakerx/palisade:latest
    command: agent
    restart: unless-stopped
    mem_limit: 256m  # caps memory if scans spike
    depends_on:
      clamav:
        condition: service_healthy
    environment:
{env}
    secrets:
      - {secret}
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true{apparmor}
    volumes:
{vols}

  clamav:
    image: clamav/clamav:latest  # first start downloads signatures (a few minutes)
    restart: unless-stopped
    healthcheck:
      test: [\"CMD\", \"clamdcheck.sh\"]  # answers once clamd has loaded its signatures
      interval: 60s
      timeout: 10s
      retries: 3
      start_period: 10m
    volumes:
      - clamav-db:/var/lib/clamav
      - {folder}:{folder}:ro

secrets:
  {secret}:
{secret_file}

volumes:
  agent-data:
  clamav-db:
",
        env = env.join("\n"),
        vols = vols.join("\n"),
        apparmor = if bus {
            format!("\n      {}", crate::hostchecks::APPARMOR_OPT)
        } else {
            String::new()
        },
    )
}

fn enroll(st: &AppState, name: String, secret: String, c: &Choices, rotated: bool) -> Enroll {
    let https = c.server.starts_with("https://");
    let fingerprint = if https && st.cfg.tls_enabled() {
        crate::tls::files(&st.cfg)
            .ok()
            .and_then(|(c, _)| crate::tls::fingerprint(&c))
    } else {
        None
    };
    Enroll {
        name,
        secret,
        rotated,
        https,
        compose: compose(c, Cred::Token, fingerprint.as_deref(), false),
        plaintext_compose: if https {
            String::new()
        } else {
            compose(c, Cred::Token, None, true)
        },
        pinned: fingerprint.is_some(),
    }
}

#[derive(Deserialize)]
struct CreateForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    name: String,
}

/// The Add agent form; a list of pairs keeps the repeated `allow` boxes.
fn parse_create(
    st: &AppState,
    h: &HeaderMap,
    f: &[(String, String)],
) -> Result<(String, Choices), String> {
    let get = |k: &str| {
        f.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.trim())
            .unwrap_or("")
    };
    let name = get("name").to_owned();
    if !valid_agent_name(&name) {
        return Err("Names are 1 to 64 letters, digits, dots, dashes or underscores.".into());
    }
    let server = match get("server") {
        "" => server_url(st, h),
        raw => clean_server_url(raw).ok_or(
            "Server address: give an http:// or https:// address like https://192.168.1.10:8080, without a user name or ?query.",
        )?,
    };
    let folder = match get("folder") {
        "" => DEFAULT_FOLDER.to_owned(),
        raw => clean_folder(raw).ok_or(
            "Folder to scan: give an absolute path like /srv/media, using letters, digits, / . _ - only.",
        )?,
    };
    let mut allow: Vec<&'static str> = Vec::new();
    for (_, v) in f.iter().filter(|(k, _)| k == "allow") {
        let Some(c) = ALLOW_CHOICES.iter().find(|c| c.0 == v.as_str()) else {
            return Err("Unknown permission.".into());
        };
        if !allow.contains(&c.0) {
            allow.push(c.0);
        }
    }
    // A form without the boxes at all (an older page or a script) gets the defaults.
    if allow.is_empty() && get("choices").is_empty() {
        allow = Choices::defaults(String::new()).allow;
    }
    if allow.is_empty() {
        return Err("Tick at least one thing the agent may do; most agents need Scan.".into());
    }
    // Keep the form's order so the compose line reads the same every time.
    allow.sort_by_key(|n| ALLOW_CHOICES.iter().position(|c| c.0 == *n));
    Ok((
        name,
        Choices {
            server,
            folder,
            allow,
        },
    ))
}

async fn create(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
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
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    let (name, choices) = match parse_create(&st, &headers, &f) {
        Ok(x) => x,
        Err(m) => return result(&st, &s, &me, Some(m), None, None).await,
    };
    if st.db.list_agents().await.map_or(0, |l| l.len()) >= MAX_AGENTS {
        return result(
            &st,
            &s,
            &me,
            Some(format!(
                "At most {MAX_AGENTS} agents. Remove one you no longer use first."
            )),
            None,
            None,
        )
        .await;
    }
    match st.db.create_agent(&name, &me.username).await {
        Ok((a, secret)) => {
            audit(&st, &me, &info, "AGENT_CREATE", a.name.clone()).await;
            tracing::info!(event = "agent.created", agent = %a.name, by = %me.username, "agent added");
            let e = enroll(&st, a.name.clone(), secret, &choices, false);
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!("Added {}. Set it up on its host now.", a.name)),
                Some((e, &headers)),
            )
            .await
        }
        Err(_) => result(
            &st,
            &s,
            &me,
            Some(
                "That name is already taken. Pick another, or use New token on the existing agent."
                    .into(),
            ),
            None,
            None,
        )
        .await,
    }
}

#[derive(Deserialize)]
struct ActionForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    enabled: Option<String>,
}

async fn toggle(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<ActionForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(a)) = (match id.parse::<i64>() {
        Ok(id) => st.db.agent(id).await,
        Err(_) => Ok(None),
    }) else {
        return result(&st, &s, &me, Some("Unknown agent.".into()), None, None).await;
    };
    let on = f.enabled.is_some();
    if st.db.set_agent_enabled(a.id, on).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    if on {
        st.agents.clear_problem(a.id);
    } else {
        st.agents.relay.stop(a.id);
    }
    let what = if on { "enabled" } else { "disabled" };
    audit(
        &st,
        &me,
        &info,
        "AGENT_UPDATE",
        format!("{} {what}", a.name),
    )
    .await;
    result(
        &st,
        &s,
        &me,
        None,
        Some(format!("{} {what}.", a.name)),
        None,
    )
    .await
}

async fn rotate(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<ActionForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(a)) = (match id.parse::<i64>() {
        Ok(id) => st.db.agent(id).await,
        Err(_) => Ok(None),
    }) else {
        return result(&st, &s, &me, Some("Unknown agent.".into()), None, None).await;
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    match st.db.rotate_agent_secret(a.id).await {
        Ok(Some(secret)) => {
            audit(&st, &me, &info, "AGENT_ROTATE", a.name.clone()).await;
            st.agents.clear_problem(a.id);
            st.agents.relay.stop(a.id);
            // What the agent reported keeps the compose close to what it runs now.
            let mut c = Choices::defaults(server_url(&st, &headers));
            if let Some(r) = a.roots.first().and_then(|r| clean_folder(r)) {
                c.folder = r;
            }
            let e = enroll(&st, a.name.clone(), secret, &c, true);
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!(
                    "New token for {}; the old one no longer works.",
                    a.name
                )),
                Some((e, &headers)),
            )
            .await
        }
        _ => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
}

async fn delete(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<ActionForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(a)) = (match id.parse::<i64>() {
        Ok(id) => st.db.agent(id).await,
        Err(_) => Ok(None),
    }) else {
        return result(&st, &s, &me, Some("Unknown agent.".into()), None, None).await;
    };
    match st.db.delete_agent(a.id).await {
        Ok(true) => {
            audit(&st, &me, &info, "AGENT_DELETE", a.name.clone()).await;
            st.agents.clear_problem(a.id);
            st.agents.relay.forget(a.id);
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!("Removed {}.", a.name)),
                None,
            )
            .await
        }
        _ => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
}

#[derive(Deserialize)]
struct ServerKeyForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    /// Set to go on although some agents do not know the next key.
    anyway: Option<String>,
}

/// Move this server to its next TLS key. Agents that learned it stay connected.
async fn change_server_key(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Form(f): Form<ServerKeyForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    let Some(next) = st.tls.pins().and_then(|p| p.next) else {
        let m =
            "This server has no next key: it needs TLS_SELF_SIGNED=true and a writable DATA_DIR.";
        return result(&st, &s, &me, Some(m.into()), None, None).await;
    };
    let Ok(list) = st.db.list_agents().await else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let k = ServerKey::new(&next, &list);
    if !k.behind.is_empty() && f.anyway.is_none() {
        let m = format!(
            "Nothing changed: {} would be cut off. Let them connect first, or tick the box to change the key anyway.",
            k.behind.join(", ")
        );
        return result(&st, &s, &me, Some(m), None, None).await;
    }
    if let Err(e) = st.tls.change_key(&st.cfg, &next).await {
        tracing::error!(event = "tls.key_change_failed", error = %e, by = %me.username, "could not change the server key");
        let m = "The server key change did not finish; the log says why. Fix that and restart Palisade, then look here again.";
        return result(&st, &s, &me, Some(m.into()), None, None).await;
    }
    audit(
        &st,
        &me,
        &info,
        "SERVER_KEY_CHANGE",
        format!("{} of {} agents knew the new key", k.ready, k.total),
    )
    .await;
    tracing::warn!(event = "tls.key_changed", by = %me.username, ready = k.ready, agents = k.total, "the server now uses its next TLS key");
    let m = "The server key changed. Your browser may ask you to accept the new certificate.";
    result(&st, &s, &me, None, Some(m.into()), None).await
}

#[derive(Deserialize)]
struct RelayForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    allowed: Option<String>,
}

/// Let an agent relay its files to this server's clamd, or stop it. File contents
/// then pass through this server, so the change needs a fresh confirmation.
async fn relay(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<String>,
    Form(f): Form<RelayForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(a)) = (match id.parse::<i64>() {
        Ok(id) => st.db.agent(id).await,
        Err(_) => Ok(None),
    }) else {
        return result(&st, &s, &me, Some("Unknown agent.".into()), None, None).await;
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    let on = f.allowed.is_some();
    if st.db.set_agent_relay_allowed(a.id, on).await.is_err() {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    }
    let what = if on {
        "relay allowed"
    } else {
        "relay turned off"
    };
    if !on {
        st.agents.relay.stop(a.id);
    }
    audit(&st, &me, &info, "AGENT_RELAY", format!("{} {what}", a.name)).await;
    tracing::warn!(event = "agent.relay_changed", agent = %a.name, allowed = on, by = %me.username, "relay setting changed");
    let msg = if on {
        format!(
            "{} may now send its files to this server for scanning.",
            a.name
        )
    } else {
        format!("{} may no longer send its files to this server.", a.name)
    };
    result(&st, &s, &me, None, Some(msg), None).await
}

// ---- enrollment codes ----

/// The ready commands for a new code. The code itself only ever goes into a file.
fn code_reveal(
    code: String,
    e: &crate::db::enrollments::Enrollment,
    c: &Choices,
    for_agent: Option<&str>,
) -> CodeReveal {
    let https = c.server.starts_with("https://");
    let pinned = code.contains('.');
    let roots = &c.folder;
    let mut name = e
        .name
        .as_deref()
        .map(|n| format!(" --name {n}"))
        .unwrap_or_default();
    if for_agent.is_some() {
        name.push_str(" --force");
    }
    CodeReveal {
        expires: fmt_ts(e.expires_at),
        uses: e.uses_total,
        server: c.server.clone(),
        https,
        pinned,
        compose: compose(c, Cred::Code, pinned.then_some(""), !https),
        install: format!(
            "sudo palisade agent install --server {} --code-file enroll-code --roots {roots}{name}",
            c.server
        ),
        enroll: format!(
            "palisade agent enroll --server {} --code-file enroll-code --token-file ./agent_token{name}",
            c.server
        ),
        code,
        for_agent: for_agent.map(str::to_owned),
    }
}

fn form_get<'a>(f: &'a [(String, String)], k: &str) -> &'a str {
    f.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v.trim())
}

async fn create_code(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Form(f): Form<Vec<(String, String)>>,
) -> Response {
    let (s, me) = match admin_post(auth, Some(form_get(&f, "_csrf"))) {
        Ok(x) => x,
        Err(r) => return r,
    };
    // Each code can mint agent tokens: a stolen session alone must not make one.
    if !super::mfa::is_confirmed(&st, &s) {
        return result(
            &st,
            &s,
            &me,
            Some("Confirm it's you first, then make the code.".into()),
            None,
            None,
        )
        .await;
    }
    let num = |k: &str| -> Result<Option<i64>, String> {
        match form_get(&f, k) {
            "" => Ok(None),
            v => v
                .parse::<i64>()
                .map(Some)
                .map_err(|_| "Uses and minutes are whole numbers.".to_owned()),
        }
    };
    let (uses, ttl) = match (num("uses"), num("ttl")) {
        (Ok(u), Ok(t)) => (u, t),
        (Err(m), _) | (_, Err(m)) => return result(&st, &s, &me, Some(m), None, None).await,
    };
    // The name is optional here; the rest of the form is the same as Add agent.
    let mut fields = f.clone();
    fields.retain(|(k, _)| k != "name");
    fields.push(("name".into(), "x".into()));
    let choices = match parse_create(&st, &headers, &fields) {
        Ok((_, c)) => c,
        Err(m) => return result(&st, &s, &me, Some(m), None, None).await,
    };
    let allow = choices.allow.join(",");
    let made = crate::agent::enroll::create_code(
        &st,
        crate::agent::enroll::CodeRequest {
            uses,
            ttl_minutes: ttl,
            name: Some(form_get(&f, "name")),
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
                format!(
                    "{}… ({} uses, until {})",
                    e.prefix,
                    e.uses_total,
                    fmt_ts(e.expires_at)
                ),
            )
            .await;
            let reveal = code_reveal(code, &e, &choices, None);
            let mut nav = Nav::new("agents", &s, &me);
            nav.success = Some("Enrollment code made. Copy it now: it is shown only once.".into());
            show(&st, &headers, nav, &s, &me, None, Some(reveal)).await
        }
        Err(m) => result(&st, &s, &me, Some(m), None, None).await,
    }
}

/// A one-use code that re-enrolls only this agent: for a host that lost its host
/// secret, or an agent enrolled before host secrets existed. It mints a token, so it
/// needs a fresh confirmation like any code.
async fn reenroll_code(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<ActionForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(a)) = (match id.parse::<i64>() {
        Ok(id) => st.db.agent(id).await,
        Err(_) => Ok(None),
    }) else {
        return result(&st, &s, &me, Some("Unknown agent.".into()), None, None).await;
    };
    if !super::mfa::is_confirmed(&st, &s) {
        return result(&st, &s, &me, Some(CONFIRM_FIRST.into()), None, None).await;
    }
    if !a.enabled {
        return result(
            &st,
            &s,
            &me,
            Some(format!(
                "{} is disabled; enable it first, then make a re-enroll code.",
                a.name
            )),
            None,
            None,
        )
        .await;
    }
    let made = crate::agent::enroll::create_code(
        &st,
        crate::agent::enroll::CodeRequest {
            uses: Some(1),
            ttl_minutes: None,
            name: None,
            allow: None,
            created_by: &me.username,
            created_by_id: Some(&me.id),
            agent_id: Some(a.id),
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
                format!(
                    "{}… for re-enrolling {} (until {})",
                    e.prefix,
                    a.name,
                    fmt_ts(e.expires_at)
                ),
            )
            .await;
            let mut c = Choices::defaults(server_url(&st, &headers));
            if let Some(r) = a.roots.first().and_then(|r| clean_folder(r)) {
                c.folder = r;
            }
            let reveal = code_reveal(code, &e, &c, Some(&a.name));
            let mut nav = Nav::new("agents", &s, &me);
            nav.success = Some("Re-enroll code made. Copy it now: it is shown only once.".into());
            show(&st, &headers, nav, &s, &me, None, Some(reveal)).await
        }
        Err(m) => result(&st, &s, &me, Some(m), None, None).await,
    }
}

async fn revoke_code(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<ActionForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(Some(e)) = st.db.enrollment(id).await else {
        return result(&st, &s, &me, Some("No such code.".into()), None, None).await;
    };
    match st.db.revoke_enrollment(id).await {
        Ok(true) => {
            audit(
                &st,
                &me,
                &info,
                "AGENT_ENROLL_CODE_REVOKE",
                format!("{}…", e.prefix),
            )
            .await;
            result(
                &st,
                &s,
                &me,
                None,
                Some(format!("Code {}… revoked.", e.prefix)),
                None,
            )
            .await
        }
        Ok(false) => {
            result(
                &st,
                &s,
                &me,
                Some("That code was already revoked.".into()),
                None,
                None,
            )
            .await
        }
        Err(_) => error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable."),
    }
}

/// Agent names: letters, digits, dots, dashes and underscores, as in compose.
fn valid_agent_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

async fn rename(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    Path(id): Path<i64>,
    Form(f): Form<CreateForm>,
) -> Response {
    let (s, me) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let name = f.name.trim();
    if !valid_agent_name(name) {
        return super::ux::back(
            &s,
            "/admin/agents",
            Some("Names are 1 to 64 letters, digits, dots, dashes or underscores.".into()),
            None,
        );
    }
    let Ok(Some(old)) = st.db.agent(id).await else {
        return super::ux::back(&s, "/admin/agents", Some("No such agent.".into()), None);
    };
    match st.db.rename_agent(id, name).await {
        Ok(true) => {
            audit(
                &st,
                &me,
                &info,
                "AGENT_RENAME",
                format!("{} -> {name}", old.name),
            )
            .await;
            super::ux::back(
                &s,
                "/admin/agents",
                None,
                Some(format!("Renamed {} to {name}.", old.name)),
            )
        }
        Ok(false) => super::ux::back(&s, "/admin/agents", Some("No such agent.".into()), None),
        Err(_) => super::ux::back(
            &s,
            "/admin/agents",
            Some("That name is already taken.".into()),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_choices_match_the_agent_policy() {
        let names: Vec<&str> = ALLOW_CHOICES.iter().map(|c| c.0).collect();
        let policy: Vec<&str> = crate::agent::policy::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(names, policy);
        let defaults: Vec<String> = ALLOW_CHOICES
            .iter()
            .filter(|c| c.2)
            .map(|c| c.0.to_owned())
            .collect();
        let agent_default =
            crate::agent::policy::parse(&["scan,canaries,checks".into()]).expect("p");
        assert_eq!(defaults.len(), agent_default.len());
    }

    #[test]
    fn server_urls_are_plain() {
        assert_eq!(
            clean_server_url("https://nas.lan:8080/").as_deref(),
            Some("https://nas.lan:8080")
        );
        assert_eq!(
            clean_server_url(" http://[fd00::1]:8080 ").as_deref(),
            Some("http://[fd00::1]:8080")
        );
        for bad in [
            "ftp://x",
            "https://u:p@x",
            "https://x/?a=b",
            "https://x/#f",
            "x:8080",
            "https://x/a b",
            "https://x/\"",
            "https://x/$(id)",
        ] {
            assert!(clean_server_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn folders_are_plain() {
        assert_eq!(clean_folder("/srv/media/").as_deref(), Some("/srv/media"));
        for bad in ["", "/", "data", "/a/../etc", "/a b", "/a:b", "/a#b"] {
            assert!(clean_folder(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn compose_follows_the_choices() {
        let mut c = Choices::defaults("https://nas:8080".into());
        let y = compose(&c, Cred::Token, Some("AB:CD"), false);
        assert!(y.contains("AGENT_SERVER_URL: https://nas:8080"));
        assert!(y.contains("AGENT_SERVER_FINGERPRINT: AB:CD"));
        assert!(y.contains("AGENT_ALLOW: scan,canaries,checks "));
        assert!(y.contains("- /data:/data:ro"));
        assert!(!y.contains("AGENT_ALLOW_PLAINTEXT") && !y.contains("QUARANTINE_DIR"));
        assert!(!y.contains("sshd_config"), "only when firewall is allowed");
        assert!(!y.contains("apparmor"), "only with the system bus");
        assert!(
            !y.contains("pal_agent_"),
            "the token never goes in the compose"
        );
        c.folder = "/srv/media".into();
        c.allow = vec!["scan", "firewall", "quarantine"];
        let y = compose(&c, Cred::Token, None, true);
        assert!(y.contains("AGENT_ALLOW: scan,firewall,quarantine "));
        assert!(y.contains("AGENT_ALLOW_PLAINTEXT: \"true\""));
        assert!(y.contains("QUARANTINE_DIR: /quarantine"));
        assert!(y.contains("- /srv/media:/srv/media  # read-write"));
        assert!(y.contains("system_bus_socket") && y.contains("/var/lib/palisade/firewall"));
        assert!(y.contains("- no-new-privileges:true\n      - apparmor=palisade-container  #"));
        assert!(
            y.contains("- /etc/ssh/sshd_config:/etc/ssh/sshd_config:ro"),
            "{y}"
        );
        assert!(
            y.contains("- /etc/ssh/sshd_config.d:/etc/ssh/sshd_config.d:ro"),
            "{y}"
        );
        assert!(!y.contains("/var/lib/palisade/timers"));
        assert!(!y.contains("AGENT_SERVER_FINGERPRINT"));
    }
}
