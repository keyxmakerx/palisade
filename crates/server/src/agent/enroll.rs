//! `POST /agent/v1/enroll`: an agent host trades a short-lived code for its own token.
//!
//! No login: the code is the credential. Bad, expired, used-up and revoked
//! codes all get the same answer, attempts are rate-limited per address and
//! overall, and every outcome is audited without the code or the token.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::proto::{self, EnrollRequest, EnrollResponse};
use crate::app::AppState;
use crate::db::audit::AuditEntry;
use crate::db::enrollments::Enrollment;

/// Enrollment attempts per address per minute.
pub const PER_IP_PER_MIN: u32 = 10;
/// Enrollment attempts per minute from everywhere together.
pub const ALL_PER_MIN: u32 = 60;
/// Agents a server keeps at most (the same cap as Admin > Agents).
pub const MAX_AGENTS: usize = 100;

const BAD_CODE: &str = "invalid, expired or used-up enrollment code";

fn answer(status: StatusCode, body: serde_json::Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn error(status: StatusCode, msg: &str) -> Response {
    answer(status, json!({ "error": msg }))
}

/// Host ids are what the agent derived (a hash or random hex); nothing else is accepted.
pub fn valid_host_id(h: &str) -> bool {
    (16..=64).contains(&h.len())
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Agent names: letters, digits, dots, dashes and underscores, at most 64.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

async fn audit(st: &AppState, ip: &str, outcome: &'static str, details: String, who: String) {
    st.db
        .audit(AuditEntry {
            username: Some(who),
            action: "AGENT_ENROLL",
            outcome,
            details: Some(details),
            transport: Some("AGENT"),
            ip: Some(ip.to_owned()),
            ..Default::default()
        })
        .await;
}

/// Largest enrollment request read; the body is only read after the rate limits pass.
const MAX_BODY: usize = 8 * 1024;

pub async fn enroll(State(st): State<Arc<AppState>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let ip = crate::web::session::client_ip(&parts.extensions).to_string();
    // Per address first, so one noisy host does not use up the shared budget.
    if !st.agents.enroll_per_ip.allow(&ip) || !st.agents.enroll_all.allow("all") {
        tracing::warn!(event = "agent.enroll_rate_limited", ip = %ip, "too many enrollment attempts");
        st.agents.note_rejection(
            ip,
            "Too many enrollment attempts from this address; it may try again in a minute.",
        );
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many enrollment attempts",
        );
    }
    let Ok(bytes) = axum::body::to_bytes(body, MAX_BODY).await else {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
    };
    let Ok(req) = serde_json::from_slice::<EnrollRequest>(&bytes) else {
        return error(StatusCode::BAD_REQUEST, "send JSON with code and host_id");
    };
    if let Some(p) = req.protocol
        && !(proto::MIN_PROTOCOL..=proto::PROTOCOL).contains(&p)
    {
        tracing::warn!(event = "agent.protocol_mismatch", ip = %ip, theirs = p, ours = proto::PROTOCOL, "enrolling agent speaks another protocol version");
        return error(StatusCode::UPGRADE_REQUIRED, "protocol version mismatch");
    }
    if !valid_host_id(&req.host_id) {
        return error(StatusCode::BAD_REQUEST, "invalid host_id");
    }
    let code = match st.db.enrollment_by_code(&req.code).await {
        Ok(Some(e)) if e.usable(crate::db::now_ms()) => e,
        Ok(found) => {
            let what = found.map_or_else(
                || "unknown code".to_owned(),
                |e| format!("code {}… is no longer usable", e.prefix),
            );
            tracing::warn!(event = "agent.enroll_failed", ip = %ip, reason = %what, "enrollment refused");
            st.agents.note_rejection(
                ip.clone(),
                "Refused an enrollment code: it is wrong, expired, used up or revoked. Make a new one under Enrollment codes.",
            );
            audit(&st, &ip, "DENIED", what, "agent-enroll".into()).await;
            return error(StatusCode::UNAUTHORIZED, BAD_CODE);
        }
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    let who = format!("enroll:{}", code.prefix);
    match st.db.agent_by_host(&req.host_id).await {
        Ok(Some(a)) => re_enroll(&st, &ip, &who, &code, a, req.force).await,
        Ok(None) => new_agent(&st, &ip, &who, &code, &req).await,
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
}

/// The host already has an agent: say so, or with `force` give it a new token.
async fn re_enroll(
    st: &AppState,
    ip: &str,
    who: &str,
    code: &Enrollment,
    a: crate::db::agents::Agent,
    force: bool,
) -> Response {
    if !force {
        tracing::info!(event = "agent.enroll_exists", agent = %a.name, ip = %ip, "host is already enrolled; no use spent");
        return answer(
            StatusCode::CONFLICT,
            json!({
                "error": "already enrolled",
                "agent_id": a.id,
                "name": a.name,
                "message": "This host already has an agent. Keep its token, or enroll again with --force to replace it.",
            }),
        );
    }
    // A running agent keeps its identity: a copied host id must not take over a live host.
    if super::is_online(&a, crate::db::now_ms()) {
        return answer(
            StatusCode::CONFLICT,
            json!({
                "error": "agent online",
                "agent_id": a.id,
                "name": a.name,
                "message": "The agent for this host is still connected. Stop it first, wait two minutes, then enroll again.",
            }),
        );
    }
    match st.db.take_enrollment_use(code.id).await {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::UNAUTHORIZED, BAD_CODE),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
    let Ok(Some(token)) = st.db.rotate_agent_secret(a.id).await else {
        let _ = st.db.refund_enrollment_use(code.id).await;
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    st.agents.clear_problem(a.id);
    tracing::warn!(event = "agent.re_enrolled", agent = %a.name, ip = %ip, code = %code.prefix, "agent re-enrolled; its old token stopped working");
    audit(
        st,
        ip,
        "OK",
        format!(
            "{} re-enrolled, token replaced (code {}…)",
            a.name, code.prefix
        ),
        who.to_owned(),
    )
    .await;
    created(a.id, a.name, token, code)
}

async fn new_agent(
    st: &AppState,
    ip: &str,
    who: &str,
    code: &Enrollment,
    req: &EnrollRequest,
) -> Response {
    let base = code
        .name
        .clone()
        .or_else(|| req.name.clone().map(|n| n.trim().to_owned()))
        .filter(|n| valid_name(n))
        .unwrap_or_else(|| format!("agent-{}", &req.host_id[..8]));
    if st.db.list_agents().await.map_or(0, |l| l.len()) >= MAX_AGENTS {
        return error(
            StatusCode::CONFLICT,
            "this server has the most agents it allows; remove one first",
        );
    }
    match st.db.take_enrollment_use(code.id).await {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::UNAUTHORIZED, BAD_CODE),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
    let created_by = format!("{} via {}…", code.created_by, code.prefix);
    for n in 1..=20 {
        let name = if n == 1 {
            base.clone()
        } else {
            let suffix = format!("-{n}");
            let keep = base.len().min(64 - suffix.len());
            format!("{}{suffix}", &base[..keep])
        };
        match st
            .db
            .create_enrolled_agent(&name, &created_by, &req.host_id)
            .await
        {
            Ok((a, token)) => {
                let version = super::proto::clean(&req.version, 64);
                tracing::info!(event = "agent.enrolled", agent = %a.name, ip = %ip, code = %code.prefix, agent_version = %version, "agent enrolled with a code");
                audit(
                    st,
                    ip,
                    "OK",
                    format!("{} enrolled (code {}…)", a.name, code.prefix),
                    who.to_owned(),
                )
                .await;
                return created(a.id, a.name, token, code);
            }
            Err(_) => {
                // Another request for this same host won the race: answer as for a second try.
                if let Ok(Some(a)) = st.db.agent_by_host(&req.host_id).await {
                    let _ = st.db.refund_enrollment_use(code.id).await;
                    return re_enroll(st, ip, who, code, a, false).await;
                }
            }
        }
    }
    let _ = st.db.refund_enrollment_use(code.id).await;
    error(
        StatusCode::CONFLICT,
        "that agent name is taken; enroll with another --name",
    )
}

fn created(agent_id: i64, name: String, token: String, code: &Enrollment) -> Response {
    let body = EnrollResponse {
        agent_id,
        name,
        token,
        allow: code.allow_hint.clone(),
    };
    (
        StatusCode::CREATED,
        [(header::CACHE_CONTROL, "no-store")],
        Json(body),
    )
        .into_response()
}

/// This server's own certificate fingerprint, when it serves HTTPS itself; agents pin it.
pub fn server_fingerprint(cfg: &crate::config::Config) -> Option<String> {
    if !cfg.tls_enabled() {
        return None;
    }
    crate::tls::files(cfg)
        .ok()
        .and_then(|(c, _)| crate::tls::fingerprint(&c))
}

/// The address agents should use when it is configured: AGENT_PUBLIC_URL, else PUBLIC_URL
/// (as https:// when this server has TLS). None leaves it to the page's own address.
pub fn configured_url(cfg: &crate::config::Config) -> Option<url::Url> {
    if let Some(u) = &cfg.agent_public_url {
        return Some(u.clone());
    }
    let mut u = cfg.public_url.clone()?;
    if cfg.tls_enabled() {
        let _ = u.set_scheme("https");
    }
    Some(u)
}

/// What an admin asks for when making a code.
pub struct CodeRequest<'a> {
    pub uses: Option<i64>,
    pub ttl_minutes: Option<i64>,
    pub name: Option<&'a str>,
    pub allow: Option<&'a str>,
    pub created_by: &'a str,
    pub created_by_id: Option<&'a str>,
}

/// Check and make a code. Returns the whole code (shown once) and its row, or what to fix.
pub async fn create_code(
    st: &AppState,
    r: CodeRequest<'_>,
) -> Result<(String, Enrollment), String> {
    use crate::db::enrollments::{
        DEFAULT_TTL_MIN, MAX_ACTIVE, MAX_TTL_MIN, MAX_USES, NewEnrollment, full_code,
    };
    let uses = r.uses.unwrap_or(1);
    if !(1..=MAX_USES).contains(&uses) {
        return Err(format!("Uses must be 1 to {MAX_USES}."));
    }
    let ttl = r.ttl_minutes.unwrap_or(DEFAULT_TTL_MIN);
    if !(1..=MAX_TTL_MIN).contains(&ttl) {
        return Err(format!(
            "A code lasts 1 to {MAX_TTL_MIN} minutes (24 hours)."
        ));
    }
    let name = r.name.map(str::trim).filter(|n| !n.is_empty());
    if name.is_some_and(|n| !valid_name(n)) {
        return Err("Names are 1 to 64 letters, digits, dots, dashes or underscores.".into());
    }
    let allow = match r.allow.map(str::trim).filter(|a| !a.is_empty()) {
        None => None,
        Some(a) => {
            let set = super::policy::parse(&[a.to_owned()])?;
            Some(
                super::policy::ALL
                    .iter()
                    .filter(|p| set.contains(p))
                    .map(|p| p.name())
                    .collect::<Vec<_>>()
                    .join(","),
            )
        }
    };
    let now = crate::db::now_ms();
    let live = st
        .db
        .list_enrollments()
        .await
        .map_err(|_| "Service unavailable.".to_owned())?
        .iter()
        .filter(|e| e.usable(now))
        .count();
    if live >= MAX_ACTIVE {
        return Err(format!(
            "At most {MAX_ACTIVE} codes may be open at once. Revoke some first."
        ));
    }
    let (secret, e) = st
        .db
        .create_enrollment(NewEnrollment {
            uses,
            ttl_minutes: ttl,
            name,
            allow_hint: allow.as_deref(),
            created_by: r.created_by,
            created_by_id: r.created_by_id,
        })
        .await
        .map_err(|_| "Service unavailable.".to_owned())?;
    tracing::info!(event = "agent.enroll_code_created", code = %e.prefix, uses, ttl_minutes = ttl, by = %r.created_by, "enrollment code created");
    Ok((
        full_code(&secret, server_fingerprint(&st.cfg).as_deref()),
        e,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_ids_and_names_are_plain() {
        assert!(valid_host_id(&"a".repeat(32)));
        assert!(valid_host_id("0123456789abcdef"));
        assert!(!valid_host_id("short"));
        assert!(!valid_host_id(&"a".repeat(65)));
        assert!(!valid_host_id("0123456789abcdef/"));
        assert!(valid_name("nas-2.lan"));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(!valid_name(&"a".repeat(65)));
    }
}
