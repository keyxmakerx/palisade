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
use crate::auth::token::{constant_time_eq, hash_secret};
use crate::db::agents::EnrollState;
use crate::db::audit::AuditEntry;
use crate::db::enrollments::Enrollment;

/// Enrollment attempts per address per minute.
pub const PER_IP_PER_MIN: u32 = 10;
/// Enrollment attempts per minute from everywhere together.
pub const ALL_PER_MIN: u32 = 60;
/// Agents a server keeps at most (the same cap as Hosts > Agents).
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
    let addr = crate::web::session::client_ip(&parts.extensions);
    let ip = addr.to_string();
    // Per address (an IPv6 /64 counts as one) first, so one noisy host does not use up the shared budget.
    let source = crate::auth::lockout::ip_key(addr).to_string();
    if !st.agents.enroll_per_ip.allow(&source) || !st.agents.enroll_all.allow("all") {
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
    if req
        .host_secret
        .as_deref()
        .is_some_and(|h| !valid_host_secret(h))
    {
        return error(StatusCode::BAD_REQUEST, "invalid host_secret");
    }
    let now = crate::db::now_ms();
    let found = match st.db.enrollment_by_code(&req.code).await {
        Ok(f) => f,
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    };
    let existing = match &found {
        Some(_) => match st.db.agent_by_host(&req.host_id).await {
            Ok(a) => a,
            Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
        },
        None => None,
    };
    // The answer to an earlier try with this same code may have been lost: hand the
    // agent a fresh token without spending another use, while it never connected since.
    if let (Some(code), Some(a)) = (&found, &existing) {
        let Ok(es) = st.db.agent_enrollment(a.id).await else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
        };
        if is_retry(code, a, &es, req.host_secret.as_deref(), now) {
            return retry(&st, &ip, code, a).await;
        }
    }
    let code = match found {
        Some(e) if e.usable(now) => e,
        found => {
            let what = found.map_or_else(
                || "unknown code".to_owned(),
                |e| format!("code {}… is no longer usable", e.prefix),
            );
            return deny(&st, &ip, what).await;
        }
    };
    // A code made from an agent's row re-enrolls that agent and nothing else.
    if let Some(bound) = code.agent_id
        && existing.as_ref().map(|a| a.id) != Some(bound)
    {
        return deny(
            &st,
            &ip,
            format!("code {}… is for another agent", code.prefix),
        )
        .await;
    }
    let who = format!("enroll:{}", code.prefix);
    match existing {
        Some(a) => re_enroll(&st, &ip, &who, &code, a, &req, req.force).await,
        None => new_agent(&st, &ip, &who, &code, &req).await,
    }
}

/// Host secrets are what the agent made (base64url, like a code); nothing else is accepted.
pub fn valid_host_secret(h: &str) -> bool {
    (32..=128).contains(&h.len())
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `sent` is the host secret whose hash the agent's row keeps.
fn proves(stored: Option<&str>, sent: Option<&str>) -> bool {
    match (stored, sent) {
        (Some(h), Some(s)) => constant_time_eq(h, &hash_secret(s)),
        _ => false,
    }
}

/// A second try of the enrollment that made (or last re-enrolled) this agent: same
/// code, still live, same host secret (or none on either side, for older agents),
/// and the agent has not connected since. Disabled agents never qualify.
pub fn is_retry(
    code: &Enrollment,
    a: &crate::db::agents::Agent,
    es: &EnrollState,
    host_secret: Option<&str>,
    now: i64,
) -> bool {
    let same_host = match (&es.host_secret_hash, host_secret) {
        (None, None) => true,
        (stored, sent) => proves(stored.as_deref(), sent),
    };
    a.enabled
        && code.revoked_at.is_none()
        && code.expires_at > now
        && es.code_id == Some(code.id)
        && es
            .enrolled_at
            .is_some_and(|t| a.last_seen_at.is_none_or(|seen| seen < t))
        && same_host
}

async fn deny(st: &AppState, ip: &str, what: String) -> Response {
    tracing::warn!(event = "agent.enroll_failed", ip = %ip, reason = %what, "enrollment refused");
    st.agents.note_rejection(
        ip.to_owned(),
        "Refused an enrollment code: it is wrong, expired, used up or revoked. Make a new one under Enrollment codes.",
    );
    audit(st, ip, "DENIED", what, "agent-enroll".into()).await;
    error(StatusCode::UNAUTHORIZED, BAD_CODE)
}

/// Answer a retried enrollment with a fresh token; no use is spent.
async fn retry(
    st: &AppState,
    ip: &str,
    code: &Enrollment,
    a: &crate::db::agents::Agent,
) -> Response {
    let Ok(Some(token)) = st.db.re_enroll_agent(a.id, code.id, None, false).await else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    st.agents.relay.stop(a.id);
    tracing::info!(event = "agent.enroll_retried", agent = %a.name, ip = %ip, code = %code.prefix, "enrollment tried again before the agent connected; new token, no use spent");
    audit(
        st,
        ip,
        "OK",
        format!(
            "{} enrolled again before it connected; new token, no use spent (code {}…)",
            a.name, code.prefix
        ),
        format!("enroll:{}", code.prefix),
    )
    .await;
    created(a.id, a.name.clone(), token, code)
}

fn refuse(
    status: StatusCode,
    error_code: &str,
    a: &crate::db::agents::Agent,
    msg: &str,
) -> Response {
    answer(
        status,
        json!({
            "error": error_code,
            "agent_id": a.id,
            "name": a.name,
            "message": msg,
        }),
    )
}

/// The host already has an agent: say so, or with `force` (or a code made for this
/// agent) give it a new token once the host proves it is the same one.
async fn re_enroll(
    st: &AppState,
    ip: &str,
    who: &str,
    code: &Enrollment,
    a: crate::db::agents::Agent,
    req: &EnrollRequest,
    force: bool,
) -> Response {
    let bound = code.agent_id == Some(a.id);
    if !force && !bound {
        tracing::info!(event = "agent.enroll_exists", agent = %a.name, ip = %ip, "host is already enrolled; no use spent");
        return refuse(
            StatusCode::CONFLICT,
            "already enrolled",
            &a,
            "This host already has an agent. Keep its token, or enroll again with --force to replace it.",
        );
    }
    if !a.enabled {
        tracing::warn!(event = "agent.enroll_disabled", agent = %a.name, ip = %ip, "re-enrollment of a disabled agent refused");
        audit(
            st,
            ip,
            "DENIED",
            format!("{} is disabled; re-enrollment refused", a.name),
            who.to_owned(),
        )
        .await;
        return refuse(
            StatusCode::FORBIDDEN,
            "agent disabled",
            &a,
            "The agent for this host is disabled, so it cannot enroll again. Enable it in Hosts > Agents first, or remove it and enroll this host anew.",
        );
    }
    // A running agent keeps its identity: a copied host id must not take over a live host.
    if super::is_online(&a, crate::db::now_ms()) {
        return refuse(
            StatusCode::CONFLICT,
            "agent online",
            &a,
            "The agent for this host is still connected. Stop it first, wait two minutes, then enroll again.",
        );
    }
    let Ok(es) = st.db.agent_enrollment(a.id).await else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    // The host id alone is not proof (it comes from /etc/machine-id, which local users
    // can read and cloned machines share): the host secret or a code made for this agent is.
    if !bound && !proves(es.host_secret_hash.as_deref(), req.host_secret.as_deref()) {
        let (why, msg) = if es.host_secret_hash.is_none() {
            (
                "has no host secret (enrolled before they existed)",
                "This agent enrolled before host secrets existed, so --force alone cannot replace it. In Hosts > Agents, use Re-enroll code on its row and enroll with that code.",
            )
        } else {
            (
                "host secret did not match",
                "This host could not prove it is the agent's host (its host_secret file is missing or differs). In Hosts > Agents, use Re-enroll code on the agent's row and enroll with that code.",
            )
        };
        tracing::warn!(event = "agent.enroll_unproven", agent = %a.name, ip = %ip, reason = why, "forced re-enrollment refused");
        st.agents.note_rejection(
            ip.to_owned(),
            "Refused to re-enroll an agent: the host did not prove it is the agent's host. Use Re-enroll code on the agent's row.",
        );
        audit(
            st,
            ip,
            "DENIED",
            format!("{}: forced re-enrollment refused, {why}", a.name),
            who.to_owned(),
        )
        .await;
        return refuse(StatusCode::FORBIDDEN, "host not proven", &a, msg);
    }
    match st.db.take_enrollment_use(code.id).await {
        Ok(true) => {}
        Ok(false) => return error(StatusCode::UNAUTHORIZED, BAD_CODE),
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    }
    // A code made for this agent also records the host secret it sent, replacing a lost one.
    let Ok(Some(token)) = st
        .db
        .re_enroll_agent(a.id, code.id, req.host_secret.as_deref(), bound)
        .await
    else {
        let _ = st.db.refund_enrollment_use(code.id).await;
        return error(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    };
    st.agents.clear_problem(a.id);
    st.agents.relay.stop(a.id);
    tracing::warn!(event = "agent.re_enrolled", agent = %a.name, ip = %ip, code = %code.prefix, "agent re-enrolled; its old token stopped working");
    audit(
        st,
        ip,
        "OK",
        format!(
            "{} re-enrolled, token replaced (code {}…{})",
            a.name,
            code.prefix,
            if bound { ", made for this agent" } else { "" }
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
            .create_enrolled_agent(
                &name,
                &created_by,
                &req.host_id,
                req.host_secret.as_deref(),
                code.id,
            )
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
                    return re_enroll(st, ip, who, code, a, req, false).await;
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
/// (as https:// when this server has TLS, and with AGENT_LISTEN's port). None leaves it to the page's own address.
pub fn configured_url(cfg: &crate::config::Config) -> Option<url::Url> {
    if let Some(u) = &cfg.agent_public_url {
        return Some(u.clone());
    }
    let mut u = cfg.public_url.clone()?;
    if cfg.tls_enabled() {
        let _ = u.set_scheme("https");
    }
    if let Some(a) = cfg.agent_listen {
        // Not through a proxy in front of the main port: the scheme is this server's own.
        let _ = u.set_scheme(if cfg.tls_enabled() { "https" } else { "http" });
        let _ = u.set_port(Some(a.port()));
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
    /// Make the code for this agent only (re-enrollment from its row).
    pub agent_id: Option<i64>,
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
            agent_id: r.agent_id,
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
