//! `/api/v1` for agents, schedules and job cancel, so `clamctl` and MCP can do what the UI does.
//!
//! A token limited to some endpoints or path roots never reaches an agent:
//! those limits are about this server's clamd and folders.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{Principal, Via, Who, bad, err, forbidden, ok, unavailable, visible_job};
use crate::app::AppState;
use crate::cron::Cron;
use crate::db::agents::Agent;
use crate::db::now_ms;
use crate::db::schedules::{NewSchedule, Schedule};
use crate::scan;
use crate::timefmt::rfc3339;

const MAX_PATHS: usize = 50;

/// True if this caller may send work to agents at all.
fn reaches_agents(p: &Principal) -> bool {
    match &p.who {
        Who::User(_) => true,
        Who::Token(t) => t.endpoint_ids.is_none() && t.path_roots.is_none(),
    }
}

/// The folders a token is limited to, resolved; None when this caller has no such limit.
async fn token_roots(st: &AppState, p: &Principal) -> Option<Vec<std::path::PathBuf>> {
    let Who::Token(t) = &p.who else { return None };
    let mut out = Vec::new();
    for r in t.path_roots.as_ref()? {
        if let Ok(r) = scan::resolve_path(&st.cfg.scan_roots, r).await {
            out.push(r);
        }
    }
    Some(out)
}

/// Whether this caller may see and change `s`: its agent or endpoint, and every folder it scans.
fn reaches_schedule(p: &Principal, roots: Option<&[std::path::PathBuf]>, s: &Schedule) -> bool {
    match s.agent_id {
        Some(_) => reaches_agents(p),
        None => {
            p.endpoint_ok(s.endpoint_id)
                && roots.is_none_or(|roots| {
                    s.paths
                        .iter()
                        .all(|x| roots.iter().any(|r| std::path::Path::new(x).starts_with(r)))
                })
        }
    }
}

fn agent_json(st: &AppState, a: &Agent, now: i64) -> Value {
    json!({
        "id": a.id,
        "name": a.name,
        "enabled": a.enabled,
        "online": crate::agent::is_online(a, now),
        "lastSeenAt": a.last_seen_at.map(rfc3339),
        "version": a.version,
        "clamdVersion": a.clamd_version,
        "roots": a.roots,
        "slots": a.slots,
        "versionHint": st.agents.version_hint(a.id),
        "checksOnly": a.checks_only(),
        "relay": a.relay_mode,
        "relayAllowed": a.relay_allowed,
    })
}

/// `GET /api/v1/agents`
pub async fn list(State(st): State<Arc<AppState>>, p: Principal) -> Response {
    if let Err(r) = p.require("endpoints:read") {
        return r;
    }
    if !reaches_agents(&p) {
        return ok(StatusCode::OK, json!([]));
    }
    let Ok(list) = st.db.list_agents().await else {
        return unavailable();
    };
    let now = now_ms();
    ok(
        StatusCode::OK,
        Value::Array(list.iter().map(|a| agent_json(&st, a, now)).collect()),
    )
}

/// An agent named by id or by name in a request.
pub async fn find_agent(
    st: &AppState,
    id: Option<i64>,
    name: Option<&str>,
) -> Result<Option<Agent>, Response> {
    if id.is_none() && name.is_none_or(|n| n.trim().is_empty()) {
        return Ok(None);
    }
    let Ok(list) = st.db.list_agents().await else {
        return Err(unavailable());
    };
    let found = list.into_iter().find(|a| {
        id.is_some_and(|i| i == a.id)
            || name.is_some_and(|n| n.trim().eq_ignore_ascii_case(&a.name))
    });
    match found {
        Some(a) => Ok(Some(a)),
        None => Err(bad("Unknown agent.")),
    }
}

/// Queue a path scan on an agent; the caller has checked scope and CSRF.
pub async fn scan_on_agent(st: &AppState, p: &Principal, a: &Agent, path: &str) -> Response {
    if !reaches_agents(p) {
        return forbidden();
    }
    if let Some(m) = crate::agent::refuse(a, path) {
        tracing::warn!(event = "scan.path_rejected", principal = %p.name(), ip = %p.ip, path = %path, agent = %a.name, "path outside the agent's SCAN_ROOTS");
        return bad(m);
    }
    let name = p.name();
    let job = match st
        .db
        .create_job(crate::db::jobs::NewJob {
            kind: scan::KIND_PATH,
            target: path,
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(a.id),
            submitted_by: Some(&name),
            transport: p.transport(),
            running: false,
            skip: None,
        })
        .await
    {
        Ok(j) => j,
        Err(_) => return unavailable(),
    };
    p.audit(
        st,
        "SCAN_PATH",
        Some(&job),
        Some(format!("agent:{} {}", a.name, job.target)),
    )
    .await;
    st.agents.poke();
    if !crate::agent::is_online(a, now_ms()) {
        tracing::info!(event = "scan.queued_offline", job_id = %job.id, agent = %a.name, "path scan queued for an offline agent");
    }
    ok(
        StatusCode::ACCEPTED,
        json!({"jobId": job.id, "status": job.status, "created": 1, "jobIds": [job.id], "agentId": a.id}),
    )
}

/// `POST /api/v1/jobs/{id}/cancel`
pub async fn cancel(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = p.require("scan:path").and_then(|()| p.check_csrf(&headers)) {
        return r;
    }
    let job = match visible_job(&st, &p, &id).await {
        Ok(j) => j,
        Err(r) => return r,
    };
    if job.agent_id.is_some() && !reaches_agents(&p) {
        return forbidden();
    }
    match crate::cancel::cancel(&st, &job, &p.name()).await {
        Ok(()) => {
            p.audit(&st, "CANCEL_JOB", Some(&job), Some(job.target.clone()))
                .await;
            match st.db.job(&job.id).await {
                Ok(Some(j)) => ok(StatusCode::OK, super::job_json(&j)),
                _ => unavailable(),
            }
        }
        Err(m) => err(StatusCode::CONFLICT, "conflict", m),
    }
}

// ---- schedules ----

fn hhmm(m: i64) -> String {
    format!("{:02}:{:02}", m / 60, m % 60)
}

/// `HH:MM` to minute of the day.
fn parse_hhmm(v: &str) -> Result<i64, String> {
    let bad = || format!("{v} is not a time like 22:00.");
    let (h, m) = v.trim().split_once(':').ok_or_else(bad)?;
    let (h, m): (i64, i64) = (h.parse().map_err(|_| bad())?, m.parse().map_err(|_| bad())?);
    if !(0..24).contains(&h) || !(0..60).contains(&m) {
        return Err(bad());
    }
    Ok(h * 60 + m)
}

fn schedule_json(cfg: &crate::config::Config, s: &Schedule, agents: &[Agent]) -> Value {
    let (zone, tz) = crate::schedule::zone_of(cfg, s);
    // The next start in the schedule's zone, skipping cron times outside its window.
    let next = match s.cron.parse::<Cron>() {
        Ok(c) if s.enabled => crate::schedule::next_runs(
            &c,
            s.window,
            &tz,
            now_ms().max(s.last_run_at.unwrap_or(0)),
            1,
        )
        .first()
        .map(|t| rfc3339(*t)),
        _ => None,
    };
    json!({
        "id": s.id,
        "name": s.name,
        "cron": s.cron,
        "paths": s.paths,
        "endpointId": s.endpoint_id,
        "agentId": s.agent_id,
        "agent": s.agent_id.and_then(|id| agents.iter().find(|a| a.id == id)).map(|a| a.name.clone()),
        "enabled": s.enabled,
        "eicarCheck": s.eicar_check,
        "skipUnchanged": s.skip_unchanged,
        "skipOffPaths": s.skip_off,
        "lastFullScanAt": s.full_done_at.map(rfc3339),
        "fullScanOverdue": crate::schedule::full_scan_late(cfg, s, now_ms()),
        "createdAt": rfc3339(s.created_at),
        "lastRunAt": s.last_run_at.map(rfc3339),
        "lastJobId": s.last_job_id,
        "nextRunAt": next,
        "timeZone": zone,
        "window": s.window.map(|(a, b)| json!({"start": hhmm(a), "end": hhmm(b)})),
        "exclusions": s.exclusions,
    })
}

/// `GET /api/v1/schedules`
pub async fn list_schedules(State(st): State<Arc<AppState>>, p: Principal) -> Response {
    if let Err(r) = p.require("schedules:read") {
        return r;
    }
    let (Ok(list), Ok(agents)) = (st.db.list_schedules().await, st.db.list_agents().await) else {
        return unavailable();
    };
    let roots = token_roots(&st, &p).await;
    let items: Vec<Value> = list
        .iter()
        .filter(|s| reaches_schedule(&p, roots.as_deref(), s))
        .map(|s| schedule_json(&st.live(), s, &agents))
        .collect();
    ok(StatusCode::OK, Value::Array(items))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewScheduleBody {
    name: String,
    cron: String,
    paths: Vec<String>,
    endpoint_id: Option<i64>,
    agent_id: Option<i64>,
    agent: Option<String>,
    /// On unless the request turns it off.
    #[serde(default = "eicar_default")]
    eicar_check: bool,
    /// Off unless the request turns it on.
    #[serde(default)]
    skip_unchanged: bool,
    /// IANA zone for the cron fields and the window; empty means the server default.
    time_zone: Option<String>,
    /// Start runs only between these local times.
    window: Option<WindowBody>,
    #[serde(default)]
    exclusions: Vec<String>,
}

fn eicar_default() -> bool {
    true
}

#[derive(Deserialize)]
pub struct WindowBody {
    start: String,
    end: String,
}

/// `POST /api/v1/schedules`
pub async fn create_schedule(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    body: Result<Json<NewScheduleBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(r) = p
        .require("schedules:write")
        .and_then(|()| p.check_csrf(&headers))
    {
        return r;
    }
    let Ok(Json(b)) = body else {
        return bad("Send JSON with name, cron and paths.");
    };
    let name = b.name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return bad("Names are 1 to 100 characters.");
    }
    let cron = b.cron.trim();
    let parsed = match cron.parse::<Cron>() {
        Ok(c) => c,
        Err(e) => return bad(&format!("cron: {e}.")),
    };
    let zone_name = b.time_zone.as_deref().map(str::trim).unwrap_or("");
    let tz = match zone_name {
        "" => crate::schedule::default_zone(&st.live()).1,
        z => match crate::cron::zone(z) {
            Ok(tz) => tz,
            Err(e) => return bad(&format!("timeZone: {e}.")),
        },
    };
    let window = match &b.window {
        None => None,
        Some(w) => match (parse_hhmm(&w.start), parse_hhmm(&w.end)) {
            (Ok(a), Ok(z)) if a != z => Some((a, z)),
            (Err(e), _) | (_, Err(e)) => return bad(&format!("window: {e}")),
            _ => return bad("window: start and end must differ."),
        },
    };
    if crate::schedule::next_runs(&parsed, window, &tz, now_ms(), 1).is_empty() {
        return bad("That schedule never runs inside its window.");
    }
    let agent = match find_agent(&st, b.agent_id, b.agent.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if agent.is_some() && b.endpoint_id.is_some() {
        return bad("Give endpointId or an agent, not both.");
    }
    if agent.is_some() && !reaches_agents(&p) {
        return forbidden();
    }
    if agent.is_none() {
        match b.endpoint_id {
            Some(id) if id <= 0 => return bad("endpointId must be positive."),
            Some(id) if !p.endpoint_ok(Some(id)) => return forbidden(),
            Some(id) => match st.db.endpoint(id).await {
                Ok(Some(e)) if e.enabled => {}
                Ok(_) => return bad("Unknown or disabled endpoint."),
                Err(_) => return unavailable(),
            },
            None if !p.endpoint_ok(None) => return bad("endpointId is required for this token."),
            None => {}
        }
        if st.cfg.scan_roots.is_empty() {
            return bad("Set SCAN_ROOTS before adding schedules.");
        }
    }
    let roots = token_roots(&st, &p).await;
    let mut paths: Vec<String> = Vec::new();
    for line in b.paths.iter().map(|l| l.trim()).filter(|l| !l.is_empty()) {
        let path = match &agent {
            Some(a) => match crate::agent::refuse(a, line) {
                None => line.to_owned(),
                Some(m) => return bad(&format!("{line}: {m}")),
            },
            None => match scan::resolve_path(&st.cfg.scan_roots, line).await {
                Ok(r) => match r.to_str() {
                    Some(s) if st.excluded(s) => {
                        return bad(&format!("{line}: {}", scan::PATH_EXCLUDED));
                    }
                    Some(s) => s.to_owned(),
                    None => return bad(&format!("{line}: only UTF-8 paths can be scheduled.")),
                },
                Err(m) => return bad(&format!("{line}: {m}")),
            },
        };
        if agent.is_none()
            && let Some(roots) = &roots
            && !roots
                .iter()
                .any(|r| std::path::Path::new(&path).starts_with(r))
        {
            return forbidden();
        }
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    if paths.is_empty() || paths.len() > MAX_PATHS {
        return bad(&format!("Give 1 to {MAX_PATHS} paths."));
    }
    let mut exclusions: Vec<String> = Vec::new();
    for line in b
        .exclusions
        .iter()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
    {
        let e = match &agent {
            Some(a) => match crate::agent::refuse(a, line) {
                None => line.trim_end_matches('/').to_owned(),
                Some(m) => return bad(&format!("{line}: {m}")),
            },
            None => match scan::resolve_path(&st.cfg.scan_roots, line).await {
                Ok(r) => match r.to_str() {
                    Some(s) => s.to_owned(),
                    None => return bad(&format!("{line}: only UTF-8 paths can be excluded.")),
                },
                Err(m) => return bad(&format!("{line}: {m}")),
            },
        };
        if !exclusions.contains(&e) {
            exclusions.push(e);
        }
    }
    if exclusions.len() > MAX_PATHS {
        return bad(&format!("At most {MAX_PATHS} exclusions."));
    }
    if agent.is_some() {
        // The agent's folders cannot be listed from here to scan around an inner exclusion.
        if let Some(e) = exclusions.iter().find(|e| {
            paths
                .iter()
                .any(|p| std::path::Path::new(e).starts_with(p) && e != &p)
        }) {
            return bad(&format!(
                "{e}: on an agent, exclusions can only leave out whole paths; use ExcludePath in that host's clamd.conf for folders inside a path."
            ));
        }
    } else if let Err(m) = crate::schedule::expand(&paths, &exclusions).await {
        return bad(&m);
    }
    let created = st
        .db
        .create_schedule(NewSchedule {
            name,
            cron,
            paths: &paths,
            endpoint_id: if agent.is_some() { None } else { b.endpoint_id },
            agent_id: agent.as_ref().map(|a| a.id),
            eicar_check: b.eicar_check,
            exclusions: &exclusions,
            window,
            time_zone: (!zone_name.is_empty()).then_some(zone_name),
            skip_unchanged: b.skip_unchanged,
        })
        .await;
    match created {
        Ok(s) => {
            p.audit(
                &st,
                "SCHEDULE_CREATE",
                None,
                Some(format!(
                    "{name} [{cron}] {}{}",
                    paths.join(", "),
                    if b.skip_unchanged {
                        ", skipping unchanged files"
                    } else {
                        ""
                    }
                )),
            )
            .await;
            let agents = st.db.list_agents().await.unwrap_or_default();
            ok(StatusCode::CREATED, schedule_json(&st.live(), &s, &agents))
        }
        Err(_) => err(
            StatusCode::CONFLICT,
            "conflict",
            "That name is already taken.",
        ),
    }
}

async fn visible_schedule(st: &AppState, p: &Principal, id: &str) -> Result<Schedule, Response> {
    let missing = || err(StatusCode::NOT_FOUND, "not_found", "No such schedule.");
    if id.len() > 64 {
        return Err(missing());
    }
    match st.db.schedule(id).await {
        Ok(Some(s)) if reaches_schedule(p, token_roots(st, p).await.as_deref(), &s) => Ok(s),
        Ok(_) => Err(missing()),
        Err(_) => Err(unavailable()),
    }
}

/// `POST /api/v1/schedules/{id}/run`
pub async fn run_schedule(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = p
        .require("schedules:write")
        .and_then(|()| p.check_csrf(&headers))
    {
        return r;
    }
    let s = match visible_schedule(&st, &p, &id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    match crate::schedule::run(&st, &s, "api").await {
        Ok(n) => {
            p.audit(&st, "SCHEDULE_RUN", None, Some(s.name.clone()))
                .await;
            ok(
                StatusCode::ACCEPTED,
                json!({"scheduleId": s.id, "created": n}),
            )
        }
        Err(m) => err(StatusCode::CONFLICT, "conflict", &m),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchBody {
    enabled: Option<bool>,
    skip_unchanged: Option<bool>,
}

/// `PATCH /api/v1/schedules/{id}`: pause or resume, skip unchanged files or not.
pub async fn patch_schedule(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<PatchBody>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(r) = p
        .require("schedules:write")
        .and_then(|()| p.check_csrf(&headers))
    {
        return r;
    }
    let (enabled, skip) = match body {
        Ok(Json(b)) if b.enabled.is_some() || b.skip_unchanged.is_some() => {
            (b.enabled, b.skip_unchanged)
        }
        _ => return bad("Send JSON with enabled, skipUnchanged or both."),
    };
    let s = match visible_schedule(&st, &p, &id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    let mut did = Vec::new();
    if let Some(on) = skip {
        if st.db.set_schedule_skip(&s.id, on).await.is_err() {
            return unavailable();
        }
        did.push(format!("skipUnchanged={on}"));
    }
    if let Some(on) = enabled {
        if st.db.set_schedule_enabled(&s.id, on).await.is_err() {
            return unavailable();
        }
        did.push(format!("enabled={on}"));
    }
    p.audit(
        &st,
        "SCHEDULE_UPDATE",
        None,
        Some(format!("{} {}", s.name, did.join(" "))),
    )
    .await;
    match st.db.schedule(&s.id).await {
        Ok(Some(s)) => {
            let agents = st.db.list_agents().await.unwrap_or_default();
            ok(StatusCode::OK, schedule_json(&st.live(), &s, &agents))
        }
        _ => unavailable(),
    }
}

/// `DELETE /api/v1/schedules/{id}`
pub async fn delete_schedule(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = p
        .require("schedules:write")
        .and_then(|()| p.check_csrf(&headers))
    {
        return r;
    }
    let s = match visible_schedule(&st, &p, &id).await {
        Ok(s) => s,
        Err(r) => return r,
    };
    if st.db.delete_schedule(&s.id).await.is_err() {
        return unavailable();
    }
    p.audit(&st, "SCHEDULE_DELETE", None, Some(s.name.clone()))
        .await;
    axum::response::IntoResponse::into_response(StatusCode::NO_CONTENT)
}

// ---- enrollment codes ----

/// Tokens need `agents:enroll` and no endpoint or path limits; a browser session must have
/// confirmed it is its user in the last few minutes (step-up); Basic proves the password itself.
fn may_enroll(st: &AppState, p: &Principal) -> Result<(), Response> {
    p.require("agents:enroll")?;
    if !reaches_agents(p) {
        return Err(forbidden());
    }
    if matches!(p.via, Via::Cookie)
        && !p
            .session
            .as_ref()
            .is_some_and(|s| crate::web::mfa::is_confirmed(st, s))
    {
        return Err(err(
            StatusCode::FORBIDDEN,
            "confirmation_required",
            "Confirm it's you under Hosts > Agents first; it lasts a few minutes.",
        ));
    }
    Ok(())
}

fn enrollment_json(e: &crate::db::enrollments::Enrollment, now: i64) -> Value {
    json!({
        "id": e.id,
        "prefix": e.prefix,
        "uses_total": e.uses_total,
        "uses_left": e.uses_left,
        "expires_at": rfc3339(e.expires_at),
        "name": e.name,
        "allow": e.allow_hint,
        "created_by": e.created_by,
        "created_at": rfc3339(e.created_at),
        "last_used_at": e.last_used_at.map(rfc3339),
        "state": e.state(now),
    })
}

#[derive(Deserialize)]
pub struct EnrollmentRequest {
    uses: Option<i64>,
    ttl_minutes: Option<i64>,
    name: Option<String>,
    allow: Option<String>,
}

/// `POST /api/v1/agent-enrollments`: the code is in this answer only.
pub async fn create_enrollment(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    body: Result<Json<EnrollmentRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Err(r) = may_enroll(&st, &p).and_then(|()| p.check_csrf(&headers)) {
        return r;
    }
    let Ok(Json(req)) = body else {
        return bad("Send JSON like {\"uses\": 1, \"ttl_minutes\": 60}.");
    };
    let creator_id = match &p.who {
        Who::User(u) => Some(u.id.clone()),
        // The id the token was checked against, not its creator's name, which another account may hold now.
        Who::Token(t) => t.created_by_user_id.clone(),
    };
    let by = p.name();
    let made = crate::agent::enroll::create_code(
        &st,
        crate::agent::enroll::CodeRequest {
            uses: req.uses,
            ttl_minutes: req.ttl_minutes,
            name: req.name.as_deref(),
            allow: req.allow.as_deref(),
            created_by: &by,
            created_by_id: creator_id.as_deref(),
            agent_id: None,
        },
    )
    .await;
    match made {
        Ok((code, e)) => {
            p.audit(
                &st,
                "AGENT_ENROLL_CODE_CREATE",
                None,
                Some(format!(
                    "{}… ({} uses, until {})",
                    e.prefix,
                    e.uses_total,
                    rfc3339(e.expires_at)
                )),
            )
            .await;
            let mut body = json!({
                "id": e.id,
                "code": code,
                "expires_at": rfc3339(e.expires_at),
                "prefix": e.prefix,
                "uses": e.uses_total,
            });
            if let Some(u) = crate::agent::enroll::configured_url(&st.cfg) {
                body["server_url"] = json!(u.as_str().trim_end_matches('/'));
            }
            ok(StatusCode::CREATED, body)
        }
        Err(m) if m == "Service unavailable." => unavailable(),
        Err(m) => bad(&m),
    }
}

/// `GET /api/v1/agent-enrollments`: codes from the last week, never the secrets.
pub async fn list_enrollments(State(st): State<Arc<AppState>>, p: Principal) -> Response {
    if let Err(r) = may_enroll(&st, &p) {
        return r;
    }
    let Ok(list) = st.db.list_enrollments().await else {
        return unavailable();
    };
    let now = now_ms();
    ok(
        StatusCode::OK,
        Value::Array(list.iter().map(|e| enrollment_json(e, now)).collect()),
    )
}

/// `DELETE /api/v1/agent-enrollments/{id}`: the code stops working at once.
pub async fn revoke_enrollment(
    State(st): State<Arc<AppState>>,
    p: Principal,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = may_enroll(&st, &p).and_then(|()| p.check_csrf(&headers)) {
        return r;
    }
    let not_found = || err(StatusCode::NOT_FOUND, "not_found", "No such open code.");
    let Ok(id) = id.parse::<i64>() else {
        return not_found();
    };
    let prefix = match st.db.enrollment(id).await {
        Ok(Some(e)) => e.prefix,
        Ok(None) => return not_found(),
        Err(_) => return unavailable(),
    };
    match st.db.revoke_enrollment(id).await {
        Ok(true) => {
            p.audit(
                &st,
                "AGENT_ENROLL_CODE_REVOKE",
                None,
                Some(format!("{prefix}…")),
            )
            .await;
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(false) => not_found(),
        Err(_) => unavailable(),
    }
}
