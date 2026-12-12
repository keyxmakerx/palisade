//! Approving agent jobs. A host with AGENT_TRUSTED_KEYS_FILE runs some jobs only with an
//! approval signed by a passkey or an offline key it trusts ([`crate::agent::approval`]);
//! this server holds those jobs until an admin signs one here. It checks each approval the
//! way the agent will before keeping it, but the agent checks again and decides.

use std::sync::Arc;

use askama::Template;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use super::admin::{admin_post, audit, fmt_ts};
use super::passkeys::{jerr, jok, relying_party};
use super::session::Auth;
use super::{Nav, RequestInfo, csrf, error_page, render};
use crate::agent::PendingApproval;
use crate::agent::approval::{self, Approval, JobRef, Proof, TrustedKey};
use crate::agent::proto::SigningInfo;
use crate::app::AppState;
use crate::auth::Role;
use crate::auth::webauthn::{self, b64u, unb64u};
use crate::db::jobs::{self, Job};
use crate::db::now_ms;
use crate::db::sessions::Session;
use crate::db::users::User;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/admin/agents/approvers", get(approvers))
        .route("/admin/agents/{id}/approvals", get(page))
        .route(
            "/admin/agents/{id}/approvals/options",
            post(passkey_options),
        )
        .route(
            "/admin/agents/{id}/approvals/passkey",
            post(passkey_approve),
        )
        .route("/admin/agents/{id}/approvals/prepare", post(prepare))
        .route("/admin/agents/{id}/approvals/offline", post(offline))
}

/// How long a payload handed out for signing stays usable here (the agent has its own window).
const PENDING_MS: i64 = 30 * 60_000;

/// Jobs of this agent held for an approval, oldest first, at most one payload's worth.
pub async fn waiting(st: &AppState, agent_id: i64) -> (Option<SigningInfo>, Vec<Job>) {
    let Ok(Some(signing)) = st.db.agent_signing(agent_id).await else {
        return (None, Vec::new());
    };
    let list = st
        .db
        .agent_jobs(agent_id, jobs::QUEUED)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|j| j.approval.is_none() && approval::needed(&signing, &j.kind, &j.target))
        .take(approval::MAX_JOBS)
        .collect();
    (Some(signing), list)
}

fn trusted(s: &SigningInfo) -> Vec<TrustedKey> {
    approval::parse_trusted(&s.keys.join("\n")).unwrap_or_default()
}

fn origin(s: &SigningInfo) -> Option<(String, String)> {
    let u = url::Url::parse(s.origin.as_deref()?).ok()?;
    approval::origin_parts(&u).ok()
}

/// The payload for the requested jobs (comma-separated ids), which must all still be waiting.
async fn payload_for(st: &AppState, agent_id: i64, requested: &str) -> Result<Vec<u8>, String> {
    let ids: Vec<&str> = requested
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if ids.is_empty() || ids.len() > approval::MAX_JOBS {
        return Err("Nothing to approve.".into());
    }
    let (_, list) = waiting(st, agent_id).await;
    let mut refs = Vec::with_capacity(ids.len());
    for id in &ids {
        let Some(j) = list.iter().find(|j| j.id == *id) else {
            return Err("The list of waiting jobs changed. Reload the page.".into());
        };
        refs.push(JobRef {
            id: j.id.clone(),
            kind: j.kind.clone(),
            target: j.target.clone(),
        });
    }
    let Ok(Some(hash)) = st.db.agent_token_hash(agent_id).await else {
        return Err("Unknown agent.".into());
    };
    let p = approval::Payload::new(approval::binding(&hash), refs, approval::now_secs()).encode();
    if p.len() > approval::MAX_PAYLOAD {
        return Err("These jobs are too large to approve at once.".into());
    }
    Ok(p)
}

/// Check an approval as the agent will, then keep it with each job it covers.
async fn attach(
    st: &AppState,
    me: &User,
    info: &RequestInfo,
    agent: &crate::db::agents::Agent,
    payload: &[u8],
    proof: Proof,
) -> Result<String, String> {
    let (Some(signing), _) = waiting(st, agent.id).await else {
        return Err("This agent no longer asks for approvals.".into());
    };
    let p = approval::Payload::decode(payload)?;
    let Ok(Some(hash)) = st.db.agent_token_hash(agent.id).await else {
        return Err("Unknown agent.".into());
    };
    let a = Approval {
        payload: b64u(payload),
        proof,
    };
    let (keys, origin, me_agent) = (
        trusted(&signing),
        origin(&signing),
        approval::binding(&hash),
    );
    let now = approval::now_secs();
    for j in &p.jobs {
        if let Err((_, why)) = approval::verify(&a, &keys, origin.as_ref(), &me_agent, j, now) {
            return Err(format!("The agent would refuse this approval: {why}."));
        }
    }
    let json = serde_json::to_string(&a).map_err(|_| "Service unavailable.".to_owned())?;
    let mut n = 0usize;
    for j in &p.jobs {
        if st
            .db
            .set_job_approval(&j.id, agent.id, &json)
            .await
            .unwrap_or(false)
        {
            n += 1;
        }
    }
    if n == 0 {
        return Err("Those jobs are no longer waiting.".into());
    }
    st.agents.poke();
    let how = match a.proof {
        Proof::Passkey { .. } => "passkey",
        Proof::Ed25519 { .. } => "offline key",
    };
    tracing::info!(event = "agent.jobs_approved", agent = %agent.name, jobs = n, by = %me.username, how, nonce = %p.nonce, "jobs approved for an agent");
    let ids: Vec<&str> = p.jobs.iter().map(|j| j.id.as_str()).collect();
    audit(
        st,
        me,
        info,
        "JOB_APPROVE",
        format!("{}: {n} job(s) by {how}: {}", agent.name, ids.join(",")),
    )
    .await;
    Ok(format!(
        "{n} job(s) approved; {} runs them now.",
        agent.name
    ))
}

async fn agent_of(st: &AppState, id: &str) -> Option<crate::db::agents::Agent> {
    st.db.agent(id.parse().ok()?).await.ok().flatten()
}

// ---- the page ----

struct JobView {
    id: String,
    kind: String,
    target: String,
    submitted: String,
    by: String,
}

/// A payload ready to sign offline.
struct OfflineView {
    nonce: String,
    payload: String,
}

#[derive(Template)]
#[template(path = "admin_approvals.html")]
struct ApprovalsPage {
    nav: Nav,
    id: i64,
    name: String,
    kinds: String,
    origin: String,
    jobs: Vec<JobView>,
    job_ids: String,
    /// Empty when this admin can approve with a passkey here, else why not (a code).
    passkey_why: &'static str,
    offline_ready: bool,
    offline: Option<OfflineView>,
}

async fn show(
    st: &AppState,
    h: &HeaderMap,
    nav: Nav,
    me: &User,
    agent: &crate::db::agents::Agent,
    offline: Option<OfflineView>,
) -> Response {
    let (signing, list) = waiting(st, agent.id).await;
    let signing = signing.unwrap_or_default();
    let keys = trusted(&signing);
    let mine = st.db.list_passkeys(&me.id).await.unwrap_or_default();
    let passkey_why = passkey_problem(st, h, &signing, &keys, &mine).map_or("", |p| p.0);
    let status = if nav.error.is_some() {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::OK
    };
    render(
        status,
        &ApprovalsPage {
            id: agent.id,
            name: agent.name.clone(),
            kinds: signing.kinds.join(", "),
            origin: signing.origin.clone().unwrap_or_default(),
            job_ids: list
                .iter()
                .map(|j| j.id.as_str())
                .collect::<Vec<_>>()
                .join(","),
            jobs: list
                .into_iter()
                .map(|j| JobView {
                    submitted: fmt_ts(j.submitted_at),
                    by: j.submitted_by.unwrap_or_default(),
                    id: j.id,
                    kind: j.kind,
                    target: j.target,
                })
                .collect(),
            passkey_why,
            offline_ready: keys.iter().any(|k| matches!(k, TrustedKey::Ed25519 { .. })),
            offline,
            nav,
        },
    )
}

/// Why this admin cannot approve with a passkey here, if they cannot: (code for the page, text).
fn passkey_problem(
    st: &AppState,
    h: &HeaderMap,
    signing: &SigningInfo,
    keys: &[TrustedKey],
    mine: &[crate::db::passkeys::Passkey],
) -> Option<(&'static str, &'static str)> {
    if !keys.iter().any(|k| matches!(k, TrustedKey::Passkey { .. })) {
        return Some(("no-passkey", "This agent trusts no passkey."));
    }
    if !mine.iter().any(|p| trusts(keys, p)) {
        return Some((
            "not-trusted",
            "None of your passkeys is in this agent's AGENT_TRUSTED_KEYS_FILE. Add its line from Approver keys on the agent host.",
        ));
    }
    let here = relying_party(st, h).map(|(o, _)| o);
    if here.is_none() || here != signing.origin {
        return Some((
            "origin",
            "This agent takes passkey approvals made at its AGENT_APPROVAL_ORIGIN only. Open Palisade at that address.",
        ));
    }
    None
}

fn trusts(keys: &[TrustedKey], p: &crate::db::passkeys::Passkey) -> bool {
    keys.iter().any(|k| {
        matches!(k, TrustedKey::Passkey { credential, cose }
            if *credential == p.cred_id.trim_end_matches('=') && *cose == p.public_key.trim_end_matches('='))
    })
}

async fn page(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(a) = agent_of(&st, &id).await else {
        return error_page(StatusCode::NOT_FOUND, "Unknown agent.");
    };
    show(&st, &headers, Nav::new("agents", &s, &u), &u, &a, None).await
}

// ---- passkey ----

#[derive(Deserialize)]
struct OptionsBody {
    #[serde(default)]
    csrf: String,
    #[serde(default)]
    jobs: String,
}

async fn passkey_options(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<OptionsBody>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Admin) else {
        return jerr(StatusCode::FORBIDDEN, "Admins only.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let Some(a) = agent_of(&st, &id).await else {
        return jerr(StatusCode::NOT_FOUND, "Unknown agent.");
    };
    let signing = st
        .db
        .agent_signing(a.id)
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
    let keys = trusted(&signing);
    let mine = st.db.list_passkeys(&u.id).await.unwrap_or_default();
    if let Some((_, why)) = passkey_problem(&st, &headers, &signing, &keys, &mine) {
        return jerr(StatusCode::BAD_REQUEST, why);
    }
    let Some((_, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let payload = match payload_for(&st, a.id, &b.jobs).await {
        Ok(p) => p,
        Err(m) => return jerr(StatusCode::BAD_REQUEST, &m),
    };
    // The challenge is the payload's digest: the passkey signs exactly these jobs.
    let Ok(handle) = st
        .db
        .create_challenge_with("approve", Some(&u.id), &approval::challenge(&payload))
        .await
    else {
        return jerr(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    let held = st.agents.hold_approval(
        handle.clone(),
        PendingApproval {
            agent_id: a.id,
            user_id: u.id.clone(),
            payload: payload.clone(),
            expires: now_ms() + PENDING_MS,
        },
    );
    if !held {
        return jerr(StatusCode::TOO_MANY_REQUESTS, "Try again in a minute.");
    }
    let allow: Vec<_> = mine
        .iter()
        .filter(|p| trusts(&keys, p))
        .map(|k| json!({ "type": "public-key", "id": k.cred_id }))
        .collect();
    jok(json!({
        "handle": handle,
        "publicKey": {
            "challenge": approval::challenge(&payload),
            "rpId": rp_id,
            "allowCredentials": allow,
            "userVerification": "required",
            "timeout": 120000
        }
    }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApproveBody {
    #[serde(default)]
    csrf: String,
    handle: String,
    id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

async fn passkey_approve(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(b): Json<ApproveBody>,
) -> Response {
    let Ok((s, u)) = auth.require(Role::Admin) else {
        return jerr(StatusCode::FORBIDDEN, "Admins only.");
    };
    if !csrf::token_ok(&s.csrf_token, Some(&b.csrf)) {
        return jerr(StatusCode::FORBIDDEN, "Reload the page and try again.");
    }
    let lock = format!("2fa:{}", u.id);
    if st.mfa_lockout.check(&lock, info.ip).is_err() {
        return jerr(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts. Try again later.",
        );
    }
    let Some(a) = agent_of(&st, &id).await else {
        return jerr(StatusCode::NOT_FOUND, "Unknown agent.");
    };
    let pending = st.agents.pending_approval(&b.handle, true);
    let (Ok(Some(ch)), Some(p)) = (st.db.take_challenge(&b.handle).await, pending) else {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    };
    if ch.purpose != "approve"
        || ch.user_id.as_deref() != Some(u.id.as_str())
        || p.user_id != u.id
        || p.agent_id != a.id
        || ch.challenge != approval::challenge(&p.payload)
    {
        return jerr(StatusCode::BAD_REQUEST, "This request expired. Try again.");
    }
    let Some((origin, rp_id)) = relying_party(&st, &headers) else {
        return jerr(StatusCode::BAD_REQUEST, "Set PUBLIC_URL to use passkeys.");
    };
    let reject = |why: String| {
        tracing::warn!(event = "auth.approval_failed", user = %u.username, ip = %info.ip, reason = %why, "passkey approval rejected");
        let _ = st.mfa_lockout.fail(&lock, info.ip);
        jerr(StatusCode::UNAUTHORIZED, "That passkey was not accepted.")
    };
    let pk = match st.db.passkey_by_cred(&b.id).await {
        Ok(Some(k)) if k.user_id == u.id => k,
        _ => return reject("not one of this user's passkeys".into()),
    };
    let (Ok(cd), Ok(ad), Ok(sig)) = (
        unb64u(&b.client_data_json),
        unb64u(&b.authenticator_data),
        unb64u(&b.signature),
    ) else {
        return jerr(
            StatusCode::BAD_REQUEST,
            "The browser sent an unreadable answer.",
        );
    };
    let count = match webauthn::verify_assertion(
        &cd,
        &ad,
        &sig,
        &ch.challenge,
        &origin,
        &rp_id,
        &pk.public_key,
    ) {
        Ok(c) => c,
        Err(e) => return reject(e),
    };
    if !st
        .db
        .use_passkey(&pk.id, pk.sign_count, count)
        .await
        .unwrap_or(false)
    {
        tracing::error!(event = "auth.passkey_cloned", user_id = %u.id, "passkey counter went backwards: it may have been copied");
        return reject("counter went backwards".into());
    }
    st.mfa_lockout.success(&lock, info.ip);
    let proof = Proof::Passkey {
        credential: pk.cred_id.trim_end_matches('=').to_owned(),
        authenticator_data: b.authenticator_data,
        client_data_json: b.client_data_json,
        signature: b.signature,
    };
    match attach(&st, &u, &info, &a, &p.payload, proof).await {
        Ok(msg) => jok(json!({ "ok": true, "message": msg, "reload": true })),
        Err(m) => jerr(StatusCode::BAD_REQUEST, &m),
    }
}

// ---- offline key ----

#[derive(Deserialize)]
struct PrepareForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    jobs: String,
}

async fn prepare(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<PrepareForm>,
) -> Response {
    let (s, u) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(a) = agent_of(&st, &id).await else {
        return error_page(StatusCode::NOT_FOUND, "Unknown agent.");
    };
    let mut nav = Nav::new("agents", &s, &u);
    let payload = match payload_for(&st, a.id, &f.jobs).await {
        Ok(p) => p,
        Err(m) => {
            nav.error = Some(m);
            return show(&st, &headers, nav, &u, &a, None).await;
        }
    };
    let Ok(p) = approval::Payload::decode(&payload) else {
        return error_page(StatusCode::SERVICE_UNAVAILABLE, "Service unavailable.");
    };
    if !st.agents.hold_approval(
        p.nonce.clone(),
        PendingApproval {
            agent_id: a.id,
            user_id: u.id.clone(),
            payload: payload.clone(),
            expires: now_ms() + PENDING_MS,
        },
    ) {
        nav.error = Some("Try again in a minute.".into());
        return show(&st, &headers, nav, &u, &a, None).await;
    }
    let view = OfflineView {
        nonce: p.nonce,
        payload: b64u(&payload),
    };
    show(&st, &headers, nav, &u, &a, Some(view)).await
}

#[derive(Deserialize)]
struct OfflineForm {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    signature: String,
}

async fn offline(
    State(st): State<Arc<AppState>>,
    auth: Auth,
    info: RequestInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Form(f): Form<OfflineForm>,
) -> Response {
    let (s, u) = match admin_post(auth, f.csrf.as_deref()) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(a) = agent_of(&st, &id).await else {
        return error_page(StatusCode::NOT_FOUND, "Unknown agent.");
    };
    let mut nav = Nav::new("agents", &s, &u);
    let pending = st
        .agents
        .pending_approval(&f.nonce, false)
        .filter(|p| p.agent_id == a.id && p.user_id == u.id);
    let Some(p) = pending else {
        nav.error = Some("This payload expired. Prepare a new one.".into());
        return show(&st, &headers, nav, &u, &a, None).await;
    };
    let again = OfflineView {
        nonce: f.nonce.clone(),
        payload: b64u(&p.payload),
    };
    let Some(proof) = approval::parse_sig_token(&f.signature) else {
        nav.error =
            Some("Paste the whole line palisade sign-job printed: it starts with pal_sig1.".into());
        return show(&st, &headers, nav, &u, &a, Some(again)).await;
    };
    match attach(&st, &u, &info, &a, &p.payload, proof).await {
        Ok(msg) => {
            let _ = st.agents.pending_approval(&f.nonce, true);
            nav.success = Some(msg);
            show(&st, &headers, nav, &u, &a, None).await
        }
        Err(m) => {
            tracing::warn!(event = "auth.approval_failed", user = %u.username, ip = %info.ip, reason = %m, "offline approval rejected");
            nav.error = Some(m);
            show(&st, &headers, nav, &u, &a, Some(again)).await
        }
    }
}

// ---- approver keys: public keys of admins' passkeys, for AGENT_TRUSTED_KEYS_FILE ----

struct ApproverKey {
    user: String,
    name: String,
    line: String,
    /// Agents that trust this key now.
    agents: String,
}

#[derive(Template)]
#[template(path = "admin_approvers.html")]
struct ApproversPage {
    nav: Nav,
    keys: Vec<ApproverKey>,
}

/// A comment for the key line: no spaces or control characters.
fn label(user: &str, name: &str) -> String {
    format!("{user}/{name}")
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .take(80)
        .collect()
}

async fn approvers(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Admin) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let page = approver_keys(&st, &s, &u).await;
    render(StatusCode::OK, &page)
}

async fn approver_keys(st: &AppState, s: &Session, me: &User) -> ApproversPage {
    let mut trusted_by: Vec<(String, Vec<TrustedKey>)> = Vec::new();
    for a in st.db.list_agents().await.unwrap_or_default() {
        if let Ok(Some(sg)) = st.db.agent_signing(a.id).await {
            trusted_by.push((a.name, trusted(&sg)));
        }
    }
    let mut keys = Vec::new();
    for user in st.db.list_users().await.unwrap_or_default() {
        if !user.enabled || !user.role.allows(Role::Admin) {
            continue;
        }
        for p in st.db.list_passkeys(&user.id).await.unwrap_or_default() {
            // Only keys an agent could use: the same checks it makes when it reads the file.
            if webauthn::check_public_key(&p.public_key).is_err() {
                continue;
            }
            let agents: Vec<&str> = trusted_by
                .iter()
                .filter(|(_, k)| trusts(k, &p))
                .map(|(n, _)| n.as_str())
                .collect();
            keys.push(ApproverKey {
                line: format!(
                    "passkey {} {} {}",
                    p.cred_id.trim_end_matches('='),
                    p.public_key.trim_end_matches('='),
                    label(&user.username, &p.name)
                ),
                user: user.username.clone(),
                name: p.name,
                agents: agents.join(", "),
            });
        }
    }
    ApproversPage {
        nav: Nav::new("agents", s, me),
        keys,
    }
}

/// Whether a job is held on its agent until someone approves it.
pub async fn held(st: &AppState, j: &Job) -> bool {
    let Some(agent) = j.agent_id else {
        return false;
    };
    if j.status != jobs::QUEUED || j.approval.is_some() {
        return false;
    }
    matches!(st.db.agent_signing(agent).await, Ok(Some(s)) if approval::needed(&s, &j.kind, &j.target))
}

/// What the Agents page shows for an agent: the actions needing approval and how many jobs wait.
pub async fn summary(st: &AppState, agent_id: i64) -> (String, usize) {
    let (signing, list) = waiting(st, agent_id).await;
    (
        signing.map(|s| s.kinds.join(",")).unwrap_or_default(),
        list.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_stay_one_word() {
        assert_eq!(label("ann", "Yubi Key\n5"), "ann/Yubi_Key5");
    }
}
