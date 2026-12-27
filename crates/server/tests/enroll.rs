//! Agent enrollment: codes, the exchange, re-enrollment, rate limits, the agent's
//! pinning before it sends a code, self-enrollment, the API and the UI step-up.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::enrollments::NewEnrollment;
use palisade::db::tokens::NewToken;
use serde_json::{Value, json};
use tower::ServiceExt;

mod common;

fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

struct T {
    app: Router,
    st: Arc<AppState>,
}

async fn setup_with(db: Db, extra: &[&str]) -> T {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    palisade::auth::bootstrap::ensure_admin(&db, &std::env::temp_dir(), Some(pw()))
        .await
        .expect("admin");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    T {
        app: router(st.clone(), &cli.config),
        st,
    }
}

async fn setup() -> T {
    setup_with(Db::open("sqlite::memory:", 1).await.expect("db"), &[]).await
}

async fn code(st: &AppState, uses: i64) -> String {
    let (secret, _) = st
        .db
        .create_enrollment(NewEnrollment {
            uses,
            ttl_minutes: 60,
            name: None,
            allow_hint: Some("scan"),
            created_by: "admin",
            created_by_id: None,
            agent_id: None,
        })
        .await
        .expect("code");
    secret
}

fn from(ip: &str) -> ConnectInfo<SocketAddr> {
    ConnectInfo(SocketAddr::new(ip.parse().expect("addr"), 40000))
}

fn enroll_req(ip: &str, body: &Value) -> Request<Body> {
    let mut r = Request::post("/agent/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("req");
    r.extensions_mut().insert(from(ip));
    r
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value) {
    let res = app.clone().oneshot(req).await.expect("res");
    let status = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn host(n: u32) -> String {
    format!("{n:032x}")
}

async fn uses_left(st: &AppState, secret: &str) -> i64 {
    st.db
        .enrollment_by_code(secret)
        .await
        .expect("q")
        .expect("code")
        .uses_left
}

#[tokio::test]
async fn codes_are_hashed_expire_and_count_uses() {
    let t = setup().await;
    let secret = code(&t.st, 2).await;
    assert!(secret.starts_with("pal_enroll_") && secret.len() == "pal_enroll_".len() + 43);
    let e =
        t.st.db
            .enrollment_by_code(&secret)
            .await
            .expect("q")
            .expect("found");
    assert_ne!(e.code_hash, secret, "only the hash is kept");
    assert_eq!(e.code_hash, palisade::auth::token::hash_secret(&secret));
    assert!(secret.starts_with(&e.prefix) && e.prefix.len() == "pal_enroll_".len() + 4);
    // A fingerprint suffix does not change which code it is.
    let with_fp = format!("{secret}.{}", "ab".repeat(32));
    assert!(
        t.st.db
            .enrollment_by_code(&with_fp)
            .await
            .expect("q")
            .is_some()
    );
    assert!(
        t.st.db
            .enrollment_by_code("pal_enroll_nope")
            .await
            .expect("q")
            .is_none()
    );

    let (s, b) = call(
        &t.app,
        enroll_req(
            "10.0.0.1",
            &json!({"code": with_fp, "host_id": host(1), "name": "nas", "version": "9"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let token = b["token"].as_str().expect("token");
    assert!(token.starts_with("pal_agent_"));
    assert_eq!(b["name"], "nas");
    assert_eq!(b["allow"], "scan");
    let agent =
        t.st.db
            .agent_by_secret(token)
            .await
            .expect("q")
            .expect("agent");
    let by_host =
        t.st.db
            .agent_by_host(&host(1))
            .await
            .expect("q")
            .expect("by host");
    assert_eq!(by_host.id, agent.id);
    assert!(
        agent
            .created_by
            .as_deref()
            .is_some_and(|c| c.contains(&e.prefix))
    );
    assert_eq!(uses_left(&t.st, &secret).await, 1);
    let (s, b) = call(
        &t.app,
        enroll_req(
            "10.0.0.1",
            &json!({"code": secret, "host_id": host(2), "name": "nas"}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["name"], "nas-2", "a taken name gets a number");
    // Used up, wrong, revoked and expired codes all get the same answer.
    let (s, used) = call(
        &t.app,
        enroll_req("10.0.0.1", &json!({"code": secret, "host_id": host(3)})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, wrong) = call(
        &t.app,
        enroll_req(
            "10.0.0.1",
            &json!({"code": "pal_enroll_x", "host_id": host(3)}),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(used, wrong, "nothing tells a used code from a wrong one");
    let revoked = code(&t.st, 1).await;
    let id =
        t.st.db
            .enrollment_by_code(&revoked)
            .await
            .expect("q")
            .expect("e")
            .id;
    assert!(t.st.db.revoke_enrollment(id).await.expect("revoke"));
    let (s, b) = call(
        &t.app,
        enroll_req("10.0.0.2", &json!({"code": revoked, "host_id": host(3)})),
    )
    .await;
    assert_eq!((s, &b), (StatusCode::UNAUTHORIZED, &wrong));
    let (expired, _) =
        t.st.db
            .create_enrollment(NewEnrollment {
                uses: 1,
                ttl_minutes: 0,
                name: None,
                allow_hint: None,
                created_by: "admin",
                created_by_id: None,
                agent_id: None,
            })
            .await
            .expect("code");
    let (s, b) = call(
        &t.app,
        enroll_req("10.0.0.2", &json!({"code": expired, "host_id": host(3)})),
    )
    .await;
    assert_eq!((s, &b), (StatusCode::UNAUTHORIZED, &wrong));
    // Bad requests are refused before any code is looked at.
    let (s, _) = call(
        &t.app,
        enroll_req("10.0.0.3", &json!({"code": revoked, "host_id": "x/../y"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let fresh = code(&t.st, 1).await;
    let (s, _) = call(
        &t.app,
        enroll_req(
            "10.0.0.3",
            &json!({"code": fresh, "host_id": host(4), "protocol": 99}),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::UPGRADE_REQUIRED,
        "protocol checked like a poll"
    );
    assert_eq!(uses_left(&t.st, &fresh).await, 1, "no use spent");
    // Audited without the secret, and the refusal shows on the Agents page.
    let log = t.st.db.recent_audit(100).await.expect("audit");
    assert!(
        log.iter()
            .any(|r| r.action == "AGENT_ENROLL" && r.outcome.as_deref() == Some("OK"))
    );
    assert!(
        log.iter()
            .any(|r| r.action == "AGENT_ENROLL" && r.outcome.as_deref() == Some("DENIED"))
    );
    assert!(
        log.iter()
            .all(|r| !r.details.as_deref().unwrap_or("").contains(&secret[12..]))
    );
    assert!(
        t.st.agents
            .rejections()
            .iter()
            .any(|r| r.ip == "10.0.0.1" && r.what.contains("Enrollment codes"))
    );
}

#[tokio::test]
async fn oversized_enrollment_bodies_are_not_read() {
    let t = setup().await;
    let big = json!({"code": "x".repeat(64 * 1024), "host_id": host(1)});
    let (s, _) = call(&t.app, enroll_req("10.6.0.1", &big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    let mut r = Request::post("/agent/v1/enroll")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("not json"))
        .expect("req");
    r.extensions_mut().insert(from("10.6.0.1"));
    assert_eq!(call(&t.app, r).await.0, StatusCode::BAD_REQUEST);
}

/// Many hosts racing for a one-use code: exactly one gets an agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_one_use_code_cannot_be_spent_twice() {
    let dir = std::env::temp_dir().join(format!("palisade-enroll-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let url = format!("sqlite://{}?mode=rwc", dir.join("e.db").display());
    let t = setup_with(Db::open(&url, 4).await.expect("db"), &[]).await;
    let secret = code(&t.st, 1).await;
    let mut tasks = Vec::new();
    for i in 0..12u32 {
        let app = t.app.clone();
        let body = json!({"code": secret, "host_id": host(100 + i), "name": format!("h{i}")});
        tasks.push(tokio::spawn(async move {
            call(&app, enroll_req(&format!("10.1.0.{i}"), &body))
                .await
                .0
        }));
    }
    let mut created = 0;
    for t in tasks {
        let s = t.await.expect("join");
        assert!(
            matches!(s, StatusCode::CREATED | StatusCode::UNAUTHORIZED),
            "{s}"
        );
        created += usize::from(s == StatusCode::CREATED);
    }
    assert_eq!(created, 1, "one use, one agent");
    assert_eq!(uses_left(&t.st, &secret).await, 0);
    assert_eq!(t.st.db.list_agents().await.expect("list").len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn enrollment_is_rate_limited_per_address_and_overall() {
    let t = setup().await;
    let bad = json!({"code": "pal_enroll_wrong", "host_id": host(1)});
    for _ in 0..palisade::agent::enroll::PER_IP_PER_MIN {
        let (s, _) = call(&t.app, enroll_req("10.2.0.1", &bad)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // Even a good code waits once the address is over its limit.
    let good = json!({"code": code(&t.st, 1).await, "host_id": host(2)});
    let (s, _) = call(&t.app, enroll_req("10.2.0.1", &good)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let (s, _) = call(&t.app, enroll_req("10.2.0.2", &good)).await;
    assert_eq!(s, StatusCode::CREATED, "another address is not affected");
    // Spread over many addresses, the shared limit still holds.
    let mut limited = false;
    for i in 0..palisade::agent::enroll::ALL_PER_MIN {
        let (s, _) = call(
            &t.app,
            enroll_req(&format!("10.3.{}.{}", i / 200, i % 200), &bad),
        )
        .await;
        limited |= s == StatusCode::TOO_MANY_REQUESTS;
    }
    assert!(limited, "global limit");
}

#[tokio::test]
async fn one_ipv6_network_shares_one_enrollment_limit() {
    let t = setup().await;
    let bad = json!({"code": "pal_enroll_wrong", "host_id": host(1)});
    // A host with a /64 can pick a new address for every try; they all count together.
    for i in 0..palisade::agent::enroll::PER_IP_PER_MIN {
        let (s, _) = call(
            &t.app,
            enroll_req(&format!("2001:db8:5:6::{:x}", i + 1), &bad),
        )
        .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let good = json!({"code": code(&t.st, 1).await, "host_id": host(2)});
    let (s, _) = call(&t.app, enroll_req("2001:db8:5:6:ffff::1", &good)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let (s, _) = call(&t.app, enroll_req("2001:db8:5:7::1", &good)).await;
    assert_eq!(s, StatusCode::CREATED, "another /64 is not affected");
}

fn poll_req(tok: &str) -> Request<Body> {
    Request::post("/agent/v1/poll")
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"protocol": 2, "version": "9", "roots": ["/data"], "slots": 1, "free": 0})
                .to_string(),
        ))
        .expect("req")
}

fn host_secret(n: u32) -> String {
    format!("hs{n:041}")
}

#[tokio::test]
async fn re_enrolling_a_host_needs_force_its_secret_and_an_offline_agent() {
    let t = setup().await;
    let secret = code(&t.st, 5).await;
    let body = |force: bool, hs: &str| json!({"code": secret, "host_id": host(7), "name": "box", "force": force, "host_secret": hs});
    let mine = host_secret(7);
    let (s, first) = call(&t.app, enroll_req("10.4.0.1", &body(false, &mine))).await;
    assert_eq!(s, StatusCode::CREATED);
    let old = first["token"].as_str().expect("token").to_owned();
    let (s, _) = call(&t.app, poll_req(&old)).await;
    assert_eq!(s, StatusCode::OK);
    // Same host again once connected: the existing agent, no new token, no use spent.
    let (s, b) = call(&t.app, enroll_req("10.4.0.1", &body(false, &mine))).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(b["agent_id"], first["agent_id"]);
    assert!(b.get("token").is_none());
    assert_eq!(uses_left(&t.st, &secret).await, 4);
    // While the agent is connected, force does not take its identity.
    let (s, b) = call(&t.app, enroll_req("10.4.0.1", &body(true, &mine))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(b["error"], "agent online");
    assert_eq!(uses_left(&t.st, &secret).await, 4);
    let id = first["agent_id"].as_i64().expect("id");
    sqlx_set_last_seen(&t.st, id).await;
    // Offline, but the host id alone (a copied machine-id, a clone) is not enough.
    for other in [json!(host_secret(8)), Value::Null] {
        let mut req = body(true, "");
        req["host_secret"] = other;
        let (s, b) = call(&t.app, enroll_req("10.4.0.9", &req)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
        assert_eq!(b["error"], "host not proven");
        assert!(b["message"].as_str().expect("m").contains("Re-enroll code"));
    }
    assert_eq!(uses_left(&t.st, &secret).await, 4, "no use spent");
    let (s, _) = call(&t.app, poll_req(&old)).await;
    assert_eq!(s, StatusCode::OK, "the old token still works");
    // Disabled agents are never taken over, even with the right secret.
    t.st.db.set_agent_enabled(id, false).await.expect("disable");
    let (s, b) = call(&t.app, enroll_req("10.4.0.1", &body(true, &mine))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(b["error"], "agent disabled");
    t.st.db.set_agent_enabled(id, true).await.expect("enable");
    sqlx_set_last_seen(&t.st, id).await;
    // Offline and proven: force rotates the token; the old one stops working.
    let (s, b) = call(&t.app, enroll_req("10.4.0.1", &body(true, &mine))).await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["agent_id"], first["agent_id"], "same agent");
    let new = b["token"].as_str().expect("token");
    assert_ne!(new, old);
    assert_eq!(uses_left(&t.st, &secret).await, 3);
    let (s, _) = call(&t.app, poll_req(&old)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = call(&t.app, poll_req(new)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(t.st.db.list_agents().await.expect("l").len(), 1);
}

/// The 201 can be lost (a proxy timeout, a dropped connection) after the server made
/// the agent: the same host trying again with the same code gets a fresh token, without
/// spending another use, until the agent has connected.
#[tokio::test]
async fn a_lost_enrollment_answer_can_be_fetched_again() {
    let t = setup().await;
    let secret = code(&t.st, 1).await;
    let mine = host_secret(20);
    let req = json!({"code": secret, "host_id": host(20), "host_secret": mine});
    let (s, first) = call(&t.app, enroll_req("10.8.0.1", &req)).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(uses_left(&t.st, &secret).await, 0);
    let lost = first["token"].as_str().expect("token").to_owned();
    let (s, again) = call(&t.app, enroll_req("10.8.0.1", &req)).await;
    assert_eq!(s, StatusCode::CREATED, "{again}");
    assert_eq!(again["agent_id"], first["agent_id"]);
    let tok = again["token"].as_str().expect("token").to_owned();
    assert_ne!(tok, lost, "a fresh token");
    assert_eq!(uses_left(&t.st, &secret).await, 0, "no use spent");
    assert_eq!(t.st.db.list_agents().await.expect("l").len(), 1);
    let (s, _) = call(&t.app, poll_req(&lost)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Another host secret is not the same host: no token.
    let mut other = req.clone();
    other["host_secret"] = json!(host_secret(21));
    let (s, b) = call(&t.app, enroll_req("10.8.0.2", &other)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    // Once the agent has connected, the code is spent for good.
    let (s, _) = call(&t.app, poll_req(&tok)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, b) = call(&t.app, enroll_req("10.8.0.1", &req)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{b}");
    let (s, _) = call(&t.app, poll_req(&tok)).await;
    assert_eq!(s, StatusCode::OK, "the working token stays");
    // A revoked code hands out nothing, even before the agent connected.
    let secret2 = code(&t.st, 1).await;
    let req2 = json!({"code": secret2, "host_id": host(22), "host_secret": host_secret(22)});
    let (s, _) = call(&t.app, enroll_req("10.8.0.3", &req2)).await;
    assert_eq!(s, StatusCode::CREATED);
    let e =
        t.st.db
            .enrollment_by_code(&secret2)
            .await
            .expect("q")
            .expect("e");
    t.st.db.revoke_enrollment(e.id).await.expect("revoke");
    let (s, _) = call(&t.app, enroll_req("10.8.0.3", &req2)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

/// Agents enrolled before host secrets existed: --force alone cannot replace them;
/// a code made from the agent's row can, and records the host's new secret.
#[tokio::test]
async fn old_agents_need_a_code_made_for_them() {
    let t = setup().await;
    let secret = code(&t.st, 3).await;
    // An older agent sends no host secret.
    let legacy = json!({"code": secret, "host_id": host(30)});
    let (s, first) = call(&t.app, enroll_req("10.9.0.1", &legacy)).await;
    assert_eq!(s, StatusCode::CREATED);
    let id = first["agent_id"].as_i64().expect("id");
    let (s, _) = call(&t.app, poll_req(first["token"].as_str().expect("t"))).await;
    assert_eq!(s, StatusCode::OK);
    sqlx_set_last_seen(&t.st, id).await;
    let forced = |code: &str, hs: &str| json!({"code": code, "host_id": host(30), "force": true, "host_secret": hs});
    let (s, b) = call(
        &t.app,
        enroll_req("10.9.0.1", &forced(&secret, &host_secret(30))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert!(
        b["message"]
            .as_str()
            .expect("m")
            .contains("before host secrets existed")
    );
    assert_eq!(uses_left(&t.st, &secret).await, 2);
    // A code bound to this agent: works without proof, and only for this agent.
    let made_for = |agent: i64| NewEnrollment {
        uses: 1,
        ttl_minutes: 60,
        name: None,
        allow_hint: None,
        created_by: "admin",
        created_by_id: None,
        agent_id: Some(agent),
    };
    let (bound, _) = t.st.db.create_enrollment(made_for(id)).await.expect("code");
    let elsewhere = json!({"code": bound, "host_id": host(31), "host_secret": host_secret(31)});
    let (s, _) = call(&t.app, enroll_req("10.9.0.2", &elsewhere)).await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "a bound code makes no new agent"
    );
    assert_eq!(uses_left(&t.st, &bound).await, 1);
    let (s, b) = call(
        &t.app,
        enroll_req("10.9.0.1", &forced(&bound, &host_secret(30))),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    assert_eq!(b["agent_id"].as_i64(), Some(id));
    // From now on the host secret proves this host.
    sqlx_set_last_seen(&t.st, id).await;
    let (s, b) = call(
        &t.app,
        enroll_req("10.9.0.1", &forced(&secret, &host_secret(30))),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    // A bound code for a disabled agent is refused too.
    t.st.db.set_agent_enabled(id, false).await.expect("disable");
    let (bound2, _) = t.st.db.create_enrollment(made_for(id)).await.expect("code");
    let (s, b) = call(
        &t.app,
        enroll_req("10.9.0.1", &forced(&bound2, &host_secret(30))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
    assert_eq!(uses_left(&t.st, &bound2).await, 1);
}

/// Make an agent look long gone, as after the old host was stopped (it had
/// connected after it enrolled).
async fn sqlx_set_last_seen(st: &AppState, id: i64) {
    let past = palisade::db::now_ms() - palisade::agent::OFFLINE_AFTER_MS - 1000;
    sqlx::query(
        st.db
            .sql("UPDATE agents SET last_seen_at = ?, online = 0, enrolled_at = ? WHERE id = ?"),
    )
    .bind(past)
    .bind(past - 1000)
    .bind(id)
    .execute(st.db.pool())
    .await
    .expect("backdate");
}

#[tokio::test]
async fn unknown_agent_tokens_show_as_refused_connections() {
    let t = setup().await;
    // An agent last seen from that address, before its token was replaced.
    let (a, _) =
        t.st.db
            .create_agent("old-box", "admin")
            .await
            .expect("agent");
    let hb = palisade::db::agents::Heartbeat {
        ip: "10.9.0.9",
        version: "9",
        clamd_version: None,
        roots: &[],
        slots: 1,
    };
    t.st.db.heartbeat_agent(a.id, &hb).await.expect("hb");
    sqlx_set_last_seen(&t.st, a.id).await;
    let mut req = Request::post("/agent/v1/poll")
        .header(header::AUTHORIZATION, "Bearer pal_agent_abcdOLDTOKEN")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    req.extensions_mut().insert(from("10.9.0.9"));
    let (s, _) = call(&t.app, req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let r = t.st.agents.rejections();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].ip, "10.9.0.9");
    assert!(
        r[0].what.contains("pal_agent_abcd…") && !r[0].what.contains("OLDTOKEN"),
        "{}",
        r[0].what
    );
    // The Agents page lists it, and puts it on the row of the agent last seen there.
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, _) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("s");
    let (_, html) = page(
        &t.app,
        get("/admin/agents", &format!("palisade_session={raw}")),
    )
    .await;
    assert!(html.contains("Refused connections") && html.contains("10.9.0.9"));
    let row = &html[html.find("<strong>old-box</strong>").expect("row")..];
    let row = &row[..row.find("</tr>").expect("end")];
    assert!(
        row.contains("Last problem") && row.contains("unknown agent token"),
        "{row}"
    );
}

// ---- API ----

fn api(method: &str, uri: &str, auth: &str, body: Option<Value>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, auth);
    if body.is_some() {
        b = b.header(header::CONTENT_TYPE, "application/json");
    }
    b.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .expect("req")
}

async fn token(st: &AppState, scopes: &[&str], endpoints: Option<&[i64]>) -> String {
    let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
    st.db
        .create_token(NewToken {
            label: "ci",
            scopes: &scopes,
            endpoint_ids: endpoints,
            path_roots: None,
            created_by: "admin",
            expires_at: None,
            ..Default::default()
        })
        .await
        .expect("token")
        .0
}

#[tokio::test]
async fn api_codes_name_the_tokens_creator_by_id() {
    let t = setup().await;
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let enroll = format!("Bearer {}", token(&t.st, &["agents:enroll"], None).await);
    // The name on the token now belongs to someone else; the id still names its creator.
    let other =
        t.st.db
            .create_user("someone-else", "x", palisade::auth::Role::Admin, false)
            .await
            .expect("user");
    sqlx::query(t.st.db.sql("UPDATE api_tokens SET created_by = ?"))
        .bind(&other.username)
        .execute(t.st.db.pool())
        .await
        .expect("rename");
    let (s, b) = call(
        &t.app,
        api(
            "POST",
            "/api/v1/agent-enrollments",
            &enroll,
            Some(json!({})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let list = t.st.db.list_enrollments().await.expect("l");
    assert_eq!(list[0].created_by_id.as_deref(), Some(admin.id.as_str()));
}

#[tokio::test]
async fn api_creates_lists_and_revokes_codes_with_the_right_scope() {
    let t = setup_with(
        Db::open("sqlite::memory:", 1).await.expect("db"),
        &["--agent-public-url", "https://10.8.0.1:8443"],
    )
    .await;
    let read = format!("Bearer {}", token(&t.st, &["endpoints:read"], None).await);
    let (s, _) = call(
        &t.app,
        api("POST", "/api/v1/agent-enrollments", &read, Some(json!({}))),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "agents:enroll needed");
    let (s, _) = call(&t.app, api("GET", "/api/v1/agent-enrollments", &read, None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    palisade::app::seed_endpoint(&t.st.db, &t.st.cfg)
        .await
        .expect("seed");
    let ep = t.st.db.list_endpoints().await.expect("eps")[0].id;
    let limited = format!(
        "Bearer {}",
        token(&t.st, &["agents:enroll"], Some(&[ep])).await
    );
    let (s, _) = call(
        &t.app,
        api(
            "POST",
            "/api/v1/agent-enrollments",
            &limited,
            Some(json!({})),
        ),
    )
    .await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "an endpoint-limited token never reaches agents"
    );

    let enroll = format!("Bearer {}", token(&t.st, &["agents:enroll"], None).await);
    for bad in [
        json!({"uses": 0}),
        json!({"ttl_minutes": 1441}),
        json!({"name": "a b"}),
        json!({"allow": "everything"}),
    ] {
        let (s, _) = call(
            &t.app,
            api(
                "POST",
                "/api/v1/agent-enrollments",
                &enroll,
                Some(bad.clone()),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, b) = call(
        &t.app,
        api(
            "POST",
            "/api/v1/agent-enrollments",
            &enroll,
            Some(json!({"uses": 3, "ttl_minutes": 30, "name": "edge"})),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
    let code = b["code"].as_str().expect("code").to_owned();
    assert!(
        code.starts_with("pal_enroll_") && !code.contains('.'),
        "no TLS here, so no fingerprint"
    );
    assert!(b["expires_at"].as_str().is_some_and(|e| e.ends_with('Z')));
    assert_eq!(
        b["server_url"], "https://10.8.0.1:8443",
        "AGENT_PUBLIC_URL wins"
    );
    let id = b["id"].as_i64().expect("id");
    let (s, list) = call(
        &t.app,
        api("GET", "/api/v1/agent-enrollments", &enroll, None),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(list[0]["id"], id);
    assert_eq!(list[0]["uses_left"], 3);
    assert_eq!(list[0]["name"], "edge");
    assert_eq!(list[0]["state"], "active");
    assert!(
        !list.to_string().contains(&code),
        "the list never holds the code"
    );
    let (s, _) = call(
        &t.app,
        api(
            "DELETE",
            &format!("/api/v1/agent-enrollments/{id}"),
            &enroll,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = call(
        &t.app,
        api(
            "DELETE",
            &format!("/api/v1/agent-enrollments/{id}"),
            &enroll,
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = call(
        &t.app,
        enroll_req("10.5.0.1", &json!({"code": code, "host_id": host(9)})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "revoked");
    let log = t.st.db.recent_audit(50).await.expect("audit");
    assert!(log.iter().any(|r| r.action == "AGENT_ENROLL_CODE_CREATE"));
    assert!(log.iter().any(|r| r.action == "AGENT_ENROLL_CODE_REVOKE"));
    assert!(
        log.iter()
            .all(|r| !r.details.as_deref().unwrap_or("").contains(&code))
    );

    // A browser session needs a fresh "Confirm it's you" (step-up).
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, s) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let req = Request::post("/api/v1/agent-enrollments")
        .header(header::COOKIE, format!("palisade_session={raw}"))
        .header("X-CSRF-TOKEN", &s.csrf_token)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
        .expect("req");
    let (st, b) = call(&t.app, req).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(b["error"], "confirmation_required");
}

// ---- UI ----

async fn page(app: &Router, req: Request<Body>) -> (StatusCode, String) {
    let res = app.clone().oneshot(req).await.expect("res");
    let status = res.status();
    let loc = res
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    let html = String::from_utf8_lossy(&b).into_owned();
    (status, loc.map_or(html, |l| format!("LOCATION {l}")))
}

fn form(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_owned()))
        .expect("req")
}

fn get(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::COOKIE, cookie)
        .header(header::HOST, "nas:8080")
        .body(Body::empty())
        .expect("req")
}

#[tokio::test]
async fn ui_codes_need_a_fresh_confirmation() {
    let t = setup().await;
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, s) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let cookie = format!("palisade_session={raw}");
    let csrf = s.csrf_token.clone();
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains("Enrollment codes"));
    assert!(
        html.contains("action=\"/account/confirm\"") && html.contains("value=\"/admin/agents\""),
        "confirm box first"
    );
    assert!(
        !html.contains("action=\"/admin/agents/enrollments\""),
        "no form before confirming"
    );
    let make = format!(
        "_csrf={csrf}&choices=1&uses=2&ttl=30&server=https%3A%2F%2Fnas%3A8080&folder=%2Fsrv&allow=scan"
    );
    let (_, html) = page(&t.app, form("/admin/agents/enrollments", &make, &cookie)).await;
    assert!(
        !html.contains("pal_enroll_"),
        "refused without confirmation"
    );
    assert!(t.st.db.list_enrollments().await.expect("l").is_empty());

    let (_, r) = page(
        &t.app,
        form(
            "/account/confirm",
            &format!("_csrf={csrf}&next=%2Fadmin%2Fagents&proof={}", pw()),
            &cookie,
        ),
    )
    .await;
    assert_eq!(r, "LOCATION /admin/agents");
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains("action=\"/admin/agents/enrollments\""));
    let (s, html) = page(&t.app, form("/admin/agents/enrollments", &make, &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    let list = t.st.db.list_enrollments().await.expect("l");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].uses_total, 2);
    assert_eq!(list[0].allow_hint.as_deref(), Some("scan"));
    assert!(html.contains("shown once") && html.contains(&list[0].prefix));
    assert!(
        html.contains("--code-file enroll-code"),
        "commands read the code from a file"
    );
    assert!(html.contains("AGENT_ENROLL_CODE_FILE: /run/secrets/enroll_code"));
    assert!(html.contains("cat &gt; enroll-code"));
    // The code appears once in the reveal, never in a command line.
    let i = html.find("pal_enroll_").expect("code shown");
    let code: String = html[i..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "_-.".contains(*c))
        .collect();
    assert_eq!(html.matches(code.as_str()).count(), 1, "only in the reveal");
    // Reloading does not show it again; the list shows the prefix only.
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(!html.contains(&code));
    assert!(html.contains(&format!("{}…", list[0].prefix)));
    // Revoke.
    let (_, _) = page(
        &t.app,
        form(
            &format!("/admin/agents/enrollments/{}/revoke", list[0].id),
            &format!("_csrf={csrf}"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(
        t.st.db.list_enrollments().await.expect("l")[0].state(palisade::db::now_ms()),
        "revoked"
    );
    // Without the CSRF token nothing happens.
    let (s, _) = page(
        &t.app,
        form("/admin/agents/enrollments", "choices=1&uses=1", &cookie),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // A re-enroll code from an agent's row: bound to that agent, one use, step-up held.
    let (a, _) = t.st.db.create_agent("nas", "admin").await.expect("agent");
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains(&format!("action=\"/admin/agents/{}/reenroll-code\"", a.id)));
    let (s, html) = page(
        &t.app,
        form(
            &format!("/admin/agents/{}/reenroll-code", a.id),
            &format!("_csrf={csrf}"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("This code only re-enrolls") && html.contains("--force"));
    let bound = t.st.db.list_enrollments().await.expect("l");
    let bound = bound.iter().find(|e| e.agent_id.is_some()).expect("bound");
    assert_eq!((bound.agent_id, bound.uses_total), (Some(a.id), 1));
    // A disabled agent gets none.
    t.st.db.set_agent_enabled(a.id, false).await.expect("off");
    let (_, html) = page(
        &t.app,
        form(
            &format!("/admin/agents/{}/reenroll-code", a.id),
            &format!("_csrf={csrf}"),
            &cookie,
        ),
    )
    .await;
    assert_eq!(html, "LOCATION /admin/agents", "refused with a message");
    assert_eq!(t.st.db.list_enrollments().await.expect("l").len(), 2);
}

// ---- agent side ----

fn plan(
    server: &str,
    code: String,
    host: u32,
    plaintext: bool,
) -> palisade::agent::client::EnrollPlan {
    palisade::agent::client::EnrollPlan {
        server: server.parse().expect("url"),
        code,
        name: Some("edge-1".into()),
        host_id: format!("{host:032x}"),
        host_secret: Some(format!("{host:043}")),
        force: false,
        pin: None,
        ca_file: None,
        allow_plaintext: plaintext,
    }
}

/// Changing the server's key needs a fresh confirmation, and names the agents it would cut off.
#[tokio::test]
async fn the_server_key_change_names_agents_that_would_be_cut_off() {
    let dir = std::env::temp_dir().join(format!("palisade-keyui-{}", palisade::db::new_id()));
    let data = dir.to_str().expect("utf8").to_owned();
    let t = setup_with(
        Db::open("sqlite::memory:", 1).await.expect("db"),
        &["--tls-self-signed", "--data-dir", &data],
    )
    .await;
    let (tls, cert) = palisade::tls::config(&t.st.cfg).await.expect("tls");
    t.st.tls.start(&t.st.cfg, tls, &cert);
    let before = t.st.tls.pins().expect("pins");
    let next = before.next.clone().expect("next");
    let mut ids = Vec::new();
    for n in ["ready-1", "behind-1"] {
        ids.push(t.st.db.create_agent(n, "admin").await.expect("a").0.id);
    }
    t.st.db
        .set_agent_next_pin(ids[0], Some(&next))
        .await
        .expect("pin");
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, s) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let cookie = format!("palisade_session={raw}");
    let csrf = s.csrf_token.clone();
    let post = |extra: &str| {
        form(
            "/admin/agents/server-key",
            &format!("_csrf={csrf}{extra}"),
            &cookie,
        )
    };
    page(&t.app, post("&anyway=1")).await;
    assert_eq!(t.st.tls.pins(), Some(before.clone()), "not confirmed");
    page(
        &t.app,
        form(
            "/account/confirm",
            &format!("_csrf={csrf}&next=%2Fadmin%2Fagents&proof={}", pw()),
            &cookie,
        ),
    )
    .await;
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains("action=\"/admin/agents/server-key\""));
    assert!(html.contains("1/2") && html.contains("<strong>behind-1</strong>"));
    let (status, _) = page(
        &t.app,
        form("/admin/agents/server-key", "_csrf=x&anyway=1", &cookie),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    page(&t.app, post("")).await;
    assert_eq!(t.st.tls.pins(), Some(before), "an agent would be cut off");
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains("Nothing changed: behind-1 would be cut off"));

    page(&t.app, post("&anyway=1")).await;
    let after = t.st.tls.pins().expect("pins");
    assert_eq!(after.current, next);
    assert_ne!(after.next, Some(next));
    assert!(
        t.st.db
            .recent_audit(5)
            .await
            .expect("audit")
            .iter()
            .any(|r| r.action == "SERVER_KEY_CHANGE")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

struct Tls {
    st: Arc<AppState>,
    url: String,
    fp: String,
    dir: std::path::PathBuf,
}

/// A real HTTPS server with a self-signed certificate, noting refused handshakes.
async fn tls_server() -> Tls {
    let dir = std::env::temp_dir().join(format!("palisade-enroll-tls-{}", palisade::db::new_id()));
    let data = dir.to_str().expect("utf8").to_owned();
    let cli = Cli::parse_from([
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--data-dir",
        &data,
        "--tls-self-signed",
        "--tls-self-signed-names",
        "localhost",
    ]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let (tls, cert) = palisade::tls::config(&cli.config).await.expect("tls");
    let fp = palisade::tls::fingerprint(&cert).expect("fp");
    let std_l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    std_l.set_nonblocking(true).expect("nb");
    let url = format!(
        "https://127.0.0.1:{}",
        std_l.local_addr().expect("addr").port()
    );
    let svc = router(st.clone(), &cli.config).into_make_service_with_connect_info::<SocketAddr>();
    let acceptor = palisade::tls::WatchedAcceptor::new(tls, st.clone());
    tokio::spawn(async move {
        let _ = axum_server::from_tcp(std_l)
            .expect("listener")
            .acceptor(acceptor)
            .serve(svc)
            .await;
    });
    Tls { st, url, fp, dir }
}

#[tokio::test]
async fn agent_checks_the_pin_before_sending_the_code() {
    let srv = tls_server().await;
    let secret = code(&srv.st, 1).await;
    // A code made by this server carries its fingerprint.
    let made = palisade::db::enrollments::full_code(&secret, Some(&srv.fp));
    assert!(
        made.ends_with(&palisade::db::enrollments::normalise_fingerprint(&srv.fp).expect("fp"))
    );
    // A code pinning another certificate: the agent refuses during the handshake.
    let wrong = format!("{secret}.{}", "00".repeat(32));
    let e = palisade::agent::client::enroll(&plan(&srv.url, wrong, 1, false))
        .await
        .err()
        .expect("refused");
    let msg = e.to_string();
    assert!(matches!(
        e,
        palisade::agent::client::EnrollError::Refused(_)
    ));
    assert!(
        msg.contains("does not match the fingerprint") && msg.contains("not sent"),
        "{msg}"
    );
    assert_eq!(
        uses_left(&srv.st, &secret).await,
        1,
        "the server never saw the code"
    );
    assert!(
        srv.st
            .db
            .recent_audit(10)
            .await
            .expect("a")
            .iter()
            .all(|r| r.action != "AGENT_ENROLL")
    );
    // The server noticed the refused certificate and says what to do.
    let mut noted = false;
    for _ in 0..50 {
        noted = srv
            .st
            .agents
            .rejections()
            .iter()
            .any(|r| r.ip == "127.0.0.1" && r.what.contains("AGENT_SERVER_FINGERPRINT"));
        if noted {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(noted, "{:?}", srv.st.agents.rejections());
    // A code without a fingerprint and no CA for the self-signed certificate: also refused first.
    let e = palisade::agent::client::enroll(&plan(&srv.url, secret.clone(), 1, false))
        .await
        .err()
        .expect("untrusted");
    assert!(e.to_string().contains("not trusted"), "{e}");
    assert_eq!(uses_left(&srv.st, &secret).await, 1);
    // A pin on this host that disagrees with the code stops before connecting.
    let mut p = plan(&srv.url, made.clone(), 1, false);
    p.pin = Some(["11"; 32].join(":"));
    assert!(palisade::agent::client::enroll(&p).await.is_err());
    // The right fingerprint: enrolled, token at 0600, pin saved.
    let files = palisade::agent::client::EnrollFiles {
        token: srv.dir.join("agent/agent_token"),
        fingerprint: srv.dir.join("agent/server_fingerprint"),
        fingerprint_mode: 0o644,
    };
    let got =
        palisade::agent::client::enroll_to_files(&plan(&srv.url, made, 1, false), &files, false)
            .await
            .expect("enrolled");
    assert_eq!(got.name, "edge-1");
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&files.token)
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let tok = std::fs::read_to_string(&files.token).expect("token");
    assert!(
        srv.st
            .db
            .agent_by_secret(tok.trim())
            .await
            .expect("q")
            .is_some()
    );
    let fp = std::fs::read_to_string(&files.fingerprint).expect("fp");
    assert_eq!(
        fp.trim(),
        palisade::db::enrollments::normalise_fingerprint(&srv.fp).expect("fp")
    );
    let _ = std::fs::remove_dir_all(&srv.dir);
}

#[test]
fn codes_are_parsed_strictly() {
    use palisade::agent::client::parse_code;
    let s = format!("pal_enroll_{}", "A".repeat(43));
    assert_eq!(parse_code(&s).expect("ok"), (s.clone(), None));
    let colons = ["AB"; 32].join(":");
    let (_, fp) = parse_code(&format!("{s}.{colons}")).expect("colons");
    assert_eq!(fp.as_deref(), Some("ab".repeat(32).as_str()));
    assert!(
        parse_code(&format!("{s}.1234")).is_err(),
        "damaged fingerprint"
    );
    assert!(parse_code("pal_agent_x").is_err());
    assert!(parse_code("pal_enroll_short").is_err());
}

#[tokio::test]
async fn plain_http_is_refused_unless_allowed() {
    let e = palisade::agent::client::enroll(&plan(
        "http://127.0.0.1:9",
        format!("pal_enroll_{}", "A".repeat(43)),
        1,
        false,
    ))
    .await
    .err()
    .expect("refused");
    assert!(e.to_string().contains("unencrypted"), "{e}");
    let pinned = format!("pal_enroll_{}.{}", "A".repeat(43), "ab".repeat(32));
    let e = palisade::agent::client::enroll(&plan("http://127.0.0.1:9", pinned, 1, true))
        .await
        .err()
        .expect("refused");
    assert!(
        e.to_string().contains("https://"),
        "a pinned code needs https: {e}"
    );
}

/// A container with only AGENT_ENROLL_CODE_FILE enrolls on first start, keeps its token
/// and host id in the data folder, and then polls like any agent.
#[tokio::test]
async fn container_enrolls_itself_on_first_start() {
    let t = setup().await;
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    let svc = t
        .app
        .clone()
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(l, svc).await;
    });
    let data =
        std::env::temp_dir().join(format!("palisade-self-enroll-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&data).expect("dir");
    let code_file = data.join("enroll-code");
    std::fs::write(&code_file, format!("{}\n", code(&t.st, 1).await)).expect("code");
    let clamd = common::fake_clamd().await;
    let clamd = format!("tcp://127.0.0.1:{clamd}");
    let token_file = data.join("agent_token");
    let cli = Cli::parse_from([
        "palisade",
        "agent",
        "--listen",
        "127.0.0.1:0",
        "--agent-server-url",
        &url,
        "--agent-allow-plaintext",
        "true",
        "--agent-enroll-code-file",
        code_file.to_str().expect("utf8"),
        "--agent-token-file",
        token_file.to_str().expect("utf8"),
        "--agent-name",
        "container-1",
        "--clamd-endpoint",
        &clamd,
        "--scan-roots",
        data.to_str().expect("utf8"),
    ]);
    let h = tokio::spawn(palisade::agent::client::run(cli.config.clone()));
    let mut seen = None;
    for _ in 0..100 {
        if let Some(a) =
            t.st.db
                .list_agents()
                .await
                .expect("l")
                .into_iter()
                .find(|a| a.last_seen_at.is_some())
        {
            seen = Some(a);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.abort();
    let a = seen.expect("enrolled and connected");
    assert_eq!(a.name, "container-1");
    let host_id = std::fs::read_to_string(data.join("host_id")).expect("host id kept");
    let by_host =
        t.st.db
            .agent_by_host(host_id.trim())
            .await
            .expect("q")
            .expect("by host");
    assert_eq!(by_host.id, a.id);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&token_file)
            .expect("m")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // The agent deleted the code file it no longer needs; a restart uses the token.
    assert!(!code_file.exists(), "the used code file is deleted");
    let h = tokio::spawn(palisade::agent::client::run(cli.config));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!h.is_finished(), "still running with its own token");
    h.abort();
    assert_eq!(t.st.db.list_agents().await.expect("l").len(), 1);
    let _ = std::fs::remove_dir_all(&data);
}

/// Like `read_only: true` with one writable state folder mounted from the host: everything
/// the agent keeps lands there at 0600 with no temp files left, the code (in another folder)
/// is deleted after use, and a code put back later is never read while the token exists.
#[tokio::test]
async fn self_enroll_keeps_state_in_the_mounted_folder_only() {
    use std::os::unix::fs::PermissionsExt;
    let srv = tls_server().await;
    let secret = code(&srv.st, 2).await;
    let made = palisade::db::enrollments::full_code(&secret, Some(&srv.fp));
    let root = srv.dir.join("container");
    let state = root.join("opt/palisade-agent/state");
    let secrets = root.join("run/secrets");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::create_dir_all(&secrets).expect("secrets");
    let code_file = secrets.join("enroll_code");
    std::fs::write(&code_file, format!("{made}\n")).expect("code");
    let token_file = state.join("agent_token");
    let fp_file = state.join("server_fingerprint");
    let clamd = common::fake_clamd().await;
    let clamd = format!("tcp://127.0.0.1:{clamd}");
    let cli = Cli::parse_from([
        "palisade",
        "agent",
        "--listen",
        "127.0.0.1:0",
        "--agent-server-url",
        &srv.url,
        "--agent-enroll-code-file",
        code_file.to_str().expect("utf8"),
        "--agent-token-file",
        token_file.to_str().expect("utf8"),
        "--agent-server-fingerprint-file",
        fp_file.to_str().expect("utf8"),
        "--clamd-endpoint",
        &clamd,
        "--scan-roots",
        state.to_str().expect("utf8"),
    ]);
    let h = tokio::spawn(palisade::agent::client::run(cli.config.clone()));
    let mut seen = false;
    for _ in 0..100 {
        seen = srv
            .st
            .db
            .list_agents()
            .await
            .expect("l")
            .iter()
            .any(|a| a.last_seen_at.is_some());
        if seen {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.abort();
    assert!(seen, "enrolled over the pinned TLS and connected");
    let mut names: Vec<String> = std::fs::read_dir(&state)
        .expect("ls")
        .map(|e| e.expect("e").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "agent_token",
            "host_id",
            "host_secret",
            "server_fingerprint"
        ]
    );
    for n in &names {
        let m = std::fs::metadata(state.join(n))
            .expect("m")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o600, "{n}");
    }
    assert_eq!(
        std::fs::read_to_string(&fp_file).expect("fp").trim(),
        palisade::db::enrollments::normalise_fingerprint(&srv.fp).expect("fp")
    );
    assert!(!code_file.exists(), "the used code is deleted");
    assert_eq!(
        std::fs::read_dir(&secrets).expect("ls").count(),
        0,
        "nothing written next to the code"
    );
    assert_eq!(uses_left(&srv.st, &secret).await, 1);
    // A code that could not be deleted (a read-only mount) is not read again while the token
    // exists: here it is no longer even a code, and the agent still starts with its token.
    std::fs::write(&code_file, "not a code\n").expect("code");
    let h = tokio::spawn(palisade::agent::client::run(cli.config));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!h.is_finished(), "still running with its own token");
    h.abort();
    assert_eq!(
        std::fs::read_to_string(&code_file).expect("kept"),
        "not a code\n"
    );
    assert_eq!(srv.st.db.list_agents().await.expect("l").len(), 1);
    assert_eq!(uses_left(&srv.st, &secret).await, 1);
    let _ = std::fs::remove_dir_all(&srv.dir);
}

/// A token file that exists but cannot be read is not a reason to enroll again.
#[tokio::test]
async fn an_unreadable_token_file_does_not_enroll_again() {
    let t = setup().await;
    let data = std::env::temp_dir().join(format!("palisade-unreadable-{}", palisade::db::new_id()));
    // A folder where the token file should be: reading it fails, but not with "not found".
    let token_file = data.join("agent_token");
    std::fs::create_dir_all(&token_file).expect("dir");
    let secret = code(&t.st, 1).await;
    let code_file = data.join("enroll-code");
    std::fs::write(&code_file, format!("{secret}\n")).expect("code");
    let cli = Cli::parse_from([
        "palisade",
        "agent",
        "--agent-server-url",
        "http://127.0.0.1:9",
        "--agent-allow-plaintext",
        "true",
        "--agent-enroll-code-file",
        code_file.to_str().expect("utf8"),
        "--agent-token-file",
        token_file.to_str().expect("utf8"),
        "--scan-roots",
        data.to_str().expect("utf8"),
    ]);
    // Without the check it would retry enrolling against the closed port for ever.
    let e = tokio::time::timeout(
        Duration::from_secs(10),
        palisade::agent::client::run(cli.config),
    )
    .await
    .expect("stops at once")
    .expect_err("refused");
    assert!(
        e.to_string().contains("cannot read AGENT_TOKEN_FILE"),
        "{e}"
    );
    assert!(code_file.exists(), "the code is kept");
    assert_eq!(uses_left(&t.st, &secret).await, 1);
    let _ = std::fs::remove_dir_all(&data);
}

/// Codes are shell-, YAML- and URL-safe: base64url after the prefix, then "." and hex.
#[tokio::test]
async fn codes_use_only_base64url_a_dot_and_hex() {
    let t = setup().await;
    let fp = ["AB"; 32].join(":");
    for _ in 0..50 {
        let secret = code(&t.st, 1).await;
        let body = secret.strip_prefix("pal_enroll_").expect("prefix");
        assert_eq!(body.len(), 43, "256 bits, unpadded");
        assert!(
            body.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{body}"
        );
        let full = palisade::db::enrollments::full_code(&secret, Some(&fp));
        let (s, f) = full.split_once('.').expect("dot");
        assert_eq!(s, secret);
        assert_eq!(f.len(), 64);
        assert!(
            f.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{f}"
        );
        assert_eq!(full.matches('.').count(), 1);
    }
}

/// `agent install` checks its files before it enrolls: a conflict must not spend the code.
#[tokio::test]
async fn install_checks_its_files_before_spending_the_code() {
    use palisade::config::{AgentAction, AgentArgs, Command};
    let srv = tls_server().await;
    let secret = code(&srv.st, 1).await;
    let root = srv.dir.join("host");
    std::fs::create_dir_all(root.join("etc/palisade-agent")).expect("dir");
    std::fs::write(
        root.join("etc/palisade-agent/agent.env"),
        "edited by hand\n",
    )
    .expect("w");
    let code_file = srv.dir.join("enroll-code");
    std::fs::write(
        &code_file,
        palisade::db::enrollments::full_code(&secret, Some(&srv.fp)),
    )
    .expect("code");
    let run = |extra: &[&str]| {
        let mut a = vec![
            "palisade".to_owned(),
            "agent".into(),
            "install".into(),
            "--prefix".into(),
            root.display().to_string(),
            "--init".into(),
            "none".into(),
            "--server".into(),
            srv.url.clone(),
            "--roots".into(),
            "/data".into(),
            "--bin".into(),
            "/usr/local/bin/palisade".into(),
            "--code-file".into(),
            code_file.display().to_string(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        let cli = Cli::parse_from(a);
        let Some(Command::Agent(AgentArgs {
            action: Some(action @ AgentAction::Install(_)),
        })) = cli.command
        else {
            panic!("not install");
        };
        (cli.config, action)
    };
    let (cfg, action) = run(&[]);
    let code = palisade::agent::install::main(cfg, action).await;
    assert_eq!(code, std::process::ExitCode::FAILURE);
    assert_eq!(
        uses_left(&srv.st, &secret).await,
        1,
        "the code was not spent"
    );
    assert!(!root.join("etc/palisade-agent/agent_token").exists());
    assert!(srv.st.db.list_agents().await.expect("l").is_empty());
    // With --force it enrolls and replaces the file, keeping a copy.
    let (cfg, action) = run(&["--force"]);
    let code = palisade::agent::install::main(cfg, action).await;
    assert_eq!(code, std::process::ExitCode::SUCCESS);
    assert_eq!(uses_left(&srv.st, &secret).await, 0);
    assert!(root.join("etc/palisade-agent/agent.env.bak").is_file());
    assert!(root.join("etc/palisade-agent/host_secret").is_file());
    let _ = std::fs::remove_dir_all(&srv.dir);
}

/// The agent port has agents and install links, and nothing to sign in to.
#[tokio::test]
async fn the_agent_port_serves_agents_only() {
    let t = setup_with(
        Db::open("sqlite::memory:", 1).await.expect("db"),
        &["--agent-listen", "0.0.0.0:8444"],
    )
    .await;
    let agents = palisade::app::agent_router(t.st.clone());
    for uri in [
        "/",
        "/login",
        "/admin/agents",
        "/api/v1/health",
        "/healthz",
        "/metrics",
        "/static/app.css",
        "/decoy/v1/enroll",
        "/install/x/script",
        "/agent",
        "/agent/v1/../../login",
    ] {
        for m in ["GET", "POST"] {
            let r = Request::builder().method(m).uri(uri);
            let (status, body) = page(&agents, r.body(Body::empty()).expect("req")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{m} {uri}: {body}");
        }
    }
    let (status, _) = page(
        &agents,
        form("/login", &format!("username=admin&password={}", pw()), ""),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // An agent enrolls and polls there; its token is no way in anywhere else.
    let c = code(&t.st, 1).await;
    let (status, made) = call(
        &agents,
        enroll_req(
            "10.0.0.9",
            &json!({"code": c, "name": "own-port", "host_id": host(1)}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let tok = made["token"].as_str().expect("token").to_owned();
    assert_eq!(call(&agents, poll_req(&tok)).await.0, StatusCode::OK);
    let id = t.st.db.list_agents().await.expect("agents")[0].id;
    assert!(!t.st.agents.on_main_port(id));
    let (status, _) = call(
        &agents,
        api("GET", "/api/v1/agents", &format!("Bearer {tok}"), None),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // No install script waits under this code, and the route is there to say so.
    let install = Request::post("/install/none").body(Body::empty());
    let (_, body) = page(&agents, install.expect("req")).await;
    assert!(!body.is_empty(), "the install route answers");

    // The main port still takes it, and the pages say so.
    assert_eq!(call(&t.app, poll_req(&tok)).await.0, StatusCode::OK);
    assert!(t.st.agents.on_main_port(id));
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, _) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let cookie = format!("palisade_session={raw}");
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert!(html.contains("id=\"move-agents\"") && html.contains("<strong>own-port</strong>"));
    assert!(html.contains("AGENT_SERVER_URL: http://nas:8444"), "{html}");
    let (_, html) = page(&t.app, get("/admin/setup", &cookie)).await;
    assert!(html.contains("0.0.0.0:8444 speaks plain HTTP"));

    // Moved for good: the main port refuses agents and keeps its pages.
    let mut cfg = t.st.cfg.clone();
    cfg.agent_port_only = true;
    let main = router(t.st.clone(), &cfg);
    assert_eq!(call(&main, poll_req(&tok)).await.0, StatusCode::NOT_FOUND);
    let (status, _) = call(
        &main,
        enroll_req("10.0.0.9", &json!({"code": "x", "name": "y"})),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = page(&main, get("/admin/agents", &cookie)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(call(&agents, poll_req(&tok)).await.0, StatusCode::OK);
    assert!(!t.st.agents.on_main_port(id));
    let (_, html) = page(&main, get("/admin/agents", &cookie)).await;
    assert!(!html.contains("id=\"move-agents\""));
}

/// Old agents are flagged, with what to run on their hosts.
#[tokio::test]
async fn old_agents_get_the_update_command() {
    let t = setup().await;
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
    let (raw, _) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let cookie = format!("palisade_session={raw}");
    for (name, version) in [
        ("old-1", "0.0.9"),
        ("same-1", palisade::VERSION),
        ("ahead-1", "999.0.0"),
    ] {
        let (a, _) = t.st.db.create_agent(name, "admin").await.expect("agent");
        t.st.db
            .heartbeat_agent(
                a.id,
                &palisade::db::agents::Heartbeat {
                    ip: "10.0.0.9",
                    version,
                    clamd_version: None,
                    roots: &[],
                    slots: 1,
                },
            )
            .await
            .expect("seen");
    }
    let (_, html) = page(&t.app, get("/admin/agents", &cookie)).await;
    assert_eq!(html.matches("old version</a>").count(), 1);
    assert_eq!(html.matches("newer than this server</span>").count(), 1);
    assert!(html.contains("<strong>old-1</strong></span></div>"));
    // The folder is closed to all but root, so nothing may `cd` into it.
    let compose = "sudo docker compose --project-directory /opt/palisade-agent";
    assert!(html.contains(&format!("{compose} pull && {compose} up -d")));
    assert!(!html.contains("cd /opt/palisade-agent"));
}
