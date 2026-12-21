//! The decoy service link: token scope, preflight gate, seed delivery, and
//! strong events that become honeytoken trips only when they are real.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade_decoy::persona::{CredKind, Persona};
use serde_json::{Value, json};
use tower::ServiceExt;

async fn setup() -> (Router, Arc<AppState>) {
    let cli = Cli::parse_from([
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--scan-roots",
        "/tmp",
    ]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    db.create_user("admin", "x", palisade::auth::Role::Admin, false)
        .await
        .expect("admin");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    st.sealer
        .prepare(&st.db, &std::env::temp_dir(), false)
        .await
        .expect("key");
    palisade::web::decoys::spawn(st.clone());
    (router(st.clone(), &cli.config), st)
}

async fn call(app: &Router, path: &str, token: &str, body: Value) -> (StatusCode, Value) {
    let req = Request::post(path)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("req");
    let res = app.clone().oneshot(req).await.expect("res");
    let status = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn good_facts() -> Value {
    json!({ "ran_at": 1_797_000_000, "script": "1", "facts": {
        "cores": 4, "load15": 0.2, "mem_available_mb": 4000, "arch": "x86_64", "kernel": "6.6.1",
        "seccomp": true, "limits": true, "runsc": "runsc version release-20261214.0",
        "runsc_runtime": true, "directfs_off": true, "sandbox_ok": true, "idle_pct": 0.05,
        "req_ms": 1.7, "disk_free_mb": 40000, "port_taken": false, "shared_ip": false, "containers": 3
    }})
}

#[tokio::test]
async fn decoy_link_end_to_end() {
    let (app, st) = setup().await;
    let id = palisade::db::new_id();
    let seed = palisade::decoyd::new_seed();
    let sealed = palisade::decoyd::seal_seed(&st, &id, &seed).expect("seal");
    let token = st
        .db
        .create_decoy_service(&id, "lan-trap", None, &sealed, "admin")
        .await
        .expect("create");
    let svc = st.db.decoy_service(&id).await.expect("q").expect("svc");
    let planted = palisade::decoyd::plant(&st, &svc, "admin")
        .await
        .expect("plant");
    let persona = Persona::derive(&palisade_decoy::persona::Seed::new(seed));
    assert_eq!(planted, persona.creds.len());

    // A wrong token, or an agent-looking one, gets nothing.
    let (s, _) = call(&app, "/decoy/v1/config", "pal_agent_nope", json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A decoy token cannot poll for jobs.
    let (s, _) = call(&app, "/agent/v1/poll", &token, json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Off, then waiting for the preflight: no seed either way.
    let (s, c) = call(
        &app,
        "/decoy/v1/config",
        &token,
        json!({"version":"0.1.1","kernel":"4.4.0","runtime":"gvisor"}),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(c["run"], false);
    assert_eq!(c["seed"], "");
    st.db.set_decoy_enabled(&id, true).await.expect("on");
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert!(c["why"].as_str().expect("why").contains("preflight"));

    let (s, _) = call(&app, "/decoy/v1/preflight", &token, good_facts()).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, c) = call(
        &app,
        "/decoy/v1/config",
        &token,
        json!({"runtime":"gvisor","hidden":3}),
    )
    .await;
    assert_eq!(c["run"], true, "{c}");
    assert_eq!(c["exposure"], "lan");
    let got = base64::engine::general_purpose::STANDARD
        .decode(c["seed"].as_str().expect("seed"))
        .expect("b64");
    assert_eq!(got, seed);
    let svc = st.db.decoy_service(&id).await.expect("q").expect("svc");
    assert_eq!(svc.verdict.as_deref(), Some("recommended"));
    assert_eq!(svc.runtime.as_deref(), Some("gvisor"));
    // Hidden sources (a proxy in front) are counted for the page's finding.
    assert_eq!(svc.hidden, 3);

    // The puzzle is on and the context bomb off until an admin says otherwise.
    assert_eq!(c["puzzle"], true);
    assert_eq!(c["bomb"], "");
    st.db.set_decoy_puzzle(&id, false).await.expect("puzzle");
    st.db.set_decoy_bomb(&id, "stop", None).await.expect("bomb");
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(c["puzzle"], false);
    assert!(c["bomb"].as_str().expect("text").contains("AI"));
    st.db
        .set_decoy_bomb(&id, "custom", Some("go away"))
        .await
        .expect("bomb");
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(c["bomb"], "go away");
    st.db.set_decoy_bomb(&id, "off", None).await.expect("bomb");
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(c["bomb"], "");

    // A Not advised preflight stops it again until an override.
    let mut bad = good_facts();
    bad["facts"]["runsc"] = json!("runsc version release-20261101.0");
    call(&app, "/decoy/v1/preflight", &token, bad).await;
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(c["run"], false);
    st.db
        .set_decoy_override(&id, Some("admin"))
        .await
        .expect("override");
    let (_, c) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(c["run"], true);

    // A real planted sign-in becomes a honeytoken trip; a forged one does not.
    let login = persona
        .creds
        .iter()
        .find(|c| c.kind == CredKind::Login)
        .expect("login");
    let ev = |user: &str, source: &str| {
        json!({ "at": 1, "ip": "192.168.7.9", "face": "login", "signal": "strong",
                "method": "POST", "path": persona.login_path, "user_agent": "curl/8 \u{202E}x",
                "detail": "signed in", "source": source, "user": user, "tags": ["script"] })
    };
    let (s, _) = call(
        &app,
        "/decoy/v1/events",
        &token,
        json!({ "events": [ev(&login.user, login.source), ev("forged-user", "env")], "dropped": 0 }),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let mut trips = Vec::new();
    for _ in 0..50 {
        trips = st.db.recent_trips(10).await.expect("trips");
        if !trips.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(trips.len(), 1, "only the real credential trips");
    assert_eq!(trips[0].ip, "192.168.7.9");
    assert_eq!(trips[0].via, "DECOY_LOGIN");
    let events = st.db.recent_decoy_events(10).await.expect("events");
    assert_eq!(events.len(), 2);
    assert!(events.iter().any(|e| e.strength == "strong"));
    let forged = events
        .iter()
        .find(|e| e.strength == "medium")
        .expect("downgraded");
    assert!(
        forged
            .detail
            .as_deref()
            .unwrap_or("")
            .starts_with("unverified")
    );
    assert!(
        events
            .iter()
            .all(|e| !e.user_agent.as_deref().unwrap_or("").contains('\u{202E}'))
    );

    // Maze time adds up per hour; a crawl event is stored as weak.
    let now = palisade::db::now_ms();
    let burn = json!({ "at": now, "ip": "192.168.7.9", "pages": 4, "ms": 90_000, "new": true });
    for _ in 0..2 {
        let (s, _) = call(
            &app,
            "/decoy/v1/events",
            &token,
            json!({ "events": [{ "at": 1, "ip": "192.168.7.9", "face": "maze", "signal": "weak",
                                 "detail": "crawled 3 docs pages" }], "maze": [burn] }),
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let hours = st.db.maze_hours(now - 7_200_000).await.expect("maze");
    assert_eq!(hours.len(), 1);
    assert_eq!(
        (hours[0].burned_ms, hours[0].pages, hours[0].visitors),
        (180_000, 8, 2)
    );
    let events = st.db.recent_decoy_events(10).await.expect("events");
    assert!(
        events
            .iter()
            .any(|e| e.face == "maze" && e.strength == "weak")
    );

    // Every honeytoken here belongs to the decoy and is managed by it.
    let tokens = st.db.list_honeytokens().await.expect("list");
    assert!(
        tokens
            .iter()
            .all(|t| t.decoy_id.as_deref() == Some(id.as_str()))
    );

    // Removing it retires its credentials and kills the token.
    assert!(st.db.delete_decoy_service(&id).await.expect("delete"));
    assert!(st.db.maze_hours(0).await.expect("maze").is_empty());
    let tokens = st.db.list_honeytokens().await.expect("list");
    assert!(tokens.iter().all(|t| t.revoked_at.is_some()));
    let (s, _) = call(&app, "/decoy/v1/config", &token, json!({})).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_older_decoy_gets_the_puzzle_key_registered_once() {
    let (_, st) = setup().await;
    let id = palisade::db::new_id();
    let seed = palisade::decoyd::new_seed();
    let sealed = palisade::decoyd::seal_seed(&st, &id, &seed).expect("seal");
    st.db
        .create_decoy_service(&id, "old", None, &sealed, "admin")
        .await
        .expect("create");
    let svc = st.db.decoy_service(&id).await.expect("q").expect("svc");
    palisade::decoyd::plant(&st, &svc, "admin")
        .await
        .expect("plant");
    assert_eq!(palisade::decoyd::plant_missing(&st).await, Ok(0));
    // A decoy made before the puzzle has every credential but its key.
    let persona = Persona::derive(&palisade_decoy::persona::Seed::new(seed));
    let key = persona.cred("panel", CredKind::Key).expect("key");
    let lookup = palisade::auth::token::hash_secret(&key.secret);
    sqlx::query("DELETE FROM honeytokens WHERE lookup = ?")
        .bind(&lookup)
        .execute(st.db.pool())
        .await
        .expect("delete");
    assert_eq!(palisade::decoyd::plant_missing(&st).await, Ok(1));
    let tokens = st.db.list_honeytokens().await.expect("list");
    let t = tokens.iter().find(|t| t.lookup == lookup).expect("token");
    assert!(t.label.contains(persona.panel_root));
    // Retired ones stay retired.
    st.db.retire_decoy_honeytokens(&id).await.expect("retire");
    assert_eq!(palisade::decoyd::plant_missing(&st).await, Ok(0));
}

#[tokio::test]
async fn shared_user_names_never_leave_a_decoy_without_its_alarm() {
    let (_, st) = setup().await;
    let covered = |tokens: &[palisade::db::honeytokens::Honeytoken], seed: [u8; 32]| {
        let p = Persona::derive(&palisade_decoy::persona::Seed::new(seed));
        p.creds.iter().all(|c| {
            let l = match c.kind {
                CredKind::Login => palisade::web::decoys::login_lookup(&c.user),
                CredKind::Key => palisade::auth::token::hash_secret(&c.secret),
            };
            tokens
                .iter()
                .any(|t| t.lookup == l && t.revoked_at.is_none())
        })
    };
    // The same seed twice shares every name: the worst case.
    let (a, b) = (palisade::db::new_id(), palisade::db::new_id());
    let shared = [7u8; 32];
    for id in [&a, &b] {
        let sealed = palisade::decoyd::seal_seed(&st, id, &shared).expect("seal");
        st.db
            .create_decoy_service(id, id, None, &sealed, "admin")
            .await
            .expect("create");
        let svc = st.db.decoy_service(id).await.expect("q").expect("svc");
        palisade::decoyd::plant(&st, &svc, "admin")
            .await
            .expect("plant");
    }
    // Rerolling the first, back and forth, keeps both covered every time.
    for seed in [[8u8; 32], shared, [9; 32], [8; 32]] {
        let sealed = palisade::decoyd::seal_seed(&st, &a, &seed).expect("seal");
        st.db.set_decoy_seed(&a, &sealed).await.expect("seed");
        let svc = st.db.decoy_service(&a).await.expect("q").expect("svc");
        palisade::decoyd::plant(&st, &svc, "admin")
            .await
            .expect("reroll");
        let tokens = st.db.list_honeytokens().await.expect("list");
        assert!(covered(&tokens, seed) && covered(&tokens, shared));
    }
}
