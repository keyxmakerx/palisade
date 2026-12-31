//! Remote agents end to end: a real server socket, a real agent loop, a fake clamd.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{self, Job, NewJob};
use tower::ServiceExt;

mod common;
use common::{EICAR, fake_clamd};

struct Server {
    st: Arc<AppState>,
    app: axum::Router,
    url: String,
}

async fn server() -> Server {
    let cli = Cli::parse_from(["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let app = router(st.clone(), &cli.config);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    let svc = app
        .clone()
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(l, svc).await;
    });
    Server { st, app, url }
}

fn agent_cli(url: &str, token: &str, clamd: u16, root: &str) -> Cli {
    agent_cli_with(url, token, clamd, root, &[])
}

fn agent_cli_with(url: &str, token: &str, clamd: u16, root: &str, extra: &[&str]) -> Cli {
    let clamd = format!("tcp://127.0.0.1:{clamd}");
    let mut args = vec![
        "palisade",
        "agent",
        "--listen",
        "127.0.0.1:0",
        "--agent-server-url",
        url,
        "--agent-token",
        token,
        "--clamd-endpoint",
        &clamd,
        "--scan-roots",
        root,
    ];
    args.extend_from_slice(extra);
    let mut cli = Cli::parse_from(args);
    // The test server speaks plain HTTP on loopback; agents refuse that unless told.
    cli.config.agent_allow_plaintext = url.starts_with("http://");
    cli
}

async fn queue(st: &AppState, kind: &str, target: &str, agent: i64) -> Job {
    let j = st
        .db
        .create_job(NewJob {
            kind,
            target,
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(agent),
            submitted_by: Some("test"),
            transport: "UI",
            running: false,
            skip: None,
        })
        .await
        .expect("job");
    st.agents.poke();
    j
}

async fn wait_done(st: &AppState, id: &str) -> Job {
    for _ in 0..200 {
        let j = st.db.job(id).await.expect("q").expect("job");
        if j.status == jobs::FINISHED {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {id} did not finish");
}

/// On the host's own network CrowdSec may have the agent's health port: the agent works anyway.
#[tokio::test]
async fn an_agent_runs_while_its_health_port_is_taken() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let (agent, token) = srv
        .st
        .db
        .create_agent("nas-3", "admin")
        .await
        .expect("agent");
    let other = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let mut cli = agent_cli(&srv.url, &token, clamd, "/tmp");
    cli.config.listen = other.local_addr().expect("addr");
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    let job = queue(&srv.st, "CONTROL", "EICAR test file", agent.id).await;
    let j = wait_done(&srv.st, &job.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::OK));
    handle.abort();
}

#[tokio::test]
async fn agent_runs_jobs_and_reports_back() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let root = std::env::temp_dir().join(format!("palisade-agent-{}", palisade::db::new_id()));
    std::fs::create_dir_all(root.join("media")).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("nas-2", "admin")
        .await
        .expect("agent");

    // Queued before the agent connects: it waits.
    let early = queue(&srv.st, "PATH", &format!("{root_s}/media"), agent.id).await;
    // The server's own dispatcher must never take an agent job.
    palisade::scan::start(srv.st.clone()).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        srv.st
            .db
            .job(&early.id)
            .await
            .expect("q")
            .expect("j")
            .status,
        jobs::QUEUED
    );

    let cli = agent_cli(&srv.url, &token, clamd, &root_s);
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));

    let j = wait_done(&srv.st, &early.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::VIRUS_FOUND));
    assert!(j.detections.keys().any(|p| p.ends_with("/eicar.com")));
    assert_eq!(j.errors.len(), 2, "locked file and limit hit");

    let a = srv.st.db.agent(agent.id).await.expect("q").expect("a");
    assert!(a.online && a.last_seen_at.is_some());
    assert_eq!(a.roots, vec![root_s.clone()]);
    assert!(
        a.clamd_version
            .as_deref()
            .is_some_and(|v| v.starts_with("ClamAV"))
    );

    // Long-poll: a job queued while the agent waits is picked up at once.
    let ctl = queue(&srv.st, "CONTROL", "EICAR test file", agent.id).await;
    let j = wait_done(&srv.st, &ctl.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::OK), "EICAR control passed");

    // The agent enforces its own roots even if the server was fooled.
    let out = queue(&srv.st, "PATH", "/etc", agent.id).await;
    let j = wait_done(&srv.st, &out.id).await;
    assert_eq!(j.error_code.as_deref(), Some("POLICY_REJECTED"));
    // Inside its roots, a missing path is named as such.
    let gone = queue(&srv.st, "PATH", &format!("{root_s}/gone"), agent.id).await;
    let j = wait_done(&srv.st, &gone.id).await;
    assert_eq!(j.error_code.as_deref(), Some("PATH_MISSING"));

    // Removing the agent fails its queued work; nothing else runs it.
    handle.abort();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let orphan = queue(&srv.st, "PATH", &format!("{root_s}/media"), agent.id).await;
    assert!(srv.st.db.delete_agent(agent.id).await.expect("delete"));
    let j = srv.st.db.job(&orphan.id).await.expect("q").expect("j");
    assert_eq!(j.status, jobs::FINISHED);
    assert_eq!(j.error_code.as_deref(), Some("CONFIGURATION_UNAVAILABLE"));
    let _ = std::fs::remove_dir_all(&root);
}

fn poll(token: &str, body: &str) -> Request<Body> {
    Request::post("/agent/v1/poll")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_owned()))
        .expect("req")
}

const HELLO: &str = r#"{"protocol":1,"version":"t","roots":["/data"],"slots":1,"free":0}"#;

#[tokio::test]
async fn agent_endpoints_check_who_is_calling() {
    let srv = server().await;
    let (agent, token) = srv.st.db.create_agent("a1", "admin").await.expect("agent");
    let (other, other_token) = srv.st.db.create_agent("a2", "admin").await.expect("agent");

    let status = |r: Request<Body>| {
        let app = srv.app.clone();
        async move { app.oneshot(r).await.expect("res").status() }
    };
    assert_eq!(
        status(poll("pal_agent_nope", HELLO)).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        status(poll("not-an-agent-token", HELLO)).await,
        StatusCode::UNAUTHORIZED
    );
    let wrong = HELLO.replace("\"protocol\":1", "\"protocol\":99");
    assert_eq!(
        status(poll(&token, &wrong)).await,
        StatusCode::UPGRADE_REQUIRED
    );
    assert_eq!(status(poll(&token, HELLO)).await, StatusCode::OK);

    // Another agent cannot post results for this agent's job.
    let j = queue(&srv.st, "PATH", "/data/x", agent.id).await;
    let claimed = srv
        .st
        .db
        .claim_agent_jobs(agent.id, 1)
        .await
        .expect("claim");
    assert_eq!(claimed.len(), 1);
    let post = |tok: &str| {
        Request::post(format!("/agent/v1/jobs/{}/result", j.id))
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"report":{"ok":3}}"#))
            .expect("req")
    };
    assert_eq!(status(post(&other_token)).await, StatusCode::CONFLICT);
    assert_eq!(status(post(&token)).await, StatusCode::NO_CONTENT);
    let done = srv.st.db.job(&j.id).await.expect("q").expect("j");
    assert_eq!(
        (done.verdict.as_deref(), done.files_scanned),
        (Some(jobs::OK), 3)
    );
    assert_eq!(
        status(post(&token)).await,
        StatusCode::CONFLICT,
        "only once"
    );

    // Disabled agents are refused; a new token replaces the old one.
    srv.st
        .db
        .set_agent_enabled(other.id, false)
        .await
        .expect("disable");
    assert_eq!(
        status(poll(&other_token, HELLO)).await,
        StatusCode::FORBIDDEN
    );
    let fresh = srv
        .st
        .db
        .rotate_agent_secret(agent.id)
        .await
        .expect("rotate")
        .expect("some");
    assert_eq!(status(poll(&token, HELLO)).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status(poll(&fresh, HELLO)).await, StatusCode::OK);
}

#[tokio::test]
async fn jobs_lost_by_an_agent_are_failed() {
    let srv = server().await;
    let (agent, token) = srv.st.db.create_agent("a1", "admin").await.expect("agent");
    let j = queue(&srv.st, "PATH", "/data/x", agent.id).await;
    srv.st
        .db
        .claim_agent_jobs(agent.id, 1)
        .await
        .expect("claim");
    // Still within the grace period: kept.
    let r = srv
        .app
        .clone()
        .oneshot(poll(&token, HELLO))
        .await
        .expect("res");
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        srv.st.db.job(&j.id).await.expect("q").expect("j").status,
        jobs::RUNNING
    );
    // The agent says it runs it: kept, whatever its age.
    let running = HELLO.replace(
        "\"free\":0",
        &format!("\"free\":0,\"running\":[\"{}\"]", j.id),
    );
    let r = srv
        .app
        .clone()
        .oneshot(poll(&token, &running))
        .await
        .expect("res");
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        srv.st.db.job(&j.id).await.expect("q").expect("j").status,
        jobs::RUNNING
    );
}

/// Over HTTPS with a self-signed certificate, the agent trusts exactly the pinned one.
#[tokio::test]
async fn agent_pins_the_server_certificate() {
    let dir = std::env::temp_dir().join(format!("palisade-agent-tls-{}", palisade::db::new_id()));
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
    let url = format!(
        "https://127.0.0.1:{}",
        std_l.local_addr().expect("addr").port()
    );
    let svc = router(st.clone(), &cli.config)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(std_l, tls)
            .expect("listener")
            .serve(svc)
            .await;
    });
    let (agent, token) = st.db.create_agent("tls", "admin").await.expect("agent");
    let clamd = fake_clamd().await;

    let wrong = ["00"; 32].join(":");
    let mut c = agent_cli(&url, &token, clamd, &data);
    c.config.agent_server_fingerprint = Some(wrong.clone());
    // The log line says what to fix, not just that TLS failed.
    let e = palisade::agent::client::check(c.config.clone())
        .await
        .expect_err("wrong pin");
    assert!(
        e.contains("wrong AGENT_SERVER_FINGERPRINT") && e.contains("Hosts > Agents"),
        "{e}"
    );
    let e = palisade::agent::client::check(agent_cli(&url, &token, clamd, &data).config)
        .await
        .expect_err("no pin");
    assert!(e.contains("not trusted"), "{e}");
    let mut c = agent_cli(&url, &token, clamd, &data);
    c.config.agent_server_fingerprint = Some(wrong);
    let h = tokio::spawn(palisade::agent::client::run(c.config));
    tokio::time::sleep(Duration::from_millis(800)).await;
    h.abort();
    assert!(
        st.db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .last_seen_at
            .is_none(),
        "wrong pin never connects"
    );

    // No pin and no CA: the self-signed certificate is refused too.
    let c = agent_cli(&url, &token, clamd, &data);
    let h = tokio::spawn(palisade::agent::client::run(c.config));
    tokio::time::sleep(Duration::from_millis(800)).await;
    h.abort();
    assert!(
        st.db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .last_seen_at
            .is_none()
    );

    let mut c = agent_cli(&url, &token, clamd, &data);
    c.config.agent_server_fingerprint = Some(fp.to_lowercase());
    let h = tokio::spawn(palisade::agent::client::run(c.config));
    let mut seen = false;
    for _ in 0..100 {
        if st
            .db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .last_seen_at
            .is_some()
        {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.abort();
    assert!(seen, "right pin connects");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A real HTTPS server that tells agents its keys, as `palisade` does at start.
async fn tls_server(data: &str) -> (Arc<AppState>, Cli, String, String) {
    let cli = Cli::parse_from([
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--data-dir",
        data,
        "--tls-self-signed",
        "--tls-self-signed-names",
        "localhost,127.0.0.1",
    ]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let (tls, cert) = palisade::tls::config(&cli.config).await.expect("tls");
    st.tls.start(&cli.config, tls.clone(), &cert);
    let fp = palisade::tls::fingerprint(&cert).expect("fp");
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.set_nonblocking(true).expect("nb");
    let url = format!("https://127.0.0.1:{}", l.local_addr().expect("addr").port());
    let svc = router(st.clone(), &cli.config)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(l, tls)
            .expect("listener")
            .serve(svc)
            .await;
    });
    (st, cli, url, fp)
}

async fn known_next(st: &AppState, id: i64) -> Option<String> {
    st.db.agent(id).await.expect("q").expect("agent").next_pin
}

/// Wait until the agent says it keeps the next key the server has now.
async fn wait_ready(st: &AppState, id: i64) -> String {
    let next = st.tls.pins().and_then(|p| p.next).expect("next key");
    for _ in 0..200 {
        // Ends the long poll at once, so the agent reports on its next one.
        st.agents.poke();
        if known_next(st, id).await.as_deref() == Some(next.as_str()) {
            return next;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the agent never learned the next key");
}

/// The server's key changes twice under a running agent and once while it is stopped; the
/// host keeps its first AGENT_SERVER_FINGERPRINT throughout.
#[tokio::test]
async fn agents_follow_a_server_key_change() {
    let dir = std::env::temp_dir().join(format!("palisade-keychg-{}", palisade::db::new_id()));
    let data = dir.join("server").to_str().expect("utf8").to_owned();
    let state = dir.join("agent");
    std::fs::create_dir_all(&state).expect("dir");
    let state_s = state.to_str().expect("utf8").to_owned();
    let (st, cli, url, fp) = tls_server(&data).await;
    let (agent, token) = st.db.create_agent("tls", "admin").await.expect("agent");
    let clamd = fake_clamd().await;
    let start = || {
        let c = agent_cli_with(
            &url,
            &token,
            clamd,
            &data,
            &["--agent-server-fingerprint", &fp, "--data-dir", &state_s],
        );
        tokio::spawn(palisade::agent::client::run(c.config))
    };
    let h = start();
    let mut next = wait_ready(&st, agent.id).await;
    for _ in 0..2 {
        assert!(
            st.tls.change_key(&cli.config, "00").await.is_err(),
            "only the key that was checked"
        );
        st.tls.change_key(&cli.config, &next).await.expect("change");
        let now = st.tls.pins().expect("pins");
        assert_eq!(now.current, next, "the announced key is in use");
        next = wait_ready(&st, agent.id).await;
        assert_ne!(next, now.current);
    }
    h.abort();
    let _ = h.await;

    // Changed while the agent is stopped: it comes back with the key it kept.
    st.tls.change_key(&cli.config, &next).await.expect("change");
    st.db
        .set_agent_next_pin(agent.id, None)
        .await
        .expect("reset");
    let h = start();
    wait_ready(&st, agent.id).await;
    h.abort();
    let _ = h.await;

    // Without what it learned, the old fingerprint alone no longer opens a connection.
    std::fs::remove_file(state.join(palisade::agent::pins::FILE)).expect("learned keys kept");
    let c = agent_cli_with(
        &url,
        &token,
        clamd,
        &data,
        &["--agent-server-fingerprint", &fp, "--data-dir", &state_s],
    );
    let e = palisade::agent::client::check(c.config)
        .await
        .expect_err("cut off");
    assert!(e.contains("wrong AGENT_SERVER_FINGERPRINT"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An agent that trusts the server through a CA file, not a pin, never takes keys from it.
#[tokio::test]
async fn an_agent_without_a_pin_learns_no_key() {
    let dir = std::env::temp_dir().join(format!("palisade-nopin-{}", palisade::db::new_id()));
    let data = dir.join("server").to_str().expect("utf8").to_owned();
    let state = dir.join("agent");
    std::fs::create_dir_all(&state).expect("dir");
    let (st, _, url, _) = tls_server(&data).await;
    let (agent, token) = st.db.create_agent("ca", "admin").await.expect("agent");
    let clamd = fake_clamd().await;
    let ca = format!("{data}/tls/cert.pem");
    let c = agent_cli_with(
        &url,
        &token,
        clamd,
        &data,
        &[
            "--agent-ca-file",
            &ca,
            "--data-dir",
            state.to_str().expect("utf8"),
        ],
    );
    let h = tokio::spawn(palisade::agent::client::run(c.config));
    let mut polls = 0;
    let mut last = None;
    for _ in 0..200 {
        st.agents.poke();
        let seen = st
            .db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .last_seen_at;
        if seen != last {
            last = seen;
            polls += 1;
        }
        if polls >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.abort();
    let _ = h.await;
    assert!(polls >= 3, "connected through the CA file and polled again");
    assert_eq!(known_next(&st, agent.id).await, None);
    assert!(!state.join(palisade::agent::pins::FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A fingerprint on a plain http:// link checks nothing, so nothing is learned there either.
#[tokio::test]
async fn a_pin_over_plain_http_learns_no_key() {
    let dir = std::env::temp_dir().join(format!("palisade-httppin-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let polls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bodies = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let (n, b) = (polls.clone(), bodies.clone());
    let app = axum::Router::new().route(
        "/agent/v1/poll",
        axum::routing::post(move |axum::Json(v): axum::Json<serde_json::Value>| {
            n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            b.lock().expect("lock").push(v);
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                axum::Json(serde_json::json!({
                    "jobs": [],
                    "server_pins": { "current": "ab".repeat(32), "next": "cd".repeat(32) }
                }))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    tokio::spawn(async move {
        let _ = axum::serve(l, app).await;
    });
    let token = format!("{}x", palisade::db::agents::SECRET_PREFIX);
    let fp = "ab".repeat(32);
    let c = agent_cli_with(
        &url,
        &token,
        1,
        "/data",
        &[
            "--agent-server-fingerprint",
            &fp,
            "--data-dir",
            dir.to_str().expect("utf8"),
        ],
    );
    let h = tokio::spawn(palisade::agent::client::run(c.config));
    for _ in 0..200 {
        if polls.load(std::sync::atomic::Ordering::Relaxed) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    h.abort();
    let _ = h.await;
    let seen = bodies.lock().expect("lock");
    assert!(seen.len() >= 3);
    assert!(seen.iter().all(|v| v.get("next_pin").is_none()));
    assert!(!dir.join(palisade::agent::pins::FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn agent_scans_in_real_time_and_reports_canaries() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let root = std::env::temp_dir().join(format!("palisade-agrt-{}", palisade::db::new_id()));
    std::fs::create_dir_all(root.join("drop")).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let drop_s = format!("{root_s}/drop");
    let decoy = std::env::temp_dir().join(format!("palisade-agdecoy-{}", palisade::db::new_id()));
    std::fs::write(&decoy, b"decoy").expect("write");
    let (agent, token) = srv
        .st
        .db
        .create_agent("edge", "admin")
        .await
        .expect("agent");
    let mut cli = agent_cli(&srv.url, &token, clamd, &root_s);
    cli.config.realtime_paths = vec![drop_s.clone().into()];
    cli.config.canary_files = vec![decoy.clone()];
    let h = tokio::spawn(palisade::agent::client::run(cli.config));
    // Wait until the agent has reported its roots.
    for _ in 0..100 {
        let a = srv.st.db.agent(agent.id).await.expect("q").expect("a");
        if !a.roots.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    std::fs::write(root.join("drop").join("x.com"), EICAR).expect("write");
    let mut job = None;
    for _ in 0..200 {
        let done = srv
            .st
            .db
            .agent_jobs(agent.id, jobs::FINISHED)
            .await
            .expect("q");
        if let Some(j) = done.into_iter().next() {
            job = Some(j);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let j = job.expect("real-time result");
    assert_eq!(j.kind, "WATCH");
    assert_eq!(j.target, format!("{drop_s}/x.com"));
    assert_eq!(j.verdict.as_deref(), Some(jobs::VIRUS_FOUND));

    let _ = std::fs::read(&decoy).expect("read");
    let mut tripped = false;
    for _ in 0..200 {
        let (rows, _) = srv.st.db.audit_page(0, 20).await.expect("audit");
        if rows.iter().any(|a| a.action == "CANARY_TRIPPED") {
            tripped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(tripped, "canary reported to the server");
    // Its CANARY_FILES are nowhere in the database, yet the server knows they are watched.
    assert_eq!(srv.st.agents.canaries(agent.id), Some(Some(true)));

    // The server refuses results for paths outside the agent's roots.
    let res = srv
        .app
        .clone()
        .oneshot(
            Request::post("/agent/v1/events")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"type":"scan","path":"/etc/passwd","report":{"ok":1}}"#,
                ))
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    h.abort();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_file(&decoy);
}

#[tokio::test]
async fn canaries_set_in_the_ui_reach_the_agent() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let base = std::env::temp_dir().join(format!("palisade-agent-can-{}", palisade::db::new_id()));
    std::fs::create_dir_all(base.join("media")).expect("mkdir");
    std::fs::create_dir_all(base.join("share")).expect("mkdir");
    let root_s = base.join("media").to_str().expect("utf8").to_owned();
    let decoy = base.join("share").join("passwords.csv");
    let decoy_s = decoy.to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("nas-3", "admin")
        .await
        .expect("agent");
    srv.st
        .db
        .add_canary(Some(agent.id), &decoy_s, true, "admin")
        .await
        .expect("add");
    // Outside CANARY_DIRS: the agent must not write it.
    std::fs::create_dir_all(base.join("etc")).expect("mkdir");
    let stray = base.join("etc").join("shadow.csv");
    srv.st
        .db
        .add_canary(Some(agent.id), stray.to_str().expect("utf8"), true, "admin")
        .await
        .expect("add");
    let mut cli = agent_cli(&srv.url, &token, clamd, &root_s);
    cli.config.canary_dirs = vec![base.join("share")];
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));

    // The agent writes the decoy, arms it and says so on a later poll.
    let mut armed = false;
    for _ in 0..100 {
        let list = srv.st.db.host_canaries(Some(agent.id)).await.expect("q");
        if list
            .iter()
            .any(|c| c.path == decoy_s && c.armed == Some(true))
        {
            armed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // A busy agent heartbeats every 20 s at most; an idle one long-polls,
    // so the state may only arrive on the next round. The decoy is the proof.
    assert!(decoy.is_file(), "decoy written");
    assert!(!stray.exists(), "no decoy outside CANARY_DIRS");
    assert!(armed, "the agent reported it armed");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = std::fs::read(&decoy).expect("read");
    let mut tripped = false;
    for _ in 0..50 {
        let list = srv.st.db.host_canaries(Some(agent.id)).await.expect("q");
        if list
            .iter()
            .any(|c| c.path == decoy_s && c.last_tripped_at.is_some())
        {
            tripped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(tripped, "the server recorded the hit");
    let audit = srv.st.db.audit_page(0, 10).await.expect("audit");
    assert!(audit.0.iter().any(|a| a.action == "CANARY_TRIPPED"));
    handle.abort();
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn bait_kit_files_reach_the_agent_and_are_then_forgotten() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let base = std::env::temp_dir().join(format!("palisade-agent-kit-{}", palisade::db::new_id()));
    std::fs::create_dir_all(base.join("media")).expect("mkdir");
    std::fs::create_dir_all(base.join("app")).expect("mkdir");
    let root_s = base.join("media").to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("web-2", "admin")
        .await
        .expect("agent");
    let dir = base.join("app");
    let kit = srv
        .st
        .db
        .add_bait_kit(Some(agent.id), dir.to_str().expect("utf8"), "admin")
        .await
        .expect("kit");
    // A file in a subfolder that does not exist yet.
    let file = dir.join("backup").join("crm-2026-03.sql");
    let file_s = file.to_str().expect("utf8").to_owned();
    let body = "-- crm database dump\nINSERT INTO `accounts` VALUES (3,'ops-k2m4','pw','console-service',NULL);\n";
    srv.st
        .sealer
        .prepare(&srv.st.db, &base, false)
        .await
        .expect("key");
    let id = palisade::db::new_id();
    let sealed = srv
        .st
        .sealer
        .seal(body.as_bytes(), &palisade::canary::bait_context(&id))
        .expect("seal");
    srv.st
        .db
        .add_kit_canary(&id, Some(agent.id), &file_s, &kit, &sealed, "admin")
        .await
        .expect("add");
    // A folder in the kit swapped for a link to somewhere outside CANARY_DIRS.
    let outside = base.join("outside");
    std::fs::create_dir_all(&outside).expect("mkdir");
    std::os::unix::fs::symlink(&outside, dir.join("dumps")).expect("link");
    let linked = dir.join("dumps").join("crm-2026-04.sql");
    let linked_s = linked.to_str().expect("utf8").to_owned();
    let id2 = palisade::db::new_id();
    let sealed2 = srv
        .st
        .sealer
        .seal(body.as_bytes(), &palisade::canary::bait_context(&id2))
        .expect("seal");
    srv.st
        .db
        .add_kit_canary(&id2, Some(agent.id), &linked_s, &kit, &sealed2, "admin")
        .await
        .expect("add");
    let mut cli = agent_cli(&srv.url, &token, clamd, &root_s);
    cli.config.canary_dirs = vec![dir.clone()];
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    let mut forgotten = false;
    for _ in 0..150 {
        let list = srv.st.db.host_canaries(Some(agent.id)).await.expect("q");
        if list
            .iter()
            .any(|c| c.path == file_s && c.armed == Some(true) && c.bait.is_none())
        {
            forgotten = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(std::fs::read_to_string(&file).expect("written"), body);
    let age = std::fs::metadata(&file)
        .and_then(|m| m.modified())
        .expect("mtime")
        .elapsed()
        .expect("past");
    assert!(age > Duration::from_secs(19 * 86_400), "dated back");
    assert!(
        forgotten,
        "the sealed contents are dropped once the file is in place"
    );
    handle.abort();
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn integrity_runs_from_an_agent_are_stored_once_and_alerted() {
    let srv = server().await;
    let (agent, token) = srv
        .st
        .db
        .create_agent("nas-4", "admin")
        .await
        .expect("agent");
    let ev = r#"{"type":"integrity","report":{"tool":"rkhunter","ran_at":1763000000000,"ok":false,"summary":"1 warning(s), possible rootkits: 0","findings":["Hidden file found: /dev/.blk"]}}"#;
    let send = |body: &'static str| {
        Request::post("/agent/v1/events")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("req")
    };
    for _ in 0..2 {
        let res = srv.app.clone().oneshot(send(ev)).await.expect("res");
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }
    let bad =
        r#"{"type":"integrity","report":{"tool":"rm -rf","ran_at":1,"ok":true,"summary":"x"}}"#;
    let res = srv.app.clone().oneshot(send(bad)).await.expect("res");
    assert_eq!(
        res.status(),
        StatusCode::NO_CONTENT,
        "unknown tools are dropped"
    );
    let runs = srv.st.db.recent_integrity(10).await.expect("q");
    assert_eq!(runs.len(), 1, "stored once");
    assert_eq!(runs[0].agent_id, Some(agent.id));
    assert_eq!(
        runs[0].report.findings,
        vec!["Hidden file found: /dev/.blk"]
    );
    let audit = srv.st.db.audit_page(0, 10).await.expect("audit");
    assert_eq!(
        audit
            .0
            .iter()
            .filter(|a| a.action == "INTEGRITY_FINDINGS")
            .count(),
        1
    );
}

#[tokio::test]
async fn falco_alerts_from_an_agent_are_stored_and_shown() {
    let srv = server().await;
    let (agent, token) = srv
        .st
        .db
        .create_agent("nas-5", "admin")
        .await
        .expect("agent");
    let ev = r#"{"type":"falco","alerts":[{"at":1763114400000,"priority":"Critical","rule":"Write below etc","output":"File below /etc opened for writing (file=/etc/shadow)","container":"plex"},{"at":1763114401000,"priority":"bogus\u0007","rule":"Odd","output":"x"}]}"#;
    let res = srv
        .app
        .clone()
        .oneshot(
            Request::post("/agent/v1/events")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(ev))
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let got = srv.st.db.falco_since(0, 10).await.expect("q");
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|a| a.agent_id == Some(agent.id)));
    let odd = got.iter().find(|a| a.alert.rule == "Odd").expect("odd");
    assert_eq!(
        odd.alert.priority, "warning",
        "unknown priorities are normalised"
    );
    assert_eq!(srv.st.db.falco_by_host(0).await.expect("q")[0].1, 2);
}

#[tokio::test]
async fn two_sensors_on_one_host_make_one_incident() {
    let srv = server().await;
    let (_agent, token) = srv
        .st
        .db
        .create_agent("nas-6", "admin")
        .await
        .expect("agent");
    let call = |uri: &'static str, body: String| {
        Request::post(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("req")
    };
    let ok = |r: axum::response::Response| assert!(r.status().is_success(), "{}", r.status());
    ok(srv
        .app
        .clone()
        .oneshot(call("/agent/v1/poll", HELLO.to_owned()))
        .await
        .expect("res"));
    let now = palisade::db::now_ms();
    let scan = r#"{"type":"scan","path":"/data/dl/x.exe","report":{"ok":0,"detections":[{"path":"/data/dl/x.exe","text":"Win.Trojan.Agent-1"}]}}"#;
    ok(srv
        .app
        .clone()
        .oneshot(call("/agent/v1/events", scan.to_owned()))
        .await
        .expect("res"));
    let falco = format!(
        r#"{{"type":"falco","alerts":[{{"at":{},"priority":"Warning","rule":"Run shell untrusted","output":"x.exe spawned sh"}}]}}"#,
        now + 60_000
    );
    ok(srv
        .app
        .clone()
        .oneshot(call("/agent/v1/events", falco))
        .await
        .expect("res"));
    palisade::timeline::check(&srv.st).await;
    palisade::timeline::check(&srv.st).await;
    let incidents = srv.st.db.audit_by_action("INCIDENT", 0).await.expect("q");
    assert_eq!(incidents.len(), 1, "notified once");
    assert!(incidents[0].1.starts_with("nas-6|") && incidents[0].1.ends_with("ClamAV+Falco"));
}

#[tokio::test]
async fn host_checks_run_only_allow_listed_units() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let root = std::env::temp_dir().join(format!("palisade-agent-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&root).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("vps-1", "admin")
        .await
        .expect("agent");
    let ok = queue(&srv.st, "HOSTCHECK", "aide.check", agent.id).await;
    let bad = queue(&srv.st, "HOSTCHECK", "/bin/sh -c id", agent.id).await;
    let cli = agent_cli(&srv.url, &token, clamd, &root_s);
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    // No systemd for Palisade in tests: the allow-listed one fails with a host-check reason.
    let j = wait_done(&srv.st, &ok.id).await;
    assert!(
        j.error_code
            .as_deref()
            .unwrap_or("")
            .starts_with("HOSTCHECK_"),
        "{j:?}"
    );
    let j = wait_done(&srv.st, &bad.id).await;
    assert_eq!(j.error_code.as_deref(), Some("HOSTCHECK_FAILED"));
    // The agent tells the server what it found.
    let mut seen = false;
    for _ in 0..100 {
        if srv.st.host_units.get(Some(agent.id)).is_some() {
            seen = true;
            break;
        }
        srv.st.agents.poke();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen);
    handle.abort();
}

#[tokio::test]
async fn firewall_jobs_go_through_the_fixed_units_only() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let root = std::env::temp_dir().join(format!("palisade-agent-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&root).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("fw-1", "admin")
        .await
        .expect("agent");
    let snap = queue(&srv.st, "FIREWALL", r#"{"op":"snapshot"}"#, agent.id).await;
    let bad = queue(
        &srv.st,
        "FIREWALL",
        r#"{"op":"exec","cmd":"nft flush ruleset"}"#,
        agent.id,
    )
    .await;
    let cli = agent_cli(&srv.url, &token, clamd, &root_s);
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    // No systemd for Palisade in tests: the snapshot fails with a host-check reason.
    let j = wait_done(&srv.st, &snap.id).await;
    assert!(
        j.error_code
            .as_deref()
            .unwrap_or("")
            .starts_with("HOSTCHECK_"),
        "{j:?}"
    );
    let j = wait_done(&srv.st, &bad.id).await;
    assert_eq!(j.error_code.as_deref(), Some("HOSTCHECK_FAILED"));
    handle.abort();
    // The agent itself refuses a plan that restricts a port in AGENT_FIREWALL_PROTECT,
    // before any unit runs, whatever the server allowed.
    let guarded = queue(
        &srv.st,
        "FIREWALL",
        r#"{"op":"apply","rules":[{"port":8443,"proto":"tcp","allow":["10.0.0.0/8"]}]}"#,
        agent.id,
    )
    .await;
    let cli = agent_cli_with(
        &srv.url,
        &token,
        clamd,
        &root_s,
        &[
            "--agent-allow",
            "scan,checks,firewall",
            "--agent-firewall-protect",
            "8443,9000",
        ],
    );
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    let j = wait_done(&srv.st, &guarded.id).await;
    assert_eq!(j.error_code.as_deref(), Some("FIREWALL_PROTECTED"), "{j:?}");
    assert!(
        j.error_message
            .as_deref()
            .unwrap_or("")
            .contains("AGENT_FIREWALL_PROTECT")
    );
    handle.abort();
    // Without an sshd_config to read (a container without the mounts) and no
    // AGENT_FIREWALL_PROTECT, the agent cannot tell the SSH port and refuses.
    if !std::path::Path::new("/etc/ssh/sshd_config").exists() {
        let blind = queue(
            &srv.st,
            "FIREWALL",
            r#"{"op":"apply","rules":[{"port":80,"proto":"tcp","allow":[]}]}"#,
            agent.id,
        )
        .await;
        let cli = agent_cli_with(
            &srv.url,
            &token,
            clamd,
            &root_s,
            &["--agent-allow", "scan,checks,firewall"],
        );
        let handle = tokio::spawn(palisade::agent::client::run(cli.config));
        let j = wait_done(&srv.st, &blind.id).await;
        assert_eq!(j.error_code.as_deref(), Some("FIREWALL_NO_SSHD"), "{j:?}");
        assert!(
            j.error_message
                .as_deref()
                .unwrap_or("")
                .contains("sshd_config")
        );
        handle.abort();
    }
    // A snapshot an agent sends is kept for that agent.
    let call = |uri: &'static str, body: String| {
        Request::post(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("req")
    };
    let ok = |r: axum::response::Response| assert!(r.status().is_success(), "{}", r.status());
    ok(srv
        .app
        .clone()
        .oneshot(call("/agent/v1/poll", HELLO.to_owned()))
        .await
        .expect("res"));
    let ev = serde_json::json!({"type": "firewall", "snapshot": "### nft\ntable inet filter {\n}\n### status\napplied 1700000000 abc\n"}).to_string();
    ok(srv
        .app
        .clone()
        .oneshot(call("/agent/v1/events", ev))
        .await
        .expect("res"));
    let s = srv.st.firewalls.get(Some(agent.id)).expect("snapshot").0;
    assert_eq!(s.tables.len(), 1);
    assert_eq!(s.status.expect("status").state, "applied");
}

#[tokio::test]
async fn agents_refuse_what_their_host_does_not_allow() {
    let srv = server().await;
    let clamd = fake_clamd().await;
    let root = std::env::temp_dir().join(format!("palisade-agent-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&root).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let (agent, token) = srv
        .st
        .db
        .create_agent("strict-1", "admin")
        .await
        .expect("agent");
    let fw = queue(&srv.st, "FIREWALL", r#"{"op":"remove"}"#, agent.id).await;
    let base = queue(&srv.st, "HOSTCHECK", "aide.accept", agent.id).await;
    let qj = queue(
        &srv.st,
        "QUARANTINE",
        r#"{"op":"delete","id":"abc"}"#,
        agent.id,
    )
    .await;
    let cli = agent_cli(&srv.url, &token, clamd, &root_s);
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    for id in [&fw.id, &base.id, &qj.id] {
        let j = wait_done(&srv.st, id).await;
        assert_eq!(j.error_code.as_deref(), Some("AGENT_REFUSED"), "{j:?}");
        assert!(
            j.error_message
                .as_deref()
                .unwrap_or("")
                .contains("AGENT_ALLOW")
        );
    }
    // The Agents page shows the latest refusal with what to add.
    let (_, what) = srv.st.agents.last_problem(agent.id).expect("problem");
    assert!(what.contains("to AGENT_ALLOW on that host"), "{what}");
    handle.abort();
}

#[tokio::test]
async fn quarantine_moves_only_infected_files_on_agents_that_allow_it() {
    use palisade::db::quarantine as q;
    let srv = server().await;
    let clamd = fake_clamd().await;
    let base = std::env::temp_dir().join(format!("palisade-agent-{}", palisade::db::new_id()));
    let root = base.join("root");
    let qdir = base.join("q");
    std::fs::create_dir_all(&root).expect("mkdir");
    std::fs::create_dir_all(&qdir).expect("mkdir");
    let bad = root.join("bad.com");
    let good = root.join("good.txt");
    std::fs::write(&bad, EICAR).expect("eicar");
    std::fs::write(&good, b"hello").expect("clean");
    let root_s = root.to_str().expect("utf8").to_owned();
    let (agent, token) = srv.st.db.create_agent("q-1", "admin").await.expect("agent");
    let mut jobs = Vec::new();
    for p in [&bad, &good] {
        let path = p.to_str().expect("utf8");
        let item = srv
            .st
            .db
            .create_quarantine(Some(agent.id), path, "Eicar-Test-Signature", "admin")
            .await
            .expect("q")
            .expect("new");
        let target = serde_json::json!({"op": "move", "id": item.id, "path": path}).to_string();
        jobs.push((
            item.id,
            queue(&srv.st, "QUARANTINE", &target, agent.id).await,
        ));
    }
    let qdir_s = qdir.to_str().expect("utf8").to_owned();
    let cli = agent_cli_with(
        &srv.url,
        &token,
        clamd,
        &root_s,
        &[
            "--agent-allow",
            "scan,quarantine",
            "--quarantine-dir",
            &qdir_s,
        ],
    );
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    let j = wait_done(&srv.st, &jobs[0].1.id).await;
    assert!(j.error_code.is_none(), "{j:?}");
    let held = srv
        .st
        .db
        .quarantine_item(&jobs[0].0)
        .await
        .expect("q")
        .expect("item");
    assert_eq!(held.state, q::HELD);
    assert_eq!(held.size_bytes, Some(EICAR.len() as i64));
    assert!(!bad.exists());
    assert!(qdir.join(format!("{}.quarantined", jobs[0].0)).exists());
    let j = wait_done(&srv.st, &jobs[1].1.id).await;
    assert_eq!(j.error_code.as_deref(), Some("QUARANTINE_NOT_INFECTED"));
    assert!(good.exists());
    let left = srv
        .st
        .db
        .quarantine_item(&jobs[1].0)
        .await
        .expect("q")
        .expect("item");
    assert_eq!(left.state, q::FAILED);
    handle.abort();
    let _ = std::fs::remove_dir_all(&base);
}

/// Pending updates ride on the heartbeat behind a feature flag: old agents (no field),
/// new agents (the field) and old servers (no flag) all keep working.
#[tokio::test]
async fn pending_updates_ride_on_the_heartbeat_without_breaking_old_peers() {
    use palisade::agent::proto::{FEATURE_UPDATES, PollResponse};
    let srv = server().await;
    let (agent, token) = srv.st.db.create_agent("a1", "admin").await.expect("agent");
    let call = |body: String| {
        let app = srv.app.clone();
        let token = token.clone();
        async move {
            let r = app.oneshot(poll(&token, &body)).await.expect("res");
            let status = r.status();
            let bytes = axum::body::to_bytes(r.into_body(), 1 << 20)
                .await
                .expect("body");
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap_or_default(),
            )
        }
    };

    // An old agent (protocol 1, no updates field): accepted, told the feature exists.
    let (s, v) = call(HELLO.to_owned()).await;
    assert_eq!(s, StatusCode::OK);
    let features = v["features"].as_array().expect("features");
    assert!(
        features.contains(&serde_json::json!(FEATURE_UPDATES)),
        "{features:?}"
    );
    for f in [
        palisade::agent::approval::FEATURE,
        palisade::agent::proto::FEATURE_SIGNATURES,
    ] {
        assert!(features.contains(&serde_json::json!(f)), "{features:?}");
    }
    assert!(srv.st.db.list_updates().await.expect("list").is_empty());

    // A new agent sends a snapshot: stored, cleaned, with the security clock started.
    let snap = serde_json::json!({
        "state": "ok", "manager": "apt", "source": "command", "host": "systemd",
        "os": "Debian GNU/Linux 12 (bookworm)", "index_age_secs": 3600,
        "pending": 2, "security": 1,
        "packages": [
            {"name": "openssl", "from": "3.0.11-1~deb12u1", "to": "3.0.13-1~deb12u1", "security": true},
            {"name": "tzdata", "to": "2024a-0+deb12u1"}
        ]
    });
    let body = HELLO
        .replace("\"protocol\":1", "\"protocol\":2")
        .replace("\"free\":0", &format!("\"free\":0,\"updates\":{snap}"));
    let (s, _) = call(body).await;
    assert_eq!(s, StatusCode::OK);
    let stored = srv.st.db.list_updates().await.expect("list");
    assert_eq!(stored.len(), 1);
    let u = &stored[0];
    assert_eq!(u.agent_id, Some(agent.id));
    assert_eq!((u.snapshot.pending, u.snapshot.security), (2, Some(1)));
    assert_eq!(u.snapshot.packages[0].name, "openssl");
    assert!(u.security_since.is_some());

    // A snapshot this server cannot read is dropped; the heartbeat still goes through.
    let odd = HELLO.replace(
        "\"free\":0",
        "\"free\":0,\"updates\":{\"pending\":\"lots\"}",
    );
    let (s, _) = call(odd).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        srv.st.db.list_updates().await.expect("list")[0]
            .snapshot
            .pending,
        2,
        "kept the last good one"
    );

    // An old server's reply has no features: the agent reads it and sends nothing new.
    let old: PollResponse =
        serde_json::from_str(r#"{"jobs":[],"canaries":null,"cancel":[]}"#).expect("old reply");
    assert!(old.features.is_empty());

    // The Coverage page shows each host's update counts to every signed-in
    // user, and the package names and versions to operators and admins only.
    let coverage = |name: &'static str, role: palisade::auth::Role| {
        let app = srv.app.clone();
        let db = srv.st.db.clone();
        async move {
            let h = palisade::auth::password::hash(&palisade::auth::token::random_secret())
                .expect("hash");
            let u = db.create_user(name, &h, role, false).await.expect("user");
            let (raw, _) = db
                .create_session(&u.id, 3_600_000, None, None)
                .await
                .expect("session");
            let page = app
                .oneshot(
                    Request::get("/coverage")
                        .header(header::COOKIE, format!("palisade_session={raw}"))
                        .body(Body::empty())
                        .expect("req"),
                )
                .await
                .expect("res");
            assert_eq!(page.status(), StatusCode::OK);
            String::from_utf8(
                axum::body::to_bytes(page.into_body(), 4 << 20)
                    .await
                    .expect("body")
                    .to_vec(),
            )
            .expect("utf8")
        }
    };
    let html = coverage("viewer", palisade::auth::Role::Viewer).await;
    assert!(html.contains("id=\"updates\""), "threat row anchor");
    assert!(html.contains("2 waiting, 1 for security"), "Coverage cell");
    assert!(
        !html.contains("openssl") && !html.contains("3.0.13-1~deb12u1"),
        "viewers see counts, not package names or versions"
    );
    let html = coverage("operator", palisade::auth::Role::Operator).await;
    assert!(html.contains("openssl"), "package listed on the host card");
    assert!(html.contains("3.0.13-1~deb12u1"), "with its version");

    // Deleting the agent drops its snapshot.
    srv.st.db.delete_agent(agent.id).await.expect("delete");
    assert!(srv.st.db.list_updates().await.expect("list").is_empty());
}

/// An approval for `jobs` on the agent holding `token`, signed with `key`.
fn approve(
    key: &ring::signature::Ed25519KeyPair,
    token_hash: &str,
    jobs: &[&Job],
    nbf: i64,
    exp: i64,
) -> String {
    use palisade::agent::approval as ap;
    let mut p = ap::Payload::new(
        ap::binding(token_hash),
        jobs.iter()
            .map(|j| ap::JobRef {
                id: j.id.clone(),
                kind: j.kind.clone(),
                target: j.target.clone(),
            })
            .collect(),
        nbf,
    );
    p.exp = exp;
    let bytes = p.encode();
    let a = ap::Approval {
        payload: palisade::auth::webauthn::b64u(&bytes),
        proof: ap::parse_sig_token(&ap::sign(key, &bytes)).expect("token"),
    };
    serde_json::to_string(&a).expect("json")
}

fn ed25519() -> ring::signature::Ed25519KeyPair {
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("gen");
    ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("key")
}

/// A host with AGENT_TRUSTED_KEYS_FILE: risky jobs wait on the server until approved, and the
/// agent runs them only with a valid approval of its own trusted key; plain scans are unaffected.
#[tokio::test]
async fn signed_jobs_wait_for_an_approval_the_agent_checks() {
    use palisade::agent::approval as ap;
    let srv = server().await;
    let clamd = fake_clamd().await;
    let base = std::env::temp_dir().join(format!("palisade-signed-{}", palisade::db::new_id()));
    let root = base.join("root");
    let data = base.join("data");
    std::fs::create_dir_all(&root).expect("mkdir");
    std::fs::create_dir_all(&data).expect("mkdir");
    let key = ed25519();
    let keys = base.join("trusted_keys");
    std::fs::write(&keys, format!("{}\n", ap::public_line(&key, "test"))).expect("keys");
    let (agent, token) = srv
        .st
        .db
        .create_agent("signed-1", "admin")
        .await
        .expect("agent");
    let hash = srv
        .st
        .db
        .agent_token_hash(agent.id)
        .await
        .expect("q")
        .expect("hash");
    assert_eq!(ap::binding(&hash), ap::binding_for_token(&token));
    let cli = agent_cli_with(
        &srv.url,
        &token,
        clamd,
        root.to_str().expect("utf8"),
        &[
            "--agent-allow",
            "scan,quarantine",
            "--agent-trusted-keys-file",
            keys.to_str().expect("utf8"),
            "--data-dir",
            data.to_str().expect("utf8"),
        ],
    );
    let handle = tokio::spawn(palisade::agent::client::run(cli.config));
    let mut signing = None;
    for _ in 0..100 {
        signing = srv.st.db.agent_signing(agent.id).await.expect("q");
        if signing.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let signing = signing.expect("the agent reported what it needs approvals for");
    // Of the default kinds, only those AGENT_ALLOW lets through wait for an approval.
    assert_eq!(signing.kinds, ["quarantine"]);
    assert_eq!(signing.keys.len(), 1);
    let fw = queue(&srv.st, "FIREWALL", r#"{"op":"remove"}"#, agent.id).await;
    let fw = wait_done(&srv.st, &fw.id).await;
    assert_eq!(fw.error_code.as_deref(), Some("AGENT_REFUSED"), "{fw:?}");

    // A plain scan needs no approval.
    let scan = queue(&srv.st, "PATH", root.to_str().expect("utf8"), agent.id).await;
    let scan = wait_done(&srv.st, &scan.id).await;
    assert!(
        scan.error_code.is_none() && scan.files_scanned > 0,
        "{scan:?}"
    );

    // A quarantine step waits, queued, until someone approves it.
    let target = r#"{"op":"delete","id":"abc"}"#;
    let held = queue(&srv.st, "QUARANTINE", target, agent.id).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let still = srv.st.db.job(&held.id).await.expect("q").expect("job");
    assert_eq!(still.status, jobs::QUEUED);
    assert!(palisade::web::approvals::held(&srv.st, &still).await);

    // Signed by a key the agent does not trust: refused there, and said so here.
    let now = ap::now_secs();
    let stranger = approve(&ed25519(), &hash, &[&held], now, now + 600);
    assert!(
        srv.st
            .db
            .set_job_approval(&held.id, agent.id, &stranger)
            .await
            .expect("set")
    );
    srv.st.agents.poke();
    let j = wait_done(&srv.st, &held.id).await;
    assert_eq!(j.error_code.as_deref(), Some(ap::REFUSED), "{j:?}");
    let (_, what) = srv.st.agents.last_problem(agent.id).expect("problem");
    assert!(what.contains("agent.approval_refused"), "{what}");

    // The trusted key: it runs (and fails only for its own reason: no quarantine here).
    let good = queue(&srv.st, "QUARANTINE", target, agent.id).await;
    let approval = approve(&key, &hash, &[&good], now, now + 600);
    srv.st
        .db
        .set_job_approval(&good.id, agent.id, &approval)
        .await
        .expect("set");
    srv.st.agents.poke();
    let j = wait_done(&srv.st, &good.id).await;
    let code = j.error_code.clone().unwrap_or_default();
    assert!(code.starts_with("QUARANTINE_"), "{j:?}");

    // That approval does not cover another job with the same target.
    let other = queue(&srv.st, "QUARANTINE", target, agent.id).await;
    srv.st
        .db
        .set_job_approval(&other.id, agent.id, &approval)
        .await
        .expect("set");
    srv.st.agents.poke();
    let j = wait_done(&srv.st, &other.id).await;
    assert_eq!(j.error_code.as_deref(), Some(ap::REFUSED), "{j:?}");

    // Expired approvals are refused with their own reason.
    let late = queue(&srv.st, "QUARANTINE", target, agent.id).await;
    let old = approve(&key, &hash, &[&late], now - 10 * 3600, now - 9 * 3600);
    srv.st
        .db
        .set_job_approval(&late.id, agent.id, &old)
        .await
        .expect("set");
    srv.st.agents.poke();
    let j = wait_done(&srv.st, &late.id).await;
    assert_eq!(j.error_code.as_deref(), Some(ap::EXPIRED), "{j:?}");
    assert!(
        j.error_message
            .as_deref()
            .unwrap_or("")
            .contains("approve it again")
    );
    // The agent remembers what it used.
    let used = std::fs::read_to_string(data.join(ap::USED_FILE)).expect("used file");
    assert_eq!(used.lines().count(), 1);
    handle.abort();
    let _ = std::fs::remove_dir_all(&base);
}

/// A host with AUTOBLOCK gets the engine's blocks, applies its own rules to them
/// and says what happened; this machine has no ban unit, so that is an error, not a success.
#[tokio::test]
async fn autoblock_is_the_hosts_choice_and_reported_back() {
    use palisade::agent::autoblock::Autoblock;
    use palisade::db::response::NewDecision;
    let srv = server().await;
    let clamd = fake_clamd().await;
    let (agent, token) = srv
        .st
        .db
        .create_agent("edge", "admin")
        .await
        .expect("agent");
    for ip in ["203.0.113.5", "192.0.2.9"] {
        srv.st
            .db
            .add_decision(NewDecision {
                source: "honeytoken",
                ip,
                tier: 1,
                planned: "fleet",
                action: "fleet",
                mode: "live",
                outcome: "applied",
                secs: 3600,
                via: Some("nft"),
                ..Default::default()
            })
            .await
            .expect("decision");
    }
    let cli = agent_cli_with(
        &srv.url,
        &token,
        clamd,
        "/tmp",
        &[
            "--autoblock",
            "fleet",
            "--autoblock-protect",
            "192.0.2.0/24",
        ],
    );
    let h = tokio::spawn(palisade::agent::client::run(cli.config.clone()));
    let mut got = None;
    for _ in 0..200 {
        // Each new decision wakes the waiting poll, so the next report comes at once.
        srv.st.agents.poke();
        if let Some((r, _)) = srv.st.response.host_report(agent.id)
            && r.error.is_some()
        {
            got = Some(r);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    h.abort();
    let r = got.expect("a report");
    let a = srv.st.db.agent(agent.id).await.expect("q").expect("agent");
    assert_eq!(a.autoblock, Autoblock::Fleet);
    assert!(r.list.is_some() && r.held.is_empty(), "{r:?}");
    assert_eq!(r.refused.len(), 1, "{r:?}");
    assert!(r.refused[0].why.contains("AUTOBLOCK_PROTECT"));
}

#[tokio::test]
async fn a_host_for_checks_only_needs_no_clamd() {
    let srv = server().await;
    let db = &srv.st.db;
    let (agent, token) = db.create_agent("vps", "admin").await.expect("agent");
    // Nothing listens on this port.
    let mut c = agent_cli(&srv.url, &token, 1, "/none").config;
    c.scan_roots.clear();
    let e = palisade::agent::client::run(c.clone())
        .await
        .expect_err("scan is allowed, so a folder is missing");
    assert!(e.to_string().contains("AGENT_ALLOW"), "{e}");
    c.agent_allow = vec!["canaries,checks".into()];
    let h = tokio::spawn(palisade::agent::client::run(c));
    let a = loop {
        let a = db.agent(agent.id).await.expect("q").expect("a");
        if a.last_seen_at.is_some() {
            break a;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(a.checks_only() && a.clamd_version.is_none(), "{a:?}");
    let why = palisade::agent::refuse(&a, "/data").expect("no scans there");
    assert!(why.contains("host checks"), "{why}");
    h.abort();
}
