//! Relay mode (C5): agents without their own clamd send files over HTTPS to the server's clamd.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{self, Job, NewJob};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

mod common;
use common::{EICAR, EICAR_SHA256, fake_clamd, fake_clamd_on, free_port};

/// An app for one-shot requests. `--tls-self-signed` only marks it as HTTPS; nothing is served.
async fn app_with(clamd: u16, extra: &[&str]) -> (Router, Arc<AppState>) {
    let ep = format!("tcp://127.0.0.1:{clamd}");
    let mut args = vec!["palisade", "--clamd-endpoint", ep.as_str()];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    (router(st.clone(), &cli.config), st)
}

fn relay_req(token: &str, body: Body, len: u64) -> Request<Body> {
    Request::post("/agent/v1/relay/scan")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-palisade-relay", "1")
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(body)
        .expect("req")
}

fn bytes_req(token: &str, data: &[u8]) -> Request<Body> {
    relay_req(token, Body::from(data.to_vec()), data.len() as u64)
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

fn poll(token: &str, relay: bool, free: u32) -> Request<Body> {
    let body = json!({"protocol": 2, "version": "t", "roots": ["/data"], "slots": 1,
                      "free": free, "kinds": ["PATH", "CONTROL"], "relay": relay});
    Request::post("/agent/v1/poll")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("req")
}

/// Both sides on: the admin allows relay, the host polls in relay mode.
async fn allow(app: &Router, st: &AppState, tok: &str, id: i64) {
    st.db
        .set_agent_relay_allowed(id, true)
        .await
        .expect("allow");
    assert_eq!(call(app, poll(tok, true, 0)).await.0, StatusCode::OK);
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
    for _ in 0..400 {
        let j = st.db.job(id).await.expect("q").expect("job");
        if j.status == jobs::FINISHED {
            return j;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("job {id} did not finish");
}

/// A request body fed by the test, chunk by chunk.
struct Feed(tokio::sync::mpsc::Receiver<Bytes>);

impl http_body::Body for Feed {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|o| o.map(|b| Ok(http_body::Frame::data(b))))
    }
}

/// A fake clamd that answers INSTREAM without keeping the data, counting bytes as they arrive.
async fn counting_clamd() -> (u16, Arc<AtomicU64>) {
    let got = Arc::new(AtomicU64::new(0));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let seen = got.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                    cmd.push(b[0]);
                }
                if cmd != b"zINSTREAM" {
                    let _ = s.write_all(b"PONG\0").await;
                    return;
                }
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    while n > 0 {
                        let k = n.min(buf.len());
                        if s.read_exact(&mut buf[..k]).await.is_err() {
                            return;
                        }
                        seen.fetch_add(k as u64, Ordering::SeqCst);
                        n -= k;
                    }
                }
                let _ = s.write_all(b"stream: OK\0").await;
            });
        }
    });
    (port, got)
}

#[tokio::test]
async fn both_sides_must_opt_in_and_the_link_must_be_https() {
    let clamd = fake_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");

    // Host on, server off: refused, nothing scanned.
    let (s, b) = call(&app, bytes_req(&tok, EICAR)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(b["code"], "RELAY_NOT_ALLOWED");
    assert_eq!(b.get("report"), None);
    let (s, b) = call(&app, poll(&tok, true, 0)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["relay"]["allowed"], false);
    assert_eq!(b["relay"]["code"], "RELAY_NOT_ALLOWED");
    let a = st.db.agent(agent.id).await.expect("q").expect("a");
    assert!(
        a.relay_mode && !a.relay_allowed,
        "the host's choice is shown"
    );
    // Work that needs clamd fails at once with the reason; it never reaches the host.
    let j = queue(&st, "PATH", "/data/x", agent.id).await;
    let (_, b) = call(&app, poll(&tok, true, 1)).await;
    assert_eq!(b["jobs"].as_array().map(Vec::len), Some(0));
    let j = st.db.job(&j.id).await.expect("q").expect("j");
    assert_eq!(j.error_code.as_deref(), Some("RELAY_NOT_ALLOWED"));
    // The scan form refuses up front, with what to do.
    let a = st.db.agent(agent.id).await.expect("q").expect("a");
    assert!(palisade::agent::refuse(&a, "/data/x").is_some_and(|m| m.contains("Hosts > Agents")));
    assert_eq!(
        st.agents
            .relay
            .counts(agent.id)
            .refused
            .get("RELAY_NOT_ALLOWED"),
        Some(&1)
    );

    // Both on: EICAR is found, a clean file is clean.
    st.db
        .set_agent_relay_allowed(agent.id, true)
        .await
        .expect("allow");
    let (s, b) = call(&app, bytes_req(&tok, EICAR)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["report"]["detections"][0]["text"], "Eicar-Test-Signature");
    // The server hashed the bytes it streamed, for the detection's VirusTotal link.
    assert_eq!(b["report"]["detections"][0]["sha256"], EICAR_SHA256);
    let (s, b) = call(&app, bytes_req(&tok, b"just text")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["report"]["ok"], 1);
    assert_eq!(b["report"]["detections"].as_array().map(Vec::len), Some(0));
    let (_, b) = call(&app, poll(&tok, true, 0)).await;
    assert_eq!(b["relay"]["allowed"], true);
    assert_eq!(b["relay"]["max_bytes"], 100 * 1024 * 1024);
    assert_eq!(b["relay"]["concurrency"], 2);
    let c = st.agents.relay.counts(agent.id);
    assert_eq!(c.files, 2);
    assert_eq!(c.bytes, (EICAR.len() + 9) as u64);
    let m = palisade::metrics::render(&st).await;
    assert!(
        m.contains("clamav_agent_relay_files_total{agent=\"pi\"} 2"),
        "{m}"
    );
    assert!(m.contains("clamav_agent_relay_allowed{agent=\"pi\"} 1"));
    assert!(m.contains(
        "clamav_agent_relay_refusals_total{agent=\"pi\",reason=\"RELAY_NOT_ALLOWED\"} 1"
    ));

    // Host off: an agent that does not relay gets no grant, and the server forgets its relay mode.
    let (_, b) = call(&app, poll(&tok, false, 0)).await;
    assert!(b.get("relay").is_none_or(Value::is_null), "{b}");
    assert!(
        !st.db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .relay_mode
    );
    let (s, b) = call(&app, bytes_req(&tok, EICAR)).await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("RELAY_NOT_ALLOWED")),
        "host off"
    );

    // The route takes only agent tokens, and only the relay wire version it knows.
    let mut r = bytes_req(&tok, EICAR);
    r.headers_mut().remove(header::AUTHORIZATION);
    assert_eq!(call(&app, r).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        call(&app, bytes_req("pal_agent_nope", EICAR)).await.0,
        StatusCode::UNAUTHORIZED
    );
    let mut r = bytes_req(&tok, EICAR);
    r.headers_mut().remove("x-palisade-relay");
    let (s, b) = call(&app, r).await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::UPGRADE_REQUIRED, Some("RELAY_UNSUPPORTED"))
    );
    st.db.set_agent_enabled(agent.id, false).await.expect("off");
    assert_eq!(
        call(&app, bytes_req(&tok, EICAR)).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn plain_http_never_carries_file_contents() {
    let clamd = fake_clamd().await;
    // This server is plain HTTP: even an allowed agent is refused.
    let (app, st) = app_with(clamd, &[]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    st.db
        .set_agent_relay_allowed(agent.id, true)
        .await
        .expect("allow");
    let (s, b) = call(&app, bytes_req(&tok, EICAR)).await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("RELAY_PLAINTEXT"))
    );
    let (_, b) = call(&app, poll(&tok, true, 0)).await;
    assert_eq!(b["relay"]["allowed"], false);
    assert_eq!(b["relay"]["code"], "RELAY_PLAINTEXT");
    assert_eq!(
        st.agents.relay.state(agent.id),
        Some("RELAY_PLAINTEXT"),
        "kept for the dashboard"
    );
    let j = queue(&st, "CONTROL", "EICAR test file", agent.id).await;
    let _ = call(&app, poll(&tok, true, 1)).await;
    let j = st.db.job(&j.id).await.expect("q").expect("j");
    assert_eq!(j.error_code.as_deref(), Some("RELAY_PLAINTEXT"));

    // HTTPS ended at a trusted proxy counts as encrypted.
    let (app, st) = app_with(clamd, &["--trusted-proxies", "0.0.0.0/32"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let mut r = bytes_req(&tok, EICAR);
    r.headers_mut()
        .insert("x-forwarded-proto", "https".parse().expect("hv"));
    assert_eq!(call(&app, r).await.0, StatusCode::OK);
    assert_eq!(
        call(&app, bytes_req(&tok, EICAR)).await.0,
        StatusCode::FORBIDDEN
    );

    // The agent refuses relay over http:// at start, even with AGENT_ALLOW_PLAINTEXT.
    let cli = Cli::parse_from([
        "palisade",
        "agent",
        "--agent-server-url",
        "http://127.0.0.1:9",
        "--agent-token",
        &tok,
        "--scan-roots",
        "/data",
        "--agent-allow-plaintext",
        "true",
        "--agent-relay",
        "true",
    ]);
    let e = palisade::agent::client::check(cli.config)
        .await
        .expect_err("refused");
    assert!(e.contains("AGENT_RELAY") && e.contains("https://"), "{e}");
}

#[tokio::test]
async fn size_cap_and_short_uploads_are_never_clean() {
    let clamd = fake_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed", "--relay-max-file-mb", "1"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let big = vec![b'a'; 2 * 1024 * 1024];
    let (s, _) = call(&app, bytes_req(&tok, &big)).await;
    assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    // Announced small, sent big: stopped at the cap, never a verdict.
    let (s, b) = call(&app, relay_req(&tok, Body::from(big.clone()), 1000)).await;
    assert!(s.is_client_error(), "{s}");
    assert!(b.get("report").is_none_or(Value::is_null));
    // Shorter than announced: the scanner saw a cut file, so no verdict.
    let (s, b) = call(&app, relay_req(&tok, Body::from(EICAR.to_vec()), 500)).await;
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("SCAN_FAILED"))
    );
    // No length at all: refused.
    let mut r = bytes_req(&tok, EICAR);
    r.headers_mut().remove(header::CONTENT_LENGTH);
    assert_eq!(call(&app, r).await.0, StatusCode::LENGTH_REQUIRED);
    assert_eq!(st.agents.relay.counts(agent.id).files, 0);
}

#[tokio::test]
async fn files_stream_through_without_being_held_whole() {
    let (clamd, got) = counting_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed", "--relay-agent-rate-mb", "0"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let total: u64 = 8 * 1024 * 1024;
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let req = relay_req(&tok, Body::new(Feed(rx)), total);
    let app2 = app.clone();
    let h = tokio::spawn(async move { call(&app2, req).await });
    let chunk = Bytes::from(vec![0u8; 64 * 1024]);
    // Half the file goes first; clamd must already be reading it while the rest is still unsent.
    for _ in 0..64 {
        tx.send(chunk.clone()).await.expect("send");
    }
    // All but a small window reaches clamd while the upload is still open: nothing is held whole.
    let t = Instant::now();
    while got.load(Ordering::SeqCst) < 4 * 1024 * 1024 - 512 * 1024 {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "clamd got {} bytes before the upload ended: the file was buffered",
            got.load(Ordering::SeqCst)
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    for _ in 0..64 {
        tx.send(chunk.clone()).await.expect("send");
    }
    drop(tx);
    let (s, b) = h.await.expect("join");
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(got.load(Ordering::SeqCst), total);
    assert_eq!(st.agents.relay.counts(agent.id).bytes, total);
}

#[tokio::test]
async fn one_agent_keeps_to_its_byte_rate() {
    let (clamd, _) = counting_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed", "--relay-agent-rate-mb", "1"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let data = vec![0u8; 1024 * 1024];
    let t = Instant::now();
    let (s, _) = call(&app, bytes_req(&tok, &data)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        t.elapsed() >= Duration::from_millis(900),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn relay_slots_are_capped_per_agent_and_overall() {
    let (clamd, got) = counting_clamd().await;
    let (app, st) = app_with(
        clamd,
        &[
            "--tls-self-signed",
            "--relay-agent-concurrency",
            "1",
            "--relay-concurrency",
            "1",
        ],
    )
    .await;
    let (a, ta) = st.db.create_agent("a", "admin").await.expect("agent");
    let (b, tb) = st.db.create_agent("b", "admin").await.expect("agent");
    allow(&app, &st, &ta, a.id).await;
    allow(&app, &st, &tb, b.id).await;
    // Agent a holds its only slot (and the only one overall) with a file still uploading.
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let req = relay_req(&ta, Body::new(Feed(rx)), 2);
    let app2 = app.clone();
    let h = tokio::spawn(async move { call(&app2, req).await });
    tx.send(Bytes::from_static(b"x")).await.expect("send");
    let t = Instant::now();
    while got.load(Ordering::SeqCst) < 1 {
        assert!(t.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let res = app
        .clone()
        .oneshot(bytes_req(&ta, b"y"))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS, "per agent");
    assert!(res.headers().contains_key(header::RETRY_AFTER));
    let (s, body) = call(&app, bytes_req(&tb, b"y")).await;
    assert_eq!(
        (s, body["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("RELAY_BUSY")),
        "overall"
    );
    tx.send(Bytes::from_static(b"x")).await.expect("send");
    drop(tx);
    assert_eq!(h.await.expect("join").0, StatusCode::OK);
    assert_eq!(call(&app, bytes_req(&tb, b"y")).await.0, StatusCode::OK);
    assert_eq!(call(&app, bytes_req(&ta, b"y")).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_server_clamd_outage_pauses_the_endpoint() {
    let dead = free_port().await;
    let (app, st) = app_with(dead, &["--tls-self-signed"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let ep = st.db.default_endpoint().await.expect("q").expect("ep");
    let res = app
        .clone()
        .oneshot(bytes_req(&tok, EICAR))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(res.headers().contains_key(header::RETRY_AFTER));
    assert!(
        st.runner.health.is_down(ep.id),
        "endpoint marked down as usual"
    );
    let (s, b) = call(&app, bytes_req(&tok, EICAR)).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        b["code"]
            .as_str()
            .is_some_and(palisade::scan::is_unreachable),
        "{b}"
    );
}

/// A real HTTPS server with a self-signed certificate; returns its URL and pin.
async fn tls_server(clamd: u16, extra: &[&str]) -> (Arc<AppState>, String, String) {
    let dir = std::env::temp_dir().join(format!("palisade-relay-{}", palisade::db::new_id()));
    let data = dir.to_str().expect("utf8").to_owned();
    let ep = format!("tcp://127.0.0.1:{clamd}");
    let mut args = vec![
        "palisade",
        "--clamd-endpoint",
        ep.as_str(),
        "--data-dir",
        data.as_str(),
        "--tls-self-signed",
        "--tls-self-signed-names",
        "localhost",
    ];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let (tls, cert) = palisade::tls::config(&cli.config).await.expect("tls");
    let fp = palisade::tls::fingerprint(&cert).expect("fp");
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("https://127.0.0.1:{}", l.local_addr().expect("addr").port());
    let svc = router(st.clone(), &cli.config)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(l, tls)
            .expect("listener")
            .serve(svc)
            .await;
    });
    (st, url, fp)
}

#[tokio::test]
async fn an_outage_during_relay_waits_and_then_scans() {
    let port = free_port().await;
    let (st, url, fp) = tls_server(port, &[]).await;
    st.runner
        .health
        .set_timing(Duration::from_millis(30), Duration::from_millis(100));
    palisade::scan::start(st.clone()).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    st.db
        .set_agent_relay_allowed(agent.id, true)
        .await
        .expect("allow");
    st.db
        .set_agent_relay_mode(agent.id, true)
        .await
        .expect("host");
    let tls = palisade::agent::client::pinned_tls(&fp).expect("tls");
    let link = palisade::agent::relay_client::Link::new(
        &url.parse().expect("url"),
        tok,
        tls,
        vec![std::env::temp_dir()],
    )
    .expect("link");
    let file =
        std::env::temp_dir().join(format!("palisade-relay-eicar-{}", palisade::db::new_id()));
    std::fs::write(&file, EICAR).expect("write");
    // Before the first poll the agent sends nothing and waits.
    let e = link.file(&file).await.expect_err("not polled yet");
    assert!(e.is_transient());
    link.set_grant(Some(palisade::agent::proto::RelayGrant {
        allowed: true,
        code: None,
        max_bytes: 100 * 1024 * 1024,
        concurrency: 2,
    }));
    // clamd is down: a passing error, and the server pauses its endpoint.
    let e = link.file(&file).await.expect_err("clamd down");
    assert!(e.is_transient(), "{e}");
    let ep = st.db.default_endpoint().await.expect("q").expect("ep");
    assert!(st.runner.health.is_down(ep.id));
    // The agent waits it out like a local clamd outage, and scans once clamd is back.
    let h = palisade::outage::ClamdHealth::default();
    h.set_timing(Duration::from_millis(20), Duration::from_millis(100));
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        fake_clamd_on(port).await;
    });
    let v = palisade::agent::relay_client::relay_one(&link, &h, Duration::from_secs(20), &file)
        .await
        .expect("scanned after the outage");
    match v {
        palisade::agent::relay_client::Verdict::Report(r) => {
            assert_eq!(r.detections.len(), 1, "{r:?}")
        }
        other => panic!("{other:?}"),
    }
    assert!(!st.runner.health.is_down(ep.id));
    let _ = std::fs::remove_file(&file);
}

#[tokio::test]
async fn a_relay_agent_scans_paths_controls_and_real_time() {
    let clamd = fake_clamd().await;
    let (st, url, fp) = tls_server(clamd, &["--relay-max-file-mb", "1"]).await;
    let root = std::env::temp_dir().join(format!("palisade-relay-root-{}", palisade::db::new_id()));
    let outside =
        std::env::temp_dir().join(format!("palisade-relay-out-{}", palisade::db::new_id()));
    std::fs::create_dir_all(root.join("sub")).expect("mkdir");
    std::fs::create_dir_all(root.join("drop")).expect("mkdir");
    std::fs::create_dir_all(&outside).expect("mkdir");
    std::fs::write(root.join("sub/eicar.com"), EICAR).expect("write");
    std::fs::write(root.join("clean.txt"), b"hello").expect("write");
    std::fs::write(root.join("big.bin"), vec![0u8; 2 * 1024 * 1024]).expect("write");
    std::fs::write(outside.join("secret.com"), EICAR).expect("write");
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.com"), root.join("link.com")).expect("symlink");
    // A folder link out of the root, a pipe nobody writes (a plain open would hang), an empty folder.
    std::os::unix::fs::symlink(&outside, root.join("outdir")).expect("symlink");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(root.join("pipe"))
            .status()
            .expect("mkfifo")
            .success()
    );
    std::fs::create_dir_all(root.join("empty")).expect("mkdir");
    let root_s = root.to_str().expect("utf8").to_owned();
    let drop_s = format!("{root_s}/drop");
    let (agent, token) = st.db.create_agent("pi", "admin").await.expect("agent");
    st.db
        .set_agent_relay_allowed(agent.id, true)
        .await
        .expect("allow");
    // No clamd at all on this "host": the endpoint below answers nothing.
    let mut cli = Cli::parse_from([
        "palisade",
        "agent",
        "--listen",
        "127.0.0.1:0",
        "--agent-server-url",
        url.as_str(),
        "--agent-token",
        token.as_str(),
        "--agent-server-fingerprint",
        fp.as_str(),
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--scan-roots",
        root_s.as_str(),
        "--agent-relay",
        "true",
    ]);
    cli.config.realtime_paths = vec![drop_s.clone().into()];
    let h = tokio::spawn(palisade::agent::client::run(cli.config));
    for _ in 0..200 {
        let a = st.db.agent(agent.id).await.expect("q").expect("a");
        if a.relay_mode && !a.roots.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let a = st.db.agent(agent.id).await.expect("q").expect("a");
    assert!(a.relay_mode && a.clamd_version.is_none());

    // A path scan walks the tree on the host and relays file by file.
    let j = queue(&st, "PATH", &root_s, agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::VIRUS_FOUND), "{j:?}");
    assert_eq!(j.detections.len(), 1, "{:?}", j.detections);
    assert!(j.detections.keys().all(|p| p.ends_with("/sub/eicar.com")));
    // The hash travels from the server's relay through the agent's report into the detection.
    let rows = st.db.detections_for_job(&j.id).await.expect("rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].sha256.as_deref(), Some(EICAR_SHA256));
    assert!(
        !j.detections
            .keys()
            .any(|p| p.contains("link.com") || p.contains("secret")),
        "symlinks out of the root are not followed"
    );
    assert!(
        j.errors
            .iter()
            .any(|e| e.path.ends_with("/big.bin") && e.message.contains("RELAY_TOO_LARGE")),
        "{:?}",
        j.errors
    );
    assert!(
        !j.errors
            .iter()
            .any(|e| e.path.contains("secret") || e.path.contains("outdir")),
        "nothing outside the root is listed: {:?}",
        j.errors
    );
    // An empty folder is never clean.
    let j = queue(&st, "PATH", &format!("{root_s}/empty"), agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::ERROR), "{j:?}");
    assert!(
        j.errors.iter().any(|e| e.message.contains("No files")),
        "{:?}",
        j.errors
    );
    // Only a file too large: not clean, named for it.
    let j = queue(&st, "PATH", &format!("{root_s}/big.bin"), agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::ERROR));
    assert_eq!(j.error_code.as_deref(), Some("RELAY_TOO_LARGE"));
    // The host still enforces its own roots.
    let j = queue(&st, "PATH", "/etc", agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.error_code.as_deref(), Some("POLICY_REJECTED"));
    // The EICAR self-test goes through the relay too.
    let j = queue(&st, "CONTROL", "EICAR test file", agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::OK), "{j:?}");

    // Real-time files are relayed as they are written.
    std::fs::write(root.join("drop/x.com"), EICAR).expect("write");
    let watch = async {
        for _ in 0..200 {
            let done = st.db.agent_jobs(agent.id, jobs::FINISHED).await.expect("q");
            if let Some(j) = done.into_iter().find(|j| j.kind == "WATCH") {
                return j;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no real-time result");
    };
    let w = watch.await;
    assert_eq!(w.target, format!("{drop_s}/x.com"));
    assert_eq!(w.verdict.as_deref(), Some(jobs::VIRUS_FOUND));
    let sent = st.agents.relay.counts(agent.id);
    assert!(sent.files >= 4 && sent.bytes > 0, "{sent:?}");

    // The admin turns relay off: queued scans fail with the reason, and the host stops sending.
    st.db
        .set_agent_relay_allowed(agent.id, false)
        .await
        .expect("off");
    let j = queue(&st, "PATH", &root_s, agent.id).await;
    let j = wait_done(&st, &j.id).await;
    assert_eq!(j.error_code.as_deref(), Some("RELAY_NOT_ALLOWED"));
    // The poll that failed that job also told the agent; it now keeps the file to itself.
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(root.join("drop/y.com"), EICAR).expect("write");
    let mut refused = None;
    for _ in 0..200 {
        let done = st.db.agent_jobs(agent.id, jobs::FINISHED).await.expect("q");
        if let Some(j) = done.into_iter().find(|j| j.target.ends_with("/y.com")) {
            refused = Some(j);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let y = refused.expect("real-time result");
    assert_eq!(y.error_code.as_deref(), Some("RELAY_NOT_ALLOWED"));
    assert_eq!(
        st.agents.relay.counts(agent.id).files,
        sent.files,
        "nothing more was sent"
    );
    h.abort();
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

/// A fake clamd that reads one INSTREAM, runs `on_scan` (once per stream), then answers OK;
/// or, with `drop_after` bytes, closes mid-stream like a clamd that crashed on the file.
async fn hooked_clamd(on_scan: Arc<dyn Fn() + Send + Sync>, drop_after: Option<u64>) -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let on_scan = on_scan.clone();
            tokio::spawn(async move {
                let mut cmd = Vec::new();
                let mut b = [0u8; 1];
                while s.read_exact(&mut b).await.is_ok() && b[0] != 0 {
                    cmd.push(b[0]);
                }
                if cmd != b"zINSTREAM" {
                    let _ = s.write_all(b"PONG\0").await;
                    return;
                }
                let mut got = 0u64;
                loop {
                    let mut len = [0u8; 4];
                    if s.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let n = u32::from_be_bytes(len) as usize;
                    if n == 0 {
                        break;
                    }
                    let mut chunk = vec![0u8; n];
                    if s.read_exact(&mut chunk).await.is_err() {
                        return;
                    }
                    got += n as u64;
                    if drop_after.is_some_and(|d| got >= d) {
                        return;
                    }
                }
                on_scan();
                let _ = s.write_all(b"stream: OK\0").await;
            });
        }
    });
    port
}

fn grant() -> Option<palisade::agent::proto::RelayGrant> {
    Some(palisade::agent::proto::RelayGrant {
        allowed: true,
        code: None,
        max_bytes: 100 * 1024 * 1024,
        concurrency: 2,
    })
}

/// A relay link to `url`, allowed, for `roots`.
async fn link_to(
    st: &AppState,
    url: &str,
    fp: &str,
    roots: Vec<std::path::PathBuf>,
) -> palisade::agent::relay_client::Link {
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    st.db
        .set_agent_relay_allowed(agent.id, true)
        .await
        .expect("allow");
    st.db
        .set_agent_relay_mode(agent.id, true)
        .await
        .expect("host");
    let tls = palisade::agent::client::pinned_tls(fp).expect("tls");
    let link =
        palisade::agent::relay_client::Link::new(&url.parse().expect("url"), tok, tls, roots)
            .expect("link");
    link.set_grant(grant());
    link
}

fn temp_dir(what: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-{what}-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

#[tokio::test]
async fn a_file_that_changes_while_it_is_sent_is_never_clean() {
    let dir = temp_dir("relay-grow");
    let file = dir.join("log.txt");
    std::fs::write(&file, b"first").expect("write");
    // clamd "scans", and meanwhile the file grows: every time, or only the first time.
    let left = Arc::new(AtomicU64::new(u64::MAX));
    let (f2, l2) = (file.clone(), left.clone());
    let grow: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if l2.load(Ordering::SeqCst) > 0 {
            l2.fetch_sub(1, Ordering::SeqCst);
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&f2)
                .expect("open");
            std::io::Write::write_all(&mut f, b" more").expect("append");
        }
    });
    let clamd = hooked_clamd(grow, None).await;
    let (st, url, fp) = tls_server(clamd, &[]).await;
    let link = link_to(&st, &url, &fp, vec![dir.clone()]).await;
    let e = link.file(&file).await.expect_err("kept changing");
    assert!(e.to_string().contains("changing"), "{e}");
    assert!(!e.is_transient(), "this file only");
    assert_eq!(
        st.agents.relay.counts(1).files,
        2,
        "sent once more, then given up"
    );
    // Changed once: sent again, and the second pass is the verdict.
    left.store(1, Ordering::SeqCst);
    match link.file(&file).await.expect("scanned") {
        palisade::agent::relay_client::Verdict::Report(r) => assert_eq!(r.ok, 1),
        v => panic!("{v:?}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_walk_stopped_by_a_refusal_keeps_what_it_found() {
    let clamd = fake_clamd().await;
    let (st, url, fp) = tls_server(clamd, &[]).await;
    let root = temp_dir("relay-stop");
    std::fs::create_dir_all(root.join("sub")).expect("mkdir");
    std::fs::write(root.join("a.com"), EICAR).expect("write");
    std::fs::write(root.join("sub/b.txt"), b"clean").expect("write");
    let link = Arc::new(link_to(&st, &url, &fp, vec![root.clone()]).await);
    let h = palisade::outage::ClamdHealth::default();
    // The server refuses relay once the top folder is done (listing sub/ comes after a.com).
    let l2 = link.clone();
    let off = move |p: &str| {
        if p.ends_with("/b.txt") {
            l2.set_grant(Some(palisade::agent::proto::RelayGrant {
                allowed: false,
                code: Some("RELAY_NOT_ALLOWED".into()),
                max_bytes: 0,
                concurrency: 1,
            }));
        }
        false
    };
    let w =
        palisade::agent::relay_client::scan_tree(&link, &h, Duration::from_secs(5), &root, &off)
            .await
            .expect("walked");
    assert_eq!(w.stopped, Some("RELAY_NOT_ALLOWED"));
    assert_eq!(w.report.detections.len(), 1, "{:?}", w.report);
    assert!(w.report.detections[0].path.ends_with("/a.com"));
    assert!(
        w.report
            .errors
            .iter()
            .any(|e| e.path.ends_with("/b.txt") && e.message.contains("stopped")),
        "{:?}",
        w.report.errors
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// Claim a PATH job as an agent and post `result` for it.
async fn post_result(result: Value) -> Job {
    let clamd = fake_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    let _ = call(&app, poll(&tok, false, 0)).await;
    let j = queue(&st, "PATH", "/data/x", agent.id).await;
    let (_, b) = call(&app, poll(&tok, false, 1)).await;
    assert_eq!(b["jobs"][0]["id"], j.id.as_str(), "{b}");
    let req = Request::post(format!("/agent/v1/jobs/{}/result", j.id))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(result.to_string()))
        .expect("req");
    let (s, _) = call(&app, req).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    st.db.job(&j.id).await.expect("q").expect("job")
}

#[tokio::test]
async fn a_stopped_walk_still_reports_its_malware_and_names_why() {
    let stop = json!({"code": "RELAY_NOT_ALLOWED"});
    let j = post_result(json!({
        "report": {"ok": 3, "detections": [{"path": "/data/x/a.com", "text": "Eicar-Test-Signature"}],
                   "errors": [{"path": "/data/x/b", "text": "Not scanned, and the scan stopped here"}]},
        "failure": stop,
    }))
    .await;
    assert_eq!(
        j.verdict.as_deref(),
        Some(jobs::VIRUS_FOUND),
        "detections win"
    );
    assert_eq!(j.detections.len(), 1);
    let j = post_result(json!({
        "report": {"ok": 3, "errors": [{"path": "/data/x/b", "text": "Not scanned, and the scan stopped here"}]},
        "failure": stop,
    }))
    .await;
    assert_eq!(j.verdict.as_deref(), Some(jobs::ERROR));
    assert_eq!(j.error_code.as_deref(), Some("RELAY_NOT_ALLOWED"), "{j:?}");
    assert_eq!(j.errors.len(), 1, "what it found is kept");
}

#[tokio::test]
async fn clamd_dropping_one_file_does_not_pause_the_endpoint() {
    let clamd = hooked_clamd(Arc::new(|| {}), Some(1)).await;
    let (app, st) = app_with(clamd, &["--tls-self-signed"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    let ep = st.db.default_endpoint().await.expect("q").expect("ep");
    st.runner.health.answered(ep.id);
    let res = app
        .clone()
        .oneshot(bytes_req(&tok, b"crashes clamd"))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        !st.runner.health.is_down(ep.id),
        "one agent's file must not pause clamd for everyone"
    );
}

#[tokio::test]
async fn turning_relay_off_stops_files_in_flight_and_opt_in_is_not_sticky() {
    let (clamd, got) = counting_clamd().await;
    let (app, st) = app_with(clamd, &["--tls-self-signed"]).await;
    let (agent, tok) = st.db.create_agent("pi", "admin").await.expect("agent");
    allow(&app, &st, &tok, agent.id).await;
    // A file on its way...
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let req = relay_req(&tok, Body::new(Feed(rx)), 10);
    let app2 = app.clone();
    let h = tokio::spawn(async move { call(&app2, req).await });
    tx.send(Bytes::from_static(b"x")).await.expect("send");
    let t = Instant::now();
    while got.load(Ordering::SeqCst) < 1 {
        assert!(t.elapsed() < Duration::from_secs(10));
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // ...stops at once when the admin turns relay off, instead of running on for up to 30 min.
    st.db
        .set_agent_relay_allowed(agent.id, false)
        .await
        .expect("off");
    st.agents.relay.stop(agent.id);
    let (s, b) = tokio::time::timeout(Duration::from_secs(5), h)
        .await
        .expect("stopped in time")
        .expect("join");
    assert_eq!(
        (s, b["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("RELAY_NOT_ALLOWED"))
    );
    drop(tx);
    // A host that stops declaring relay must be allowed again.
    allow(&app, &st, &tok, agent.id).await;
    let _ = call(&app, poll(&tok, false, 0)).await;
    let a = st.db.agent(agent.id).await.expect("q").expect("a");
    assert!(!a.relay_mode && !a.relay_allowed);
    // So must whoever holds a new token.
    allow(&app, &st, &tok, agent.id).await;
    let _ = st.db.rotate_agent_secret(agent.id).await.expect("rotate");
    assert!(
        !st.db
            .agent(agent.id)
            .await
            .expect("q")
            .expect("a")
            .relay_allowed
    );
}

#[tokio::test]
async fn busy_servers_make_concurrent_agents_wait_not_fail() {
    let clamd = fake_clamd().await;
    let (st, url, fp) = tls_server(
        clamd,
        &[
            "--relay-concurrency",
            "1",
            "--relay-agent-concurrency",
            "1",
            "--relay-agent-rate-mb",
            "8",
        ],
    )
    .await;
    let dir = temp_dir("relay-busy");
    let mut links = Vec::new();
    for i in 0..4 {
        let f = dir.join(format!("f{i}.bin"));
        std::fs::write(&f, vec![b'a'; 2 * 1024 * 1024]).expect("write");
        let (agent, tok) = st
            .db
            .create_agent(&format!("pi{i}"), "admin")
            .await
            .expect("agent");
        st.db
            .set_agent_relay_allowed(agent.id, true)
            .await
            .expect("allow");
        st.db
            .set_agent_relay_mode(agent.id, true)
            .await
            .expect("host");
        let tls = palisade::agent::client::pinned_tls(&fp).expect("tls");
        let l = palisade::agent::relay_client::Link::new(
            &url.parse().expect("url"),
            tok,
            tls,
            vec![dir.clone()],
        )
        .expect("link");
        l.set_grant(grant());
        links.push((Arc::new(l), f));
    }
    // Every agent sends at once; the server takes one file at a time and answers the rest 429,
    // possibly before reading their bodies. Each agent waits its turn instead of failing.
    let mut hs = Vec::new();
    for (l, f) in links {
        hs.push(tokio::spawn(async move {
            // Were a busy answer read as an outage, this agent would wait a minute and give up.
            let h = palisade::outage::ClamdHealth::default();
            h.set_timing(Duration::from_secs(600), Duration::from_secs(600));
            let r =
                palisade::agent::relay_client::relay_one(&l, &h, Duration::from_secs(60), &f).await;
            (r, h.outages())
        }));
    }
    for h in hs {
        let (r, outages) = tokio::time::timeout(Duration::from_secs(50), h)
            .await
            .expect("in time")
            .expect("join");
        assert!(
            matches!(r, Ok(palisade::agent::relay_client::Verdict::Report(ref x)) if x.ok == 1),
            "{r:?}"
        );
        assert!(outages.is_empty(), "a busy server is not a clamd outage");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
