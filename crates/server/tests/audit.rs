//! Audit log beyond the database: syslog (UDP, TCP, TLS with a pinned CA) and
//! OTLP/HTTP forwarding against local receivers, the bounded queue, the
//! "Verify audit log" action in the UI and the API, the health alert for a
//! broken chain, and `palisade audit verify` / `reanchor`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::auditlog::{Destinations, Forwarder, Item};
use palisade::auth::Role;
use palisade::config::{AuditAction, Cli, Config};
use palisade::db::audit::{Anchor, AuditEntry, AuditSink, ChainedRow};
use palisade::db::{Db, new_id};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tower::ServiceExt;

const WAIT: Duration = Duration::from_secs(10);

fn cfg(extra: &[&str]) -> Config {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    Cli::parse_from(args).config
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-audit-{}", new_id()));
    std::fs::create_dir_all(&d).expect("dir");
    d.join(name)
}

async fn sqlite() -> (Db, String) {
    let url = format!("sqlite://{}", tmp("a.db").display());
    (Db::open(&url, 2).await.expect("db"), url)
}

fn entry(action: &'static str, outcome: &'static str, details: &str) -> AuditEntry {
    AuditEntry {
        username: Some("admin".into()),
        action,
        outcome,
        details: Some(details.to_owned()),
        transport: Some("UI"),
        ip: Some("192.0.2.7".into()),
        user_agent: Some("test \"agent\"".into()),
        ..Default::default()
    }
}

async fn stored_row(db: &Db, action: &str) -> (i64, i64, String) {
    sqlx::query_as("SELECT id, chain_seq, row_hash FROM audit_events WHERE action = ?")
        .bind(action)
        .fetch_one(db.pool())
        .await
        .expect("row")
}

/// The JSON part of a forwarded syslog row, rebuilt into a row whose hash is recomputed:
/// what an off-box verifier does.
fn recompute(json: &serde_json::Value) -> (String, String) {
    let t = |k: &str| json[k].as_str().map(str::to_owned);
    let r = ChainedRow {
        id: json["id"].as_i64().expect("id"),
        seq: json["seq"].as_i64().expect("seq"),
        at: json["at"].as_i64().expect("at"),
        user: t("user"),
        action: t("action").expect("action"),
        outcome: t("outcome"),
        details: t("details"),
        job_id: t("jobId"),
        transport: t("transport"),
        endpoint_id: json["endpointId"].as_i64(),
        ip: t("ip"),
        user_agent: t("userAgent"),
        prev_hash: t("prevHash").expect("prev"),
        hash: String::new(),
    };
    (r.expected_hash(), t("hash").expect("hash"))
}

fn json_part(msg: &str) -> serde_json::Value {
    let i = msg.find("] {").expect("structured data then JSON");
    serde_json::from_str(&msg[i + 2..]).expect("json")
}

#[tokio::test]
async fn syslog_over_udp_carries_the_row_and_its_hash() {
    let rx = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = rx.local_addr().expect("addr").port();
    let c = cfg(&["--audit-syslog-url", &format!("udp://127.0.0.1:{port}")]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "nas-1".into(),
        10,
    )
    .expect("forwarder");
    let (db, _) = sqlite().await;
    assert!(db.set_audit_sink(f.clone()));
    db.audit(entry("LOGIN", "OK", "from \"home\" ] \\ ✓")).await;
    db.audit(entry("LOGIN", "FAILED", "bad password")).await;
    let mut buf = vec![0u8; 65_536];
    let mut msgs = Vec::new();
    for _ in 0..2 {
        let n = tokio::time::timeout(WAIT, rx.recv(&mut buf))
            .await
            .expect("datagram in time")
            .expect("recv");
        msgs.push(String::from_utf8(buf[..n].to_vec()).expect("utf8"));
    }
    let (id, seq, hash) = sqlx::query_as::<_, (i64, i64, String)>(
        "SELECT id, chain_seq, row_hash FROM audit_events ORDER BY id LIMIT 1",
    )
    .fetch_one(db.pool())
    .await
    .expect("row");
    let m = &msgs[0];
    // authpriv.notice, version 1, RFC 3339 time, our host, app name and pid, msgid "audit".
    assert!(m.starts_with("<85>1 20"), "{m}");
    assert!(
        m.contains(&format!(" nas-1 palisade {} audit [palisade@32473 id=\"{id}\" seq=\"{seq}\" action=\"LOGIN\" outcome=\"OK\" hash=\"{hash}\" prev=\"", std::process::id())),
        "{m}"
    );
    let j = json_part(m);
    assert_eq!(j["details"], "from \"home\" ] \\ ✓");
    let (computed, carried) = recompute(&j);
    assert_eq!(computed, carried, "an off-box copy can recompute the hash");
    assert_eq!(carried, hash);
    // A failure is a warning, and the second row links to the first.
    assert!(msgs[1].starts_with("<84>1 "), "{}", msgs[1]);
    assert_eq!(json_part(&msgs[1])["prevHash"], hash.as_str());
    assert_eq!(f.lanes[0].stats.sent.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn syslog_over_tcp_uses_octet_counting_and_sends_chain_heads() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let c = cfg(&["--audit-syslog-url", &format!("tcp://127.0.0.1:{port}")]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "h".into(),
        10,
    )
    .expect("forwarder");
    let (db, _) = sqlite().await;
    db.set_audit_sink(f.clone());
    db.audit(entry("SETTINGS", "OK", "line one\nline two"))
        .await;
    f.anchor(&Anchor {
        kind: "head",
        seq: 1,
        hash: "ab".repeat(32),
        status: "broken",
        first_broken: Some(9),
        at: 0,
    });
    let (s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("connect in time")
        .expect("accept");
    let mut r = BufReader::new(s);
    let mut frames = Vec::new();
    for _ in 0..2 {
        let mut len = Vec::new();
        tokio::time::timeout(WAIT, r.read_until(b' ', &mut len))
            .await
            .expect("frame in time")
            .expect("read");
        let n: usize = String::from_utf8_lossy(&len)
            .trim()
            .parse()
            .expect("octet count");
        let mut msg = vec![0u8; n];
        r.read_exact(&mut msg).await.expect("msg");
        frames.push(String::from_utf8(msg).expect("utf8"));
    }
    assert!(
        frames[0].contains(" audit [palisade@32473 "),
        "{}",
        frames[0]
    );
    assert!(!frames[0].contains('\n'), "the JSON escapes line breaks");
    assert_eq!(json_part(&frames[0])["details"], "line one\nline two");
    assert_eq!(
        frames[1],
        format!(
            "<84>1 1970-01-01T00:00:00.000Z h palisade {} audit-head [palisade@32473 seq=\"1\" hash=\"{}\" status=\"broken\" broken=\"9\"] audit chain head 1 {}",
            std::process::id(),
            "ab".repeat(32),
            "ab".repeat(32)
        )
    );
}

/// A collector that restarts: the closed connection is noticed and the next event
/// goes over a new one.
#[tokio::test]
async fn syslog_over_tcp_reconnects_after_the_collector_hangs_up() {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let c = cfg(&["--audit-syslog-url", &format!("tcp://127.0.0.1:{port}")]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "h".into(),
        10,
    )
    .expect("forwarder");
    let row = ChainedRow {
        id: 1,
        seq: 1,
        action: "A".into(),
        ..ChainedRow::default()
    };
    async fn one_frame(s: tokio::net::TcpStream) -> String {
        let mut r = BufReader::new(s);
        let mut len = Vec::new();
        r.read_until(b' ', &mut len).await.expect("len");
        let n: usize = String::from_utf8_lossy(&len).trim().parse().expect("n");
        let mut msg = vec![0u8; n];
        r.read_exact(&mut msg).await.expect("msg");
        String::from_utf8(msg).expect("utf8")
    }
    f.offer(&row);
    let (s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("in time")
        .expect("accept");
    assert!(one_frame(s).await.contains(" seq=\"1\" "));
    // The first connection is closed now; the next event finds out and reconnects.
    tokio::time::sleep(Duration::from_millis(100)).await;
    f.offer(&ChainedRow { seq: 2, ..row });
    let (s, _) = tokio::time::timeout(WAIT, l.accept())
        .await
        .expect("in time")
        .expect("accept");
    assert!(one_frame(s).await.contains(" seq=\"2\" "));
    assert_eq!(f.lanes[0].stats.sent.load(Ordering::Relaxed), 2);
    assert_eq!(f.lanes[0].stats.dropped_failed.load(Ordering::Relaxed), 0);
}

/// A CA and a server certificate for 127.0.0.1 signed by it, as PEM files.
fn ca_and_leaf() -> (std::path::PathBuf, rcgen::Certificate, rcgen::KeyPair) {
    let ca_key = rcgen::KeyPair::generate().expect("ca key");
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test syslog CA");
    let ca = ca_params.self_signed(&ca_key).expect("ca");
    let leaf_key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .expect("leaf params")
        .signed_by(&leaf_key, &rcgen::Issuer::new(ca_params, &ca_key))
        .expect("leaf");
    let path = tmp("ca.pem");
    std::fs::write(&path, ca.pem()).expect("write ca");
    (path, leaf, leaf_key)
}

async fn tls_receiver(
    leaf: &rcgen::Certificate,
    key: &rcgen::KeyPair,
) -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(leaf.der().to_vec())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .expect("server config");
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let Ok(t) = acceptor.accept(s).await else {
                    return;
                };
                let mut r = BufReader::new(t);
                loop {
                    let mut len = Vec::new();
                    if r.read_until(b' ', &mut len).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let Ok(n) = String::from_utf8_lossy(&len).trim().parse::<usize>() else {
                        return;
                    };
                    let mut msg = vec![0u8; n];
                    if r.read_exact(&mut msg).await.is_err() {
                        return;
                    }
                    let _ = tx.send(String::from_utf8_lossy(&msg).into_owned());
                }
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn syslog_over_tls_trusts_only_the_pinned_ca() {
    let (ca, leaf, key) = ca_and_leaf();
    let (port, mut rx) = tls_receiver(&leaf, &key).await;
    let url = format!("tls://127.0.0.1:{port}");
    let c = cfg(&[
        "--audit-syslog-url",
        &url,
        "--audit-syslog-ca-file",
        ca.to_str().expect("path"),
    ]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "h".into(),
        10,
    )
    .expect("forwarder");
    let row = ChainedRow {
        id: 1,
        seq: 1,
        action: "LOGIN".into(),
        hash: "cd".repeat(32),
        ..ChainedRow::default()
    };
    f.offer(&row);
    let m = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("message in time")
        .expect("message");
    assert!(m.contains(&format!("hash=\"{}\"", "cd".repeat(32))), "{m}");
    // The same connection carries the next event (post-handshake TLS data is not a hang-up).
    tokio::time::sleep(Duration::from_millis(200)).await;
    f.offer(&ChainedRow {
        seq: 2,
        ..row.clone()
    });
    let m = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("second message in time")
        .expect("message");
    assert!(m.contains(" seq=\"2\" "), "{m}");
    assert_eq!(f.lanes[0].stats.last_error(), None);

    // Without the pin, the public roots do not know this CA: nothing is delivered.
    let c = cfg(&["--audit-syslog-url", &url]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "h".into(),
        10,
    )
    .expect("forwarder");
    f.offer(&row);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(rx.try_recv().is_err(), "an unpinned server is refused");
    assert_eq!(f.lanes[0].stats.sent.load(Ordering::Relaxed), 0);
    assert!(
        f.lanes[0]
            .stats
            .last_error()
            .unwrap_or_default()
            .contains("TLS"),
        "{:?}",
        f.lanes[0].stats.last_error()
    );
}

#[test]
fn bad_forwarding_settings_stop_the_start() {
    for (args, want) in [
        (vec!["--audit-syslog-url", "http://h"], "AUDIT_SYSLOG_URL"),
        (
            vec![
                "--audit-syslog-url",
                "udp://h",
                "--audit-syslog-ca-file",
                "/x",
            ],
            "not tls://",
        ),
        (
            vec![
                "--audit-syslog-url",
                "tls://h",
                "--audit-syslog-ca-file",
                "/nonexistent/ca.pem",
            ],
            "AUDIT_SYSLOG_CA_FILE",
        ),
        (vec!["--audit-otlp-url", "ftp://h"], "AUDIT_OTLP_URL"),
        (
            vec!["--audit-otlp-url", "https://u:p@h/v1/logs"],
            "credentials",
        ),
    ] {
        let e = palisade::app::preflight(&cfg(&args))
            .err()
            .unwrap_or_else(|| panic!("{args:?} must fail"));
        assert!(format!("{e:#}").contains(want), "{args:?}: {e:#}");
    }
}

type Seen = (String, serde_json::Value);

/// A tiny HTTP server that hands every request to the test and answers 200.
async fn http_receiver() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let (head, head_end, len) = loop {
                    let Ok(n) = s.read(&mut b).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).into_owned();
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(str::to_owned)
                            })
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        break (head, i + 4, len);
                    }
                };
                while buf.len() < head_end + len {
                    let Ok(n) = s.read(&mut b).await else { return };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&b[..n]);
                }
                let _ = tx.send((
                    head,
                    serde_json::from_slice(&buf[head_end..head_end + len]).unwrap_or_default(),
                ));
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await;
            });
        }
    });
    (port, rx)
}

fn attr<'a>(rec: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    rec["attributes"]
        .as_array()?
        .iter()
        .find(|a| a["key"] == key)
        .map(|a| &a["value"])
}

#[tokio::test]
async fn otlp_sends_json_logs_with_hashes_through_the_address_checks() {
    let (port, mut rx) = http_receiver().await;
    let token = tmp("otlp-token");
    std::fs::write(&token, "s3cret-token\n").expect("token");
    // The collector is on loopback: refused unless the webhook address policy allows it.
    let strict = cfg(&["--audit-otlp-url", &format!("http://127.0.0.1:{port}")]);
    let d = Destinations::from_config(&strict).expect("dests");
    let e = d.otlp.as_ref().expect("otlp").check_addrs().await;
    assert!(e.is_err_and(|e| e.contains("WEBHOOK_ALLOWED_CIDRS")));

    let c = cfg(&[
        "--audit-otlp-url",
        &format!("http://127.0.0.1:{port}"),
        "--audit-otlp-token-file",
        token.to_str().expect("path"),
        "--webhook-allowed-cidrs",
        "127.0.0.1/32",
    ]);
    let f = Forwarder::start(
        Destinations::from_config(&c).expect("dests"),
        "nas".into(),
        10,
    )
    .expect("forwarder");
    let (db, _) = sqlite().await;
    db.set_audit_sink(f.clone());
    db.audit(entry("USER_DELETE", "OK", "bob")).await;
    let (head, body) = tokio::time::timeout(WAIT, rx.recv())
        .await
        .expect("request in time")
        .expect("request");
    assert!(head.starts_with("POST /v1/logs HTTP/1.1"), "{head}");
    assert!(
        head.lines()
            .any(|l| l.eq_ignore_ascii_case("authorization: Bearer s3cret-token")),
        "{head}"
    );
    let rl = &body["resourceLogs"][0];
    let res = &rl["resource"];
    assert_eq!(
        attr(res, "service.name"),
        Some(&serde_json::json!({"stringValue": "palisade"}))
    );
    assert_eq!(
        attr(res, "host.name"),
        Some(&serde_json::json!({"stringValue": "nas"}))
    );
    assert_eq!(rl["scopeLogs"][0]["scope"]["name"], "palisade.audit");
    let rec = &rl["scopeLogs"][0]["logRecords"][0];
    let (id, seq, hash) = stored_row(&db, "USER_DELETE").await;
    let at: i64 = sqlx::query_scalar("SELECT at FROM audit_events WHERE id = ?")
        .bind(id)
        .fetch_one(db.pool())
        .await
        .expect("at");
    assert_eq!(
        rec["timeUnixNano"],
        (i128::from(at) * 1_000_000).to_string()
    );
    assert!(rec["observedTimeUnixNano"].is_string());
    assert_eq!(rec["severityNumber"], 9);
    assert_eq!(rec["severityText"], "INFO");
    assert_eq!(rec["body"]["stringValue"], "USER_DELETE OK");
    assert_eq!(
        attr(rec, "audit.id"),
        Some(&serde_json::json!({"intValue": id.to_string()}))
    );
    assert_eq!(
        attr(rec, "audit.seq"),
        Some(&serde_json::json!({"intValue": seq.to_string()}))
    );
    assert_eq!(
        attr(rec, "audit.hash"),
        Some(&serde_json::json!({"stringValue": hash}))
    );
    assert_eq!(
        attr(rec, "audit.user_agent"),
        Some(&serde_json::json!({"stringValue": "test \"agent\""}))
    );
    assert!(attr(rec, "audit.prev_hash").is_some());
    assert!(
        attr(rec, "audit.job_id").is_none(),
        "absent fields are left out"
    );
    assert!(
        !body.to_string().contains("s3cret"),
        "the token never goes in the body"
    );
}

#[test]
fn otlp_body_marks_chain_anchors() {
    let b = palisade::auditlog::otlp_body(
        &[Item::Anchor(Anchor {
            kind: "checkpoint",
            seq: 12,
            hash: "ef".repeat(32),
            status: "ok",
            first_broken: None,
            at: 1_000,
        })],
        "h",
    );
    let rec = &b["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(rec["timeUnixNano"], "1000000000");
    assert_eq!(
        attr(rec, "audit.anchor.kind"),
        Some(&serde_json::json!({"stringValue": "checkpoint"}))
    );
    assert_eq!(
        attr(rec, "audit.anchor.seq"),
        Some(&serde_json::json!({"intValue": "12"}))
    );
    assert!(attr(rec, "audit.anchor.first_broken").is_none());
}

/// A destination that never answers fills its bounded queue; further events are
/// dropped and counted, and recording an event never waits for forwarding.
#[tokio::test]
async fn a_full_queue_drops_and_counts_without_blocking() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr").port()
    };
    let c = cfg(&["--audit-syslog-url", &format!("tcp://127.0.0.1:{port}")]);
    let f = Forwarder::start(Destinations::from_config(&c).expect("dests"), "h".into(), 8)
        .expect("forwarder");
    let (db, _) = sqlite().await;
    db.set_audit_sink(f.clone());
    let t = std::time::Instant::now();
    for i in 0..40 {
        db.audit(entry("FLOOD", "OK", &i.to_string())).await;
    }
    assert!(
        t.elapsed() < Duration::from_secs(5),
        "audit never waits for the forwarder"
    );
    let lane = &f.lanes[0];
    let dropped = lane.stats.dropped_full.load(Ordering::Relaxed);
    // The worker holds what it took before the first failure; the queue holds 8 more.
    assert!(dropped >= 25, "{dropped}");
    assert!(lane.queued() <= 8);
    assert_eq!(lane.stats.sent.load(Ordering::Relaxed), 0);
    // Every event is still in the database, chained.
    assert!(db.verify_audit_chain().await.expect("v").ok);
}

// ---- server: UI, API, health, metrics ----

fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

async fn app(extra: &[&str]) -> (Router, Arc<AppState>) {
    let c = cfg(extra);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::auth::bootstrap::ensure_admin(&db, &std::env::temp_dir(), Some(pw()))
        .await
        .expect("bootstrap");
    let admin = db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    db.set_password(&admin.id, &admin.password_hash, false, false)
        .await
        .expect("clear");
    palisade::app::seed_endpoint(&db, &c).await.expect("seed");
    let st = Arc::new(AppState::new(c.clone(), db));
    palisade::auditlog::start(&st).expect("forwarding");
    (router(st.clone(), &c), st)
}

async fn session(st: &AppState, username: &str, role: Role) -> (String, String) {
    let u = match st.db.user_by_username(username).await.expect("q") {
        Some(u) => u,
        None => st
            .db
            .create_user(username, "!", role, false)
            .await
            .expect("user"),
    };
    let (raw, s) = st
        .db
        .create_session(&u.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

async fn get(app: &Router, uri: &str, cookie: &str) -> (StatusCode, String) {
    let res = app
        .clone()
        .oneshot(
            Request::get(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    let status = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&b).into_owned())
}

async fn post(app: &Router, uri: &str, body: &str, cookie: &str) -> StatusCode {
    app.clone()
        .oneshot(
            Request::post(uri)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(header::HOST, "nas:8080")
                .header(header::COOKIE, cookie)
                .body(Body::from(body.to_owned()))
                .expect("req"),
        )
        .await
        .expect("res")
        .status()
}

async fn break_chain(db: &Db) -> i64 {
    let id: i64 = sqlx::query_scalar("SELECT MIN(id) FROM audit_events WHERE row_hash IS NOT NULL")
        .fetch_one(db.pool())
        .await
        .expect("id");
    sqlx::query("UPDATE audit_events SET details = 'rewritten' WHERE id = ?")
        .bind(id)
        .execute(db.pool())
        .await
        .expect("tamper");
    id
}

#[tokio::test]
async fn admin_verifies_the_audit_log_in_the_ui() {
    let (app, st) = app(&[]).await;
    let (c, csrf) = session(&st, "admin", Role::Admin).await;
    let (status, html) = get(&app, "/admin/audit", &c).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        html.contains("Hash chain") && html.contains("Not checked yet"),
        "{html}"
    );
    assert!(html.contains("off; set AUDIT_SYSLOG_URL or AUDIT_OTLP_URL"));

    // The form needs the session's CSRF token.
    assert_eq!(
        post(&app, "/admin/audit/verify", "_csrf=nope", &c).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&app, "/admin/audit/verify", &format!("_csrf={csrf}"), &c).await,
        StatusCode::SEE_OTHER
    );
    let (_, html) = get(&app, "/admin/audit", &c).await;
    assert!(html.contains("Intact"), "{html}");
    let head = st.audit.last().expect("verified").head_hash;
    assert!(html.contains(&head));
    let log = st.db.audit_by_action("AUDIT_VERIFY", 0).await.expect("q");
    assert_eq!(log.len(), 1);

    let id = break_chain(&st.db).await;
    post(&app, "/admin/audit/verify", &format!("_csrf={csrf}"), &c).await;
    let (_, html) = get(&app, "/admin/audit", &c).await;
    assert!(
        html.contains("Broken") && html.contains("The chain breaks at row"),
        "{html}"
    );
    assert!(
        html.contains(&format!("<span class=\"tabular\">{id}</span>")),
        "{html}"
    );

    // Operators and viewers cannot run it.
    let (oc, ocsrf) = session(&st, "op", Role::Operator).await;
    assert_eq!(
        post(&app, "/admin/audit/verify", &format!("_csrf={ocsrf}"), &oc).await,
        StatusCode::FORBIDDEN
    );
}

async fn api_post(
    app: &Router,
    uri: &str,
    cookie: &str,
    csrf: Option<&str>,
) -> (StatusCode, String) {
    let mut r = Request::post(uri).header(header::COOKIE, cookie);
    if let Some(t) = csrf {
        r = r.header("X-CSRF-TOKEN", t);
    }
    let res = app
        .clone()
        .oneshot(r.body(Body::empty()).expect("req"))
        .await
        .expect("res");
    let status = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (status, String::from_utf8_lossy(&b).into_owned())
}

async fn verify_events(st: &AppState) -> usize {
    st.db
        .audit_page(0, 100)
        .await
        .expect("audit")
        .0
        .iter()
        .filter(|a| a.action == "AUDIT_VERIFY")
        .count()
}

#[tokio::test]
async fn the_api_verifies_with_audit_read_and_reports_the_broken_row() {
    let (app, st) = app(&[]).await;
    let (c, csrf) = session(&st, "admin", Role::Admin).await;
    // GET only reads the last result: it runs nothing and writes nothing.
    let (status, body) = get(&app, "/api/v1/audit/verify", &c).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    assert_eq!(verify_events(&st).await, 0);
    // A cookie session must send its CSRF token to run one.
    let (status, _) = api_post(&app, "/api/v1/audit/verify", &c, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(verify_events(&st).await, 0);
    let (status, body) = api_post(&app, "/api/v1/audit/verify", &c, Some(&csrf)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let j: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(j["ok"], true);
    assert_eq!(j["headHash"].as_str().map(str::len), Some(64));
    assert_eq!(verify_events(&st).await, 1);
    let (status, cached) = get(&app, "/api/v1/audit/verify", &c).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(cached, body, "the same result, not a new run");
    assert_eq!(verify_events(&st).await, 1);
    let id = break_chain(&st.db).await;
    let (_, body) = api_post(&app, "/api/v1/audit/verify", &c, Some(&csrf)).await;
    let j: serde_json::Value = serde_json::from_str(&body).expect("json");
    assert_eq!(j["ok"], false);
    assert_eq!(j["firstBrokenId"], id);
    let (vc, vcsrf) = session(&st, "viewer", Role::Viewer).await;
    let (status, _) = api_post(&app, "/api/v1/audit/verify", &vc, Some(&vcsrf)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&app, "/api/v1/audit/verify", &vc).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_broken_chain_raises_a_health_alert_and_shows_in_metrics() {
    let (_app, st) = app(&[
        "--health-alert-delay-secs",
        "0",
        "--metrics-token",
        "0123456789abcdef0123",
    ])
    .await;
    st.db.audit(entry("LOGIN", "OK", "x")).await;
    let now = palisade::db::now_ms();
    palisade::health::tick_at(&st, now).await;
    assert!(
        palisade::auditlog::verify_now(&st)
            .await
            .expect("ran")
            .expect("ok")
            .ok
    );
    palisade::health::tick_at(&st, now + 1).await;
    assert!(
        st.health
            .recent()
            .iter()
            .all(|s| !s.event.contains("audit"))
    );
    let m = palisade::metrics::render(&st).await;
    assert!(m.contains("clamav_audit_chain_ok 1"), "{m}");

    break_chain(&st.db).await;
    let v = palisade::auditlog::verify_now(&st)
        .await
        .expect("ran")
        .expect("verified");
    assert!(!v.ok);
    palisade::health::tick_at(&st, now + 2).await;
    palisade::health::tick_at(&st, now + 3).await;
    let sent = st.health.recent();
    let a = sent
        .iter()
        .find(|s| s.event == "health.audit_chain_broken")
        .unwrap_or_else(|| panic!("{sent:?}"));
    assert!(
        a.detail.contains("hash chain is broken at row"),
        "{}",
        a.detail
    );
    assert!(
        palisade::metrics::render(&st)
            .await
            .contains("clamav_audit_chain_ok 0")
    );
}

#[tokio::test]
async fn forwarding_metrics_count_per_destination() {
    let rx = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
    let port = rx.local_addr().expect("addr").port();
    let (_app, st) = app(&["--audit-syslog-url", &format!("udp://127.0.0.1:{port}")]).await;
    st.db.audit(entry("LOGIN", "OK", "x")).await;
    let mut buf = vec![0u8; 65_536];
    tokio::time::timeout(WAIT, rx.recv(&mut buf))
        .await
        .expect("in time")
        .expect("recv");
    // The head goes out after each verification.
    palisade::auditlog::verify_now(&st)
        .await
        .expect("ran")
        .expect("ok");
    let n = tokio::time::timeout(WAIT, rx.recv(&mut buf))
        .await
        .expect("in time")
        .expect("recv");
    assert!(String::from_utf8_lossy(&buf[..n]).contains(" audit-head [palisade@32473 "));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let m = palisade::metrics::render(&st).await;
    assert!(
        m.contains("clamav_audit_forward_sent_total{sink=\"syslog\"} 2"),
        "{m}"
    );
    assert!(
        m.contains("clamav_audit_forward_dropped_total{sink=\"syslog\",reason=\"queue_full\"} 0"),
        "{m}"
    );
}

// ---- `palisade audit` ----

#[tokio::test]
async fn the_cli_verifies_read_only_and_reanchors_after_a_break() {
    let (db, url) = sqlite().await;
    for i in 0..3 {
        db.audit(entry("LOGIN", "OK", &i.to_string())).await;
    }
    let c = cfg(&["--database-url", &url]);
    assert_eq!(
        palisade::auditlog::cli(&c, AuditAction::Verify).await,
        std::process::ExitCode::SUCCESS
    );
    break_chain(&db).await;
    assert_eq!(
        palisade::auditlog::cli(&c, AuditAction::Verify).await,
        std::process::ExitCode::FAILURE
    );
    assert_eq!(
        palisade::auditlog::cli(&c, AuditAction::Reanchor).await,
        std::process::ExitCode::SUCCESS
    );
    assert_eq!(
        palisade::auditlog::cli(&c, AuditAction::Verify).await,
        std::process::ExitCode::SUCCESS
    );
    let log = db.audit_by_action("AUDIT_REANCHOR", 0).await.expect("q");
    assert_eq!(log.len(), 1);
    assert!(log[0].1.contains("broken at row"), "{}", log[0].1);
    // A missing database file is an error, never a new empty database.
    let gone = cfg(&[
        "--database-url",
        &format!("sqlite://{}", tmp("none.db").display()),
    ]);
    assert_eq!(
        palisade::auditlog::cli(&gone, AuditAction::Verify).await,
        std::process::ExitCode::from(2)
    );
}
