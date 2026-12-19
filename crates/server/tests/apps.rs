//! Shared clamd for apps: the clamd-protocol listener against a fake clamd.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::apps::{App, AppSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::ServiceExt;

mod common;
use common::{EICAR, fake_clamd, free_port, silent_clamd};

struct Env {
    st: Arc<AppState>,
    app: Router,
    port: u16,
    dir: std::path::PathBuf,
}

/// A server with its app listener on 127.0.0.1, a file database (so it can be searched), and clamd on `clamd`.
async fn env_with(clamd: u16, extra: &[&str]) -> Env {
    let ep = format!("tcp://127.0.0.1:{clamd}");
    let mut args = vec!["palisade", "--clamd-endpoint", ep.as_str()];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let dir = std::env::temp_dir().join(format!("palisade-apps-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let db = Db::open(&format!("sqlite://{}", dir.join("t.db").display()), 1)
        .await
        .expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = l.local_addr().expect("addr").port();
    palisade::appscan::spawn_on(st.clone(), l);
    Env {
        app: router(st.clone(), &cli.config),
        st,
        port,
        dir,
    }
}

async fn env(clamd: u16) -> Env {
    env_with(clamd, &[]).await
}

async fn add(st: &AppState, name: &str, sources: &[&str], mb: u64, per_minute: u32) -> App {
    let sources: Vec<String> = sources.iter().map(|s| (*s).to_owned()).collect();
    let a = st
        .db
        .create_app(
            &AppSettings {
                name,
                sources: &sources,
                max_file_mb: mb,
                requests_per_minute: per_minute,
                max_connections: 4,
                enabled: true,
            },
            "test",
        )
        .await
        .expect("app");
    assert!(st.apps.reload(&st.db).await);
    a
}

/// Send `bytes`, then read the reply to the end.
async fn talk(port: u16, bytes: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    // The server may close early (a limit); the reply still arrives.
    let _ = s.write_all(bytes).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(20), s.read_to_end(&mut out))
        .await
        .expect("reply in time");
    out
}

/// An INSTREAM request: the command, `data` in chunks of `chunk` bytes, and the end mark.
fn instream(prefix: &str, data: &[u8], chunk: usize) -> Vec<u8> {
    let mut v = Vec::new();
    match prefix {
        "z" => v.extend_from_slice(b"zINSTREAM\0"),
        _ => v.extend_from_slice(b"nINSTREAM\n"),
    }
    for c in data.chunks(chunk.max(1)) {
        v.extend_from_slice(&(c.len() as u32).to_be_bytes());
        v.extend_from_slice(c);
    }
    v.extend_from_slice(&0u32.to_be_bytes());
    v
}

async fn rows(st: &AppState, app: i64) -> Vec<palisade::db::apps::AppScan> {
    // The reply goes out before the row is written.
    for _ in 0..100 {
        let r = st.db.app_scans(app, 100).await.expect("rows");
        if !r.is_empty() {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Vec::new()
}

#[tokio::test]
async fn short_commands_round_trip_in_every_framing() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Nextcloud", &["127.0.0.1"], 10, 600).await;
    assert_eq!(talk(e.port, b"zPING\0").await, b"PONG\0");
    assert_eq!(talk(e.port, b"nPING\n").await, b"PONG\n");
    assert_eq!(
        talk(e.port, b"PING\n").await,
        b"PONG\n",
        "the old bare form"
    );
    assert_eq!(
        talk(e.port, b"zVERSION\0").await,
        b"ClamAV 1.4.0/27000/Thu Nov 12 09:00:00 2026\0"
    );
    let vc = String::from_utf8(talk(e.port, b"nVERSIONCOMMANDS\n").await).expect("utf8");
    assert!(vc.starts_with("ClamAV 1.4.0/") && vc.contains("| COMMANDS: ") && vc.ends_with('\n'));
    assert!(vc.contains("INSTREAM") && !vc.contains("SCAN "));
    // Path scans would read any file clamd can see.
    assert_eq!(
        talk(e.port, b"zSCAN /etc/shadow\0").await,
        b"COMMAND UNAVAILABLE\0"
    );
    assert_eq!(
        talk(e.port, b"nMULTISCAN /\n").await,
        b"COMMAND UNAVAILABLE\n"
    );
    assert_eq!(talk(e.port, b"zSHUTDOWN\0").await, b"COMMAND UNAVAILABLE\0");
    assert_eq!(talk(e.port, b"zFOO\0").await, b"UNKNOWN COMMAND\0");
    // Short commands are no scans, but they count as being seen.
    let seen = e.st.db.app(a.id).await.expect("q").expect("app");
    assert!(seen.last_seen_at.is_some());
    assert_eq!(seen.last_ip.as_deref(), Some("127.0.0.1"));
    assert!(e.st.db.app_scans(a.id, 10).await.expect("rows").is_empty());
}

#[tokio::test]
async fn streams_get_clamds_answer_and_one_row_each() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Nextcloud", &["127.0.0.0/8"], 10, 600).await;
    let clean = vec![b'a'; 200_000];
    assert_eq!(
        talk(e.port, &instream("z", &clean, 8192)).await,
        b"stream: OK\0"
    );
    let r = rows(&e.st, a.id).await;
    assert_eq!(r.len(), 1);
    assert_eq!(
        (
            r[0].verdict.as_str(),
            r[0].size_bytes,
            r[0].signature.as_deref()
        ),
        ("OK", 200_000, None)
    );
    // The EICAR file, split oddly over chunks, newline framing.
    assert_eq!(
        talk(e.port, &instream("n", EICAR, 7)).await,
        b"stream: Eicar-Test-Signature FOUND\n"
    );
    let r = e.st.db.app_scans(a.id, 10).await.expect("rows");
    let hit = r
        .iter()
        .find(|r| r.verdict == "VIRUS_FOUND")
        .expect("detection row");
    assert_eq!(hit.signature.as_deref(), Some("Eicar-Test-Signature"));
    assert_eq!(hit.size_bytes, EICAR.len() as i64);
    // The detection is a finished APP job, so Detections, alerts and the dashboard see it.
    let job_id = hit.job_id.clone().expect("job");
    let job = e.st.db.job(&job_id).await.expect("q").expect("job");
    assert_eq!(job.kind, "APP");
    assert_eq!(job.target, "Nextcloud");
    assert_eq!(job.verdict.as_deref(), Some("VIRUS_FOUND"));
    assert_eq!(job.submitted_by.as_deref(), Some("app:Nextcloud"));
    assert!(job.sha256.as_deref().is_some_and(|h| h.len() == 64));
    let det = e.st.db.detections_for_job(&job_id).await.expect("dets");
    assert_eq!(det.len(), 1);
    assert_eq!(det[0].path, "app:Nextcloud");
    assert_eq!(det[0].kind, "APP");
    // Nothing to quarantine: the file was never here.
    assert!(
        palisade::quarantine::start(&e.st, det[0].id, "test")
            .await
            .is_err()
    );
    // Metrics per app.
    let m = palisade::metrics::render(&e.st).await;
    assert!(m.contains("clamav_app_listener_up 1"), "{m}");
    assert!(m.contains("clamav_app_scans_total{app=\"Nextcloud\",verdict=\"ok\"} 1"));
    assert!(m.contains("clamav_app_scans_total{app=\"Nextcloud\",verdict=\"virus_found\"} 1"));
    assert!(m.contains("clamav_scans_total{type=\"app\",verdict=\"ok\"} 1"));
}

#[tokio::test]
async fn unknown_and_disabled_sources_get_nothing() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Elsewhere", &["10.99.0.0/24"], 10, 600).await;
    assert!(talk(e.port, b"zPING\0").await.is_empty());
    assert!(talk(e.port, &instream("z", EICAR, 100)).await.is_empty());
    assert!(e.st.db.app_scans(a.id, 10).await.expect("rows").is_empty());
    assert_eq!(e.st.apps.refusals().get("unknown_source"), Some(&2));
    // Listed but turned off: still refused, and it does not fall back to a wider app.
    add(&e.st, "Wide", &["127.0.0.0/8"], 10, 600).await;
    let srcs = vec!["127.0.0.1".to_owned()];
    let off = add(&e.st, "Off", &["127.0.0.1"], 10, 600).await;
    e.st.db
        .update_app(
            off.id,
            &AppSettings {
                name: "Off",
                sources: &srcs,
                max_file_mb: 10,
                requests_per_minute: 600,
                max_connections: 4,
                enabled: false,
            },
        )
        .await
        .expect("off");
    assert!(e.st.apps.reload(&e.st.db).await);
    assert!(talk(e.port, b"zPING\0").await.is_empty());
    assert_eq!(e.st.apps.refusals().get("disabled"), Some(&1));
    let m = palisade::metrics::render(&e.st).await;
    assert!(m.contains("clamav_app_refused_total{reason=\"unknown_source\"} 2"));
    // Removed: refused at once.
    e.st.db.delete_app(off.id).await.expect("delete");
    e.st.apps.reload(&e.st.db).await;
    assert_eq!(
        talk(e.port, b"zPING\0").await,
        b"PONG\0",
        "now the wide app"
    );
}

#[tokio::test]
async fn the_size_cap_answers_like_clamd_and_never_ok() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Paperless", &["127.0.0.1"], 1, 600).await;
    let big = vec![b'a'; 1024 * 1024 + 10];
    assert_eq!(
        talk(e.port, &instream("z", &big, 64 * 1024)).await,
        b"INSTREAM size limit exceeded. ERROR\0"
    );
    // One huge announced chunk is refused before it is read.
    let mut one = b"zINSTREAM\0".to_vec();
    one.extend_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        talk(e.port, &one).await,
        b"INSTREAM size limit exceeded. ERROR\0"
    );
    let r = rows(&e.st, a.id).await;
    assert!(!r.is_empty());
    assert!(
        r.iter()
            .all(|r| r.verdict == "ERROR" && r.error_code.as_deref() == Some("LIMIT_EXCEEDED"))
    );
    // CLAMD_MAX_STREAM_MB caps every app too.
    let e = env_with(fake_clamd().await, &["--clamd-max-stream-mb", "1"]).await;
    add(&e.st, "Big", &["127.0.0.1"], 4096, 600).await;
    assert_eq!(
        talk(e.port, &instream("z", &big, 64 * 1024)).await,
        b"INSTREAM size limit exceeded. ERROR\0"
    );
}

#[tokio::test]
async fn a_broken_or_cut_stream_is_never_clean() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "mailcow", &["127.0.0.1"], 10, 600).await;
    // The app goes away mid-chunk: no OK, an ERROR row.
    let mut cut = b"zINSTREAM\0".to_vec();
    cut.extend_from_slice(&1000u32.to_be_bytes());
    cut.extend_from_slice(&[b'a'; 10]);
    {
        let mut s = TcpStream::connect(("127.0.0.1", e.port))
            .await
            .expect("connect");
        s.write_all(&cut).await.expect("write");
        s.shutdown().await.expect("half close");
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out).await;
        assert!(!String::from_utf8_lossy(&out).contains("OK"), "{out:?}");
    }
    let r = rows(&e.st, a.id).await;
    assert_eq!(r[0].verdict, "ERROR");
    assert_eq!(r[0].error_code.as_deref(), Some("SCAN_FAILED"));
}

#[tokio::test]
async fn clamd_down_is_an_error_for_the_app() {
    let e = env(free_port().await).await;
    let a = add(&e.st, "Immich", &["127.0.0.1"], 10, 600).await;
    let out = String::from_utf8(talk(e.port, &instream("z", b"hello", 5)).await).expect("utf8");
    assert!(out.ends_with(" ERROR\0") && !out.contains("OK"), "{out}");
    let out = String::from_utf8(talk(e.port, b"zPING\0").await).expect("utf8");
    assert!(out.ends_with(" ERROR\0"), "{out}");
    let r = rows(&e.st, a.id).await;
    assert_eq!(r[0].verdict, "ERROR");
    assert!(
        r[0].error_code
            .as_deref()
            .is_some_and(|c| c.starts_with("CLAMD_"))
    );
}

#[tokio::test]
async fn caps_per_app_refuse_politely() {
    let e = env(silent_clamd().await).await;
    let a = add(&e.st, "Busy", &["127.0.0.1"], 10, 2).await;
    // The request window: two per minute, then an error line.
    assert_eq!(talk(e.port, b"zFOO\0").await, b"UNKNOWN COMMAND\0");
    assert_eq!(talk(e.port, b"zFOO\0").await, b"UNKNOWN COMMAND\0");
    let out = String::from_utf8(talk(e.port, b"zPING\0").await).expect("utf8");
    assert!(
        out.contains("too many requests") && out.ends_with(" ERROR\0"),
        "{out}"
    );
    assert_eq!(e.st.apps.refusals().get("rate"), Some(&1));
    // Connections at once: one held open, the next is closed at once.
    let srcs = vec!["127.0.0.1".to_owned()];
    e.st.db
        .update_app(
            a.id,
            &AppSettings {
                name: "Busy",
                sources: &srcs,
                max_file_mb: 10,
                requests_per_minute: 600,
                max_connections: 1,
                enabled: true,
            },
        )
        .await
        .expect("update");
    e.st.apps.reload(&e.st.db).await;
    let mut held = TcpStream::connect(("127.0.0.1", e.port))
        .await
        .expect("connect");
    held.write_all(b"zINSTREAM\0").await.expect("write");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(talk(e.port, b"zPING\0").await.is_empty());
    assert_eq!(e.st.apps.refusals().get("app_busy"), Some(&1));
    drop(held);
}

#[tokio::test]
async fn global_connection_cap() {
    let e = env_with(silent_clamd().await, &["--app-clamd-max-connections", "1"]).await;
    add(&e.st, "One", &["127.0.0.1"], 10, 600).await;
    let mut held = TcpStream::connect(("127.0.0.1", e.port))
        .await
        .expect("connect");
    held.write_all(b"zINSTREAM\0").await.expect("write");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(talk(e.port, b"zPING\0").await.is_empty());
    assert_eq!(e.st.apps.refusals().get("busy"), Some(&1));
}

#[tokio::test]
async fn no_file_content_is_stored_anywhere() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Nextcloud", &["127.0.0.1"], 10, 600).await;
    let marker = b"PALISADE-CONTENT-MARKER-7f3a9c";
    let mut clean = vec![b'x'; 5000];
    clean.extend_from_slice(marker);
    let mut infected = EICAR.to_vec();
    infected.extend_from_slice(marker);
    assert_eq!(
        talk(e.port, &instream("z", &clean, 1000)).await,
        b"stream: OK\0"
    );
    assert_eq!(
        talk(e.port, &instream("z", &infected, 1000)).await,
        b"stream: Eicar-Test-Signature FOUND\0"
    );
    for _ in 0..100 {
        if e.st.db.app_scans(a.id, 10).await.expect("rows").len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    e.st.db.close().await;
    // The database file and its journal hold verdicts only.
    for f in std::fs::read_dir(&e.dir).expect("dir") {
        let bytes = std::fs::read(f.expect("entry").path()).expect("read");
        assert!(
            !bytes.windows(marker.len()).any(|w| w == marker),
            "file content reached the database"
        );
        assert!(!bytes.windows(20).any(|w| w == &EICAR[..20]));
    }
}

#[tokio::test]
async fn retention_prunes_old_rows() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Old", &["127.0.0.1"], 10, 600).await;
    let now = palisade::db::now_ms();
    for (at, v) in [(now - 100 * 86_400_000, "OK"), (now, "OK")] {
        e.st.db
            .record_app_scan(&palisade::db::apps::NewAppScan {
                app_id: a.id,
                at,
                size_bytes: 1,
                verdict: v,
                signature: None,
                error_code: None,
                duration_ms: 1,
                job_id: None,
            })
            .await
            .expect("row");
    }
    assert_eq!(
        e.st.db
            .prune_app_scans(now - 30 * 86_400_000, i64::MIN)
            .await
            .expect("prune"),
        1
    );
    assert_eq!(e.st.db.app_scans(a.id, 10).await.expect("rows").len(), 1);
}

// ---- Scanners > Apps ----

async fn admin(st: &AppState) -> (String, String) {
    let h = palisade::auth::password::hash(PW).expect("hash");
    let u = st
        .db
        .create_user("boss", &h, palisade::auth::Role::Admin, false)
        .await
        .expect("user");
    let (raw, s) = st
        .db
        .create_session(&u.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

const PW: &str = "correct horse battery staple 42";

fn form(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "nas:8080")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_owned()))
        .expect("req")
}

fn get(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("req")
}

async fn html(app: &Router, req: Request<Body>) -> (StatusCode, String) {
    let res = app.clone().oneshot(req).await.expect("res");
    let s = res.status();
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (s, String::from_utf8_lossy(&b).into_owned())
}

/// Post a form and load the page it sends back to, with its flash message.
async fn post(app: &Router, uri: &str, body: &str, cookie: &str) -> String {
    let res = app
        .clone()
        .oneshot(form(uri, body, cookie))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{uri}");
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("loc")
        .to_owned();
    html(app, get(&to, cookie)).await.1
}

#[tokio::test]
async fn admins_add_apps_after_confirming_and_see_their_scans() {
    let e = env(fake_clamd().await).await;
    let (c, t) = admin(&e.st).await;
    let (s, page) = html(&e.app, get("/admin/apps", &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("No apps yet."));
    assert!(page.contains("Confirm it"), "step-up box");
    let add = format!(
        "_csrf={t}&name=Nextcloud&sources=127.0.0.1&max_file_mb=10&per_minute=600&connections=4&enabled=1"
    );
    // Without a fresh confirmation nothing is added.
    let p = post(&e.app, "/admin/apps", &add, &c).await;
    assert!(p.contains("Confirm it&#39;s you first"), "{p}");
    assert_eq!(e.st.db.count_apps().await.expect("n"), 0);
    let res = e
        .app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={t}&next=/admin/apps&proof={}", PW.replace(' ', "+")),
            &c,
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/admin/apps");
    // Too wide, then bad numbers, are refused with a reason.
    let p = post(
        &e.app,
        "/admin/apps",
        &add.replace("sources=127.0.0.1", "sources=0.0.0.0%2F0"),
        &c,
    )
    .await;
    assert!(p.contains("too wide"), "{p}");
    let p = post(
        &e.app,
        "/admin/apps",
        &add.replace("max_file_mb=10", "max_file_mb=999999"),
        &c,
    )
    .await;
    assert!(p.contains("Largest file (MiB) must be"), "{p}");
    let p = post(&e.app, "/admin/apps", &add, &c).await;
    assert!(p.contains("Added Nextcloud."), "{p}");
    assert!(p.contains("eicar.com.txt"), "the EICAR test is explained");
    assert!(
        !p.contains("$EICAR-STANDARD"),
        "the page never holds the whole EICAR string"
    );
    // The same network cannot name a second app.
    let p = post(
        &e.app,
        "/admin/apps",
        &add.replace("name=Nextcloud", "name=Other"),
        &c,
    )
    .await;
    assert!(p.contains("one network can name only one app"), "{p}");
    // The listener knows it at once.
    assert_eq!(
        talk(e.port, &instream("z", EICAR, 68)).await,
        b"stream: Eicar-Test-Signature FOUND\0"
    );
    let apps = e.st.db.list_apps().await.expect("apps");
    let id = apps[0].id;
    rows(&e.st, id).await;
    let (_, list) = html(&e.app, get("/admin/apps", &c)).await;
    assert!(list.contains("Eicar-Test-Signature") && list.contains("VIRUS_FOUND"));
    let (s, one) = html(&e.app, get(&format!("/admin/apps/{id}"), &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(one.contains("Recent scans") && one.contains("/jobs/"));
    // App detections show on the Detections page with the app named, without a quarantine button.
    let (_, det) = html(&e.app, get("/detections?kind=APP", &c)).await;
    assert!(det.contains("app:Nextcloud"), "{det}");
    assert!(!det.contains("name=\"detection\""));
    // The audit log names the change.
    let (_, audit) = html(&e.app, get("/admin/audit", &c)).await;
    assert!(audit.contains("APP_CREATE"));
    // Remove: refused at once.
    let p = post(
        &e.app,
        &format!("/admin/apps/{id}/delete"),
        &format!("_csrf={t}"),
        &c,
    )
    .await;
    assert!(p.contains("Removed Nextcloud."), "{p}");
    assert!(talk(e.port, b"zPING\0").await.is_empty());
    // A Docker network: its first address is the bridge gateway, which the listener
    // refuses, and saving says so.
    let docker = add.replace("sources=127.0.0.1", "sources=172.20.0.0%2F16");
    let p = post(&e.app, "/admin/apps", &docker, &c).await;
    assert!(p.contains("Added Nextcloud."), "{p}");
    assert!(p.contains("Connections from 172.20.0.1 are refused"), "{p}");
    let p = post(
        &e.app,
        "/admin/apps",
        &add.replace("name=Nextcloud", "name=Gateway")
            .replace("sources=127.0.0.1", "sources=172.20.0.1"),
        &c,
    )
    .await;
    assert!(p.contains("Added Gateway."), "{p}");
    assert!(!p.contains("are refused"), "{p}");
}

#[tokio::test]
async fn only_admins_see_apps() {
    let e = env(fake_clamd().await).await;
    let h = palisade::auth::password::hash(PW).expect("hash");
    let u =
        e.st.db
            .create_user("op", &h, palisade::auth::Role::Operator, false)
            .await
            .expect("user");
    let (raw, s) =
        e.st.db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
    let c = format!("palisade_session={raw}");
    let (st, _) = html(&e.app, get("/admin/apps", &c)).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let res = e
        .app
        .clone()
        .oneshot(form(
            "/admin/apps",
            &format!("_csrf={}&name=x&sources=127.0.0.1", s.csrf_token),
            &c,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert_eq!(e.st.db.count_apps().await.expect("n"), 0);
}

#[tokio::test]
async fn protection_status_shows_a_silent_app_as_a_warning() {
    let e = env(fake_clamd().await).await;
    let a = add(&e.st, "Paperless", &["127.0.0.1"], 10, 600).await;
    let now = palisade::db::now_ms();
    let mut i = palisade::health::gather(&e.st, now).await;
    // The listener here is a test one, so APP_CLAMD_LISTEN is unset: the check says so.
    assert!(!i.app_listener);
    i.app_listener = true;
    i.apps[0].created_at = now - 30 * 86_400_000;
    let c = palisade::health::compute(&i, now);
    let app = c
        .iter()
        .find(|c| c.key == format!("app:{}", a.id))
        .expect("app check");
    assert_eq!(app.level, palisade::health::Level::Warn);
    assert_eq!(app.fix, format!("/admin/apps/{}", a.id));
}
