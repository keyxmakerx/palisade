//! Weekly digest and "since your last visit": content from a seeded database,
//! delivery through the alert destinations, the schedule's claim (no double
//! send across restarts or instances, one catch-up after downtime), the
//! settings card, and the dashboard panel with its throttled writes.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::auth::Role;
use palisade::config::Cli;
use palisade::db::alerts::{AlertDest, url_context};
use palisade::db::health::HealthEvent;
use palisade::db::{Db, new_id, now_ms};
use palisade::digest::Tick;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

fn sqlite_file() -> String {
    let dir = std::env::temp_dir().join(format!("palisade-digest-{}", new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    format!("sqlite://{}", dir.join("d.db").display())
}

/// An app on `db` with the secret key in `key`, the admin user and the default endpoint.
async fn app_on(db: Db, key: &str, extra: &[&str]) -> (Router, Arc<AppState>) {
    let key_s = key.to_owned();
    let mut args = vec![
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--secret-key-file",
        &key_s,
        "--webhook-allowed-cidrs",
        "127.0.0.1/32",
    ];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    if db.user_by_username("admin").await.expect("q").is_none() {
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
    }
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    st.sealer
        .prepare(&st.db, &std::env::temp_dir(), false)
        .await
        .expect("key");
    palisade::webhook::reload(&st).await;
    (router(st.clone(), &cli.config), st)
}

fn key_file() -> String {
    std::env::temp_dir()
        .join(format!("palisade-digest-key-{}", new_id()))
        .to_string_lossy()
        .into_owned()
}

async fn app(extra: &[&str]) -> (Router, Arc<AppState>) {
    app_on(
        Db::open("sqlite::memory:", 1).await.expect("db"),
        &key_file(),
        extra,
    )
    .await
}

/// A stored destination; `health` decides whether it gets the digest.
async fn add_dest(st: &AppState, name: &str, port: u16, health: bool) {
    let id = new_id();
    let url = format!("http://127.0.0.1:{port}/{name}");
    st.db
        .create_alert_dest(&AlertDest {
            id: id.clone(),
            name: name.into(),
            format: "json".into(),
            host: "127.0.0.1".into(),
            url_sealed: st
                .sealer
                .seal(url.as_bytes(), &url_context(&id))
                .expect("seal"),
            token_sealed: None,
            send_scans: true,
            send_clean: false,
            send_intrusion: true,
            send_health: health,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            updated_by: None,
        })
        .await
        .expect("insert");
    palisade::webhook::reload(st).await;
}

type Seen = (String, serde_json::Value);

/// A tiny HTTP server that hands every request to the test and answers 204.
async fn receiver() -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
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
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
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
                    .write_all(b"HTTP/1.1 204 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (port, rx)
}

fn drain(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>) -> Vec<Seen> {
    let mut v = Vec::new();
    while let Ok(x) = rx.try_recv() {
        v.push(x);
    }
    v
}

async fn exec(db: &Db, sql: &'static str, binds: Vec<Option<String>>) {
    let mut q = sqlx::query(db.sql(sql));
    for b in binds {
        q = q.bind(b);
    }
    q.execute(db.pool()).await.expect("seed");
}

fn s(v: impl ToString) -> Option<String> {
    Some(v.to_string())
}

/// A finished job, and its detections.
async fn job(
    db: &Db,
    at: i64,
    verdict: &str,
    code: Option<&str>,
    agent: Option<i64>,
    hits: &[(&str, &str)],
) {
    let id = new_id();
    // Integers go in as text: SQLite stores them as numbers in BIGINT columns.
    sqlx::query(db.sql(
        "INSERT INTO scan_jobs (id, kind, status, verdict, target, endpoint_id, submitted_at, \
         finished_at, files_scanned, error_code, agent_id) VALUES (?, 'PATH', 'FINISHED', ?, ?, ?, ?, ?, ?, ?, ?)",
    ))
    .bind(&id)
    .bind(verdict)
    .bind("/data/secret-folder")
    .bind(agent.is_none().then_some(1_i64))
    .bind(at)
    .bind(at)
    .bind(10_i64)
    .bind(code)
    .bind(agent)
    .execute(db.pool())
    .await
    .expect("job");
    for (path, sig) in hits {
        sqlx::query(db.sql(
            "INSERT INTO detections (job_id, found_at, path, signature, kind, endpoint_id, agent_id) \
             VALUES (?, ?, ?, ?, 'PATH', ?, ?)",
        ))
        .bind(&id)
        .bind(at)
        .bind(*path)
        .bind(*sig)
        .bind(agent.is_none().then_some(1_i64))
        .bind(agent)
        .execute(db.pool())
        .await
        .expect("detection");
    }
}

async fn change(db: &Db, at: i64, event: &str, subject: &str) {
    db.record_health_event(&HealthEvent {
        at,
        event: event.into(),
        key: format!("k:{subject}"),
        subject: subject.into(),
        detail: "detail".into(),
    })
    .await
    .expect("event");
}

#[tokio::test]
async fn digest_content_for_a_seeded_database() {
    let (_app, st) = app(&[]).await;
    let db = &st.db;
    let now = now_ms();
    // Two agents: one offline, one online but outdated with old signatures.
    let (pi, _) = db.create_agent("pi", "admin").await.expect("agent");
    let (nas, _) = db.create_agent("nas", "admin").await.expect("agent");
    exec(
        db,
        "UPDATE agents SET last_seen_at = ?, version = ? WHERE id = ?",
        vec![s(now - 2 * HOUR), s(palisade::VERSION), s(pi.id)],
    )
    .await;
    exec(
        db,
        "UPDATE agents SET last_seen_at = ?, version = '0.0.1', clamd_version = 'ClamAV 1.4.0/27000/Thu Nov 12 09:00:00 2026' WHERE id = ?",
        vec![s(now), s(nas.id)],
    )
    .await;
    job(
        db,
        now - DAY,
        "VIRUS_FOUND",
        None,
        None,
        &[("/data/x.exe", "Win.Test.A")],
    )
    .await;
    job(
        db,
        now - 2 * DAY,
        "VIRUS_FOUND",
        None,
        Some(nas.id),
        &[
            ("/srv/a/y.doc", "Win.Test.A"),
            ("/srv/a/z.pdf", "Pdf.Test.B"),
        ],
    )
    .await;
    job(
        db,
        now - 3 * DAY,
        "ERROR",
        Some("CLAMD_UNAVAILABLE"),
        None,
        &[],
    )
    .await;
    job(db, now - 3 * DAY, "OK", None, None, &[]).await;
    // Outside the week: not counted.
    job(
        db,
        now - 9 * DAY,
        "VIRUS_FOUND",
        None,
        None,
        &[("/old/q.exe", "Old.Sig")],
    )
    .await;
    // A daily schedule that has not run for three days.
    let sc = db
        .create_schedule(palisade::db::schedules::NewSchedule {
            name: "Nightly",
            cron: "0 2 * * *",
            paths: &["/data".to_owned()],
            endpoint_id: None,
            agent_id: None,
            eicar_check: false,
            exclusions: &[],
            window: None,
            time_zone: Some("UTC"),
            skip_unchanged: false,
        })
        .await
        .expect("schedule");
    exec(
        db,
        "UPDATE scan_schedules SET created_at = ?, last_run_at = ? WHERE id = ?",
        vec![s(now - 30 * DAY), s(now - 3 * DAY - HOUR), s(&sc.id)],
    )
    .await;
    change(db, now - 2 * HOUR, "health.agent_offline", "pi").await;
    change(db, now - 5 * HOUR, "health.clamd_down", "default").await;
    change(db, now - 4 * HOUR, "health.clamd_up", "default").await;
    change(db, now - 8 * DAY, "health.clamd_down", "old").await;

    let row = db.digest_settings().await.expect("row");
    let settings = palisade::digest::effective(&st.cfg, &row);
    let d = palisade::digest::build(&st, &settings, now, "manual").await;
    let j = serde_json::to_value(&d).expect("json");
    assert_eq!(j["event"], "digest.weekly");
    assert_eq!(j["trigger"], "manual");
    assert_eq!(j["scans"]["total"], 4);
    assert_eq!(j["scans"]["withDetections"], 2);
    assert_eq!(j["scans"]["failed"], 1);
    assert_eq!(j["scans"]["filesScanned"], 40);
    assert_eq!(j["detections"]["total"], 3);
    assert_eq!(j["detections"]["byHost"][0]["name"], "agent: nas");
    assert_eq!(j["detections"]["byHost"][0]["count"], 2);
    assert_eq!(j["detections"]["byHost"][1]["name"], "default");
    assert_eq!(j["detections"]["topSignatures"][0]["name"], "Win.Test.A");
    assert_eq!(j["detections"]["topSignatures"][0]["count"], 2);
    assert_eq!(j["failedJobs"]["total"], 1);
    assert_eq!(j["failedJobs"]["byReason"][0]["name"], "CLAMD_UNAVAILABLE");
    let hosts = j["hosts"].as_array().expect("hosts");
    assert!(
        hosts
            .iter()
            .any(|h| h["name"] == "pi" && h["state"] == "offline"),
        "{hosts:?}"
    );
    assert!(
        hosts
            .iter()
            .any(|h| h["name"] == "nas" && h["state"] == "outdated"),
        "{hosts:?}"
    );
    let sigs = j["signatures"].as_array().expect("sigs");
    assert!(
        sigs.iter()
            .any(|x| x["host"] == "agent: nas" && x["level"] == "fail"),
        "{sigs:?}"
    );
    assert_eq!(j["missedSchedules"][0]["schedule"], "Nightly");
    assert_eq!(j["healthChanges"]["problems"], 2);
    assert_eq!(j["healthChanges"]["recoveries"], 1);
    assert!(
        j["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|c| c["kind"] == "agent" && c["level"] == "fail")
    );
    assert!(j.get("text").is_some_and(|t| t.is_string()));
    // No file paths or scan targets anywhere: only counts, names and reasons.
    let raw = j.to_string();
    for p in ["/data/x.exe", "/srv/a", "secret-folder", "/old/"] {
        assert!(!raw.contains(p), "{p} leaked into the digest");
    }
    let text = &d.text;
    assert!(
        text.starts_with("**Palisade weekly digest (sent by hand)**"),
        "{text}"
    );
    assert!(
        text.contains("Scans: 4 (2 with detections, 1 failed), 40 files scanned"),
        "{text}"
    );
    assert!(
        text.contains("- by host: `agent: nas` 2, `default` 1"),
        "{text}"
    );
    assert!(text.contains("`pi`: Offline since"), "{text}");
    assert!(text.contains("`nas`: Runs v0.0.1"), "{text}");
    assert!(
        text.contains("Failed jobs: 1 (CLAMD_UNAVAILABLE 1)"),
        "{text}"
    );
    assert!(text.contains("- `Nightly`: expected "), "{text}");
    assert!(
        text.contains("Health changes: 2 problem(s), 1 recover(ies)"),
        "{text}"
    );
}

/// An app's detection as the shared clamd listener stores it: kind APP, the
/// app's name as the job's target, the endpoint that scanned it.
async fn app_detection(db: &Db, at: i64, app: &str, sig: &str) {
    let id = new_id();
    sqlx::query(db.sql(
        "INSERT INTO scan_jobs (id, kind, status, verdict, target, endpoint_id, submitted_at, \
         finished_at, files_scanned) VALUES (?, 'APP', 'FINISHED', 'VIRUS_FOUND', ?, 1, ?, ?, 1)",
    ))
    .bind(&id)
    .bind(app)
    .bind(at)
    .bind(at)
    .execute(db.pool())
    .await
    .expect("job");
    sqlx::query(db.sql(
        "INSERT INTO detections (job_id, found_at, path, signature, kind, endpoint_id, agent_id) \
         VALUES (?, ?, ?, ?, 'APP', 1, NULL)",
    ))
    .bind(&id)
    .bind(at)
    .bind(format!("app:{app}"))
    .bind(sig)
    .execute(db.pool())
    .await
    .expect("detection");
}

#[tokio::test]
async fn digest_counts_app_detections_per_app_not_per_host() {
    let (_app, st) = app(&[]).await;
    let db = &st.db;
    let now = now_ms();
    job(
        db,
        now - DAY,
        "VIRUS_FOUND",
        None,
        None,
        &[("/data/x.exe", "Win.Test.A")],
    )
    .await;
    app_detection(db, now - DAY, "billing", "Eicar-Signature").await;
    app_detection(db, now - 2 * DAY, "billing", "Eicar-Signature").await;
    app_detection(db, now - 3 * DAY, "wiki", "Win.Test.A").await;
    // Outside the week: not counted.
    app_detection(db, now - 9 * DAY, "old-app", "Old.Sig").await;

    let row = db.digest_settings().await.expect("row");
    let settings = palisade::digest::effective(&st.cfg, &row);
    let d = palisade::digest::build(&st, &settings, now, "manual").await;
    let j = serde_json::to_value(&d).expect("json");
    assert_eq!(j["detections"]["total"], 4);
    let hosts = j["detections"]["byHost"].as_array().expect("hosts");
    assert_eq!(hosts.len(), 1, "{hosts:?}");
    assert_eq!(hosts[0]["name"], "default");
    assert_eq!(hosts[0]["count"], 1);
    assert_eq!(j["detections"]["byApp"][0]["name"], "billing");
    assert_eq!(j["detections"]["byApp"][0]["count"], 2);
    assert_eq!(j["detections"]["byApp"][1]["name"], "wiki");
    assert_eq!(j["detections"]["byApp"][1]["count"], 1);
    assert_eq!(j["detections"]["byApp"].as_array().map(Vec::len), Some(2));
    assert!(d.text.contains("- by host: `default` 1\n"), "{}", d.text);
    assert!(
        d.text.contains("- by app: `billing` 2, `wiki` 1"),
        "{}",
        d.text
    );
}

#[tokio::test]
async fn send_now_goes_only_to_destinations_with_service_health() {
    let (p1, mut rx1) = receiver().await;
    let (p2, mut rx2) = receiver().await;
    let (_app, st) = app(&[]).await;
    add_dest(&st, "health", p1, true).await;
    add_dest(&st, "scans-only", p2, false).await;
    let out = palisade::digest::send_now(&st).await;
    assert_eq!(out.dests, 1);
    assert_eq!(out.delivered, 1, "{out:?}");
    let (head, body) = tokio::time::timeout(Duration::from_secs(5), rx1.recv())
        .await
        .expect("in time")
        .expect("seen");
    assert!(head.starts_with("post /health"));
    assert_eq!(body["event"], "digest.weekly");
    assert_eq!(body["trigger"], "manual");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(drain(&mut rx2).is_empty());
    // The delivery shows as the destination's last one.
    let id = st.notifier.summary_dests()[0].id.clone();
    assert!(st.notifier.last_for(&id).is_some_and(|d| d.ok));
}

/// 2026-12-14 is a Monday. The digest is Monday 08:00 in Europe/Berlin (07:00Z in winter).
fn ts(s: &str) -> i64 {
    palisade::timefmt::parse_rfc3339(s).expect("time")
}

async fn enable(st: &AppState, day: u8, hour: u8, zone: &str) {
    let mut row = st.db.digest_settings().await.expect("row");
    row.enabled = true;
    row.day = day;
    row.hour = hour;
    row.time_zone = Some(zone.into());
    st.db
        .save_digest_settings(&row, None, "test")
        .await
        .expect("save");
}

#[tokio::test]
async fn schedule_sends_once_and_a_restart_never_sends_again() {
    let (port, mut rx) = receiver().await;
    let (url, key) = (sqlite_file(), key_file());
    let (_app, st) = app_on(Db::open(&url, 2).await.expect("db"), &key, &[]).await;
    add_dest(&st, "hook", port, true).await;
    enable(&st, 1, 8, "Europe/Berlin").await;

    // Turned on on a Wednesday: nothing goes out at once, not even for last Monday.
    let wed = ts("2026-12-09T12:00:00Z");
    assert_eq!(
        palisade::digest::tick_at(&st, wed).await.expect("tick"),
        Tick::Rebased
    );
    assert_eq!(
        palisade::digest::tick_at(&st, wed + MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    // Monday 07:59Z is still before 08:00 Berlin; 08:00 Berlin sends.
    let mon = ts("2026-12-14T07:00:00Z");
    assert_eq!(
        palisade::digest::tick_at(&st, mon - MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    match palisade::digest::tick_at(&st, mon + 30_000)
        .await
        .expect("tick")
    {
        Tick::Sent(o) => assert_eq!((o.dests, o.delivered), (1, 1), "{o:?}"),
        other => panic!("expected a send, got {other:?}"),
    }
    assert_eq!(
        palisade::digest::tick_at(&st, mon + MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    let row = st.db.digest_settings().await.expect("row");
    assert_eq!(row.last_slot, Some(mon));
    assert_eq!(row.last_sent_at, Some(mon + 30_000));
    assert!(
        row.last_result
            .as_deref()
            .is_some_and(|r| r.contains("1 of 1"))
    );

    // A restart a few minutes later: a new process on the same database sends nothing.
    drop(st);
    let (_app, st) = app_on(Db::open(&url, 2).await.expect("db"), &key, &[]).await;
    assert_eq!(
        palisade::digest::tick_at(&st, mon + 5 * MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );

    // Down for three weeks: one catch-up digest at start, not three.
    let back = mon + 21 * DAY + 3 * HOUR;
    assert!(matches!(
        palisade::digest::tick_at(&st, back).await.expect("tick"),
        Tick::Sent(_)
    ));
    assert_eq!(
        palisade::digest::tick_at(&st, back + MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    assert_eq!(
        palisade::digest::tick_at(&st, back + DAY)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let seen = drain(&mut rx);
    assert_eq!(seen.len(), 2, "one scheduled, one catch-up");
    assert!(seen.iter().all(|(_, b)| b["trigger"] == "schedule"));

    // Changing the schedule never sends at once either.
    enable(&st, 2, 6, "UTC").await;
    let later = back + 2 * DAY;
    assert_eq!(
        palisade::digest::tick_at(&st, later).await.expect("tick"),
        Tick::Rebased
    );
    assert_eq!(
        palisade::digest::tick_at(&st, later + MIN)
            .await
            .expect("tick"),
        Tick::Waiting
    );
    // Off: nothing, and on again starts from the next time.
    let mut row = st.db.digest_settings().await.expect("row");
    row.enabled = false;
    st.db
        .save_digest_settings(&row, None, "t")
        .await
        .expect("off");
    assert_eq!(
        palisade::digest::tick_at(&st, later + 7 * DAY)
            .await
            .expect("tick"),
        Tick::Off
    );
    enable(&st, 2, 6, "UTC").await;
    assert_eq!(
        palisade::digest::tick_at(&st, later + 7 * DAY + MIN)
            .await
            .expect("tick"),
        Tick::Rebased
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(drain(&mut rx).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn instances_sharing_a_database_send_once() {
    let (port, mut rx) = receiver().await;
    let (url, key) = (sqlite_file(), key_file());
    let (_a, a) = app_on(Db::open(&url, 2).await.expect("db"), &key, &[]).await;
    add_dest(&a, "hook", port, true).await;
    let (_b, b) = app_on(Db::open(&url, 2).await.expect("db"), &key, &[]).await;
    palisade::webhook::reload(&b).await;
    let (_c, c) = app_on(Db::open(&url, 2).await.expect("db"), &key, &[]).await;
    palisade::webhook::reload(&c).await;
    enable(&a, 1, 8, "UTC").await;
    let mon = ts("2026-12-14T08:00:00Z");
    palisade::digest::tick_at(&a, mon - DAY)
        .await
        .expect("rebase");
    let now = mon + 10_000;
    let (ra, rb, rc) = tokio::join!(
        palisade::digest::tick_at(&a, now),
        palisade::digest::tick_at(&b, now),
        palisade::digest::tick_at(&c, now)
    );
    let results = [ra.expect("a"), rb.expect("b"), rc.expect("c")];
    let sent = results
        .iter()
        .filter(|r| matches!(r, Tick::Sent(_)))
        .count();
    assert_eq!(sent, 1, "{results:?}");
    assert!(
        results
            .iter()
            .all(|r| matches!(r, Tick::Sent(_) | Tick::Taken | Tick::Waiting))
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(drain(&mut rx).len(), 1);
}

// ---- UI ----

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

async fn post(app: &Router, uri: &str, body: &str, cookie: &str) -> axum::response::Response {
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
}

#[tokio::test]
async fn settings_card_saves_respects_env_locks_and_sends_now() {
    let (port, mut rx) = receiver().await;
    let (app, st) = app(&["--digest-hour", "6"]).await;
    let (c, csrf) = session(&st, "admin", Role::Admin).await;
    let (status, html) = get(&app, "/admin/integrations", &c).await;
    assert_eq!(status, StatusCode::OK);
    assert!(html.contains("Weekly digest") && html.contains("Send a digest now"));
    assert!(
        html.contains("DIGEST_HOUR"),
        "the pinned field shows its lock"
    );
    // No destination yet: send now explains instead of sending.
    let r = post(
        &app,
        "/admin/integrations/digest/send",
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let (_, html) = get(&app, "/admin/integrations", &c).await;
    assert!(
        html.contains("No destination sends service health"),
        "{html}"
    );

    // Saving needs a fresh "Confirm it's you", like the destinations it goes to.
    assert!(html.contains("changing alert destinations or the weekly digest"));
    let r = post(
        &app,
        "/admin/integrations/digest",
        &format!("_csrf={csrf}&enabled=1&day=5&hour=20&zone=Asia%2FTokyo"),
        &c,
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    assert!(!st.db.digest_settings().await.expect("row").enabled);
    let (_, html) = get(&app, "/admin/integrations", &c).await;
    assert!(html.contains("Confirm it&#39;s you first"), "{html}");
    let pw_enc: String = pw()
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    let r = post(
        &app,
        "/account/confirm",
        &format!("_csrf={csrf}&next=/admin/integrations&proof={pw_enc}"),
        &c,
    )
    .await;
    assert_eq!(r.headers()[header::LOCATION], "/admin/integrations");

    // Save: on, Friday, hour 20 (ignored: DIGEST_HOUR wins), Asia/Tokyo.
    let r = post(
        &app,
        "/admin/integrations/digest",
        &format!("_csrf={csrf}&enabled=1&day=5&hour=20&zone=Asia%2FTokyo"),
        &c,
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let row = st.db.digest_settings().await.expect("row");
    assert!(row.enabled);
    assert_eq!(
        (row.day, row.hour),
        (5, 8),
        "the locked hour keeps its stored value"
    );
    assert_eq!(row.time_zone.as_deref(), Some("Asia/Tokyo"));
    assert_eq!(row.schedule_key.as_deref(), Some("5 6 Asia/Tokyo"));
    let (_, html) = get(&app, "/admin/integrations", &c).await;
    assert!(html.contains("06:00 (Asia/Tokyo)"), "{html}");
    // A bad zone is refused and changes nothing.
    post(
        &app,
        "/admin/integrations/digest",
        &format!("_csrf={csrf}&enabled=1&day=5&zone=Mars%2FBase"),
        &c,
    )
    .await;
    let (status, html) = get(&app, "/admin/integrations", &c).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("unknown time zone"));
    assert_eq!(
        st.db
            .digest_settings()
            .await
            .expect("row")
            .time_zone
            .as_deref(),
        Some("Asia/Tokyo")
    );

    // Send now goes out and is audited; the schedule is untouched.
    add_dest(&st, "hook", port, true).await;
    let before = st.db.digest_settings().await.expect("row");
    let r = post(
        &app,
        "/admin/integrations/digest/send",
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let (_, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("in time")
        .expect("seen");
    assert_eq!(body["trigger"], "manual");
    let (_, html) = get(&app, "/admin/integrations", &c).await;
    assert!(html.contains("Digest sent. Delivered to 1 of 1"), "{html}");
    let after = st.db.digest_settings().await.expect("row");
    assert_eq!(before.last_slot, after.last_slot);
    assert_eq!(after.last_sent_at, None);
    assert!(
        !st.db
            .audit_by_action("DIGEST_SEND_NOW", 10)
            .await
            .expect("audit")
            .is_empty()
    );

    // Operators and viewers cannot change it or send it.
    let (oc, ocsrf) = session(&st, "op", Role::Operator).await;
    let r = post(
        &app,
        "/admin/integrations/digest",
        &format!("_csrf={ocsrf}&day=1&hour=1"),
        &oc,
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let r = post(
        &app,
        "/admin/integrations/digest/send",
        &format!("_csrf={ocsrf}"),
        &oc,
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    // A missing CSRF token is refused.
    let r = post(
        &app,
        "/admin/integrations/digest",
        "enabled=1&day=1&hour=1",
        &c,
    )
    .await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

// ---- since your last visit ----

#[tokio::test]
async fn since_last_visit_panel_counts_respects_roles_and_dismisses() {
    let (app, st) = app(&[]).await;
    let now = now_ms();
    // First visit ever: nothing to compare with, no panel.
    let (nc, _) = session(&st, "newbie", Role::Viewer).await;
    let (_, html) = get(&app, "/dashboard", &nc).await;
    assert!(!html.contains("Since your last visit"));
    let (vc, vcsrf) = session(&st, "viewer", Role::Viewer).await;
    let (oc, _) = session(&st, "operator", Role::Operator).await;
    // Both were last here three hours ago.
    for name in ["viewer", "operator"] {
        let u = st.db.user_by_username(name).await.expect("q").expect("u");
        exec(
            &st.db,
            "UPDATE users SET visit_seen_at = ?, visit_prev_at = NULL WHERE id = ?",
            vec![s(now - 3 * HOUR), s(&u.id)],
        )
        .await;
    }
    let (pi, _) = st.db.create_agent("pi", "admin").await.expect("agent");
    job(
        &st.db,
        now - HOUR,
        "VIRUS_FOUND",
        None,
        None,
        &[("/a/b", "Sig.A"), ("/a/c", "Sig.B")],
    )
    .await;
    job(
        &st.db,
        now - HOUR,
        "ERROR",
        Some("CLAMD_UNAVAILABLE"),
        None,
        &[],
    )
    .await;
    // Before the last visit: not counted.
    job(
        &st.db,
        now - 5 * HOUR,
        "VIRUS_FOUND",
        None,
        None,
        &[("/a/d", "Sig.C")],
    )
    .await;
    change(&st.db, now - 2 * HOUR, "health.agent_offline", &pi.name).await;
    change(&st.db, now - 2 * HOUR, "health.clamd_down", "default").await;
    change(&st.db, now - HOUR, "health.clamd_up", "default").await;

    // The panel is a new visit for the server too: the extractor starts it.
    let (_, html) = get(&app, "/dashboard", &vc).await;
    assert!(html.contains("Since your last visit"), "{html}");
    let i = html.find("Since your last visit").expect("panel");
    let panel = &html[i..html[i..].find("</section>").map_or(html.len(), |e| i + e)];
    assert!(
        panel.contains("<strong class=\"num\">2</strong> new detections"),
        "{panel}"
    );
    assert!(
        panel.contains("<strong class=\"num\">1</strong> failed jobs"),
        "{panel}"
    );
    assert!(
        panel.contains("Went offline: <strong>pi</strong>"),
        "{panel}"
    );
    assert!(panel.contains("Scanner answers again"), "{panel}");
    // Viewers see the counts but no links to pages they cannot open.
    assert!(
        !panel.contains("href=\"/detections\"") && !panel.contains("/jobs?"),
        "{panel}"
    );
    let (_, html) = get(&app, "/dashboard", &oc).await;
    let i = html.find("Since your last visit").expect("panel");
    let panel = &html[i..html[i..].find("</section>").map_or(html.len(), |e| i + e)];
    assert!(panel.contains("href=\"/detections\""), "{panel}");
    assert!(panel.contains("href=\"/jobs?verdict=ERROR\""), "{panel}");
    // Background refreshes do not render or start it.
    let res = app
        .clone()
        .oneshot(
            Request::get("/dashboard")
                .header(header::COOKIE, &oc)
                .header("x-palisade-refresh", "1")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    assert!(!String::from_utf8_lossy(&b).contains("Since your last visit"));

    // Dismiss: gone until the next visit, and only for this user.
    let r = post(
        &app,
        "/dashboard/since/dismiss",
        &format!("_csrf={vcsrf}"),
        &vc,
    )
    .await;
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    let (_, html) = get(&app, "/dashboard", &vc).await;
    assert!(!html.contains("Since your last visit"));
    let (_, html) = get(&app, "/dashboard", &oc).await;
    assert!(html.contains("Since your last visit"));
    // Without a CSRF token nothing changes.
    let r = post(&app, "/dashboard/since/dismiss", "", &oc).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

// ---- every database backend ----

/// Tests share the external databases; open them one at a time.
static OPEN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn databases() -> Vec<Db> {
    let mut urls = vec![sqlite_file()];
    if let Ok(extra) = std::env::var("TEST_DATABASE_URLS") {
        urls.extend(
            extra
                .split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(String::from),
        );
    }
    let mut out = Vec::new();
    for url in urls {
        out.push(
            Db::open(&url, 4)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", palisade::db::redact_url(&url))),
        );
    }
    out
}

#[tokio::test]
async fn visit_writes_are_throttled_and_start_new_visits_after_a_gap() {
    let _g = OPEN.lock().await;
    for db in databases().await {
        let kind = db.kind();
        let u = db
            .create_user(&format!("v{}", &new_id()[..12]), "!", Role::Viewer, false)
            .await
            .expect("user");
        let (gap, throttle) = (30 * MIN, 5 * MIN);
        let t0 = 1_800_000_000_000;
        assert!(
            db.touch_visit(&u.id, t0, gap, throttle)
                .await
                .expect("first")
        );
        let v = db.visit(&u.id).await.expect("v");
        assert_eq!((v.seen_at, v.prev_at), (Some(t0), None), "{kind:?}");
        // Within the throttle: no write.
        assert!(
            !db.touch_visit(&u.id, t0 + MIN, gap, throttle)
                .await
                .expect("t"),
            "{kind:?}"
        );
        // Past it, same visit: seen moves, the comparison point does not.
        assert!(
            db.touch_visit(&u.id, t0 + 6 * MIN, gap, throttle)
                .await
                .expect("t")
        );
        let v = db.visit(&u.id).await.expect("v");
        assert_eq!(
            (v.seen_at, v.prev_at),
            (Some(t0 + 6 * MIN), None),
            "{kind:?}"
        );
        // Back after a long gap: a new visit compares against the end of the last one.
        assert!(
            db.touch_visit(&u.id, t0 + 3 * HOUR, gap, throttle)
                .await
                .expect("t")
        );
        let v = db.visit(&u.id).await.expect("v");
        assert_eq!(
            (v.seen_at, v.prev_at),
            (Some(t0 + 3 * HOUR), Some(t0 + 6 * MIN)),
            "{kind:?}"
        );
        // Later in that visit the comparison point stays.
        assert!(
            db.touch_visit(&u.id, t0 + 3 * HOUR + 10 * MIN, gap, throttle)
                .await
                .expect("t")
        );
        assert_eq!(
            db.visit(&u.id).await.expect("v").prev_at,
            Some(t0 + 6 * MIN),
            "{kind:?}"
        );
        db.dismiss_visit(&u.id).await.expect("dismiss");
        assert_eq!(db.visit(&u.id).await.expect("v").prev_at, None, "{kind:?}");
        db.delete_user(&u.id).await.expect("cleanup");
        db.close().await;
    }
}

#[tokio::test]
async fn digest_claim_and_health_events_on_every_backend() {
    let _g = OPEN.lock().await;
    for db in databases().await {
        let kind = db.kind();
        // Start from the defaults: external databases outlive a run.
        let mut row = palisade::db::digest::DigestRow::default();
        db.save_digest_settings(&row, Some((None, None)), "t")
            .await
            .expect("reset");
        row.enabled = true;
        row.time_zone = Some("Europe/Berlin".into());
        db.save_digest_settings(&row, Some((Some("1 8 Europe/Berlin"), Some(10))), "t")
            .await
            .expect("save");
        let got = db.digest_settings().await.expect("row");
        assert!(got.enabled, "{kind:?}");
        assert_eq!(got.last_slot, Some(10), "{kind:?}");
        assert!(
            !db.claim_digest("1 8 Europe/Berlin", 10).await.expect("c"),
            "{kind:?}"
        );
        assert!(
            db.claim_digest("1 8 Europe/Berlin", 20).await.expect("c"),
            "{kind:?}"
        );
        assert!(
            !db.claim_digest("1 8 Europe/Berlin", 20).await.expect("c"),
            "{kind:?}"
        );
        db.set_digest_result(30, "Delivered to 1 of 1 destination(s).")
            .await
            .expect("result");
        assert_eq!(
            db.digest_settings().await.expect("row").last_sent_at,
            Some(30)
        );
        assert!(
            db.rebase_digest(Some("2 9 UTC"), Some(5)).await.expect("r"),
            "{kind:?}"
        );
        assert!(
            !db.rebase_digest(Some("2 9 UTC"), Some(50))
                .await
                .expect("r"),
            "{kind:?}"
        );
        assert_eq!(db.digest_settings().await.expect("row").last_slot, Some(5));
        db.save_digest_settings(
            &palisade::db::digest::DigestRow::default(),
            Some((None, None)),
            "t",
        )
        .await
        .expect("reset");

        let base = 1_700_000_000_000 + i64::from(rand_u16()) * 1000;
        let subject = new_id();
        for (i, ev) in ["health.agent_offline", "health.agent_online"]
            .iter()
            .enumerate()
        {
            db.record_health_event(&HealthEvent {
                at: base + i64::try_from(i).expect("i"),
                event: (*ev).into(),
                key: format!("agent:{subject}"),
                subject: subject.clone(),
                detail: "x".repeat(900),
            })
            .await
            .expect("record");
        }
        let got: Vec<_> = db
            .health_events_since(base, 1000)
            .await
            .expect("events")
            .into_iter()
            .filter(|e| e.subject == subject)
            .collect();
        assert_eq!(got.len(), 2, "{kind:?}");
        assert_eq!(got[0].event, "health.agent_online", "newest first");
        assert_eq!(got[0].detail.len(), 500, "{kind:?}");
        db.prune_health_events(base + 1).await.expect("prune");
        assert_eq!(
            db.health_events_since(base, 1000)
                .await
                .expect("events")
                .iter()
                .filter(|e| e.subject == subject)
                .count(),
            1,
            "{kind:?}"
        );
        let _ = db.failed_job_reasons(0, 5).await.expect("reasons");
        db.close().await;
    }
}

fn rand_u16() -> u16 {
    let id = new_id();
    u16::from_str_radix(&id[id.len() - 4..], 16).unwrap_or(7)
}
