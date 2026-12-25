//! Settings saved in the UI apply at once, and changes that lower protection ask first.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use http_body_util::BodyExt;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::now_ms;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

mod common;

struct Site {
    app: Router,
    st: Arc<AppState>,
    cookie: String,
    csrf: String,
    password: String,
}

async fn site(extra: &[&str]) -> Site {
    let ep = format!("tcp://127.0.0.1:{}", common::fake_clamd().await);
    let mut args = vec!["palisade", "--clamd-endpoint", ep.as_str()];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let password = palisade::auth::token::random_secret();
    palisade::auth::bootstrap::ensure_admin(&db, &std::env::temp_dir(), Some(&password))
        .await
        .expect("bootstrap");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let admin = admin(&st).await;
    st.db
        .set_password(&admin.id, &admin.password_hash, false, false)
        .await
        .expect("clear");
    let (raw, s) = st
        .db
        .create_session(&admin.id, 12 * 3_600_000, None, None)
        .await
        .expect("session");
    Site {
        app: router(st.clone(), &cli.config),
        st,
        cookie: format!("palisade_session={raw}"),
        csrf: s.csrf_token,
        password,
    }
}

async fn admin(st: &AppState) -> palisade::db::users::User {
    st.db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin")
}

impl Site {
    async fn post(&self, uri: &str, origin: &str, fields: &str) -> (StatusCode, String) {
        let rows = self.st.db.list_settings().await.expect("rows");
        let body = format!(
            "_csrf={}&_revision={}&{fields}",
            self.csrf,
            palisade::db::settings::revision(&rows)
        );
        let req = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::HOST, "nas:8080")
            .header(header::ORIGIN, origin)
            .header(header::COOKIE, &self.cookie)
            .body(Body::from(body))
            .expect("req");
        let res = self.app.clone().oneshot(req).await.expect("res");
        let status = res.status();
        let b = res.into_body().collect().await.expect("body").to_bytes();
        (status, String::from_utf8_lossy(&b).into_owned())
    }

    async fn apply(&self, fields: &str) -> (StatusCode, String) {
        self.post("/admin/settings/apply", "https://nas:8080", fields)
            .await
    }

    async fn upload(&self, files: usize, size: usize) -> StatusCode {
        let mut b = format!(
            "--XX\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n{}\r\n",
            self.csrf
        );
        for i in 0..files {
            b.push_str(&format!(
                "--XX\r\nContent-Disposition: form-data; name=\"files\"; filename=\"f{i}\"\r\n\r\n{}\r\n",
                "a".repeat(size)
            ));
        }
        b.push_str("--XX--\r\n");
        let req = Request::post("/scan/upload")
            .header(header::CONTENT_TYPE, "multipart/form-data; boundary=XX")
            .header(header::CONTENT_LENGTH, b.len())
            .header(header::COOKIE, &self.cookie)
            .header("sec-fetch-site", "same-origin")
            .body(Body::from(b))
            .expect("req");
        self.app.clone().oneshot(req).await.expect("res").status()
    }
}

#[tokio::test]
async fn upload_limits_follow_the_settings() {
    let s = site(&[]).await;
    assert_eq!(s.upload(2, 10).await, StatusCode::SEE_OTHER);
    let (code, _) = s.apply("UPLOAD_MAX_FILES=1").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(s.upload(2, 10).await, StatusCode::BAD_REQUEST);
    // One file of 1 MB: anything past 2 MB is refused before it is read.
    let (code, page) = s
        .apply(&format!("CLAMD_MAX_STREAM_MB=1&_proof={}", s.password))
        .await;
    assert_eq!(code, StatusCode::OK, "{page}");
    assert_eq!(
        s.upload(1, 3 * 1024 * 1024).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    // And up again, past the limit the server started this test with.
    let (code, _) = s.apply("CLAMD_MAX_STREAM_MB=5").await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(s.upload(1, 3 * 1024 * 1024).await, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn erasing_history_needs_a_password_and_is_audited_with_both_values() {
    let s = site(&[]).await;
    let (code, page) = s
        .post(
            "/admin/settings/review",
            "https://nas:8080",
            "AUDIT_RETENTION_DAYS=1&SCAN_CONCURRENCY=4",
        )
        .await;
    assert_eq!(code, StatusCode::OK);
    assert!(page.contains("Older history is deleted for good"));
    assert!(page.contains("name=\"_proof\""));
    let (code, page) = s.apply("AUDIT_RETENTION_DAYS=1&SCAN_CONCURRENCY=4").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(page.contains("name=\"AUDIT_RETENTION_DAYS\" value=\"1\""));
    assert_eq!(s.st.live().audit_retention_days, 365);
    assert_eq!(
        s.st.live().scan_concurrency,
        2,
        "nothing of a refused form applies"
    );
    assert!(s.st.db.list_settings().await.expect("rows").is_empty());
    let (code, _) = s
        .apply(&format!(
            "AUDIT_RETENTION_DAYS=1&SCAN_CONCURRENCY=4&_proof={}",
            s.password
        ))
        .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(s.st.live().audit_retention_days, 1);
    let details: Vec<String> =
        s.st.db
            .recent_audit(20)
            .await
            .expect("audit")
            .into_iter()
            .filter(|a| a.action == "SETTINGS_UPDATE")
            .filter_map(|a| a.details)
            .collect();
    assert_eq!(details.len(), 2, "{details:?}");
    assert!(details.contains(&"AUDIT_RETENTION_DAYS: 365 -> 1".to_owned()));
    assert!(details.contains(&"SCAN_CONCURRENCY: 2 -> 4".to_owned()));
}

#[tokio::test]
async fn secure_cookies_cannot_lock_out_a_plain_http_site() {
    let s = site(&[]).await;
    let (code, page) = s
        .post(
            "/admin/settings/apply",
            "http://nas:8080",
            "COOKIE_SECURE=true",
        )
        .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(page.contains("would lock you out"));
    assert!(!s.st.live().cookie_secure);
    let (code, _) = s.apply("COOKIE_SECURE=true").await;
    assert_eq!(code, StatusCode::OK);
    assert!(s.st.live().cookie_secure);
    // Served over HTTPS it is always on, whatever is stored.
    let s = site(&["--tls-self-signed"]).await;
    assert!(s.st.live().cookie_secure);
    s.st.db
        .set_setting("COOKIE_SECURE", "false", None)
        .await
        .expect("set");
    assert!(palisade::settings::reload(&s.st).await);
    assert!(s.st.live().cookie_secure);
    let (_, page) = s.apply("COOKIE_SECURE=false").await;
    assert!(page.contains("Nothing changed."), "the field is locked");
}

#[tokio::test]
async fn a_shorter_session_limit_ends_older_sessions() {
    let s = site(&[]).await;
    let (code, _) = s.apply("SESSION_MAX_HOURS=2").await;
    assert_eq!(code, StatusCode::OK);
    let raw = s.cookie.trim_start_matches("palisade_session=");
    let (sess, _) =
        s.st.db
            .session_user(raw, 3_600_000, false)
            .await
            .expect("q")
            .expect("still signed in");
    assert_eq!(sess.expires_at, sess.created_at + 2 * 3_600_000);
    // A longer limit asks first and never extends a session that exists.
    let (code, _) = s.apply("SESSION_MAX_HOURS=24").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (code, _) = s
        .apply(&format!("SESSION_MAX_HOURS=24&_proof={}", s.password))
        .await;
    assert_eq!(code, StatusCode::OK);
    let (again, _) =
        s.st.db
            .session_user(raw, 3_600_000, false)
            .await
            .expect("q")
            .expect("still signed in");
    assert_eq!(again.expires_at, sess.expires_at);
    assert!(again.expires_at > now_ms());
}

/// A destination built at start follows a later change of the allowed networks.
#[tokio::test]
async fn alert_destinations_follow_the_allowed_networks() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/hook", l.local_addr().expect("addr"));
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let mut b = [0u8; 4096];
            let _ = c.read(&mut b).await;
            let _ = c
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await;
        }
    });
    let s = site(&["--webhook-url", &url]).await;
    assert!(s.st.notifier.test().await.is_err(), "loopback is refused");
    let (code, _) = s
        .apply(&format!(
            "WEBHOOK_ALLOWED_CIDRS=127.0.0.0/8&_proof={}",
            s.password
        ))
        .await;
    assert_eq!(code, StatusCode::OK);
    s.st.notifier.test().await.expect("allowed now");
    let (code, _) = s.apply("WEBHOOK_ALLOWED_CIDRS=").await;
    assert_eq!(code, StatusCode::OK);
    assert!(s.st.notifier.test().await.is_err(), "refused again");
}

/// Two servers on one database: the other one picks a change up on its next look.
#[tokio::test]
async fn a_change_saved_elsewhere_is_picked_up() {
    let s = site(&[]).await;
    s.st.db
        .set_setting("QUARANTINE_AUTO", "true", None)
        .await
        .expect("set");
    s.st.db
        .set_setting("MIRROR_CHECK", "false", None)
        .await
        .expect("set");
    assert!(!s.st.live().quarantine_auto);
    assert!(palisade::settings::reload(&s.st).await);
    assert!(s.st.live().quarantine_auto);
    assert!(!s.st.live().mirror_check);
}

#[tokio::test]
async fn waiting_tasks_notice_a_shorter_interval() {
    let s = site(&[]).await;
    let from = tokio::time::Instant::now();
    let st = s.st.clone();
    let every = |c: &palisade::config::Config| {
        (c.updates_check_minutes > 0).then(|| Duration::from_millis(c.updates_check_minutes * 60))
    };
    s.st.edit_live(|c| c.updates_check_minutes = 0);
    let mut waiting =
        tokio::spawn(async move { palisade::settings::sleep_since(&st, from, every).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut waiting)
            .await
            .is_err(),
        "off: waits"
    );
    s.st.edit_live(|c| c.updates_check_minutes = 1);
    tokio::time::timeout(Duration::from_secs(5), waiting)
        .await
        .expect("woke up")
        .expect("task");
}
