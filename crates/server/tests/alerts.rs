//! Alert destinations managed in Settings > Integrations: sealed storage, step-up,
//! environment precedence, live reload, address checks and "Send test".

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::alerts::{AlertDest, url_context};
use palisade::webhook::Event;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

/// Made per run, so no secret-looking literal sits in the source.
fn secret(tag: &str) -> String {
    format!("{tag}-{}", palisade::auth::token::random_secret())
}

async fn app(extra: &[&str]) -> (Router, Arc<AppState>) {
    let key = std::env::temp_dir().join(format!("palisade-alert-key-{}", palisade::db::new_id()));
    let key_s = key.to_str().expect("utf8").to_owned();
    let mut args = vec![
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--secret-key-file",
        &key_s,
    ];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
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
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    st.sealer
        .prepare(&st.db, &std::env::temp_dir(), false)
        .await
        .expect("key");
    palisade::webhook::reload(&st).await;
    palisade::webhook::spawn(st.clone());
    (router(st.clone(), &cli.config), st)
}

async fn admin_session(st: &AppState) -> (String, String) {
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    let (raw, s) = st
        .db
        .create_session(&admin.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn form(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "nas:8080")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_owned()))
        .expect("req")
}

async fn page(app: &Router, cookie: &str) -> (StatusCode, String) {
    let res = app
        .clone()
        .oneshot(
            Request::get("/admin/integrations")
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

/// Post a form and return the page it sends the browser back to.
async fn post(app: &Router, uri: &str, body: &str, cookie: &str) -> (StatusCode, String) {
    let res = app
        .clone()
        .oneshot(form(uri, body, cookie))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "POST {uri}");
    page(app, cookie).await
}

async fn confirm(app: &Router, cookie: &str, csrf: &str) {
    let res = app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={csrf}&next=/admin/integrations&proof={}", enc(pw())),
            cookie,
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/admin/integrations");
}

/// What a receiver saw: the request line and headers (lower-cased) and the JSON body.
type Seen = (String, serde_json::Value);

/// A tiny HTTP server that hands every request to the test and answers `status`.
async fn receiver(status: u16) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut b = [0u8; 1024];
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
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (port, rx)
}

async fn next(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>) -> Seen {
    tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("delivered in time")
        .expect("seen")
}

async fn nothing(rx: &mut tokio::sync::mpsc::UnboundedReceiver<Seen>) -> bool {
    tokio::time::timeout(Duration::from_millis(700), rx.recv())
        .await
        .is_err()
}

fn detection(endpoint: &str) -> Event {
    let mut d = std::collections::BTreeMap::new();
    d.insert(
        "/data/x.exe".to_owned(),
        vec!["Win.Trojan.Agent".to_owned()],
    );
    Event {
        event: "scan.finished",
        job_id: "j1".into(),
        kind: "PATH".into(),
        target: "/data".into(),
        endpoint: endpoint.into(),
        submitted_by: None,
        verdict: "VIRUS_FOUND".into(),
        found_viruses: vec!["Win.Trojan.Agent".into()],
        detections: d,
        files_scanned: 3,
        file_errors: 0,
        error_code: None,
        error: None,
        finished_at: String::new(),
    }
}

fn health(kind: &'static str) -> Event {
    Event {
        event: kind,
        verdict: "OK".into(),
        detections: Default::default(),
        found_viruses: Vec::new(),
        file_errors: 0,
        ..detection("nas")
    }
}

#[tokio::test]
async fn admin_adds_edits_tests_and_removes_a_sealed_destination() {
    let (p1, mut rx1) = receiver(204).await;
    let (p2, mut rx2) = receiver(200).await;
    let (app, st) = app(&["--webhook-allowed-cidrs", "127.0.0.1/32"]).await;
    let (c, csrf) = admin_session(&st).await;
    let path = secret("path");
    let token = secret("tok");
    let url = format!("http://127.0.0.1:{p1}/hook/{path}");
    let add = format!(
        "_csrf={csrf}&name=Phone&format=json&url={}&token={}&scans=1&intrusion=1&health=1&enabled=1",
        enc(&url),
        enc(&token)
    );

    // Step-up first: a session alone cannot add a destination.
    let (status, html) = post(&app, "/admin/integrations/alerts", &add, &c).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("you first, then try again"));
    assert_eq!(st.db.count_alert_dests().await.expect("n"), 0);

    confirm(&app, &c, &csrf).await;
    let (status, html) = post(&app, "/admin/integrations/alerts", &add, &c).await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Added Phone"));
    // Secrets are never rendered back.
    assert!(!html.contains(&path) && !html.contains(&token));
    assert!(html.contains("token set"));

    let rows = st.db.list_alert_dests().await.expect("rows");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.host, "127.0.0.1");
    assert!(row.url_sealed.starts_with("v1:") && !row.url_sealed.contains(&path));
    let t = row.token_sealed.as_deref().expect("token");
    assert!(t.starts_with("v1:") && !t.contains(&token));
    assert_eq!(
        st.sealer
            .open(&row.url_sealed, &url_context(&row.id))
            .expect("open"),
        url.as_bytes()
    );

    // Live: the next event goes there, with the token, without a restart.
    st.notifier.notify(detection("nas"));
    let (head, body) = next(&mut rx1).await;
    assert!(head.starts_with(&format!("post /hook/{}", path.to_ascii_lowercase())));
    assert!(head.contains(&format!(
        "authorization: bearer {}",
        token.to_ascii_lowercase()
    )));
    assert_eq!(body["verdict"], "VIRUS_FOUND");
    // Clean scans were not ticked.
    st.notifier.notify(Event {
        verdict: "OK".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        ..detection("nas")
    });
    assert!(nothing(&mut rx1).await);

    // Send test: one marked message, and the answer on the page.
    let (_, html) = post(
        &app,
        &format!("/admin/integrations/alerts/{}/test", row.id),
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert!(
        html.contains("Test message sent to Phone: HTTP 204."),
        "{html}"
    );
    let (_, body) = next(&mut rx1).await;
    assert_eq!(body["event"], "test");

    // Edit: a new URL on the same receiver applies to the next event; the token is kept.
    let url2 = format!("http://127.0.0.1:{p1}/second");
    let (status, html) = post(
        &app,
        &format!("/admin/integrations/alerts/{}", row.id),
        &format!(
            "_csrf={csrf}&name=Phone2&format=json&url={}&scans=1&clean=1&enabled=1",
            enc(&url2)
        ),
        &c,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Saved Phone2"));
    assert!(!html.contains("Its token was removed"));
    st.notifier.notify(health("clamd.down"));
    assert!(nothing(&mut rx1).await, "health was unticked");
    st.notifier.notify(detection("nas"));
    let (head, _) = next(&mut rx1).await;
    assert!(head.starts_with("post /second"));
    assert!(head.contains("authorization: bearer"), "token kept");

    // A URL on another receiver (here another port) does not get the stored token.
    let url3 = format!("http://127.0.0.1:{p2}/third");
    let (status, html) = post(
        &app,
        &format!("/admin/integrations/alerts/{}", row.id),
        &format!(
            "_csrf={csrf}&name=Phone2&format=json&url={}&scans=1&clean=1&enabled=1",
            enc(&url3)
        ),
        &c,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{html}");
    assert!(html.contains("Its token was removed"), "{html}");
    assert!(
        st.db
            .alert_dest(&row.id)
            .await
            .expect("q")
            .expect("row")
            .token_sealed
            .is_none()
    );
    st.notifier.notify(detection("nas"));
    let (head, _) = next(&mut rx2).await;
    assert!(head.starts_with("post /third"));
    assert!(
        !head.contains("authorization"),
        "the old token stays behind"
    );
    assert!(nothing(&mut rx1).await, "old URL no longer used");

    // Audit says what changed, never the secrets.
    let audit = st.db.recent_audit(20).await.expect("audit");
    let text: String = audit
        .iter()
        .map(|a| format!("{} {}\n", a.action, a.details.clone().unwrap_or_default()))
        .collect();
    assert!(text.contains("ALERT_DEST_CREATE") && text.contains("ALERT_DEST_UPDATE"));
    assert!(text.contains("URL replaced"));
    assert!(text.contains("token removed (the URL now points elsewhere)"));
    assert!(text.contains("ALERT_DEST_TEST"));
    assert!(!text.contains(&path) && !text.contains(&token));

    // Delete.
    let (_, html) = post(
        &app,
        &format!("/admin/integrations/alerts/{}/delete", row.id),
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert!(html.contains("Removed Phone2"));
    assert_eq!(st.db.count_alert_dests().await.expect("n"), 0);
    assert!(st.notifier.active().is_empty());
    st.notifier.notify(detection("nas"));
    assert!(nothing(&mut rx2).await);
}

#[tokio::test]
async fn edit_and_delete_need_step_up_too() {
    let (p, _rx) = receiver(204).await;
    let (app, st) = app(&["--webhook-allowed-cidrs", "127.0.0.1/32"]).await;
    let (c, csrf) = admin_session(&st).await;
    confirm(&app, &c, &csrf).await;
    post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=A&format=json&url={}&scans=1&enabled=1",
            enc(&format!("http://127.0.0.1:{p}/a"))
        ),
        &c,
    )
    .await;
    let id = st.db.list_alert_dests().await.expect("rows")[0].id.clone();
    // A second session of the same admin has not confirmed.
    let (c2, csrf2) = admin_session(&st).await;
    let (status, _) = post(
        &app,
        &format!("/admin/integrations/alerts/{id}"),
        &format!("_csrf={csrf2}&name=B&format=json&scans=1&enabled=1"),
        &c2,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = post(
        &app,
        &format!("/admin/integrations/alerts/{id}/delete"),
        &format!("_csrf={csrf2}"),
        &c2,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let row = st
        .db
        .alert_dest(&id)
        .await
        .expect("q")
        .expect("still there");
    assert_eq!(row.name, "A");
    // CSRF is still required.
    let res = app
        .clone()
        .oneshot(form(
            &format!("/admin/integrations/alerts/{id}/delete"),
            "_csrf=wrong",
            &c,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn environment_destinations_win_and_lock_the_form() {
    let (pe, mut rxe) = receiver(204).await;
    let (pu, mut rxu) = receiver(204).await;
    let env_path = secret("env");
    let env_url = format!("http://127.0.0.1:{pe}/{env_path}");
    let (app, st) = app(&[
        "--webhook-url",
        &env_url,
        "--webhook-allowed-cidrs",
        "127.0.0.1/32",
    ])
    .await;
    // A destination stored earlier, before WEBHOOK_URL was set.
    let id = palisade::db::new_id();
    let url = format!("http://127.0.0.1:{pu}/ui");
    st.db
        .create_alert_dest(&AlertDest {
            id: id.clone(),
            name: "Stored".into(),
            format: "json".into(),
            host: "127.0.0.1".into(),
            url_sealed: st
                .sealer
                .seal(url.as_bytes(), &url_context(&id))
                .expect("seal"),
            token_sealed: None,
            send_scans: true,
            send_clean: true,
            send_intrusion: true,
            send_health: true,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            updated_by: None,
        })
        .await
        .expect("insert");
    palisade::webhook::reload(&st).await;
    assert!(st.notifier.env_set());
    let active = st.notifier.active();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].source, palisade::webhook::Source::Env);

    let (c, csrf) = admin_session(&st).await;
    let (_, html) = page(&app, &c).await;
    assert!(html.contains("set by environment"));
    assert!(html.contains("not used while WEBHOOK_URL is set"));
    assert!(
        !html.contains("action=\"/admin/integrations/alerts\""),
        "no add form"
    );
    assert!(
        !html.contains(&format!("action=\"/admin/integrations/alerts/{id}\"")),
        "no edit form"
    );
    assert!(!html.contains(&env_path), "the env URL path stays secret");

    confirm(&app, &c, &csrf).await;
    let (status, html) = post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=X&format=json&url={}&scans=1&enabled=1",
            enc(&url)
        ),
        &c,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(html.contains("come from the environment"));
    let (status, _) = post(
        &app,
        &format!("/admin/integrations/alerts/{id}"),
        &format!("_csrf={csrf}&name=Changed&format=json&scans=1&enabled=1"),
        &c,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(st.db.count_alert_dests().await.expect("n"), 1);

    // Events go to the environment's destination only.
    st.notifier.notify(detection("nas"));
    let (head, _) = next(&mut rxe).await;
    assert!(head.starts_with(&format!("post /{}", env_path.to_ascii_lowercase())));
    assert!(nothing(&mut rxu).await);
    // The environment destination can still be tested.
    let (_, html) = post(
        &app,
        "/admin/integrations/alerts/env-1/test",
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert!(
        html.contains("Test message sent to WEBHOOK_URL #1: HTTP 204."),
        "{html}"
    );
}

#[tokio::test]
async fn ui_urls_get_the_same_address_checks_as_env_ones() {
    let (p, mut rx) = receiver(204).await;
    let (app, st) = app(&[]).await;
    let (c, csrf) = admin_session(&st).await;
    confirm(&app, &c, &csrf).await;
    let user_secret = secret("pw");
    for (url, want) in [
        (format!("http://127.0.0.1:{p}/x"), "not allowed"),
        (
            "http://169.254.169.254/latest/meta-data".to_owned(),
            "not allowed",
        ),
        ("http://[::1]:9/x".to_owned(), "not allowed"),
        ("ftp://example.com/x".to_owned(), "http or https"),
        (
            format!("https://u:{user_secret}@example.com/x"),
            "must not contain credentials",
        ),
        ("ntfy-without-topic".to_owned(), "not a valid URL"),
    ] {
        let (status, html) = post(
            &app,
            "/admin/integrations/alerts",
            &format!(
                "_csrf={csrf}&name=X&format=json&url={}&scans=1&enabled=1",
                enc(&url)
            ),
            &c,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url}");
        assert!(html.contains(want), "{url}: {html}");
        assert!(!html.contains(&user_secret));
    }
    // Kind-specific rules apply too.
    let (_, html) = post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=G&format=gotify&url={}&scans=1&enabled=1",
            enc("https://gotify.example/")
        ),
        &c,
    )
    .await;
    assert!(html.contains("Gotify URL needs"));
    let (_, html) = post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=D&format=discord&url={}&token=abc&scans=1&enabled=1",
            enc("https://discord.com/api/webhooks/1/x")
        ),
        &c,
    )
    .await;
    assert!(html.contains("leave the token empty"));
    assert_eq!(st.db.count_alert_dests().await.expect("n"), 0);

    // A row that skipped the save check (e.g. stored before the allowlist
    // shrank) is still refused when sending.
    let id = palisade::db::new_id();
    let url = format!("http://127.0.0.1:{p}/x");
    st.db
        .create_alert_dest(&AlertDest {
            id: id.clone(),
            name: "Loopback".into(),
            format: "json".into(),
            host: "127.0.0.1".into(),
            url_sealed: st
                .sealer
                .seal(url.as_bytes(), &url_context(&id))
                .expect("seal"),
            token_sealed: None,
            send_scans: true,
            send_clean: true,
            send_intrusion: true,
            send_health: true,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            updated_by: None,
        })
        .await
        .expect("insert");
    palisade::webhook::reload(&st).await;
    let (_, r) = st.notifier.test_one(&id).await.expect("found");
    assert!(r.expect_err("blocked").contains("not allowed"));
    st.notifier.notify(detection("nas"));
    assert!(
        nothing(&mut rx).await,
        "never reached the loopback receiver"
    );
}

#[tokio::test]
async fn test_send_shows_failures_and_is_rate_limited() {
    let (p, _rx) = receiver(404).await;
    let (app, st) = app(&["--webhook-allowed-cidrs", "127.0.0.1/32"]).await;
    let (c, csrf) = admin_session(&st).await;
    confirm(&app, &c, &csrf).await;
    post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=Gone&format=json&url={}&scans=1&enabled=1",
            enc(&format!("http://127.0.0.1:{p}/missing"))
        ),
        &c,
    )
    .await;
    let id = st.db.list_alert_dests().await.expect("rows")[0].id.clone();
    let uri = format!("/admin/integrations/alerts/{id}/test");
    let (status, html) = post(&app, &uri, &format!("_csrf={csrf}"), &c).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        html.contains("Test message to Gone failed: HTTP 404"),
        "{html}"
    );
    assert!(st.notifier.last_for(&id).is_some_and(|d| !d.ok));
    for _ in 0..4 {
        post(&app, &uri, &format!("_csrf={csrf}"), &c).await;
    }
    let (_, html) = post(&app, &uri, &format!("_csrf={csrf}"), &c).await;
    assert!(html.contains("Too many test messages"), "{html}");
    let (_, html) = post(
        &app,
        "/admin/integrations/alerts/nope/test",
        &format!("_csrf={csrf}"),
        &c,
    )
    .await;
    assert!(html.contains("Too many test messages") || html.contains("No such destination"));
}

#[tokio::test]
async fn new_event_kinds_reach_destinations_by_default() {
    let (p, mut rx) = receiver(204).await;
    let (app, st) = app(&["--webhook-allowed-cidrs", "127.0.0.1/32"]).await;
    let (c, csrf) = admin_session(&st).await;
    confirm(&app, &c, &csrf).await;
    // The add form ticks everything but clean scans.
    post(
        &app,
        "/admin/integrations/alerts",
        &format!(
            "_csrf={csrf}&name=All&format=ntfy&url={}&scans=1&intrusion=1&health=1&enabled=1",
            enc(&format!("http://127.0.0.1:{p}/palisade"))
        ),
        &c,
    )
    .await;
    st.notifier.notify(health("agent.offline"));
    let (_, body) = next(&mut rx).await;
    assert_eq!(body["topic"], "palisade");
}
