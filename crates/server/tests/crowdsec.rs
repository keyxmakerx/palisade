//! CrowdSec console against a fake Local API.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::{delete, get, post};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Default)]
struct Fake {
    password: String,
    token: String,
    alerts: Vec<Value>,
    deleted: Vec<i64>,
    posted: Vec<Value>,
    logins: usize,
    /// Machines that registered themselves: (password, approved).
    machines: std::collections::HashMap<String, (String, bool)>,
}

type Shared = Arc<Mutex<Fake>>;

fn authed(f: &Fake, h: &HeaderMap) -> bool {
    h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {}", f.token))
}

async fn login(
    State(f): State<Shared>,
    axum::Json(b): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    let mut f = f.lock().expect("lock");
    f.logins += 1;
    let name = b["machine_id"].as_str().unwrap_or("");
    let mut right = name == "palisade" && b["password"] == f.password.as_str();
    if let Some((password, approved)) = f.machines.get(name) {
        if !approved {
            let m = format!("machine {name} not validated");
            return (
                StatusCode::UNAUTHORIZED,
                axum::Json(json!({"code": 401, "message": m})),
            );
        }
        right = b["password"] == password.as_str();
    }
    if !right {
        return (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"code": 401, "message": "incorrect Username or Password"})),
        );
    }
    (
        StatusCode::OK,
        axum::Json(json!({"code": 200, "expire": "2099-01-01T00:00:00Z", "token": f.token})),
    )
}

/// Answers as CrowdSec 1.7 does.
async fn register(
    State(f): State<Shared>,
    axum::Json(b): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    let mut f = f.lock().expect("lock");
    let name = b["machine_id"].as_str().expect("name").to_owned();
    if name == "palisade" {
        return (
            StatusCode::FORBIDDEN,
            axum::Json(json!({"message": "user 'palisade': user already exist"})),
        );
    }
    let password = b["password"].as_str().expect("password").to_owned();
    f.machines.insert(name, (password, false));
    (StatusCode::CREATED, axum::Json(Value::Null))
}

async fn list(
    State(f): State<Shared>,
    h: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> (StatusCode, axum::Json<Value>) {
    let f = f.lock().expect("lock");
    if !authed(&f, &h) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
    }
    assert_eq!(q.get("simulated").map(String::as_str), Some("true"));
    let active = q.contains_key("has_active_decision");
    let out: Vec<Value> = f
        .alerts
        .iter()
        .filter_map(|a| {
            let mut a = a.clone();
            let ds: Vec<Value> = a["decisions"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|d| {
                    let id = d["id"].as_i64().unwrap_or(0);
                    !f.deleted.contains(&id)
                        && !(active && d["duration"].as_str().unwrap_or("").starts_with('-'))
                })
                .collect();
            if active && ds.is_empty() {
                return None;
            }
            a["decisions"] = Value::Array(ds);
            Some(a)
        })
        .collect();
    (StatusCode::OK, axum::Json(Value::Array(out)))
}

async fn add(
    State(f): State<Shared>,
    h: HeaderMap,
    axum::Json(b): axum::Json<Value>,
) -> (StatusCode, axum::Json<Value>) {
    let mut f = f.lock().expect("lock");
    if !authed(&f, &h) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
    }
    let mut a = b[0].clone();
    let id = 100 + i64::try_from(f.posted.len()).expect("n");
    a["id"] = json!(id);
    a["machine_id"] = json!("palisade");
    a["created_at"] = json!(palisade::timefmt::rfc3339(palisade::db::now_ms()));
    a["decisions"][0]["id"] = json!(id + 1000);
    f.posted.push(b[0].clone());
    f.alerts.push(a);
    (StatusCode::CREATED, axum::Json(json!([id.to_string()])))
}

async fn del_one(
    State(f): State<Shared>,
    h: HeaderMap,
    Path(id): Path<i64>,
) -> (StatusCode, axum::Json<Value>) {
    let mut f = f.lock().expect("lock");
    if !authed(&f, &h) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
    }
    f.deleted.push(id);
    (StatusCode::OK, axum::Json(json!({"nbDeleted": "1"})))
}

async fn del_ip(
    State(f): State<Shared>,
    h: HeaderMap,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> (StatusCode, axum::Json<Value>) {
    let mut f = f.lock().expect("lock");
    if !authed(&f, &h) {
        return (StatusCode::UNAUTHORIZED, axum::Json(json!({})));
    }
    let ip = q.get("ip").cloned().unwrap_or_default();
    let ids: Vec<i64> = f
        .alerts
        .iter()
        .flat_map(|a| a["decisions"].as_array().cloned().unwrap_or_default())
        .filter(|d| d["value"] == ip.as_str())
        .filter_map(|d| d["id"].as_i64())
        .collect();
    let n = ids.len();
    f.deleted.extend(ids);
    (
        StatusCode::OK,
        axum::Json(json!({"nbDeleted": n.to_string()})),
    )
}

fn alert(id: i64, ip: &str, cn: &str, scenario: &str, machine: &str, decisions: Value) -> Value {
    json!({
        "id": id, "scenario": scenario, "machine_id": machine, "events_count": 5, "simulated": false,
        "message": format!("Ip {ip} performed '{scenario}'"),
        "created_at": palisade::timefmt::rfc3339(palisade::db::now_ms() - 600_000),
        "source": {"scope": "Ip", "value": ip, "ip": ip, "cn": cn, "as_name": "EXAMPLE-AS", "as_number": "64500", "latitude": 52.3, "longitude": 4.9},
        "decisions": decisions,
        "events": [{"meta": [{"key": "service", "value": "ssh"}, {"key": "target_user", "value": "root"}]}],
    })
}

async fn fake_lapi() -> (String, Shared) {
    let shared: Shared = Arc::new(Mutex::new(Fake {
        password: palisade::auth::token::random_secret(),
        token: palisade::auth::token::random_secret(),
        alerts: vec![
            alert(
                1,
                "198.51.100.4",
                "NL",
                "crowdsecurity/ssh-bf",
                "nas",
                json!([
                    {"id": 11, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "198.51.100.4", "duration": "3h50m", "scenario": "crowdsecurity/ssh-bf", "simulated": false},
                ]),
            ),
            alert(
                2,
                "192.0.2.9",
                "US",
                "crowdsecurity/http-probing",
                "edge",
                json!([
                    {"id": 12, "origin": "crowdsec", "type": "ban", "scope": "Ip", "value": "192.0.2.9", "duration": "-10m", "scenario": "crowdsecurity/http-probing", "simulated": false},
                ]),
            ),
        ],
        ..Fake::default()
    }));
    let app = Router::new()
        .route("/v1/watchers", post(register))
        .route("/v1/watchers/login", post(login))
        .route("/v1/alerts", get(list).post(add))
        .route("/v1/decisions/{id}", delete(del_one))
        .route("/v1/decisions", delete(del_ip))
        .with_state(shared.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(l, app).await });
    (url, shared)
}

async fn app_with(extra: &[&str]) -> (Router, Arc<AppState>, String) {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let dir = std::env::temp_dir();
    let pw = palisade::auth::token::random_secret();
    palisade::auth::bootstrap::ensure_admin(&db, &dir, Some(&pw))
        .await
        .expect("bootstrap");
    let admin = db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    let (raw, s) = db
        .create_session(&admin.id, 3_600_000, None, None)
        .await
        .expect("session");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    (
        router(st.clone(), &cli.config),
        st,
        format!("palisade_session={raw}|{}", s.csrf_token),
    )
}

/// Press "Test the connection" and read the page it leads to.
async fn test_connection(app: &Router, cookie: &str) -> String {
    let r = post_req("/crowdsec/connect/test", "", cookie);
    let res = app.clone().oneshot(r).await.expect("res");
    // The result of a POST could neither refresh nor reload itself.
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("to")
        .to_owned();
    body(
        app.clone()
            .oneshot(get_req(&to, cookie))
            .await
            .expect("res"),
    )
    .await
}

fn get_req(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::HOST, "nas.example.com")
        .header(header::COOKIE, cookie.split('|').next().expect("c"))
        .body(Body::empty())
        .expect("req")
}

fn post_req(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    let (c, t) = cookie.split_once('|').expect("c|t");
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "nas.example.com")
        .header(header::COOKIE, c)
        .body(Body::from(format!("_csrf={t}&{body}")))
        .expect("req")
}

/// Forms answer with 303 to their list; load that page as the browser would.
async fn follow(app: &axum::Router, res: axum::response::Response, cookie: &str) -> String {
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("loc")
        .to_owned();
    body(
        app.clone()
            .oneshot(get_req(&to, cookie))
            .await
            .expect("res"),
    )
    .await
}

const ORIGIN: &str = "https://nas.example.com";

/// Give the admin a software passkey.
async fn passkey(st: &AppState) -> palisade::auth::webauthn::testkit::SoftKey {
    let k = palisade::auth::webauthn::testkit::SoftKey::new();
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    st.db
        .add_passkey(
            &admin.id,
            &palisade::auth::webauthn::b64u(&k.cred_id),
            "Key",
            &k.public_key(),
            0,
        )
        .await
        .expect("passkey");
    k
}

async fn json_post(app: &Router, uri: &str, v: &Value, cookie: &str) -> (StatusCode, Value) {
    let c = cookie.split('|').next().expect("c");
    let res = app
        .clone()
        .oneshot(
            Request::post(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::HOST, "nas.example.com")
                .header("sec-fetch-site", "same-origin")
                .header(header::COOKIE, c)
                .body(Body::from(v.to_string()))
                .expect("req"),
        )
        .await
        .expect("res");
    let code = res.status();
    (
        code,
        serde_json::from_str(&body(res).await).unwrap_or_default(),
    )
}

/// Ask for a step-up and answer it with the passkey: what `/integrity/confirm` says.
async fn confirm(
    app: &Router,
    k: &mut palisade::auth::webauthn::testkit::SoftKey,
    mut ask: Value,
    cookie: &str,
) -> (StatusCode, Value) {
    let csrf = cookie.split_once('|').expect("c|t").1;
    ask["csrf"] = json!(csrf);
    let (code, opt) = json_post(app, "/integrity/confirm/options", &ask, cookie).await;
    if code != StatusCode::OK {
        return (code, opt);
    }
    answer(app, k, &opt, cookie).await
}

/// Ask for a step-up without having a passkey.
async fn confirm_none(app: &Router, mut ask: Value, cookie: &str) -> (StatusCode, Value) {
    ask["csrf"] = json!(cookie.split_once('|').expect("c|t").1);
    json_post(app, "/integrity/confirm/options", &ask, cookie).await
}

/// Answer a step-up prompt with the passkey.
async fn answer(
    app: &Router,
    k: &mut palisade::auth::webauthn::testkit::SoftKey,
    opt: &Value,
    cookie: &str,
) -> (StatusCode, Value) {
    let csrf = cookie.split_once('|').expect("c|t").1;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        ORIGIN,
        "nas.example.com",
    );
    let b64u = palisade::auth::webauthn::b64u;
    json_post(
        app,
        "/integrity/confirm",
        &json!({"csrf": csrf, "handle": opt["handle"], "id": b64u(&k.cred_id),
            "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)}),
        cookie,
    )
    .await
}

async fn body(res: axum::response::Response) -> String {
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

#[tokio::test]
async fn console_reads_alerts_and_manages_decisions() {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    let (app, st, c) = app_with(&[
        "--crowdsec-lapi-url",
        &url,
        &format!("--crowdsec-password={pw}"),
        "--crowdsec-read-only",
        "false",
        "--public-url",
        ORIGIN,
    ])
    .await;
    palisade::crowdsec::tick(&st, true).await;
    let s = st.crowdsec.status();
    assert!(s.up, "{:?}", s.error);

    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("attack-map") && page.contains("/images/world.svg"));
    assert!(page.contains("crowdsecurity/ssh-bf") && page.contains("EXAMPLE-AS"));
    assert!(page.contains("LAPI up"));

    let res = app
        .clone()
        .oneshot(get_req("/crowdsec/alerts?q=country%3DNL", &c))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let page = body(res).await;
    assert!(page.contains("198.51.100.4") && !page.contains("192.0.2.9"));
    assert!(page.contains("target_user"));

    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("198.51.100.4") && !page.contains("<code>192.0.2.9</code>"));
    // Ban editing is an Advanced feature: off by default, hidden and refused.
    assert!(!page.contains("Add a decision") && page.contains("Advanced feature"));
    for (uri, b) in [
        (
            "/crowdsec/decisions",
            "value=203.0.113.7&kind=ban&duration=4h&reason=x",
        ),
        ("/crowdsec/decisions/11/delete", ""),
        ("/crowdsec/decisions/remove", "value=198.51.100.4"),
    ] {
        let res = app
            .clone()
            .oneshot(post_req(uri, b, &c))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
    }
    {
        let f = fake.lock().expect("lock");
        assert!(f.posted.is_empty() && f.deleted.is_empty());
    }
    st.edit_live(|c| c.advanced_features = true);
    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("Add a decision"));
    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions?expired=1", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("<code>192.0.2.9</code>") && page.contains("ended"));

    // A plain form post can't ban or unban: each needs a fresh passkey.
    for (uri, b) in [
        (
            "/crowdsec/decisions",
            "value=203.0.113.7&kind=ban&duration=4h&reason=x",
        ),
        ("/crowdsec/decisions/11/delete", ""),
        ("/crowdsec/decisions/remove", "value=198.51.100.4"),
    ] {
        let res = app
            .clone()
            .oneshot(post_req(uri, b, &c))
            .await
            .expect("res");
        assert!(
            follow(&app, res, &c).await.contains("need your passkey"),
            "{uri}"
        );
    }
    assert!(fake.lock().expect("lock").posted.is_empty());
    let mut k = passkey(&st).await;

    // A ban goes to the LAPI as a manual alert, then shows up.
    let ban = |value: &str| json!({"action": "crowdsec.ban", "ban": {"value": value, "kind": "ban", "duration": "4h", "custom": "", "reason": "probing wp-login"}});
    let (code, v) = confirm(&app, &mut k, ban("203.0.113.7"), &c).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or("")
            .contains("ban on 203.0.113.7 for 4h"),
        "{v}"
    );
    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("<code>203.0.113.7</code>"));
    assert!(page.contains("data-stepup=\"crowdsec.unban\""));
    {
        let f = fake.lock().expect("lock");
        let d = &f.posted[0]["decisions"][0];
        assert_eq!(
            (
                d["value"].as_str(),
                d["duration"].as_str(),
                d["origin"].as_str()
            ),
            (Some("203.0.113.7"), Some("4h"), Some("cscli"))
        );
        assert!(
            f.posted[0]["scenario"]
                .as_str()
                .unwrap_or("")
                .contains("admin")
        );
    }
    // The guards run before the passkey prompt.
    let (code, v) = confirm(&app, &mut k, ban("127.0.0.1"), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("cannot be banned"),
        "{v}"
    );
    let (code, _) = confirm(&app, &mut k, ban("10.0.0.0/7"), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    // So does the Response engine's protected list, by overlap, naming the rule.
    let prot = st
        .db
        .add_protected("203.0.113.64/26", "office line", "admin", None)
        .await
        .expect("protect");
    for (v, rule) in [
        ("203.0.113.70", "office line"),
        ("203.0.113.96/27", "office line"),
        ("192.168.1.1", "192.168.0.0/16"),
        ("100.0.0.0/8", "100.64.0.0/10"),
    ] {
        let (code, r) = confirm(&app, &mut k, ban(v), &c).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{v}: {r}");
        assert!(r["error"].as_str().unwrap_or("").contains(rule), "{v}: {r}");
    }
    // An address protected between the prompt and the passkey is refused too.
    let mut ask = ban("203.0.113.200");
    ask["csrf"] = json!(c.split_once('|').expect("c|t").1);
    let (code, opt) = json_post(&app, "/integrity/confirm/options", &ask, &c).await;
    assert_eq!(code, StatusCode::OK, "{opt}");
    let late = st
        .db
        .add_protected("203.0.113.200/32", "late", "admin", None)
        .await
        .expect("protect");
    let (code, r) = answer(&app, &mut k, &opt, &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{r}");
    assert!(r["error"].as_str().unwrap_or("").contains("late"), "{r}");
    // A list that can't be read stops every ban.
    sqlx::query("ALTER TABLE response_protected RENAME TO response_protected_gone")
        .execute(st.db.pool())
        .await
        .expect("rename");
    let (code, r) = confirm(&app, &mut k, ban("192.0.2.44"), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or("")
            .contains("Could not read the protected list"),
        "{r}"
    );
    sqlx::query("ALTER TABLE response_protected_gone RENAME TO response_protected")
        .execute(st.db.pool())
        .await
        .expect("rename back");
    let _ = (prot, late);
    let (code, _) = confirm(
        &app,
        &mut k,
        json!({"action": "crowdsec.unban", "item": "x"}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(fake.lock().expect("lock").posted.len(), 1);

    // Removing one decision, then all on an IP.
    let (code, v) = confirm(
        &app,
        &mut k,
        json!({"action": "crowdsec.unban", "item": "11"}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or("")
            .contains("Removed ban 198.51.100.4"),
        "{v}"
    );
    assert!(fake.lock().expect("lock").deleted.contains(&11));
    let (code, v) = confirm(
        &app,
        &mut k,
        json!({"action": "crowdsec.unban_all", "item": "203.0.113.7"}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or("")
            .contains("Removed 1 decision(s) on 203.0.113.7")
    );
    assert!(st.crowdsec.active().is_empty());

    let audit = st
        .db
        .audit_by_action("CROWDSEC_BAN", 0)
        .await
        .expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(
        st.db
            .audit_by_action("CROWDSEC_UNBAN", 0)
            .await
            .expect("audit")
            .len(),
        2
    );
}

#[tokio::test]
async fn read_only_wrong_password_and_unset() {
    let (url, _fake) = fake_lapi().await;
    let (app, st, c) = app_with(&[
        "--crowdsec-lapi-url",
        &url,
        "--crowdsec-password",
        "wrong",
        "--public-url",
        ORIGIN,
    ])
    .await;
    // Even with Advanced features on, CROWDSEC_READ_ONLY (on by default) keeps bans read-only.
    st.edit_live(|c| c.advanced_features = true);
    palisade::crowdsec::tick(&st, true).await;
    let s = st.crowdsec.status();
    assert!(!s.up);
    assert!(s.error.as_deref().unwrap_or("").contains("refused machine"));
    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("LAPI down") && !page.contains("Add a decision"));
    assert!(page.contains("Bans are read-only"));
    // An install that banned recently gets a one-time notice, until an admin dismisses it.
    assert!(!page.contains("this install banned in the last 90 days"));
    st.db
        .audit(palisade::db::audit::AuditEntry {
            username: Some("admin".into()),
            action: "CROWDSEC_BAN",
            outcome: "SUCCESS",
            ..Default::default()
        })
        .await;
    palisade::crowdsec::check_notice(&st).await;
    let page = body(
        app.clone()
            .oneshot(get_req("/crowdsec/decisions", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("this install banned in the last 90 days"));
    let res = app
        .clone()
        .oneshot(post_req("/crowdsec/notice/dismiss", "", &c))
        .await
        .expect("res");
    assert!(
        !follow(&app, res, &c)
            .await
            .contains("this install banned in the last 90 days")
    );
    palisade::crowdsec::check_notice(&st).await;
    assert!(!st.crowdsec.status().notice, "dismissed for good");
    let res = app
        .clone()
        .oneshot(post_req(
            "/crowdsec/decisions",
            "value=203.0.113.7&kind=ban&duration=4h&reason=x",
            &c,
        ))
        .await
        .expect("res");
    assert!(follow(&app, res, &c).await.contains("CROWDSEC_READ_ONLY"));
    let mut k = passkey(&st).await;
    let (code, v) = confirm(
        &app,
        &mut k,
        json!({"action": "crowdsec.unban", "item": "11"}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("CROWDSEC_READ_ONLY")
    );
    assert!(_fake.lock().expect("lock").deleted.is_empty());

    let (app, _st, c) = app_with(&[]).await;
    let page = body(app.oneshot(get_req("/crowdsec", &c)).await.expect("res")).await;
    assert!(page.contains("Not set up yet: CrowdSec") && page.contains("CROWDSEC_LAPI_URL"));
}

/// From the Connect page: register, wait for `cscli machines validate`, read, disconnect.
#[tokio::test]
async fn connects_an_existing_crowdsec_with_a_passkey() {
    let (url, fake) = fake_lapi().await;
    let (app, st, c) = app_with(&["--public-url", ORIGIN]).await;
    let page = |uri: &'static str| {
        let (app, c) = (app.clone(), c.clone());
        async move { body(app.oneshot(get_req(uri, &c)).await.expect("res")).await }
    };
    assert!(
        page("/crowdsec")
            .await
            .contains("href=\"/crowdsec/connect\"")
    );
    assert!(page("/crowdsec/connect").await.contains("cs-connect-form"));
    let ask = |u: &str| json!({"action": "crowdsec.connect", "ban": {"value": u}});

    // No passkey, no call; and bad addresses are refused before the prompt.
    let (code, v) = confirm_none(&app, ask(&url), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("needs a passkey")
    );
    let mut k = passkey(&st).await;
    for bad in [
        "",
        "ftp://x",
        "http://u:p@x",
        "http://x/?a=1",
        "crowdsec:8080",
    ] {
        let (code, _) = confirm(&app, &mut k, ask(bad), &c).await;
        assert_eq!(code, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert!(fake.lock().expect("lock").machines.is_empty());

    // Nothing there: nothing is kept, and it says what usually is wrong.
    let (code, v) = confirm(&app, &mut k, ask("http://127.0.0.1:1"), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let why = v["error"].as_str().unwrap_or("").to_owned();
    assert!(
        why.contains("can't be reached (Connection refused)")
            && (why.contains("the lines this page shows") || why.contains("http://127.0.0.1:8080")),
        "{why}"
    );
    assert!(!st.crowdsec.configured());

    let (code, v) = confirm(&app, &mut k, ask(&url), &c).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    let (name, (password, _)) = {
        let f = fake.lock().expect("lock");
        assert_eq!(f.machines.len(), 1);
        let (n, m) = f.machines.iter().next().expect("one");
        (n.clone(), m.clone())
    };
    // "palisade" was taken, so it has a name of its own.
    assert!(
        name.starts_with("palisade-") && password.len() >= 32,
        "{name}"
    );
    assert!(!v.to_string().contains(&password));
    let row = st
        .db
        .setting(palisade::crowdsec::SAVED)
        .await
        .expect("q")
        .expect("kept");
    assert!(!row.contains(&password), "sealed");
    let sealed = palisade::auth::sealed::sealed_values(&st.db)
        .await
        .expect("values");
    assert_eq!(sealed.len(), 1, "a lost secret.key is noticed at start");

    // Waiting is no outage.
    palisade::crowdsec::tick(&st, false).await;
    let s = st.crowdsec.status();
    assert!(s.waiting && !s.up && s.error.is_none(), "{s:?}");
    let html = page("/crowdsec/connect").await;
    assert!(html.contains(&format!("sudo cscli machines validate {name}")));
    assert!(!html.contains(&password));
    let setup = page("/admin/setup").await;
    assert!(setup.contains("not approved yet"));

    // Approved: the page notices by itself, and bans stay off.
    fake.lock()
        .expect("lock")
        .machines
        .get_mut(&name)
        .expect("m")
        .1 = true;
    let html = page("/crowdsec/connect").await;
    assert!(
        html.contains("Signed in as") && html.contains("read-only"),
        "{html}"
    );
    let html = page("/crowdsec/alerts").await;
    assert!(html.contains("198.51.100.4"));
    let ban = json!({"action": "crowdsec.unban", "item": "11"});
    assert_eq!(
        confirm(&app, &mut k, ban, &c).await.0,
        StatusCode::FORBIDDEN
    );
    let test = || test_connection(&app, &c);
    assert!(test().await.contains("The test passed"));
    let (code, v) = confirm(&app, &mut k, ask(&url), &c).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "one at a time: {v}");

    // Removed in CrowdSec: the test signs in anew, so it finds out.
    let kept = fake.lock().expect("lock").machines.remove(&name);
    let html = test().await;
    assert!(html.contains("The test failed"));
    assert!(
        html.contains(">not working<") && !html.contains(">connected<"),
        "{html}"
    );
    fake.lock()
        .expect("lock")
        .machines
        .insert(name.clone(), kept.expect("m"));
    assert!(test().await.contains("The test passed"));

    // After a restart it is back.
    st.crowdsec.forget().await;
    assert!(!st.crowdsec.configured());
    palisade::crowdsec::load(&st).await.expect("load");
    palisade::crowdsec::tick(&st, true).await;
    assert!(st.crowdsec.status().up);

    let (code, v) = confirm(&app, &mut k, json!({"action": "crowdsec.disconnect"}), &c).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(v["message"].as_str().unwrap_or("").contains(&name));
    assert!(!st.crowdsec.configured() && st.crowdsec.active().is_empty());
    assert!(
        st.db
            .setting(palisade::crowdsec::SAVED)
            .await
            .expect("q")
            .is_none()
    );
    for a in ["CROWDSEC_CONNECT", "CROWDSEC_DISCONNECT"] {
        let n = st.db.audit_by_action(a, 0).await.expect("audit").len();
        assert_eq!(n, 1, "{a}");
    }
}

/// The environment wins: the page tests that connection and changes nothing.
#[tokio::test]
async fn the_environment_locks_the_connect_page() {
    let (url, fake) = fake_lapi().await;
    let pw = format!(
        "--crowdsec-password={}",
        fake.lock().expect("lock").password
    );
    let (app, st, c) = app_with(&["--crowdsec-lapi-url", &url, &pw, "--public-url", ORIGIN]).await;
    let mut k = passkey(&st).await;
    for ask in [
        json!({"action": "crowdsec.connect", "ban": {"value": url}}),
        json!({"action": "crowdsec.disconnect"}),
    ] {
        let (code, v) = confirm(&app, &mut k, ask, &c).await;
        assert_eq!(code, StatusCode::BAD_REQUEST);
        assert!(v["error"].as_str().unwrap_or("").contains("environment"));
    }
    let html = test_connection(&app, &c).await;
    assert!(html.contains("The test passed") && html.contains("set in the environment"));
    assert!(!html.contains("crowdsec.disconnect"));
}

#[tokio::test]
async fn bad_lapi_urls_are_refused() {
    for u in ["ftp://x", "http://user:pw@crowdsec:8080", "not a url"] {
        let cli = Cli::parse_from([
            "palisade",
            "--crowdsec-lapi-url",
            u,
            "--crowdsec-password",
            "x",
        ]);
        assert!(
            palisade::crowdsec::Console::from_config(&cli.config).is_err(),
            "{u}"
        );
    }
    let cli = Cli::parse_from(["palisade", "--crowdsec-lapi-url", "http://crowdsec:8080"]);
    assert!(palisade::crowdsec::Console::from_config(&cli.config).is_err());
}

/// A request as if it came straight from `ip`.
fn from(mut r: Request<Body>, ip: &str) -> Request<Body> {
    r.headers_mut().insert(
        header::HOST,
        axum::http::HeaderValue::from_static("nas.example.com"),
    );
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::new(
            ip.parse().expect("ip"),
            40000,
        )));
    r
}

/// Wait for the decoy worker to record `n` uses.
async fn trips(st: &AppState, n: usize) -> Vec<palisade::db::honeytokens::Trip> {
    for _ in 0..100 {
        let t = st.db.recent_trips(50).await.expect("trips");
        if t.len() >= n {
            return t;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("expected {n} honeytoken uses");
}

fn after<'a>(page: &'a str, key: &str) -> &'a str {
    page.split(key)
        .nth(1)
        .and_then(|s| s.split(['\n', '<', ' ']).next())
        .expect(key)
}

#[tokio::test]
async fn honeytokens_alert_quietly_and_ban_with_a_passkey() {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    let (app, st, c) = app_with(&[
        "--crowdsec-lapi-url",
        &url,
        &format!("--crowdsec-password={pw}"),
        "--crowdsec-read-only",
        "false",
        "--public-url",
        ORIGIN,
    ])
    .await;
    palisade::web::decoys::spawn(st.clone());
    palisade::crowdsec::tick(&st, true).await;

    // One of each, shown once on the answer itself.
    let res = app
        .clone()
        .oneshot(post_req("/admin/decoys", "host=&kind=all&label=", &c))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let page = body(res).await;
    assert!(page.contains("Plant these now"));
    let token = after(&page, "PALISADE_API_TOKEN=").to_owned();
    let user = after(&page, "user: ").to_owned();
    let link = page
        .split(&format!("{ORIGIN}/"))
        .filter_map(|s| s.split(['\n', '<']).next())
        .find(|s| s.contains('/') && !s.starts_with("login"))
        .expect("link")
        .to_owned();
    assert!(token.starts_with("pal_") && user.contains('-'));
    let again = body(
        app.clone()
            .oneshot(get_req("/admin/decoys", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(!again.contains(&token) && again.contains("Planted decoys"));

    // A decoy token gets exactly the answer a wrong token gets.
    let api = |secret: &str| {
        from(
            Request::get("/api/v1/auth")
                .header(header::AUTHORIZATION, format!("Bearer {secret}"))
                .body(Body::empty())
                .expect("req"),
            "203.0.113.50",
        )
    };
    let wrong = app.clone().oneshot(api("pal_wrong")).await.expect("res");
    // The error body carries a millisecond timestamp; compare everything else.
    let untimed = |b: String| {
        let mut v: Value = serde_json::from_str(&b).expect("json");
        v.as_object_mut().expect("object").remove("timestamp");
        v
    };
    let (ws, wb) = (wrong.status(), untimed(body(wrong).await));
    let res = app.clone().oneshot(api(&token)).await.expect("res");
    assert_eq!((res.status(), untimed(body(res).await)), (ws, wb));
    let t = trips(&st, 1).await;
    assert_eq!(
        (t[0].ip.as_str(), t[0].via.as_str()),
        ("203.0.113.50", "API_TOKEN")
    );
    // The same address again within a minute is not recorded twice.
    let _ = app.clone().oneshot(api(&token)).await.expect("res");

    // A decoy link is a plain 404; a decoy sign-in a plain failure.
    let res = app
        .clone()
        .oneshot(from(
            Request::get(format!("/{link}"))
                .body(Body::empty())
                .expect("req"),
            "198.51.100.77",
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = app
        .clone()
        .oneshot(from(
            Request::post("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!("username={user}&password=guess")))
                .expect("req"),
            "198.51.100.78",
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let t = trips(&st, 3).await;
    assert_eq!(t.len(), 3, "{t:?}");
    let audit = st
        .db
        .audit_by_action("HONEYTOKEN_TRIPPED", 0)
        .await
        .expect("audit");
    assert_eq!(audit.len(), 3);

    // Banning needs a passkey; the trip's address goes to CrowdSec for 4 hours.
    let api_trip = t
        .iter()
        .find(|x| x.via == "API_TOKEN")
        .expect("trip")
        .id
        .clone();
    let page = body(
        app.clone()
            .oneshot(get_req("/admin/decoys", &c))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains(&format!(
        "data-stepup=\"decoys.ban\" data-item=\"{api_trip}\""
    )));
    let mut k = passkey(&st).await;
    let (code, v) = confirm(
        &app,
        &mut k,
        json!({"action": "decoys.ban", "item": api_trip}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .expect("m")
            .contains("through CrowdSec"),
        "{v}"
    );
    {
        let f = fake.lock().expect("lock");
        let d = &f.posted.last().expect("posted")["decisions"][0];
        assert_eq!(
            (d["value"].as_str(), d["duration"].as_str()),
            (Some("203.0.113.50"), Some("4h"))
        );
    }
    let tr = st.db.trip(&api_trip).await.expect("q").expect("trip");
    assert_eq!(tr.ban_via.as_deref(), Some("crowdsec"));
    let (code, _) = confirm(
        &app,
        &mut k,
        json!({"action": "decoys.ban", "item": "no-such-trip"}),
        &c,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // A retired decoy is just a wrong token again.
    let id = st
        .db
        .list_honeytokens()
        .await
        .expect("list")
        .into_iter()
        .find(|h| h.kind == "api_token")
        .expect("token")
        .id;
    let res = app
        .clone()
        .oneshot(post_req(&format!("/admin/decoys/{id}/revoke"), "", &c))
        .await
        .expect("res");
    assert!(follow(&app, res, &c).await.contains("retired"));
    let _ = app
        .clone()
        .oneshot(from(
            Request::get("/api/v1/auth")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("req"),
            "192.0.2.200",
        ))
        .await
        .expect("res");
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(st.db.recent_trips(50).await.expect("t").len(), 3);
}

#[tokio::test]
async fn an_undo_is_done_only_when_crowdsec_lifted_it() {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    let (_, st, _) = app_with(&[
        "--crowdsec-lapi-url",
        &url,
        &format!("--crowdsec-password={pw}"),
        "--crowdsec-read-only",
        "false",
    ])
    .await;
    let ip = "203.0.113.77";
    let ban = palisade::crowdsec::check_ban(ip, "ban", "4h", "decoy trip", None).expect("ban");
    st.crowdsec
        .ban(&ban, palisade::response::CROWDSEC_BY)
        .await
        .expect("banned");
    let id = st
        .db
        .add_decision(palisade::db::response::NewDecision {
            source: "decoy",
            ip,
            tier: 1,
            planned: "fleet",
            action: "fleet",
            mode: "live",
            outcome: "applied",
            secs: 4 * 3600,
            via: Some("crowdsec"),
            ..Default::default()
        })
        .await
        .expect("add");
    let d = st.db.decision(&id).await.expect("q").expect("row");

    // The LAPI stops taking this machine: nothing was lifted, so nothing is recorded as undone.
    let real = std::mem::take(&mut fake.lock().expect("lock").token);
    let e = palisade::response::undo(&st, &d, "admin")
        .await
        .expect_err("refused");
    assert!(e.contains("still in force"), "{e}");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert!(d.active(palisade::db::now_ms()));

    // Back again: the retry lifts it, and only Palisade's own decision.
    fake.lock().expect("lock").token = real;
    palisade::response::undo(&st, &d, "admin")
        .await
        .expect("lifted");
    assert_eq!(fake.lock().expect("lock").deleted, vec![1100]);
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert!(d.undone_at.is_some());

    // A block CrowdSec already dropped counts as lifted.
    let (n, problems) = {
        st.db
            .add_decision(palisade::db::response::NewDecision {
                source: "decoy",
                ip,
                tier: 1,
                planned: "fleet",
                action: "fleet",
                mode: "live",
                outcome: "applied",
                secs: 4 * 3600,
                via: Some("crowdsec"),
                ..Default::default()
            })
            .await
            .expect("add");
        palisade::response::panic(&st, "admin").await
    };
    assert_eq!((n, problems.len()), (1, 0), "{problems:?}");
}

async fn lapi_app() -> (Arc<AppState>, Shared) {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    let (_, st, _) = app_with(&[
        "--crowdsec-lapi-url",
        &url,
        &format!("--crowdsec-password={pw}"),
        "--crowdsec-read-only",
        "false",
    ])
    .await;
    (st, fake)
}

/// What the fake LAPI was asked to ban and what it still holds of that.
fn bans(f: &Shared) -> (usize, Vec<i64>) {
    let g = f.lock().expect("lock");
    (g.posted.len(), g.deleted.clone())
}

#[tokio::test]
async fn a_passkey_ban_that_cannot_be_recorded_is_lifted_and_reported() {
    let (st, fake) = lapi_app().await;
    let me = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("u");
    let info = palisade::web::RequestInfo {
        ip: "192.0.2.77".parse().expect("ip"),
        user_agent: None,
    };
    let trip = st
        .db
        .add_trip("t", "203.0.113.50", None, "API_TOKEN")
        .await
        .expect("trip");
    let button = st
        .db
        .add_decision(palisade::db::response::NewDecision {
            source: "decoy",
            ip: "203.0.113.51",
            tier: 1,
            planned: "button",
            action: "button",
            mode: "live",
            outcome: "button",
            ..Default::default()
        })
        .await
        .expect("add");
    for q in [
        "CREATE TRIGGER no_add BEFORE INSERT ON response_decisions BEGIN SELECT RAISE(ABORT, 'full'); END",
        "CREATE TRIGGER no_set BEFORE UPDATE ON response_decisions BEGIN SELECT RAISE(ABORT, 'full'); END",
    ] {
        sqlx::query(q).execute(st.db.pool()).await.expect(q);
    }
    let e = palisade::web::decoys::confirm_ban(&st, &me, &info, &trip)
        .await
        .expect_err("not recorded");
    assert!(e.contains("could not be recorded, so it was lifted"), "{e}");
    assert_eq!(bans(&fake), (1, vec![1100]));
    let t = st.db.trip(&trip).await.expect("q").expect("trip");
    assert!(t.ban_via.is_none(), "the page must not call it banned");

    let e = palisade::web::response::confirm(&st, &me, &info, "response.ban", &button)
        .await
        .expect_err("not recorded");
    assert!(e.contains("could not be recorded, so it was lifted"), "{e}");
    assert_eq!(bans(&fake), (2, vec![1100, 1101]));
}

#[tokio::test]
async fn a_local_block_goes_to_crowdsec_for_the_time_it_has_left() {
    use palisade::response::{self as engine, Act, Mode, Source, Trip};
    let (st, fake) = lapi_app().await;
    st.edit_live(|c| c.advanced_features = true);
    let mut cfg = engine::config(&st).await;
    (cfg.mode, cfg.tier1) = (Mode::Live, Act::Fleet);
    engine::save(&st, &cfg, None).await.expect("save");
    // Held only by the agent host whose decoy tripped.
    let base = st
        .db
        .add_decision(palisade::db::response::NewDecision {
            source: "decoy",
            ip: "2001:db8:9:9::5",
            tier: 2,
            planned: "local",
            action: "local",
            mode: "live",
            outcome: "applied",
            secs: 3600,
            scope: Some("2001:db8:9:9::/64"),
            agent_id: Some(1),
            ..Default::default()
        })
        .await
        .expect("add");
    let trip = || Trip {
        source: Source::Honeytoken,
        source_id: palisade::db::new_id(),
        decoy_id: None,
        agent_id: None,
        label: "app token".into(),
        ip: "2001:db8:9:9::6".parse().expect("ip"),
        tier: 1,
    };

    // Not recorded: taken back, and the block stays local.
    let trigger = "CREATE TRIGGER no_set BEFORE UPDATE ON response_decisions BEGIN SELECT RAISE(ABORT, 'full'); END";
    sqlx::query(trigger).execute(st.db.pool()).await.expect("t");
    let id = engine::process(&st, trip()).await.expect("record");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert_eq!(d.outcome, "failed", "{:?}", d.reason);
    assert_eq!(bans(&fake), (1, vec![1100]));
    sqlx::query("DROP TRIGGER no_set")
        .execute(st.db.pool())
        .await
        .expect("drop");

    let st = Arc::new(AppState::new(st.cfg.clone(), st.db.clone()));
    st.edit_live(|c| c.advanced_features = true);
    let id = engine::process(&st, trip()).await.expect("record");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert_eq!(d.outcome, "widened", "{:?}", d.reason);
    let sent = fake.lock().expect("lock").posted[1]["decisions"][0].clone();
    assert_eq!(sent["value"], "2001:db8:9:9::/64");
    assert_eq!(sent["duration"], "59m");
    let b = st.db.decision(&base).await.expect("q").expect("row");
    assert_eq!(
        (b.action.as_str(), b.via.as_deref()),
        ("fleet", Some("crowdsec"))
    );
    // One undo lifts it there too.
    engine::undo(&st, &b, "admin").await.expect("undo");
    assert_eq!(bans(&fake), (2, vec![1100, 1101]));
}

#[tokio::test]
async fn a_linked_machine_counts_for_its_host() {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    let pw = format!("--crowdsec-password={pw}");
    let (app, st, c) = app_with(&["--crowdsec-lapi-url", &url, &pw]).await;
    palisade::crowdsec::tick(&st, true).await;
    let (a, _) = st.db.create_agent("web 1", "admin").await.expect("agent");
    let (b, _) = st.db.create_agent("edge", "admin").await.expect("agent");
    let send = async |machine: &str, host: &str| {
        let form = format!("machine={machine}&host={host}");
        let r = app
            .clone()
            .oneshot(post_req("/crowdsec/machines", &form, &c));
        follow(&app, r.await.expect("res"), &c).await
    };
    let told = async || {
        palisade::timeline::check(&st).await;
        let rows = st.db.audit_by_action("INCIDENT", 0).await.expect("audit");
        rows.into_iter().map(|r| r.1).collect::<Vec<_>>()
    };
    let agents = async || st.db.list_agents().await.expect("agents");

    // CrowdSec calls the first host "nas"; "edge" is a host's name as it is.
    palisade::canary::tripped(&st, Some(a.id), "web 1", "/x", "opened", None).await;
    assert_eq!(told().await, Vec::<String>::new());
    let r = app.clone().oneshot(get_req("/crowdsec", &c));
    let page = body(r.await.expect("res")).await;
    assert!(
        page.contains("no host") && page.contains("same name"),
        "{page}"
    );

    for (machine, host, said) in [
        ("nas", "999", "That host does not exist."),
        ("nas", "x", "That host does not exist."),
        ("%20", "0", "Enter the machine"),
        ("a%0Ab", "0", "Enter the machine"),
        ("N%2FA", "0", "Enter the machine"),
    ] {
        assert!(send(machine, host).await.contains(said), "{machine} {host}");
    }
    assert!(st.db.crowdsec_hosts().await.expect("q").is_empty());

    let page = send("nas", &a.id.to_string()).await;
    assert!(
        page.contains("Alerts from nas now count for web 1."),
        "{page}"
    );
    let rows = told().await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].starts_with("web 1|") && rows[0].ends_with(" Canary+CrowdSec"));
    assert_eq!(told().await.len(), 1, "told once");
    // A name still works, and a link wins over it.
    palisade::canary::tripped(&st, Some(b.id), "edge", "/x", "opened", None).await;
    let rows = told().await;
    assert!(rows.iter().any(|r| r.starts_with("edge|")), "{rows:?}");
    send("edge", "0").await;
    let names = palisade::timeline::crowdsec_names(&st, &agents().await).await;
    assert_eq!(names["edge"], palisade::canary::hostname());

    // It follows a rename, moves as a whole, and goes with the host.
    st.db.rename_agent(a.id, "web 2").await.expect("rename");
    let names = palisade::timeline::crowdsec_names(&st, &agents().await).await;
    assert_eq!(names["nas"], "web 2");
    send("nas", &b.id.to_string()).await;
    let links = st.db.crowdsec_hosts().await.expect("q");
    assert_eq!((links.len(), links["nas"]), (2, Some(b.id)));
    let page = send("edge", "").await;
    assert!(
        page.contains("edge is no longer linked to a host."),
        "{page}"
    );
    st.db.delete_agent(b.id).await.expect("delete");
    let (n, _) = st.db.create_agent("edge", "admin").await.expect("agent");
    assert!(st.db.host_id(Some(n.id), "edge").await.is_ok());
    assert!(st.db.crowdsec_hosts().await.expect("q").is_empty());
    for (action, times) in [
        ("CROWDSEC_MACHINE_LINKED", 3),
        ("CROWDSEC_MACHINE_UNLINKED", 1),
    ] {
        let rows = st.db.audit_by_action(action, 0).await.expect("audit");
        assert_eq!(rows.len(), times, "{action}");
    }

    // Only an admin, with the page's own form.
    let u = st
        .db
        .create_user("op", "x", palisade::auth::Role::Operator, false);
    let u = u.await.expect("user");
    let s = st.db.create_session(&u.id, 3_600_000, None, None);
    let (raw, s) = s.await.expect("session");
    let op = format!("palisade_session={raw}|{}", s.csrf_token);
    let forged = format!("{}|x", c.split('|').next().expect("cookie"));
    for who in [&op, &forged] {
        let r = post_req("/crowdsec/machines", "machine=nas&host=0", who);
        let r = app.clone().oneshot(r).await.expect("res");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }
    let r = app.clone().oneshot(get_req("/crowdsec", &op));
    let page = body(r.await.expect("res")).await;
    assert!(page.contains("id=\"machines\"") && !page.contains("action=\"/crowdsec/machines\""));
}

#[tokio::test]
async fn only_what_a_machine_saw_counts() {
    let (url, fake) = fake_lapi().await;
    let pw = fake.lock().expect("lock").password.clone();
    // A blocklist: CrowdSec gives such an alert no machine.
    fake.lock().expect("lock").alerts = vec![alert(
        3,
        "192.0.2.77",
        "",
        "update : +1/-0 IPs",
        "N/A",
        json!([]),
    )];
    let pw = format!("--crowdsec-password={pw}");
    let args = [
        "--crowdsec-lapi-url",
        &url,
        &pw,
        "--crowdsec-read-only",
        "false",
    ];
    let (app, st, c) = app_with(&args).await;
    let (a, _) = st.db.create_agent("web 1", "admin").await.expect("agent");
    let page = async || {
        palisade::crowdsec::tick(&st, true).await;
        let r = app.clone().oneshot(get_req("/crowdsec", &c));
        let page = body(r.await.expect("res")).await;
        let at = page.find("id=\"machines\"").expect("card");
        page[at..].to_owned()
    };
    let sensed = async || {
        let items = palisade::timeline::collect(&st, 0).await;
        items.iter().filter(|i| i.sensor == "CrowdSec").count()
    };
    let told = async || {
        palisade::timeline::check(&st).await;
        st.db.audit_by_action("INCIDENT", 0).await.expect("q").len()
    };

    // Palisade answers a trap on "web 1" with a ban, which comes back as an alert of its own.
    palisade::canary::tripped(&st, Some(a.id), "web 1", "/x", "opened", None).await;
    let ban = palisade::crowdsec::check_ban("198.51.100.9", "ban", "4h", "trap", None);
    let ban = ban.expect("ban");
    st.crowdsec.ban(&ban, "admin").await.expect("banned");
    let card = page().await;
    assert_eq!(st.crowdsec.alerts(0, |_| true).len(), 2, "both were read");
    for not in ["N/A", "<code>palisade</code>", "no host", "without a host"] {
        assert!(!card.contains(not), "{not}: {card}");
    }
    // Not even once Palisade's own machine is linked to that host.
    let id = st.db.host_id(Some(a.id), "web 1").await.expect("id");
    let link = st.db.set_crowdsec_host("palisade", Some(&id), "admin");
    link.await.expect("link");
    assert_eq!((sensed().await, told().await), (0, 0));

    // What the same machine sees itself counts: it may also be a watcher.
    fake.lock().expect("lock").alerts.push(alert(
        4,
        "198.51.100.9",
        "NL",
        "crowdsecurity/ssh-bf",
        "palisade",
        json!([]),
    ));
    assert!(page().await.contains("<code>palisade</code>"));
    assert_eq!((sensed().await, told().await), (1, 1));
}
