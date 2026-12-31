//! End-to-end checks of login, sessions, CSRF and role gates through the router.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use tower::ServiceExt;

mod common;

/// Generated per run so no credential literal lives in the source.
fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

fn new_pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

async fn app() -> (Router, Arc<AppState>) {
    app_with(&[]).await
}

async fn app_with(extra: &[&str]) -> (Router, Arc<AppState>) {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let dir = std::env::temp_dir();
    palisade::auth::bootstrap::ensure_admin(&db, &dir, Some(pw()))
        .await
        .expect("bootstrap");
    // Behave like a first start with a generated password: change it on first sign-in.
    let admin = db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    db.set_password(&admin.id, &admin.password_hash, true, false)
        .await
        .expect("flag");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    (router(st.clone(), &cli.config), st)
}

fn form(uri: &str, body: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "nas:8080");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(body.to_owned())).expect("req")
}

fn get(uri: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).expect("req")
}

fn session_cookie(res: &axum::response::Response) -> String {
    let v = res
        .headers()
        .get(header::SET_COOKIE)
        .expect("set-cookie")
        .to_str()
        .expect("str");
    assert!(v.contains("HttpOnly") && v.contains("SameSite=Strict"));
    v.split(';').next().expect("pair").to_owned()
}

async fn body(res: axum::response::Response) -> String {
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

/// Send a form and, like a browser, load the page a 303 points to (u03: forms
/// answer with a redirect back to their list). The flash message and its
/// status (400 for an error) come from that page.
async fn send(
    app: Router,
    req: Request<Body>,
) -> Result<axum::response::Response, std::convert::Infallible> {
    let cookie = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let res = app.clone().oneshot(req).await?;
    if res.status() != StatusCode::SEE_OTHER {
        return Ok(res);
    }
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("location")
        .to_owned();
    if to.starts_with("/login") || to.starts_with("/jobs/") {
        return Ok(res);
    }
    app.oneshot(get(&to, cookie.as_deref())).await
}

fn csrf_from(html: &str) -> String {
    let i = html.find("name=\"_csrf\" value=\"").expect("csrf field") + 20;
    html[i..i + 43].to_owned()
}

#[tokio::test]
async fn anonymous_is_sent_to_login() {
    let (app, _) = app().await;
    let res = app.oneshot(get("/dashboard", None)).await.expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn wrong_password_then_lockout() {
    let (app, _) = app().await;
    for _ in 0..5 {
        let res = app
            .clone()
            .oneshot(form(
                "/login",
                &format!(
                    "username=admin&password={}",
                    palisade::auth::token::random_secret()
                ),
                None,
            ))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    // Even the right password is refused while locked.
    let res = app
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", pw()),
            None,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn unknown_user_looks_like_wrong_password() {
    let (app, _) = app().await;
    let res = app
        .oneshot(form(
            "/login",
            &format!(
                "username=nobody&password={}",
                palisade::auth::token::random_secret()
            ),
            None,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(body(res).await.contains("Invalid username or password."));
}

#[tokio::test]
async fn first_login_forces_password_change_then_works() {
    let (app, _) = app().await;
    let res = app
        .clone()
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", pw()),
            None,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/account/password");
    let c = session_cookie(&res);

    // Every page redirects to the password form until it is changed.
    let res = app
        .clone()
        .oneshot(get("/dashboard", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/account/password");

    let page = body(
        app.clone()
            .oneshot(get("/account/password", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    let csrf = csrf_from(&page);

    // Missing CSRF token is refused.
    let bad = format!("current={}&new={n}&confirm={n}", pw(), n = new_pw());
    let res = app
        .clone()
        .oneshot(form("/account/password", &bad, Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let ok = format!(
        "_csrf={csrf}&current={}&new={n}&confirm={n}",
        pw(),
        n = new_pw()
    );
    let res = app
        .clone()
        .oneshot(form("/account/password", &ok, Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login?changed");

    // Old session is gone (N7).
    let res = app
        .clone()
        .oneshot(get("/dashboard", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login");

    let res = app
        .clone()
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", new_pw()),
            None,
        ))
        .await
        .expect("res");
    // Setup is not done (clamd is unreachable), so the admin lands there first.
    assert_eq!(res.headers()[header::LOCATION], "/admin/setup");
    let c = session_cookie(&res);
    let res = app
        .clone()
        .oneshot(get("/dashboard", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("Dashboard") && html.contains("unreachable"));

    // Logout needs the token too, then ends the session.
    let csrf = csrf_from(&html);
    let res = app
        .clone()
        .oneshot(form("/logout", "", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = app
        .clone()
        .oneshot(form("/logout", &format!("_csrf={csrf}"), Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login?logout");
    let res = app.oneshot(get("/dashboard", Some(&c))).await.expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login");
}

#[tokio::test]
async fn cross_origin_posts_are_rejected() {
    let (app, _) = app().await;
    let mut req = form("/login", &format!("username=admin&password={}", pw()), None);
    req.headers_mut()
        .insert(header::ORIGIN, "http://evil.example".parse().expect("hv"));
    let res = app.clone().oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let mut req = form("/login", &format!("username=admin&password={}", pw()), None);
    req.headers_mut()
        .insert("sec-fetch-site", "cross-site".parse().expect("hv"));
    let res = app.clone().oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    let mut req = form("/login", &format!("username=admin&password={}", pw()), None);
    req.headers_mut()
        .insert(header::ORIGIN, "http://nas:8080".parse().expect("hv"));
    let res = app.oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn assets_and_404() {
    let (app, _) = app().await;
    let res = app
        .clone()
        .oneshot(get("/css/all.css", None))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_TYPE], "text/css");
    let res = app.clone().oneshot(get("/h2", None)).await.expect("res");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let res = app.oneshot(get("/../Cargo.toml", None)).await.expect("res");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

/// Every page, every role: the route table is explicit and tested (audit lesson 8).
#[tokio::test]
async fn route_table_by_role() {
    use palisade::auth::{Role, password};
    let (app, st) = app().await;
    // Role gates only; the Advanced switch has its own tests.
    st.edit_live(|c| c.advanced_features = true);
    let pages: &[(&str, Role)] = &[
        ("/dashboard", Role::Viewer),
        ("/clamd", Role::Viewer),
        ("/coverage", Role::Viewer),
        ("/hosts/server", Role::Viewer),
        ("/integrity", Role::Operator),
        ("/timeline", Role::Operator),
        ("/crowdsec", Role::Operator),
        ("/crowdsec/alerts", Role::Operator),
        ("/crowdsec/decisions", Role::Operator),
        ("/admin/users", Role::Admin),
        ("/admin/audit", Role::Admin),
        ("/admin/endpoints", Role::Admin),
        ("/scan", Role::Operator),
        ("/jobs", Role::Operator),
        ("/admin/api-tokens", Role::Admin),
        ("/admin/schedules", Role::Admin),
        ("/admin/watch", Role::Admin),
        ("/admin/canaries", Role::Admin),
        ("/admin/bait-kits", Role::Admin),
        ("/admin/integrations", Role::Admin),
        ("/admin/settings", Role::Admin),
        ("/admin/agents", Role::Admin),
        ("/admin/agents/install", Role::Admin),
        ("/admin/clamd-config", Role::Admin),
        ("/admin/firewall", Role::Admin),
        ("/admin/quarantine", Role::Admin),
        ("/admin/setup", Role::Admin),
    ];
    let posts: &[(&str, Role)] = &[
        ("/admin/users", Role::Admin),
        ("/admin/users/x/role", Role::Admin),
        ("/admin/users/x/password", Role::Admin),
        ("/admin/users/x/delete", Role::Admin),
        ("/admin/endpoints", Role::Admin),
        ("/admin/endpoints/x/default", Role::Admin),
        ("/admin/endpoints/x/enabled", Role::Admin),
        ("/admin/endpoints/x/delete", Role::Admin),
        ("/admin/endpoints/x/test", Role::Admin),
        ("/scan/path", Role::Operator),
        ("/scan/upload", Role::Operator),
        ("/crowdsec/decisions", Role::Admin),
        ("/crowdsec/decisions/1/delete", Role::Admin),
        ("/crowdsec/decisions/remove", Role::Admin),
        ("/crowdsec/refresh", Role::Admin),
        ("/integrity/run", Role::Admin),
        ("/admin/firewall/rules", Role::Admin),
        ("/admin/quarantine", Role::Admin),
        ("/admin/firewall/rules/delete", Role::Admin),
        ("/detections/triage", Role::Operator),
        ("/detections/quarantine", Role::Admin),
        ("/admin/firewall/refresh", Role::Admin),
        ("/admin/api-tokens", Role::Admin),
        ("/admin/api-tokens/x/revoke", Role::Admin),
        ("/admin/schedules", Role::Admin),
        ("/admin/schedules/x/run", Role::Admin),
        ("/admin/schedules/x/edit", Role::Admin),
        ("/account/sessions/end", Role::Viewer),
        ("/admin/schedules/x/enabled", Role::Admin),
        ("/admin/schedules/x/delete", Role::Admin),
        ("/admin/watch", Role::Admin),
        ("/admin/canaries", Role::Admin),
        ("/admin/canaries/x/delete", Role::Admin),
        ("/admin/bait-kits", Role::Admin),
        ("/admin/bait-kits/x/retire", Role::Admin),
        ("/admin/watch/x/enabled", Role::Admin),
        ("/admin/watch/x/delete", Role::Admin),
        ("/admin/watch/x/scan", Role::Admin),
        ("/admin/integrations/webhook/test", Role::Admin),
        ("/admin/integrations/alerts", Role::Admin),
        ("/admin/integrations/alerts/x", Role::Admin),
        ("/admin/integrations/alerts/x/delete", Role::Admin),
        ("/admin/integrations/alerts/x/test", Role::Admin),
        ("/admin/settings/review", Role::Admin),
        ("/admin/settings/apply", Role::Admin),
        ("/admin/agents", Role::Admin),
        ("/admin/agents/install", Role::Admin),
        ("/admin/agents/x/enabled", Role::Admin),
        ("/admin/agents/x/rotate", Role::Admin),
        ("/admin/agents/x/delete", Role::Admin),
        ("/admin/agents/x/relay", Role::Admin),
        ("/admin/setup/dismiss", Role::Admin),
    ];
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let h = password::hash(&palisade::auth::token::random_secret()).expect("hash");
        let u = st
            .db
            .create_user(&format!("t-{role}"), &h, role, false)
            .await
            .expect("user");
        let (raw, s) = st
            .db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        let c = format!("palisade_session={raw}");
        for (path, need) in pages {
            let res = app.clone().oneshot(get(path, Some(&c))).await.expect("res");
            let want = if role.allows(*need) {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(res.status(), want, "GET {path} as {role}");
        }
        for (path, need) in posts {
            let res = app
                .clone()
                .oneshot(form(
                    path,
                    &format!("_csrf={}&role=VIEWER&username=zz&password=x", s.csrf_token),
                    Some(&c),
                ))
                .await
                .expect("res");
            if role.allows(*need) {
                assert_ne!(res.status(), StatusCode::FORBIDDEN, "POST {path} as {role}");
            } else {
                assert_eq!(res.status(), StatusCode::FORBIDDEN, "POST {path} as {role}");
            }
        }
        // Anonymous never gets in.
        for (path, _) in pages {
            let res = app.clone().oneshot(get(path, None)).await.expect("res");
            assert_eq!(res.status(), StatusCode::SEE_OTHER, "GET {path} anonymous");
        }
    }
}

#[tokio::test]
async fn last_admin_cannot_be_removed() {
    use palisade::auth::Role;
    let (app, st) = app().await;
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    st.db
        .set_password(&admin.id, &admin.password_hash, false, false)
        .await
        .expect("clear flag");
    let (raw, s) = st
        .db
        .create_session(&admin.id, 3_600_000, None, None)
        .await
        .expect("session");
    let c = format!("palisade_session={raw}");
    let res = send(
        app.clone(),
        form(
            &format!("/admin/users/{}/role", admin.id),
            &format!("_csrf={}&role=VIEWER&enabled=1", s.csrf_token),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(
        body(res)
            .await
            .contains("At least one enabled admin must remain.")
    );
    let still = st.db.user_by_id(&admin.id).await.expect("q").expect("u");
    assert_eq!(still.role, Role::Admin);
}

/// Signed-in admin with the forced password change cleared.
async fn admin_cookie(st: &AppState) -> (String, String) {
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    st.db
        .set_password(&admin.id, &admin.password_hash, false, false)
        .await
        .expect("clear flag");
    let (raw, s) = st
        .db
        .create_session(&admin.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

#[tokio::test]
async fn endpoints_are_validated_and_allowlisted() {
    let (app, st) = app_with(&["--clamd-host-allowlist", "clamav,127.0.0.1"]).await;
    let (c, t) = admin_cookie(&st).await;
    let post = |body: String| {
        let app = app.clone();
        let c = c.clone();
        async move {
            send(app, form("/admin/endpoints", &body, Some(&c)))
                .await
                .expect("res")
        }
    };
    let res = post(format!("_csrf={t}&name=evil&address=tcp://10.0.0.9:3310")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("CLAMD_HOST_ALLOWLIST"));
    let res = post(format!("_csrf={t}&name=bad&address=tcp://a/b:3310")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(format!("_csrf={t}&name=nas&address=CLAMAV:3310")).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("tcp://CLAMAV:3310"));
    let res = post(format!("_csrf={t}&name=nas&address=clamav:3310")).await;
    assert!(body(res).await.contains("already taken"));

    // The default cannot be deleted; a non-default can.
    let list = st.db.list_endpoints().await.expect("list");
    let def = list.iter().find(|e| e.is_default).expect("default");
    let other = list.iter().find(|e| !e.is_default).expect("other");
    let res = send(
        app.clone(),
        form(
            &format!("/admin/endpoints/{}/delete", def.id),
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("Pick another default"));
    let res = send(
        app.clone(),
        form(
            &format!("/admin/endpoints/{}/delete", other.id),
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(st.db.list_endpoints().await.expect("list").len(), 1);

    // Dashboard lists the unreachable default without leaking the raw error.
    let res = app
        .clone()
        .oneshot(get("/dashboard", Some(&c)))
        .await
        .expect("res");
    let html = body(res).await;
    assert!(html.contains("unreachable") && html.contains("no response"));
}

/// "Confirm it's you" with the admin's password, as the step-up box on the page does.
async fn confirm_admin(app: &Router, c: &str, t: &str, next: &str) {
    let res = app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={t}&next={next}&proof={}", urlencode(pw())),
            Some(c),
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], next);
}

#[tokio::test]
async fn admin_issues_and_revokes_tokens() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    // A new credential needs a fresh "Confirm it's you" first (step-up).
    let html = body(
        app.clone()
            .oneshot(get("/admin/api-tokens", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("Confirm it") && html.contains("issuing an API token"));
    let res = send(
        app.clone(),
        form(
            "/admin/api-tokens",
            &format!("_csrf={t}&label=ci&scope=jobs%3Aread"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("s you first"));
    assert!(st.db.list_tokens().await.expect("list").is_empty());
    confirm_admin(&app, &c, &t, "/admin/api-tokens").await;
    let res = send(
        app.clone(),
        form(
            "/admin/api-tokens",
            &format!("_csrf={t}&label=ci&scope=jobs%3Aread&scope=health%3Aread&days=30"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("New token secret") && html.contains("pal_"));
    let list = st.db.list_tokens().await.expect("list");
    assert_eq!(
        list[0].scopes,
        vec!["jobs:read".to_owned(), "health:read".to_owned()]
    );
    assert!(list[0].expires_at.is_some());
    let res = app
        .clone()
        .oneshot(get("/admin/api-tokens", Some(&c)))
        .await
        .expect("res");
    assert!(!body(res).await.contains("New token secret"), "shown once");
    // The Responder preset reads cases on the picked host only, and always expires.
    let host = st.db.host_id(None, "x").await.expect("host");
    let ask = |rest: &str| {
        let b = format!(
            "_csrf={t}&label=&scope=jobs%3Aread&endpoint=1&roots=%2Fx&host={host}{rest}&preset=responder"
        );
        send(app.clone(), form("/admin/api-tokens", &b, Some(&c)))
    };
    let res = ask("&from=nowhere").await.expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = ask("&days=400").await.expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = ask("&from=192.0.2.1,+192.0.2.2").await.expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let list = st.db.list_tokens().await.expect("list");
    let r: Vec<_> = list.iter().filter(|t| t.label == "responder").collect();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].scopes, ["incidents:read"]);
    assert_eq!(r[0].host_ids.as_deref(), Some(&[host.clone()][..]));
    assert_eq!(r[0].allow_from.as_ref().map(Vec::len), Some(2));
    assert!(r[0].endpoint_ids.is_none() && r[0].path_roots.is_none());
    let days = (r[0].expires_at.expect("expires") - r[0].created_at) / 86_400_000;
    assert!((89..=90).contains(&days), "{days}");
    // The assistant preset is read-only whatever is ticked, and takes no path roots.
    let res = send(
        app.clone(),
        form(
            "/admin/api-tokens",
            &format!("_csrf={t}&label=&scope=scan%3Aupload&scope=scan%3Apath&roots=%2Fscan&preset=assistant"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let list = st.db.list_tokens().await.expect("list");
    let a = list
        .iter()
        .find(|t| t.label == "assistant")
        .expect("preset");
    assert_eq!(
        a.scopes,
        palisade::db::tokens::ASSISTANT_SCOPES
            .map(str::to_owned)
            .to_vec()
    );
    assert!(a.path_roots.is_none());
    let list: Vec<_> = list.into_iter().filter(|t| t.label == "ci").collect();
    let res = send(
        app.clone(),
        form(
            "/admin/api-tokens",
            &format!("_csrf={t}&label=bad&scope=root"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = send(
        app.clone(),
        form(
            &format!("/admin/api-tokens/{}/revoke", list[0].id),
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("Token revoked."));
}

#[tokio::test]
async fn admin_adds_an_agent_and_targets_it() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let post = |uri: String, b: String| {
        let app = app.clone();
        let c = c.clone();
        async move { send(app, form(&uri, &b, Some(&c))).await.expect("res") }
    };
    // Adding an agent creates a credential: refused until "Confirm it's you" (step-up).
    let res = post("/admin/agents".into(), format!("_csrf={t}&name=nas-2")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let html = body(res).await;
    assert!(html.contains("s you first") && html.contains("adding an agent"));
    assert!(st.db.list_agents().await.expect("list").is_empty());
    confirm_admin(&app, &c, &t, "/admin/agents").await;
    let res = post("/admin/agents".into(), format!("_csrf={t}&name=bad%20name")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post("/admin/agents".into(), format!("_csrf={t}&name=nas-2")).await;
    let html = body(res).await;
    assert!(html.contains("Set up nas-2 on its host") && html.contains("pal_agent_"));
    assert!(html.contains("AGENT_TOKEN_FILE") && html.contains("command: agent"));
    // Plain HTTP: say agents need HTTPS; the http:// compose is only the opt-in VPN variant.
    assert!(html.contains("Agents need HTTPS.") && html.contains("TLS_SELF_SIGNED"));
    assert!(html.contains("AGENT_SERVER_URL: http://nas:8080"));
    assert!(html.contains("AGENT_ALLOW_PLAINTEXT: "));
    assert!(html.contains("AGENT_ALLOW: scan,canaries,checks "));
    // The token goes into a file by pasting, never into a command line.
    assert!(html.contains("cat &gt; agent_token") && !html.contains("echo pal_agent_"));
    let a = st.db.list_agents().await.expect("list").remove(0);
    let res = app
        .clone()
        .oneshot(get("/admin/agents", Some(&c)))
        .await
        .expect("res");
    let html = body(res).await;
    assert!(
        !html.contains("Set up nas-2") && !html.contains("enroll-token"),
        "token shown once"
    );
    assert!(
        html.contains("never connected") && html.contains("docker compose logs palisade-agent")
    );
    // A refusal by the agent's own AGENT_ALLOW shows on the page with what to add.
    st.agents.note_problem(
        a.id,
        "Refused a FIREWALL job: add firewall to AGENT_ALLOW on that host if you want to allow it.",
    );
    let res = app
        .clone()
        .oneshot(get("/admin/agents", Some(&c)))
        .await
        .expect("res");
    assert!(body(res).await.contains("Last problem"));

    // Not offered as a target until it has connected and reported its roots.
    let res = post(
        "/scan/path".into(),
        format!("_csrf={t}&path=%2Fdata%2Fx&endpoint=a%3A{}", a.id),
    )
    .await;
    assert!(body(res).await.contains("has not connected yet"));
    st.db
        .heartbeat_agent(
            a.id,
            &palisade::db::agents::Heartbeat {
                ip: "100.82.0.9",
                version: "t",
                clamd_version: None,
                roots: &["/data".to_owned()],
                slots: 1,
            },
        )
        .await
        .expect("hb");
    let res = post(
        "/scan/path".into(),
        format!("_csrf={t}&path=%2Fetc&endpoint=a%3A{}", a.id),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(
        "/scan/path".into(),
        format!("_csrf={t}&path=%2Fdata%2Fx&endpoint=a%3A{}", a.id),
    )
    .await;
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let jobs = st.db.agent_jobs(a.id, "QUEUED").await.expect("jobs");
    assert_eq!(jobs[0].target, "/data/x");
    let res = post(
        "/admin/schedules".into(),
        format!(
            "_csrf={t}&name=remote&cron=%40daily&paths=%2Fdata&endpoint=a%3A{}&eicar=1",
            a.id
        ),
    )
    .await;
    assert!(body(res).await.contains("Added remote."));
    let s = st.db.list_schedules().await.expect("list").remove(0);
    assert_eq!((s.agent_id, s.endpoint_id), (Some(a.id), None));
    let n = palisade::schedule::run(&st, &s, "manual")
        .await
        .expect("run");
    assert_eq!(n, 1);
    let queued = st.db.agent_jobs(a.id, "QUEUED").await.expect("jobs");
    assert!(
        queued.iter().any(|j| j.kind == "CONTROL"),
        "EICAR control goes to the agent"
    );

    // A new token is a new credential too: another session that has not confirmed is refused.
    let (c2, t2) = admin_cookie(&st).await;
    let before = st.db.agent(a.id).await.expect("q").expect("agent").prefix;
    let res = send(
        app.clone(),
        form(
            &format!("/admin/agents/{}/rotate", a.id),
            &format!("_csrf={t2}"),
            Some(&c2),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("s you first"));
    assert_eq!(
        st.db.agent(a.id).await.expect("q").expect("agent").prefix,
        before,
        "token unchanged"
    );
    let res = post(
        format!("/admin/agents/{}/rotate", a.id),
        format!("_csrf={t}"),
    )
    .await;
    assert!(body(res).await.contains("the old one no longer works"));
    let res = post(
        format!("/admin/agents/{}/delete", a.id),
        format!("_csrf={t}"),
    )
    .await;
    assert!(body(res).await.contains("Removed nas-2."));
    assert!(
        st.db
            .agent_jobs(a.id, "QUEUED")
            .await
            .expect("jobs")
            .is_empty()
    );
}

#[tokio::test]
async fn agent_setup_uses_public_url_https_and_the_ticked_permissions() {
    let dir = std::env::temp_dir().join(format!("palisade-ui-tls-{}", palisade::db::new_id()));
    let data = dir.to_str().expect("utf8").to_owned();
    let (app, st) = app_with(&[
        "--public-url",
        "https://palisade.example.com",
        "--allowed-hosts",
        "nas",
        "--tls-self-signed",
        "--data-dir",
        &data,
    ])
    .await;
    let (c, t) = admin_cookie(&st).await;
    let page = || {
        Request::get("/admin/agents")
            .header(header::HOST, "nas:8080")
            .header(header::COOKIE, &c)
            .body(Body::empty())
            .expect("req")
    };
    let html = body(app.clone().oneshot(page()).await.expect("res")).await;
    assert!(
        html.contains("value=\"https://palisade.example.com\""),
        "PUBLIC_URL prefilled"
    );
    assert!(!html.contains("Agents need HTTPS."));
    assert!(html.contains("name=\"allow\" value=\"firewall\""));
    confirm_admin(&app, &c, &t, "/admin/agents").await;

    let res = app
        .clone()
        .oneshot(form(
            "/admin/agents",
            &format!("_csrf={t}&choices=1&name=edge&server=&folder=%2Fsrv%2Fmedia&allow=scan&allow=quarantine"),
            Some(&c),
        ))
        .await
        .expect("res");
    let html = body(res).await;
    assert!(
        html.contains("AGENT_SERVER_URL: https://palisade.example.com "),
        "{html}"
    );
    assert!(html.contains("AGENT_SERVER_FINGERPRINT: "));
    assert!(html.contains("AGENT_ALLOW: scan,quarantine "));
    assert!(html.contains("SCAN_ROOTS: /srv/media "));
    assert!(html.contains("QUARANTINE_DIR: /quarantine"));
    assert!(!html.contains("AGENT_ALLOW_PLAINTEXT"));
    assert!(html.contains("data-copy=\"enroll-compose\""));

    // Bad input is refused with what to do, and nothing is created.
    for (body_s, says) in [
        ("name=x1&choices=1&allow=root", "Unknown permission."),
        ("name=x2&choices=1", "Tick at least one"),
        (
            "name=x3&allow=scan&server=https%3A%2F%2Fu%3Ap%40h",
            "Server address",
        ),
        ("name=x4&allow=scan&folder=%2Fa%20b", "Folder to scan"),
    ] {
        let res = app
            .clone()
            .oneshot(form(
                "/admin/agents",
                &format!("_csrf={t}&{body_s}"),
                Some(&c),
            ))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let html = body(app.clone().oneshot(page()).await.expect("res")).await;
        assert!(html.contains(says), "{says}");
        assert_eq!(st.db.list_agents().await.expect("list").len(), 1, "{says}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn settings_are_reviewed_then_saved() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let post = |uri: &'static str, body: String| {
        let app = app.clone();
        let c = c.clone();
        async move { app.oneshot(form(uri, &body, Some(&c))).await.expect("res") }
    };
    let res = app
        .clone()
        .oneshot(get("/admin/settings", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("SCAN_CONCURRENCY") && html.contains("Deployment"));
    let res = post(
        "/admin/settings/review",
        format!("_csrf={t}&SCAN_CONCURRENCY=0"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(
        "/admin/settings/review",
        format!("_csrf={t}&SCAN_CONCURRENCY=5&WEBHOOK_EVENTS=all&JOB_RETENTION_DAYS="),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("Review changes"), "{html}");
    assert!(
        !html.contains("JOB_RETENTION_DAYS"),
        "unchanged fields are left out"
    );
    let rev = html
        .split("name=\"_revision\" value=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("revision")
        .to_owned();
    let apply = format!("_csrf={t}&_revision={rev}&SCAN_CONCURRENCY=5&WEBHOOK_EVENTS=all");
    let res = post("/admin/settings/apply", apply.clone()).await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("In force now."));
    assert_eq!(st.live().scan_concurrency, 5);
    assert_eq!(st.notifier.events(), palisade::config::WebhookEvents::All);
    assert_ne!(
        st.cfg.scan_concurrency, 5,
        "the start-up configuration stays as it was"
    );
    let saved: Vec<(String, String)> = st
        .db
        .list_settings()
        .await
        .expect("list")
        .into_iter()
        .map(|s| (s.name, s.value))
        .collect();
    assert_eq!(
        saved,
        vec![
            ("SCAN_CONCURRENCY".into(), "5".into()),
            ("WEBHOOK_EVENTS".into(), "all".into())
        ]
    );
    // A stale review is refused.
    let res = post(
        "/admin/settings/apply",
        format!("_csrf={t}&_revision={rev}&SCAN_CONCURRENCY=6"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // Stored values also reach the config on the next start.
    let rows = st.db.list_settings().await.expect("list");
    let cfg = palisade::settings::overlay(st.cfg.clone(), &rows);
    assert_eq!(cfg.scan_concurrency, 5);
    // Clearing a field goes back to the default.
    let rev = palisade::db::settings::revision(&rows);
    let res = post(
        "/admin/settings/apply",
        format!("_csrf={t}&_revision={rev}&SCAN_CONCURRENCY="),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(st.db.list_settings().await.expect("list").len(), 1);
    assert_eq!(st.live().scan_concurrency, st.cfg.scan_concurrency);
    // Turning "Advanced features" on needs a fresh password; the changes stay on the page.
    assert!(!st.advanced());
    let rev = palisade::db::settings::revision(&st.db.list_settings().await.expect("list"));
    let res = post(
        "/admin/settings/apply",
        format!("_csrf={t}&_revision={rev}&ADVANCED_FEATURES=true"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let html = body(res).await;
    assert!(
        html.contains("name=\"_proof\"")
            && html.contains("name=\"ADVANCED_FEATURES\" value=\"true\"")
    );
    assert!(!st.advanced());
    let res = post(
        "/admin/settings/apply",
        format!("_csrf={t}&_revision={rev}&ADVANCED_FEATURES=true&_proof=wrong-password"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(!st.advanced());
    let res = post(
        "/admin/settings/apply",
        format!(
            "_csrf={t}&_revision={rev}&ADVANCED_FEATURES=true&_proof={}",
            pw()
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(st.advanced());
    let rev = palisade::db::settings::revision(&st.db.list_settings().await.expect("list"));
    let res = post(
        "/admin/settings/apply",
        format!("_csrf={t}&_revision={rev}&ADVANCED_FEATURES="),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(!st.advanced(), "back to the default: off");
}

#[tokio::test]
async fn reset_admin_recovers_a_locked_out_admin() {
    use palisade::auth::Role;
    let (app, st) = app().await;
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    st.db
        .set_role_enabled(&admin.id, Role::Viewer, false)
        .await
        .expect("break it");
    let dir = std::env::temp_dir().join(format!("cvw-reset-{}", palisade::db::new_id()));
    let file = palisade::auth::bootstrap::reset_admin(&st.db, &dir)
        .await
        .expect("reset");
    let pw = std::fs::read_to_string(&file)
        .expect("file")
        .trim()
        .to_owned();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let u = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    assert!(u.enabled && u.role == Role::Admin && u.must_change_password);
    let res = app
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", urlencode(&pw)),
            None,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/account/password");
    let _ = std::fs::remove_dir_all(dir);
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

#[tokio::test]
async fn static_assets_are_versioned_compressed_and_revalidated() {
    let (app, _st) = app().await;
    let v = palisade::web::asset_v();
    let res = app
        .clone()
        .oneshot(
            Request::get(format!("/css/all.css?v={v}"))
                .header(header::ACCEPT_ENCODING, "gzip")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(res.headers()[header::CONTENT_ENCODING], "gzip");
    assert!(
        res.headers()[header::CACHE_CONTROL]
            .to_str()
            .is_ok_and(|c| c.contains("immutable"))
    );
    let etag = res.headers()[header::ETAG].clone();
    let res = app
        .clone()
        .oneshot(
            Request::get("/css/all.css")
                .header(header::IF_NONE_MATCH, etag)
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(res.headers()[header::CACHE_CONTROL], "public, max-age=3600");
    let page = app
        .oneshot(Request::get("/login").body(Body::empty()).expect("req"))
        .await
        .expect("res");
    let html = String::from_utf8(
        axum::body::to_bytes(page.into_body(), 1 << 20)
            .await
            .expect("body")
            .to_vec(),
    )
    .expect("utf8");
    assert!(html.contains(&format!("/css/app.css?v={v}")));
}

#[tokio::test]
async fn admin_plants_and_retires_a_bait_kit() {
    let base = std::env::temp_dir().join(format!("palisade-ui-kit-{}", palisade::db::new_id()));
    std::fs::create_dir_all(base.join("media")).expect("mkdir");
    let roots = base.join("media").to_str().expect("utf8").to_owned();
    let (app, st) = app_with(&["--scan-roots", &roots]).await;
    let (c, t) = admin_cookie(&st).await;
    let post = |body: String| {
        let app = app.clone();
        let c = c.clone();
        async move {
            send(app, form("/admin/bait-kits", &body, Some(&c)))
                .await
                .expect("res")
        }
    };
    let all = "env=1&compose=1&notes=1&dump=1";
    // System folders, scanned folders and an empty pick are refused.
    let res = post(format!("_csrf={t}&host=&dir=/etc/app&{all}")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(format!("_csrf={t}&host=&dir={}&{all}", urlencode(&roots))).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("inside the scanned folder"));
    let dir = base.join("app").to_str().expect("utf8").to_owned();
    let res = post(format!("_csrf={t}&host=&dir={}", urlencode(&dir))).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(format!("_csrf={t}&host=&dir={}/&{all}", urlencode(&dir))).await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("PALISADE_API_TOKEN=pal_") && html.contains("AGENT_TOKEN: pal_agent_"));
    let kits = st.db.list_bait_kits().await.expect("kits");
    assert_eq!(kits.len(), 1);
    assert_eq!(kits[0].dir, dir);
    let files = st.db.host_canaries(None).await.expect("q");
    assert_eq!(files.len(), 4);
    for f in &files {
        assert_eq!(f.kit_id.as_deref(), Some(kits[0].id.as_str()));
        assert!(f.path.starts_with(&format!("{dir}/")) && f.create_file);
        // Sealed at rest: the token text is not in the database.
        let sealed = f.bait.as_deref().expect("bait");
        assert!(!sealed.contains("pal_"));
        let open = st
            .sealer
            .open(sealed, &palisade::canary::bait_context(&f.id))
            .expect("open");
        assert!(
            String::from_utf8(open).expect("utf8").contains("pal_")
                || f.path.ends_with(".md")
                || f.path.ends_with(".sql")
        );
    }
    let tokens = st.db.list_honeytokens().await.expect("q");
    assert_eq!(tokens.len(), 4);
    assert!(
        tokens
            .iter()
            .all(|h| h.kit_id.as_deref() == Some(kits[0].id.as_str()))
    );
    // The same folder twice on one host is refused.
    let res = post(format!("_csrf={t}&host=&dir={}&{all}", urlencode(&dir))).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // A kit of only notes keeps only the sign-in and the link.
    let res = post(format!(
        "_csrf={t}&host=&dir={}&notes=1",
        urlencode(base.join("ops").to_str().expect("utf8"))
    ))
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(st.db.list_honeytokens().await.expect("q").len(), 6);
    let res = app
        .clone()
        .oneshot(get("/admin/bait-kits", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let res = send(
        app.clone(),
        form(
            &format!("/admin/bait-kits/{}/retire", kits[0].id),
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("Retired the bait kit"));
    assert_eq!(st.db.host_canaries(None).await.expect("q").len(), 1);
    let tokens = st.db.list_honeytokens().await.expect("q");
    assert_eq!(
        tokens
            .iter()
            .filter(|h| h.kit_id.as_deref() == Some(kits[0].id.as_str()) && h.revoked_at.is_some())
            .count(),
        4
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn admin_manages_canaries_per_host() {
    let base = std::env::temp_dir().join(format!("palisade-ui-can-{}", palisade::db::new_id()));
    std::fs::create_dir_all(base.join("media")).expect("mkdir");
    std::fs::create_dir_all(base.join("share")).expect("mkdir");
    let roots = base.join("media").to_str().expect("utf8").to_owned();
    let (app, st) = app_with(&["--scan-roots", &roots]).await;
    let (c, t) = admin_cookie(&st).await;
    let (agent, _) = st.db.create_agent("edge-1", "admin").await.expect("agent");
    let post = |body: String| {
        let app = app.clone();
        let c = c.clone();
        async move {
            send(app, form("/admin/canaries", &body, Some(&c)))
                .await
                .expect("res")
        }
    };
    // Inside a scanned folder: refused, since scans would trip it.
    let res = post(format!(
        "_csrf={t}&host=&path={}/bait.txt&create=1",
        urlencode(&roots)
    ))
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("inside the scanned folder"));
    let res = post(format!("_csrf={t}&host=&path=relative.txt")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let decoy = base.join("share").join("passwords.csv");
    let decoy_s = decoy.to_str().expect("utf8").to_owned();
    let res = post(format!(
        "_csrf={t}&host=&path={}&create=1",
        urlencode(&decoy_s)
    ))
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let res = post(format!(
        "_csrf={t}&host={}&path=/home/ops/vpn.conf",
        agent.id
    ))
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("edge-1") && html.contains("/home/ops/vpn.conf"));
    assert!(html.contains("-k palisade_canary"), "auditd rule offered");
    let dup = post(format!(
        "_csrf={t}&host={}&path=/home/ops/vpn.conf",
        agent.id
    ))
    .await;
    assert_eq!(dup.status(), StatusCode::BAD_REQUEST);
    let list = st.db.list_canaries().await.expect("q");
    assert_eq!(list.len(), 2);
    let central = list.iter().find(|c| c.agent_id.is_none()).expect("central");
    let res = send(
        app.clone(),
        form(
            &format!("/admin/canaries/{}/delete", central.id),
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("left in place"));
    assert_eq!(st.db.list_canaries().await.expect("q").len(), 1);
    // Coverage lists this server and the agent, with the agent's canary waiting for it.
    let res = app
        .clone()
        .oneshot(get("/coverage", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("edge-1") && html.contains("this server"));
    assert!(html.contains("Ransomware and snooping") && html.contains("1 missing"));
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn this_servers_aide_report_is_read_and_shown() {
    let dir = std::env::temp_dir().join(format!("palisade-aide-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let log = dir.join("aide.log");
    std::fs::write(
        &log,
        "Start timestamp: 2026-11-11 03:00:01 +0000 (AIDE 0.17.4)\nAIDE found differences between database and filesystem!!\n\nSummary:\n  Added entries:\t1\n  Removed entries:\t0\n  Changed entries:\t0\n\nAdded entries:\n\nf++++++++++++++++: /etc/cron.d/backdoor\n",
    )
    .expect("write");
    let log_s = log.to_str().expect("utf8").to_owned();
    let none_s = dir.join("rkhunter.log").to_str().expect("utf8").to_owned();
    let (app, st) = app_with(&["--aide-log", &log_s, "--rkhunter-log", &none_s]).await;
    let (c, _) = admin_cookie(&st).await;
    palisade::integrity::spawn(st.clone());
    let mut found = false;
    for _ in 0..50 {
        if !st.db.recent_integrity(5).await.expect("q").is_empty() {
            found = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(found, "report read");
    let html = body(
        app.clone()
            .oneshot(get("/integrity", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(
        html.contains("/etc/cron.d/backdoor") && html.contains("1 added, 0 removed, 0 changed")
    );
    let cov = body(app.oneshot(get("/coverage", Some(&c))).await.expect("res")).await;
    assert!(cov.contains("aide: 1 added"));
    assert!(cov.contains("no Falco reports from this host"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Docker's published ports are marked per port until a rule covers Docker traffic.
#[tokio::test]
async fn docker_published_ports_say_whether_the_plan_covers_them() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    st.edit_live(|c| c.advanced_features = true);
    st.firewalls.set(
        None,
        "### nft\ntable inet filter {\n}\n### listening\n\
         tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))\n\
         tcp LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:* users:((\"docker-proxy\",pid=2,fd=4))\n"
            .into(),
    );
    let page = |app: Router| {
        let c = c.clone();
        async move {
            body(
                app.oneshot(get("/admin/firewall", Some(&c)))
                    .await
                    .expect("res"),
            )
            .await
        }
    };
    let html = page(app.clone()).await;
    assert_eq!(
        html.matches("not covered (Docker)</span>").count(),
        1,
        "{html}"
    );
    // A rule without Docker ticked still leaves it uncovered.
    let res = send(
        app.clone(),
        form(
            "/admin/firewall/rules",
            &format!("_csrf={t}&host=&port=8080&proto=tcp&allow=192.168.1.0%2F24"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("Added 8080/tcp"));
    assert!(
        page(app.clone())
            .await
            .contains("not covered (Docker)</span>")
    );
    let res = send(
        app.clone(),
        form(
            "/admin/firewall/rules",
            &format!("_csrf={t}&host=&port=8080&proto=tcp&allow=192.168.1.0%2F24&docker=1"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(body(res).await.contains("Added 8080/tcp"));
    let html = page(app.clone()).await;
    assert!(
        !html.contains("not covered (Docker)</span>") && html.contains("covered (Docker)</span>")
    );
    assert!(html.contains("ct status dnat meta l4proto tcp ct original proto-dst 8080"));
    let plan = st.db.firewall_plan(None).await.expect("plan");
    assert!(plan.rules[0].docker);

    // A plan that cannot be read is left alone, not saved again with only the new rule.
    sqlx::query("UPDATE firewall_plans SET rules_json = 'unreadable'")
        .execute(st.db.pool())
        .await
        .expect("break");
    for (uri, port) in [
        ("/admin/firewall/rules", 9090),
        ("/admin/firewall/rules/delete", 8080),
    ] {
        let f = format!("_csrf={t}&host=&port={port}&proto=tcp&allow=192.168.1.0%2F24");
        let res = send(app.clone(), form(uri, &f, Some(&c)))
            .await
            .expect("res");
        assert!(body(res).await.contains("Service unavailable."), "{uri}");
    }
    let raw: String = sqlx::query_scalar("SELECT rules_json FROM firewall_plans")
        .fetch_one(st.db.pool())
        .await
        .expect("row");
    assert_eq!(raw, "unreadable");
}

#[tokio::test]
async fn firewall_plan_is_checked_and_previewed() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let post = |uri: &'static str, body: String| {
        let app = app.clone();
        let c = c.clone();
        async move { send(app, form(uri, &body, Some(&c))).await.expect("res") }
    };
    // Off by default: the page is read-only and writes are refused with where to turn them on.
    let html = body(
        app.clone()
            .oneshot(get("/admin/firewall", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("this page is read-only") && html.contains("/admin/settings"));
    assert!(!html.contains("Add to plan") && !html.contains("data-stepup=\"firewall.apply\""));
    assert!(html.contains("Read now"), "reading stays");
    assert!(
        html.contains("which inbound rules never block"),
        "honest rollback text"
    );
    for (uri, b) in [
        ("/admin/firewall/rules", "port=2049&proto=tcp&allow="),
        ("/admin/firewall/rules/delete", "port=2049&proto=tcp"),
    ] {
        let res = post(uri, format!("_csrf={t}&host=&{b}")).await;
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{uri}");
        assert!(body(res).await.contains("Advanced features"));
    }
    let res = app
        .clone()
        .oneshot(
            Request::post("/integrity/confirm/options")
                .header(header::COOKIE, &c)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(format!(
                    "{{\"csrf\":\"{t}\",\"host\":\"\",\"action\":\"firewall.apply\"}}"
                )))
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN, "apply refused too");
    assert!(
        st.db
            .firewall_plan(None)
            .await
            .expect("plan")
            .rules
            .is_empty()
    );
    st.edit_live(|c| c.advanced_features = true);
    let res = post(
        "/admin/firewall/rules",
        format!("_csrf={t}&host=&port=2049&proto=tcp&allow=100.82.0.0%2F16%2C+10.0.0.0%2F8"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    let page = body(res).await;
    assert!(page.contains("Added 2049/tcp"));
    assert!(page.contains("tcp dport 2049 ip saddr { 10.0.0.0/8, 100.82.0.0/16 } accept"));
    assert!(page.contains("tcp dport 2049 drop"));
    for bad in [
        "port=0&proto=tcp&allow=",
        "port=70000&proto=tcp&allow=",
        "port=80&proto=tcp&allow=not-a-cidr",
        "port=80&proto=tcp&allow=1.2.3.4%2F8%3B+flush+ruleset",
    ] {
        let res = post("/admin/firewall/rules", format!("_csrf={t}&host=&{bad}")).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{bad}");
    }
    let plan = st.db.firewall_plan(None).await.expect("plan");
    assert_eq!(plan.rules.len(), 1);
    assert_eq!(plan.rules[0].allow, ["10.0.0.0/8", "100.82.0.0/16"]);
    // An agent has its own plan.
    let (a, _) = st.db.create_agent("vps-fw", "admin").await.expect("agent");
    let res = post(
        "/admin/firewall/rules",
        format!(
            "_csrf={t}&host={}&port=22&proto=tcp&allow=100.82.0.0%2F16",
            a.id
        ),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert_eq!(
        st.db
            .firewall_plan(Some(a.id))
            .await
            .expect("p")
            .rules
            .len(),
        1
    );
    assert_eq!(st.db.firewall_plan(None).await.expect("p").rules.len(), 1);
    let res = post(
        "/admin/firewall/rules",
        format!("_csrf={t}&host=999999&port=22&proto=tcp&allow="),
    )
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // No systemd here: reading the firewall says so instead of failing silently.
    let res = post("/admin/firewall/refresh", format!("_csrf={t}&host=")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let res = post(
        "/admin/firewall/rules/delete",
        format!("_csrf={t}&host=&port=2049&proto=tcp"),
    )
    .await;
    assert_eq!(res.status(), StatusCode::OK);
    assert!(st.db.firewall_plan(None).await.expect("p").rules.is_empty());
    assert_eq!(
        st.db
            .audit_by_action("FIREWALL_PLAN", 0)
            .await
            .expect("a")
            .len(),
        3
    );
}

#[tokio::test]
async fn quarantine_is_off_until_configured_and_needs_a_real_detection() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let res = app
        .clone()
        .oneshot(get("/admin/quarantine", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("QUARANTINE_DIR"));
    for d in ["999999", "x", ""] {
        let res = send(
            app.clone(),
            form(
                "/admin/quarantine",
                &format!("_csrf={t}&detection={d}"),
                Some(&c),
            ),
        )
        .await
        .expect("res");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{d}");
    }
    // Held files are counted with their total size.
    for (p, size) in [("/scan/a.exe", 2048), ("/scan/b.exe", 1024)] {
        let i = st
            .db
            .create_quarantine(None, p, "Eicar", "admin")
            .await
            .expect("create")
            .expect("new");
        st.db
            .set_quarantine_state(
                &i.id,
                palisade::db::quarantine::HELD,
                None,
                Some(("ab", size)),
                "admin",
            )
            .await
            .expect("held");
    }
    let res = app
        .clone()
        .oneshot(get("/admin/quarantine", Some(&c)))
        .await
        .expect("res");
    let html = body(res).await;
    assert!(
        html.contains("<strong>2</strong> file(s) in quarantine, <strong>3.0 KiB</strong>"),
        "{html}"
    );
}

/// QUARANTINE_NEVER folders show "protected" instead of a quarantine button, and a
/// hand-made post for one is refused before anything is recorded.
#[tokio::test]
async fn never_folders_are_report_only() {
    use palisade::db::jobs::{NewJob, Outcome};
    let qdir = std::env::temp_dir().join(format!("palisade-uiq-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&qdir).expect("q");
    let (app, st) = app_with(&[
        "--quarantine-dir",
        &qdir.display().to_string(),
        "--quarantine-never",
        "/scan/photos,/scan/drive",
    ])
    .await;
    let (c, t) = admin_cookie(&st).await;
    let job = st
        .db
        .create_job(NewJob {
            kind: "PATH",
            target: "/scan",
            endpoint_id: None,
            schedule_id: None,
            agent_id: None,
            submitted_by: Some("admin"),
            transport: "UI",
            running: true,
            skip: None,
        })
        .await
        .expect("job");
    let mut o = Outcome {
        verdict: "VIRUS_FOUND",
        files_scanned: 2,
        ..Outcome::default()
    };
    o.detections
        .insert("/scan/photos/2019/a.jpg".into(), vec!["Heur.Photo".into()]);
    o.detections
        .insert("/scan/other/b.exe".into(), vec!["Eicar".into()]);
    st.db.finish_job(&job.id, &o).await.expect("finish");
    let html = body(
        app.clone()
            .oneshot(get("/detections", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert_eq!(html.matches("> protected</span>").count(), 1, "{html}");
    assert_eq!(html.matches("action=\"/admin/quarantine\"").count(), 1);
    let html = body(
        app.clone()
            .oneshot(get(&format!("/jobs/{}", job.id), Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert_eq!(html.matches("> protected</span>").count(), 1, "{html}");
    let html = body(
        app.clone()
            .oneshot(get("/admin/quarantine", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("<code>/scan/photos</code>, <code>/scan/drive</code>"));
    let d = st
        .db
        .detections_for_job(&job.id)
        .await
        .expect("d")
        .into_iter()
        .find(|d| d.path.starts_with("/scan/photos"))
        .expect("photo");
    let res = send(
        app.clone(),
        form(
            "/admin/quarantine",
            &format!("_csrf={t}&detection={}", d.id),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    let html = body(res).await;
    assert!(html.contains("QUARANTINE_NEVER"), "{html}");
    assert!(st.db.list_quarantine(10).await.expect("q").is_empty());
    let _ = std::fs::remove_dir_all(&qdir);
}

#[tokio::test]
async fn empty_clamd_allowlist_allows_only_the_install_endpoint() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let post = |addr: &str| {
        let app = app.clone();
        let c = c.clone();
        let body = format!("_csrf={t}&name=x{}&address={addr}", addr.len());
        async move {
            send(app, form("/admin/endpoints", &body, Some(&c)))
                .await
                .expect("res")
        }
    };
    let res = post("tcp://evil.example:3310").await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("CLAMD_HOST_ALLOWLIST"));
    let res = post("tcp://127.0.0.1:3311").await;
    assert_ne!(res.status(), StatusCode::BAD_REQUEST);
}

// ---- UI audit round (u02, u03, u06) ----

async fn last_seen(st: &AppState) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT last_seen_at FROM sessions")
        .fetch_one(st.db.pool())
        .await
        .expect("last seen")
}

#[tokio::test]
async fn background_refresh_does_not_extend_the_session() {
    let (app, st) = app().await;
    let (c, _) = admin_cookie(&st).await;
    let old = palisade::db::now_ms() - 5 * 60_000;
    sqlx::query("UPDATE sessions SET last_seen_at = ?")
        .bind(old)
        .execute(st.db.pool())
        .await
        .expect("age the session");
    let req = Request::get("/dashboard")
        .header(header::COOKIE, &c)
        .header("x-palisade-refresh", "1")
        .body(Body::empty())
        .expect("req");
    let res = app.clone().oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    assert!(html.contains("data-refresh-region") && !html.contains("http-equiv=\"refresh\""));
    assert_eq!(last_seen(&st).await, old, "a refresh is not activity");
    let res = app.oneshot(get("/dashboard", Some(&c))).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(last_seen(&st).await > old, "a real page load is");
}

#[tokio::test]
async fn forms_go_back_to_their_list_and_risky_actions_ask_first() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let res = app
        .clone()
        .oneshot(form(
            "/admin/users",
            &format!("_csrf={t}&username=jane&role=VIEWER&password={}", pw()),
            Some(&c),
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/admin/users");
    let page = body(
        app.clone()
            .oneshot(get("/admin/users", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(
        page.contains("Created jane."),
        "message shown once after the redirect"
    );
    assert!(
        page.contains("<details class=\"confirm\">"),
        "delete asks first"
    );
    assert!(
        page.contains("can&#39;t be undone")
            || page.contains("can&#x27;t be undone")
            || page.contains("can't be undone")
    );
    let again = body(
        app.oneshot(get("/admin/users", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(!again.contains("Created jane."), "and not again");
}

#[tokio::test]
async fn admin_edits_agents_and_endpoints_in_place() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let (a, _) = st.db.create_agent("nas-2", "admin").await.expect("agent");
    st.db.create_agent("nas-3", "admin").await.expect("agent");
    let post = |uri: String, b: String| {
        let app = app.clone();
        let c = c.clone();
        async move { send(app, form(&uri, &b, Some(&c))).await.expect("res") }
    };
    let res = post(
        format!("/admin/agents/{}/rename", a.id),
        format!("_csrf={t}&name=nas-3"),
    )
    .await;
    assert!(body(res).await.contains("That name is already taken."));
    let res = post(
        format!("/admin/agents/{}/rename", a.id),
        format!("_csrf={t}&name=bad%20name"),
    )
    .await;
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "the list shows the error"
    );
    assert!(body(res).await.contains("Names are 1 to 64"));
    let res = post(
        format!("/admin/agents/{}/rename", a.id),
        format!("_csrf={t}&name=backup-nas"),
    )
    .await;
    assert!(body(res).await.contains("Renamed nas-2 to backup-nas."));
    assert_eq!(
        st.db.agent(a.id).await.expect("q").expect("a").name,
        "backup-nas"
    );

    let ep = st.db.list_endpoints().await.expect("list").remove(0);
    let res = post(
        format!("/admin/endpoints/{}/edit", ep.id),
        format!("_csrf={t}&name=main&address=tcp://evil.example:3310"),
    )
    .await;
    assert!(body(res).await.contains("CLAMD_HOST_ALLOWLIST"));
    let res = post(
        format!("/admin/endpoints/{}/edit", ep.id),
        format!("_csrf={t}&name=main&address={}", ep.address),
    )
    .await;
    assert!(body(res).await.contains("Saved main."));
    assert_eq!(
        st.db.endpoint(ep.id).await.expect("q").expect("e").name,
        "main"
    );
}

#[tokio::test]
async fn audit_log_filters_pages_and_exports() {
    let (app, st) = app().await;
    let (c, _) = admin_cookie(&st).await;
    for i in 0..60 {
        st.db
            .audit(palisade::db::audit::AuditEntry {
                username: Some("ops".into()),
                action: if i % 2 == 0 { "TEST_EVEN" } else { "TEST_ODD" },
                outcome: "OK",
                details: Some(format!("=item {i}")),
                ..Default::default()
            })
            .await;
    }
    let page = body(
        app.clone()
            .oneshot(get("/admin/audit?action=TEST_ODD&q=item+59", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(
        page.contains("=item 59")
            && !page.contains("=item 57")
            && !page.contains("TEST_EVEN</code>")
    );
    let page = body(
        app.clone()
            .oneshot(get("/admin/audit?user=ops", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(
        page.contains("60 event(s)") && page.contains("Page 1 of 2") && page.contains("page=1")
    );
    let res = app
        .oneshot(get("/admin/audit.csv?action=TEST_EVEN", Some(&c)))
        .await
        .expect("res");
    assert_eq!(
        res.headers()[header::CONTENT_TYPE],
        "text/csv; charset=utf-8"
    );
    let csv = body(res).await;
    assert!(csv.starts_with("at,user,action,outcome,details,job_id,ip\n"));
    assert_eq!(csv.matches("TEST_EVEN").count(), 30);
    assert!(csv.contains("\"'=item 0\""), "cells cannot become formulas");
}

/// A signed-in user with `role`: (cookie, CSRF token).
async fn session_as(st: &AppState, role: palisade::auth::Role) -> (String, String) {
    let h = palisade::auth::password::hash(&palisade::auth::token::random_secret()).expect("hash");
    let u = st
        .db
        .create_user(&format!("u-{role}"), &h, role, false)
        .await
        .expect("user");
    let (raw, s) = st
        .db
        .create_session(&u.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

#[tokio::test]
async fn setup_page_shows_what_works_and_how_to_fix_the_rest() {
    let metrics = palisade::auth::token::random_secret();
    let watcher = palisade::auth::token::random_secret();
    // `--flag=value`: a random secret may start with '-'.
    let (app, st) = app_with(&[
        &format!("--metrics-token={metrics}"),
        "--crowdsec-lapi-url",
        "http://127.0.0.1:1",
        &format!("--crowdsec-password={watcher}"),
        "--scan-roots",
        "/nonexistent-palisade-root",
    ])
    .await;
    let (c, _) = admin_cookie(&st).await;
    let res = app
        .clone()
        .oneshot(get("/admin/setup", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let html = body(res).await;
    // clamd never answered since start: the friendly first-start state, not "broken".
    assert!(html.contains("still downloading signatures"), "{html}");
    assert!(html.contains(">in progress<"));
    assert!(html.contains("/nonexistent-palisade-root does not exist in the container"));
    assert!(html.contains(">broken<"));
    assert!(html.contains(">needs attention<"));
    assert!(html.contains(">not set up (optional)<"));
    assert!(html.contains("This page came over plain HTTP"));
    assert!(html.contains("No scheduled scans yet"));
    assert!(html.contains("/metrics is on"));
    assert!(html.contains("Connecting to http://127.0.0.1:1"));
    // Exact compose lines, each with a one-line comment, and a docs link.
    assert!(
        html.contains("      CROWDSEC_LAPI_URL: http://crowdsec:8080  # your CrowdSec Local API")
    );
    assert!(
        html.contains("      - /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro  # ")
    );
    assert!(html.contains("id=\"clamd\"") && html.contains("docs/CONFIGURATION.md#crowdsec"));
    // Secret values never show, only that they are set.
    assert!(!html.contains(&metrics) && !html.contains(&watcher));
    // Nobody else may see it.
    for role in [palisade::auth::Role::Viewer, palisade::auth::Role::Operator] {
        let (c, _) = session_as(&st, role).await;
        let res = app
            .clone()
            .oneshot(get("/admin/setup", Some(&c)))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn setup_sees_a_working_clamd() {
    let port = common::fake_clamd().await;
    let ep = format!("tcp://127.0.0.1:{port}");
    let cli = Cli::parse_from(["palisade", "--clamd-endpoint", &ep]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::auth::bootstrap::ensure_admin(&db, &std::env::temp_dir(), Some(pw()))
        .await
        .expect("bootstrap");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let app = router(st.clone(), &cli.config);
    let (c, _) = admin_cookie(&st).await;
    let html = body(
        app.oneshot(get("/admin/setup", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains(&format!("clamd at {ep} answers: ClamAV 1.4.0.")));
    assert!(html.contains("(database 27000)"));
    assert!(!html.contains("still downloading signatures"));
}

#[tokio::test]
async fn admins_see_a_setup_banner_until_they_hide_it() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let html = body(
        app.clone()
            .oneshot(get("/dashboard", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("things need attention") && html.contains("href=\"/admin/setup\""));

    // Viewers and operators see nothing new.
    for role in [palisade::auth::Role::Viewer, palisade::auth::Role::Operator] {
        let (vc, _) = session_as(&st, role).await;
        let html = body(
            app.clone()
                .oneshot(get("/dashboard", Some(&vc)))
                .await
                .expect("res"),
        )
        .await;
        assert!(!html.contains("need attention") && !html.contains("/admin/setup"));
    }

    // Hiding needs the form token, then lasts until something new comes up.
    let res = app
        .clone()
        .oneshot(form("/admin/setup/dismiss", "", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let res = send(
        app.clone(),
        form("/admin/setup/dismiss", &format!("_csrf={t}"), Some(&c)),
    )
    .await
    .expect("res");
    let html = body(res).await;
    assert!(html.contains("Hidden until something new needs attention"));
    assert!(!html.contains("things need attention"));
    // The Setup page still lists everything.
    let html = body(
        app.clone()
            .oneshot(get("/admin/setup", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains(">needs attention<"));
    // Hiding is per admin.
    let (c2, _) = session_as(&st, palisade::auth::Role::Admin).await;
    let html = body(
        app.oneshot(get("/dashboard", Some(&c2)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("things need attention"));
}

#[tokio::test]
async fn first_admin_sign_in_explains_the_password_file_and_lands_on_setup() {
    let dir = std::env::temp_dir().join(format!("palisade-first-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let (app, st) = app_with(&["--data-dir", dir.to_str().expect("utf8")]).await;
    let file = palisade::auth::bootstrap::reset_admin(&st.db, &dir)
        .await
        .expect("reset");
    // The server notices the file within 15 s; a test asks at once.
    palisade::web::setup::refresh_fs(&st).await;
    let one_time = std::fs::read_to_string(&file)
        .expect("file")
        .trim()
        .to_owned();

    let html = body(app.clone().oneshot(get("/login", None)).await.expect("res")).await;
    assert!(html.contains("First sign-in?"));
    assert!(html.contains(&file.display().to_string()));
    assert!(html.contains("BOOTSTRAP_ADMIN_PASSWORD"));
    assert!(
        !html.contains(&one_time),
        "the password itself is never shown"
    );
    assert!(!html.contains("cat "), "no command that prints it either");

    let res = app
        .clone()
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", urlencode(&one_time)),
            None,
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/account/password");
    let c = session_cookie(&res);
    let page = body(
        app.clone()
            .oneshot(get("/account/password", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("one-time password from <code>bootstrap-admin-password</code>"));
    let csrf = csrf_from(&page);
    let res = app
        .clone()
        .oneshot(form(
            "/account/password",
            &format!(
                "_csrf={csrf}&current={}&new={n}&confirm={n}",
                urlencode(&one_time),
                n = new_pw()
            ),
            Some(&c),
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login?changed");
    assert!(!file.exists(), "the used one-time password file is removed");
    let html = body(app.clone().oneshot(get("/login", None)).await.expect("res")).await;
    assert!(!html.contains("First sign-in?"));

    // Setup is not done, so the admin lands there instead of an empty dashboard...
    let login = || {
        form(
            "/login",
            &format!("username=admin&password={}", new_pw()),
            None,
        )
    };
    let res = app.clone().oneshot(login()).await.expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/admin/setup");
    let c = session_cookie(&res);
    let page = body(
        app.clone()
            .oneshot(get("/admin/setup", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    let res = app
        .clone()
        .oneshot(form(
            "/admin/setup/dismiss",
            &format!("_csrf={}&next=setup", csrf_from(&page)),
            Some(&c),
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/admin/setup");
    // ...until they hide it.
    let res = app.oneshot(login()).await.expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/dashboard");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn unconfigured_features_explain_how_to_turn_them_on() {
    let (app, st) = app().await;
    let (c, _) = admin_cookie(&st).await;
    for (path, title, line) in [
        (
            "/crowdsec",
            "Not set up yet: CrowdSec",
            "CROWDSEC_LAPI_URL: http://crowdsec:8080",
        ),
        (
            "/admin/quarantine",
            "Not set up yet: Quarantine",
            "QUARANTINE_DIR: /app/data/quarantine",
        ),
        (
            "/admin/integrations",
            "Not set up yet: Alerts",
            "WEBHOOK_URL_FILE: /run/secrets/webhook_url",
        ),
        (
            "/admin/integrations",
            "Not set up yet: Prometheus metrics",
            "METRICS_TOKEN_FILE: /run/secrets/metrics_token",
        ),
        (
            "/admin/agents",
            "Not set up yet: Remote agents",
            "/admin/setup#agents",
        ),
        (
            "/admin/canaries",
            "Not set up yet: Canary files",
            "/admin/setup#canaries",
        ),
        (
            "/admin/watch",
            "Not set up yet: Folders to scan",
            "SCAN_ROOTS: /scan",
        ),
        (
            "/integrity",
            "Not set up yet: AIDE and rkhunter reports",
            "/var/log/aide:/var/log/aide:ro",
        ),
        (
            "/admin/firewall",
            "Not set up yet: Managed host checks and firewall",
            "host-setup",
        ),
    ] {
        let res = app.clone().oneshot(get(path, Some(&c))).await.expect("res");
        assert_eq!(res.status(), StatusCode::OK, "{path}");
        let html = body(res).await;
        assert!(html.contains(title), "{path}: {title}");
        assert!(html.contains(line), "{path}: {line}");
    }
    let html = body(
        app.clone()
            .oneshot(get("/coverage", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("href=\"/admin/setup#crowdsec\""));

    // An operator learns what it is, but not the deployment's config.
    let (oc, _) = session_as(&st, palisade::auth::Role::Operator).await;
    let html = body(app.oneshot(get("/crowdsec", Some(&oc))).await.expect("res")).await;
    assert!(
        html.contains("Not set up yet: CrowdSec") && html.contains("An admin can turn this on")
    );
    assert!(!html.contains("CROWDSEC_LAPI_URL: http") && !html.contains("/admin/setup"));
}

#[tokio::test]
async fn relay_is_labelled_and_allowing_it_needs_step_up() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let (a, _) = st.db.create_agent("pi", "admin").await.expect("agent");
    let page = || async {
        body(
            app.clone()
                .oneshot(get("/admin/agents", Some(&c)))
                .await
                .expect("res"),
        )
        .await
    };
    // A host that does not relay shows no relay controls.
    assert!(!page().await.contains("Allow relay"));
    st.db.set_agent_relay_mode(a.id, true).await.expect("relay");
    let html = page().await;
    assert!(
        html.contains(&format!("id=\"agent-{}-relay\"", a.id)),
        "relay label"
    );
    assert!(html.contains("relay is off, so its scans are refused"));
    assert!(html.contains("Allow relay") && html.contains("in memory only"));
    // Allowing it lets file contents through this server: refused until "Confirm it's you".
    let relay = |b: String| {
        let app = app.clone();
        let c = c.clone();
        let uri = format!("/admin/agents/{}/relay", a.id);
        async move { send(app, form(&uri, &b, Some(&c))).await.expect("res") }
    };
    let res = relay(format!("_csrf={t}&allowed=1")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(body(res).await.contains("s you first"));
    assert!(
        !st.db
            .agent(a.id)
            .await
            .expect("q")
            .expect("a")
            .relay_allowed
    );
    confirm_admin(&app, &c, &t, "/admin/agents").await;
    let res = relay(format!("_csrf={t}&allowed=1")).await;
    assert!(body(res).await.contains("may now send its files"));
    assert!(
        st.db
            .agent(a.id)
            .await
            .expect("q")
            .expect("a")
            .relay_allowed
    );
    let html = page().await;
    assert!(html.contains("Turn relay off") && html.contains("scanned by this server"));
    let res = relay(format!("_csrf={t}")).await;
    assert!(body(res).await.contains("may no longer send"));
    assert!(
        !st.db
            .agent(a.id)
            .await
            .expect("q")
            .expect("a")
            .relay_allowed
    );
    let (rows, _) = st.db.audit_page(0, 20).await.expect("audit");
    assert_eq!(
        rows.iter().filter(|r| r.action == "AGENT_RELAY").count(),
        2,
        "both changes audited"
    );
    // Another session that has not confirmed cannot change it either.
    let (c2, t2) = admin_cookie(&st).await;
    let res = send(
        app.clone(),
        form(
            &format!("/admin/agents/{}/relay", a.id),
            &format!("_csrf={t2}&allowed=1"),
            Some(&c2),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(
        !st.db
            .agent(a.id)
            .await
            .expect("q")
            .expect("a")
            .relay_allowed
    );
}

#[tokio::test]
async fn server_setup_makes_a_script_without_a_secret() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let page = |path: &'static str, cookie: Option<String>| {
        let app = app.clone();
        async move {
            app.oneshot(get(path, cookie.as_deref()))
                .await
                .expect("res")
        }
    };
    let post = |b: String| {
        let app = app.clone();
        let c = c.clone();
        async move {
            send(app, form("/admin/setup/server", &b, Some(&c)))
                .await
                .expect("res")
        }
    };
    let html = body(page("/admin/setup", Some(c.clone())).await).await;
    assert!(html.contains("href=\"/admin/setup/server\""));
    let html = body(page("/admin/setup/server", Some(c.clone())).await).await;
    assert!(html.contains("What the script does") && html.contains("name=\"falco\""));
    assert_ne!(
        page("/admin/setup/server", None).await.status(),
        StatusCode::OK
    );

    // Nothing ticked, a folder AIDE must watch, no CSRF token: refused.
    for bad in [
        format!("_csrf={t}&action=create"),
        format!("_csrf={t}&aide=1&aide_exclude=%2Fetc&action=create"),
    ] {
        assert_eq!(post(bad).await.status(), StatusCode::BAD_REQUEST);
    }
    assert_eq!(
        post("aide=1&action=create".into()).await.status(),
        StatusCode::FORBIDDEN
    );

    let html = body(post(format!("_csrf={t}&aide=1&action=preview")).await).await;
    assert!(html.contains("Script preview") && html.contains("WITH_AIDE=1"));
    let html = body(post(format!("_csrf={t}&aide=1&action=create")).await).await;
    assert!(
        html.contains("so there is no one-line command"),
        "plain HTTP gets no curl | bash"
    );
    let start = html.find("/admin/agents/install/").expect("download link");
    let link = &html[start..html[start..].find('"').expect("end") + start];
    let res = app.clone().oneshot(get(link, Some(&c))).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let script = body(res).await;
    assert!(script.starts_with("#!/usr/bin/env bash") && !script.contains("pal_"));
    assert!(st.db.list_enrollments().await.expect("list").is_empty());
}

#[tokio::test]
async fn installer_page_makes_a_one_time_script() {
    let (app, st) = app().await;
    let (c, t) = admin_cookie(&st).await;
    let post = |b: String| {
        let app = app.clone();
        let c = c.clone();
        async move {
            send(app, form("/admin/agents/install", &b, Some(&c)))
                .await
                .expect("res")
        }
    };
    let res = app
        .clone()
        .oneshot(get("/admin/agents/install", Some(&c)))
        .await
        .expect("res");
    let html = body(res).await;
    assert!(html.contains("Set up a host") && html.contains("name=\"falco\""));
    let base = format!(
        "_csrf={t}&name=edge-1&server=http%3A%2F%2F10.0.0.5%3A8080&docker=1&scanner=own&scan_roots=%2Fsrv%2Fmedia&queue=1&aide=1"
    );

    // Bad input is refused and nothing is created.
    let res = post(format!(
        "_csrf={t}&name=edge-1&server=http%3A%2F%2Fx&scanner=own&scan_roots=%2Fdata%3Bid&action=create"
    ))
    .await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // A preview creates nothing and holds no credential.
    let html = body(post(format!("{base}&action=preview")).await).await;
    assert!(html.contains("Script preview") && html.contains("aide-init"));
    assert!(!html.contains("pal_enroll_") && !html.contains("pal_agent_"));
    assert!(st.db.list_enrollments().await.expect("list").is_empty());

    // A new agent's code needs a fresh confirmation.
    let res = post(format!("{base}&action=create")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(st.db.list_enrollments().await.expect("list").is_empty());
    confirm_admin(&app, &c, &t, "/admin/agents/install").await;

    // Creating makes a one-use code; the page links the script but never shows it.
    let html = body(post(format!("{base}&action=create")).await).await;
    assert!(!html.contains("pal_enroll_"), "code stays off the page");
    assert!(
        html.contains("no one-line command"),
        "plain HTTP gets no curl | bash"
    );
    let codes = st.db.list_enrollments().await.expect("list");
    assert_eq!((codes.len(), codes[0].uses_total), (1, 1));
    assert_eq!(codes[0].name.as_deref(), Some("edge-1"));
    let start = html.find("/admin/agents/install/").expect("download link");
    let link = &html[start..html[start..].find('"').expect("end") + start];
    let code = link
        .trim_start_matches("/admin/agents/install/")
        .trim_end_matches("/script");

    // A link previewer's GET does not use it up.
    let res = app
        .clone()
        .oneshot(get(&format!("/install/{code}"), None))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::METHOD_NOT_ALLOWED);

    // The host fetches it once, without a session.
    let res = app
        .clone()
        .oneshot(
            Request::post(format!("/install/{code}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let script = body(res).await;
    assert!(script.starts_with("#!/usr/bin/env bash"));
    assert!(
        script.contains("CODE='pal_enroll_") && script.contains("\"/srv/media:/srv/media:ro\"")
    );
    assert!(!script.contains("pal_agent_"), "no token, only the code");
    let res = app
        .clone()
        .oneshot(
            Request::post(format!("/install/{code}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    assert!(body(res).await.contains("exit 1"));
    let res = app.clone().oneshot(get(link, Some(&c))).await.expect("res");
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "the download shares the one use"
    );

    // Updating an existing agent mints nothing.
    st.db.create_agent("edge-1", "admin").await.expect("agent");
    let res = post(format!("{base}&action=create")).await;
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let html = body(post(format!("{base}&action=create&update=1")).await).await;
    assert!(html.contains("is ready to install"));
    assert_eq!(st.db.list_enrollments().await.expect("list").len(), 1);
    let start = html.find("/admin/agents/install/").expect("download link");
    let link = &html[start..html[start..].find('"').expect("end") + start];
    let res = app.clone().oneshot(get(link, Some(&c))).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        res.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .expect("str")
            .contains("palisade-install-edge-1.sh")
    );
    let script = body(res).await;
    assert!(script.contains("CODE=''") && !script.contains("pal_enroll_"));
}

/// The menu (W10): about ten sidebar entries, every link opens for the roles
/// that see it, section tabs reach the rest, and pins are per user.
#[tokio::test]
async fn menu_sections_tabs_and_pins() {
    use palisade::auth::{Role, password};
    use palisade::web::menu;
    let (app, st) = app().await;
    st.edit_live(|c| c.advanced_features = true);
    for role in [Role::Viewer, Role::Operator, Role::Admin] {
        let h = password::hash(&palisade::auth::token::random_secret()).expect("hash");
        let u = st
            .db
            .create_user(&format!("m-{role}"), &h, role, false)
            .await
            .expect("user");
        let (raw, _) = st
            .db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        let c = format!("palisade_session={raw}");
        // Every menu page opens for exactly the roles the menu shows it to.
        for p in menu::SECTIONS.iter().flat_map(|s| s.pages) {
            let res = app
                .clone()
                .oneshot(get(p.href, Some(&c)))
                .await
                .expect("res");
            let want = if role.allows(p.min) {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(res.status(), want, "GET {} as {role}", p.href);
        }
        let html = body(
            app.clone()
                .oneshot(get("/dashboard", Some(&c)))
                .await
                .expect("res"),
        )
        .await;
        let side = &html[html.find("id=\"app-sidebar\"").expect("sidebar")
            ..html.find("data-palette-pages").expect("palette list")];
        let entries = side.matches("class=\"nav-item\" href=").count();
        assert!(entries <= 10, "{role} sees {entries} sidebar entries");
        // The palette still lists every page this role may open.
        let pal = &html[html.find("data-palette-pages").expect("palette")..];
        for p in menu::SECTIONS.iter().flat_map(|s| s.pages) {
            if p.key != "crowdsec" {
                assert_eq!(
                    pal.contains(&format!("href=\"{}\"", p.href)),
                    role.allows(p.min),
                    "{} in the palette for {role}",
                    p.href
                );
            }
        }
    }

    let (c, csrf) = admin_cookie(&st).await;
    // A section with several pages shows them as tabs above the page.
    let html = body(
        app.clone()
            .oneshot(get("/admin/schedules", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    let tabs = &html[html.find("class=\"section-tabs\"").expect("tabs")..];
    let tabs = &tabs[..tabs.find("</nav>").expect("end")];
    for href in ["/scan", "/admin/schedules", "/admin/watch"] {
        assert!(tabs.contains(&format!("href=\"{href}\"")), "{href} tab");
    }
    assert!(tabs.contains("href=\"/admin/schedules\" aria-current=\"page\""));
    // A one-page section has no tabs.
    let html = body(
        app.clone()
            .oneshot(get("/dashboard", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(!html.contains("class=\"section-tabs\""));
    assert!(!html.contains("nav-pins"), "nothing pinned yet");

    let pin = |body: String| form("/account/pins", &body, Some(&c));
    // No CSRF token: refused.
    let res = app
        .clone()
        .oneshot(pin("page=scan&pin=1".into()))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // Unknown page: refused.
    let res = app
        .clone()
        .oneshot(pin(format!("_csrf={csrf}&page=nope&pin=1")))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // Pin, and go back to the exact page asked for.
    let res = app
        .clone()
        .oneshot(pin(format!(
            "_csrf={csrf}&page=scan&pin=1&back=%2Fscan%3Fx%3D1"
        )))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/scan?x=1");
    // An off-site "back" is ignored for the page's own link.
    let res = app
        .clone()
        .oneshot(pin(format!(
            "_csrf={csrf}&page=audit&pin=1&back=%2F%2Fevil.example%2F"
        )))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/admin/audit");
    let html = body(
        app.clone()
            .oneshot(get("/dashboard", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    let pins = &html[html.find("nav-pins").expect("pins group")..];
    let pins = &pins[..pins.find("</nav>").expect("end")];
    assert!(pins.find("/scan").expect("scan") < pins.find("/admin/audit").expect("audit"));
    // The pinned page offers to unpin.
    let html = body(
        app.clone()
            .oneshot(get("/scan", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("aria-pressed=\"true\""));
    // Fill the list; one more is refused with a message, not a change.
    for k in ["jobs", "timeline", "coverage", "clamd"] {
        let res = app
            .clone()
            .oneshot(pin(format!("_csrf={csrf}&page={k}&pin=1")))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::SEE_OTHER, "{k}");
    }
    let res = send(app.clone(), pin(format!("_csrf={csrf}&page=users&pin=1")))
        .await
        .expect("res");
    assert!(body(res).await.contains("You can pin up to 6 pages"));
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    assert_eq!(
        admin.nav_pins.as_deref(),
        Some("scan,audit,jobs,timeline,coverage,clamd")
    );
    // Unpin.
    let res = app
        .clone()
        .oneshot(pin(format!("_csrf={csrf}&page=audit&pin=0")))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    assert_eq!(
        admin.nav_pins.as_deref(),
        Some("scan,jobs,timeline,coverage,clamd")
    );
    // A viewer cannot pin a page they may not open.
    let h = password::hash(&palisade::auth::token::random_secret()).expect("hash");
    let v = st
        .db
        .create_user("m-pin-viewer", &h, Role::Viewer, false)
        .await
        .expect("user");
    let (raw, s) = st
        .db
        .create_session(&v.id, 3_600_000, None, None)
        .await
        .expect("session");
    let res = app
        .clone()
        .oneshot(form(
            "/account/pins",
            &format!("_csrf={}&page=users&pin=1", s.csrf_token),
            Some(&format!("palisade_session={raw}")),
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

/// One host's page holds its checks, drift, canaries, firewall and events, and
/// nothing of another host; each part needs the role of the page it comes from.
#[tokio::test]
async fn a_host_page_gathers_one_hosts_state_by_role() {
    use palisade::auth::Role;
    use palisade::db::now_ms;
    let (app, st) = app().await;
    let (nas, _) = st.db.create_agent("nas", "admin").await.expect("agent");
    let (edge, _) = st.db.create_agent("edge", "admin").await.expect("agent");
    let report = |tool: &str, at: i64, ok: bool, summary: &str| palisade::integrity::Report {
        tool: tool.into(),
        ran_at: at,
        ok,
        summary: summary.into(),
        findings: Vec::new(),
        baseline: None,
    };
    let now = now_ms();
    for (id, r) in [
        (
            nas.id,
            report("drift", now - 9_000, true, "nas drift older"),
        ),
        (
            nas.id,
            report("drift", now - 1_000, false, "nas drift newest"),
        ),
        (nas.id, report("aide", now - 5_000, true, "nas aide run")),
        (edge.id, report("aide", now - 2_000, false, "edge aide run")),
    ] {
        assert!(st.db.add_integrity_report(Some(id), &r).await.expect("q"));
    }
    for (id, path) in [(nas.id, "/srv/nas-bait"), (edge.id, "/srv/edge-bait")] {
        st.db
            .add_canary(Some(id), path, false, "admin")
            .await
            .expect("canary");
    }
    st.firewalls.set(
        Some(nas.id),
        "### nft\ntable inet filter {\n}\n### listening\n\
         tcp LISTEN 0 4096 0.0.0.0:2222 0.0.0.0:* users:((\"nas-sshd\",pid=1,fd=3))\n\
         tcp LISTEN 0 4096 127.0.0.1:9999 0.0.0.0:* users:((\"nas-local\",pid=2,fd=4))\n"
            .into(),
    );
    let show = |uri: String, c: String| {
        let app = app.clone();
        async move {
            let res = app.oneshot(get(&uri, Some(&c))).await.expect("res");
            (res.status(), body(res).await)
        }
    };
    let url = format!("/hosts/{}", nas.id);
    let (admin, t) = session_as(&st, Role::Admin).await;
    let (s, html) = show(url.clone(), admin.clone()).await;
    assert_eq!(s, StatusCode::OK);
    let bait = "<wbr>nas-bait";
    for want in [
        "nas drift newest",
        "nas aide run",
        bait,
        "nas-sshd",
        "open to all",
    ] {
        assert!(html.contains(want), "{want} missing");
    }
    // The newest run of each check is up front, the older drift run under Earlier runs.
    let split = html.find("Earlier runs (1)").expect("earlier runs");
    assert!(html.find("nas drift newest").expect("newest") < split);
    assert!(html.find("nas drift older").expect("older") > split);
    for other in ["edge aide run", "edge-bait", "nas-local"] {
        assert!(!html.contains(other), "{other} shown");
    }
    assert!(html.contains(&format!("href=\"/admin/firewall?host={}\"", nas.id)));

    let (oper, _) = session_as(&st, Role::Operator).await;
    let (s, html) = show(url.clone(), oper).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("nas drift newest"));
    for hidden in [
        bait,
        "nas-sshd",
        "action=\"/integrity/run\"",
        "/admin/agents",
    ] {
        assert!(!html.contains(hidden), "operator sees {hidden}");
    }
    let (viewer, _) = session_as(&st, Role::Viewer).await;
    let (s, html) = show(url.clone(), viewer.clone()).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("protections on"));
    for hidden in ["nas aide run", "id=\"host-events\"", bait, "nas-sshd"] {
        assert!(!html.contains(hidden), "viewer sees {hidden}");
    }

    // Hosts that are not there, or written another way, are a plain 404.
    for bad in ["999", "x", "-1", &format!("0{}", nas.id)] {
        let (s, _) = show(format!("/hosts/{bad}"), admin.clone()).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }

    // A check started here comes back here; any other address falls back to Host Checks.
    let go = |back: &str| {
        let req = form(
            "/integrity/run",
            &format!(
                "_csrf={t}&host={}&action=aide.check&back={}",
                nas.id,
                urlencode(back)
            ),
            Some(&admin),
        );
        let app = app.clone();
        async move {
            let res = app.oneshot(req).await.expect("res");
            res.headers()["location"].to_str().expect("utf8").to_owned()
        }
    };
    assert_eq!(go(&url).await, url);
    for bad in [
        "https://evil.example/hosts/1",
        "//evil.example",
        "/logout",
        "",
    ] {
        assert_eq!(go(bad).await, "/integrity", "{bad:?}");
    }

    // Disabled: still shown, but nothing can be started on it.
    st.db.set_agent_enabled(nas.id, false).await.expect("q");
    let (s, html) = show(url, admin).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("This agent is disabled"));
    assert!(!html.contains("action=\"/integrity/run\""));
    // The Firewall page falls back to this server for a disabled agent: no link there.
    assert!(!html.contains("Rules, plan and apply"));
}

#[tokio::test]
async fn account_lists_sessions_and_ends_them() {
    use palisade::auth::Role;
    let (app, st) = app().await;
    let (c, t) = session_as(&st, Role::Viewer).await;
    let me = st
        .db
        .user_by_username(&format!("u-{}", Role::Viewer))
        .await
        .expect("q")
        .expect("user");
    let phone_ua = "Mozilla/5.0 (Linux; Android 16) Chrome/140.0 Mobile Safari/537.36";
    let open = |ua: &'static str| {
        let (st, id) = (st.clone(), me.id.clone());
        async move {
            st.db
                .create_session(&id, 3_600_000, Some("203.0.113.7"), Some(ua))
                .await
                .expect("session")
        }
    };
    let (phone, phone_s) = open(phone_ua).await;
    let (_, other_s) = session_as_named(&st, "someone-else").await;
    let html = body(
        app.clone()
            .oneshot(get("/account/security", Some(&c)))
            .await
            .expect("res"),
    )
    .await;
    assert!(html.contains("Chrome on Android") && html.contains("203.0.113.7"));
    assert!(html.contains("this browser"));
    assert!(html.contains(&phone_s.id_hash[..16]));
    assert!(!html.contains(&phone_s.id_hash), "only a short handle");
    assert!(!html.contains(&other_s.id_hash[..16]), "own sessions only");

    let alive = |raw: String| {
        let st = st.clone();
        async move {
            st.db
                .session_user(&raw, 3_600_000, false)
                .await
                .expect("q")
                .is_some()
        }
    };
    let count = |id: String| {
        let st = st.clone();
        async move {
            st.db
                .list_user_sessions(&id, 3_600_000)
                .await
                .expect("q")
                .len()
        }
    };
    // Without the token nothing ends.
    let res = app
        .clone()
        .oneshot(form("/account/sessions/end-all", "_csrf=x", Some(&c)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // Another user's session cannot be named, nor can the current one.
    let my_hash = palisade::auth::token::hash_secret(c.split_once('=').expect("raw").1);
    for h in [&other_s.id_hash[..16], &my_hash[..16], ""] {
        send(
            app.clone(),
            form(
                "/account/sessions/end",
                &format!("_csrf={t}&session={h}"),
                Some(&c),
            ),
        )
        .await
        .expect("res");
    }
    assert_eq!(count(me.id.clone()).await, 2);
    assert_eq!(count(other_s.user_id.clone()).await, 1);
    // One session.
    let res = send(
        app.clone(),
        form(
            "/account/sessions/end",
            &format!("_csrf={t}&session={}", &phone_s.id_hash[..16]),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(body(res).await.contains("Signed out that session."));
    assert!(!alive(phone).await);
    // Everywhere else.
    let (a, _) = open(phone_ua).await;
    let (b, _) = open("curl/8").await;
    send(
        app.clone(),
        form(
            "/account/sessions/end-others",
            &format!("_csrf={t}"),
            Some(&c),
        ),
    )
    .await
    .expect("res");
    assert!(!alive(a).await && !alive(b).await);
    assert_eq!(count(me.id.clone()).await, 1, "this browser stays");
    // Everywhere.
    let res = app
        .clone()
        .oneshot(form(
            "/account/sessions/end-all",
            &format!("_csrf={t}"),
            Some(&c),
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login?everywhere");
    assert!(
        res.headers()[header::SET_COOKIE]
            .to_str()
            .expect("str")
            .contains("Max-Age=0")
    );
    assert_eq!(count(me.id.clone()).await, 0);
    assert_eq!(count(other_s.user_id.clone()).await, 1);
    let (rows, _) = st
        .db
        .search_audit(&Default::default(), 0, 50)
        .await
        .expect("audit");
    assert_eq!(rows.iter().filter(|r| r.action == "SESSION_END").count(), 3);
}

async fn session_as_named(st: &AppState, name: &str) -> (String, palisade::db::sessions::Session) {
    let h = palisade::auth::password::hash(&palisade::auth::token::random_secret()).expect("hash");
    let u = st
        .db
        .create_user(name, &h, palisade::auth::Role::Operator, false)
        .await
        .expect("user");
    st.db
        .create_session(&u.id, 3_600_000, None, None)
        .await
        .expect("session")
}

/// `n` detections found at `at`, one job each.
async fn add_detections(st: &AppState, n: usize, at: i64, sig: &str) {
    let pool = st.db.pool();
    for i in 0..n {
        let job = palisade::db::new_id();
        sqlx::query("INSERT INTO scan_jobs (id, kind, target, status, files_scanned, submitted_at) VALUES (?, 'PATH', '/scan', 'FINISHED', 1, ?)")
            .bind(&job)
            .bind(at)
            .execute(pool)
            .await
            .expect("job");
        sqlx::query("INSERT INTO detections (job_id, found_at, path, signature, kind) VALUES (?, ?, ?, ?, 'PATH')")
            .bind(&job)
            .bind(at)
            .bind(format!("/scan/{sig}-{i}.bin"))
            .bind(sig)
            .execute(pool)
            .await
            .expect("detection");
    }
}

/// The text of the menu's new-detections badge.
fn new_badge(html: &str) -> String {
    let at = html.find("id=\"new-menu\"").expect("badge");
    let rest = &html[at..];
    let rest = &rest[rest.find('>').expect("open") + 1..];
    rest[..rest.find('<').expect("text")].trim().to_owned()
}

#[tokio::test]
async fn the_menu_counts_new_detections_per_user() {
    let (app, st) = app().await;
    let now = palisade::db::now_ms();
    let (raw, _) = session_as_named(&st, "one").await;
    let (raw2, _) = session_as_named(&st, "two").await;
    let (c, c2) = (
        format!("palisade_session={raw}"),
        format!("palisade_session={raw2}"),
    );
    let badge = |uri: &'static str, c: String| {
        let app = app.clone();
        async move { new_badge(&body(app.oneshot(get(uri, Some(&c))).await.expect("res")).await) }
    };
    assert_eq!(badge("/dashboard", c.clone()).await, "");
    // A late report from an agent has an old time but is still new here.
    add_detections(&st, 3, now - 3_600_000, "Win.Test.A").await;
    assert_eq!(badge("/jobs", c.clone()).await, "3");
    sqlx::query("UPDATE detections SET triage = 'false_positive' WHERE id = 1")
        .execute(st.db.pool())
        .await
        .expect("mark");
    assert_eq!(badge("/jobs", c.clone()).await, "2", "triaged is not new");
    assert_eq!(badge("/detections", c.clone()).await, "");
    assert_eq!(badge("/jobs", c.clone()).await, "");
    assert_eq!(badge("/jobs", c2).await, "2", "each user has their own");
    add_detections(&st, 120, now, "Win.Test.B").await;
    assert_eq!(badge("/jobs", c).await, "99+");
    // A viewer cannot open Detections, so nothing is counted for them.
    let (v, _) = session_as(&st, palisade::auth::Role::Viewer).await;
    let html = body(
        app.clone()
            .oneshot(get("/dashboard", Some(&v)))
            .await
            .expect("res"),
    )
    .await;
    assert!(!html.contains("id=\"new-menu\""));
}

#[tokio::test]
async fn the_timeline_filters_and_pages() {
    let (app, st) = app().await;
    let now = palisade::db::now_ms();
    add_detections(&st, 620, now - 7_200_000, "Win.Test.A").await;
    add_detections(&st, 1, now - 60_000, "Unix.Rare.B").await;
    let (c, _) = session_as(&st, palisade::auth::Role::Operator).await;
    let page = |uri: &'static str| {
        let (app, c) = (app.clone(), c.clone());
        async move { body(app.oneshot(get(uri, Some(&c))).await.expect("res")).await }
    };
    let html = page("/timeline").await;
    assert!(html.contains("Unix.Rare.B") && html.contains(">621<"));
    assert_eq!(html.matches("Win.Test.A</a>").count(), 99);
    assert!(
        html.contains("/timeline?range=7d&#38;page=1")
            || html.contains("/timeline?range=7d&page=1")
    );
    let last = page("/timeline?page=6").await;
    assert_eq!(last.matches("Win.Test.A</a>").count(), 21, "past row 500");
    assert_eq!(
        page("/timeline?page=999")
            .await
            .matches("Win.Test.A</a>")
            .count(),
        21,
        "past the end is the last page"
    );
    let html = page("/timeline?q=rare").await;
    assert!(html.contains("Unix.Rare.B</a>") && !html.contains("Win.Test.A</a>"));
    let html = page("/timeline?q=-rare&sensor=ClamAV&range=30d").await;
    assert!(!html.contains("Unix.Rare.B</a>") && html.contains(">620<"));
    assert!(
        html.contains("range=24h&#38;sensor=ClamAV&#38;q=-rare")
            || html.contains("range=24h&sensor=ClamAV&q=-rare")
    );
    let html = page("/timeline?sensor=Falco").await;
    assert!(html.contains("No events match."));
    // Thousands separators.
    add_detections(&st, 700, now - 7_200_000, "Win.Test.A").await;
    assert!(page("/timeline").await.contains(">1,321<"));
}

/// The connection check reads the real request: what the proxy sent, and what the browser asked for.
#[tokio::test]
async fn the_proxy_check_names_what_to_change() {
    let ask = |cookie: String, peer: &str, headers: &[(&str, &str)]| {
        let mut b = Request::get("/admin/setup/proxy")
            .header(header::COOKIE, cookie)
            .extension(axum::extract::ConnectInfo(
                format!("{peer}:40000")
                    .parse::<std::net::SocketAddr>()
                    .expect("peer"),
            ));
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(Body::empty()).expect("req")
    };
    let proxied = [
        ("host", "av.example.com"),
        ("referer", "https://av.example.com/admin/setup"),
        ("x-forwarded-for", "198.51.100.7"),
        ("x-forwarded-proto", "https"),
    ];

    // Not trusted yet: the exact line to add, once.
    let (app, st) = app().await;
    let (c, _) = session_as(&st, palisade::auth::Role::Admin).await;
    let res = app
        .clone()
        .oneshot(ask(c.clone(), "172.18.0.5", &proxied))
        .await
        .expect("res");
    let html = body(res).await;
    assert_eq!(html.matches("TRUSTED_PROXIES: 172.18.0.5/32").count(), 1);
    assert!(!html.contains("id=\"fix-proxy\""), "it sends every header");
    assert_eq!(
        html.matches("badge-danger align-self-start").count(),
        3,
        "{html}"
    );

    // Opened by typing its address: half is unknown. Nothing sent is put into the page as HTML.
    let odd = [
        ("host", "x\"<b>y"),
        ("x-forwarded-for", "<script>1</script>"),
    ];
    let res = app
        .clone()
        .oneshot(ask(c, "10.0.0.5", &odd))
        .await
        .expect("res");
    let html = body(res).await;
    assert_eq!(html.matches("not checked yet").count(), 3);
    assert!(!html.contains("<b>y") && !html.contains("<script>1"));

    // Admins only.
    let (c, _) = session_as(&st, palisade::auth::Role::Operator).await;
    let res = app
        .clone()
        .oneshot(ask(c, "10.0.0.5", &[]))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    // Set up right: nothing to change.
    let (app, st) = app_with(&[
        "--trusted-proxies",
        "172.18.0.5/32",
        "--public-url",
        "https://av.example.com",
    ])
    .await;
    let (c, _) = session_as(&st, palisade::auth::Role::Admin).await;
    let res = app
        .oneshot(ask(c, "172.18.0.5", &proxied))
        .await
        .expect("res");
    let html = body(res).await;
    assert_eq!(
        html.matches("badge-ok align-self-start").count(),
        4,
        "{html}"
    );
    assert!(!html.contains("id=\"fix-env\"") && html.contains("You arrive as 198.51.100.7"));
}
