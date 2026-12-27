//! `/api/v1`: authentication, scopes, CSRF for Basic writes, token restrictions.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::auth::Role;
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::tokens::NewToken;
use serde_json::Value;
use tower::ServiceExt;

struct T {
    app: Router,
    st: Arc<AppState>,
    pw: String,
}

async fn setup(extra: &[&str]) -> T {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let pw = palisade::auth::token::random_secret();
    let h = palisade::auth::password::hash(&pw).expect("hash");
    for (name, role) in [
        ("viewer", Role::Viewer),
        ("op", Role::Operator),
        ("admin", Role::Admin),
    ] {
        st.db
            .create_user(name, &h, role, false)
            .await
            .expect("user");
    }
    T {
        app: router(st.clone(), &cli.config),
        st,
        pw,
    }
}

fn basic(user: &str, pw: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pw}"))
    )
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Option<String>, Value) {
    let res = app.clone().oneshot(req).await.expect("res");
    let status = res.status();
    let cookie = res
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(str::to_owned);
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    (
        status,
        cookie,
        serde_json::from_slice(&b).unwrap_or(Value::Null),
    )
}

fn get(uri: &str, auth: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::AUTHORIZATION, auth)
        .body(Body::empty())
        .expect("req")
}

#[tokio::test]
async fn auth_and_role_scopes() {
    let t = setup(&[]).await;
    let (s, _, b) = call(
        &t.app,
        Request::get("/api/v1/auth")
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(b["error"], "unauthorized");
    let (s, _, _) = call(
        &t.app,
        get("/api/v1/auth", &basic("viewer", "wrong-password")),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, b) = call(&t.app, get("/api/v1/auth", &basic("viewer", &t.pw))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(
        (b["principal"].as_str(), b["authentication"].as_str()),
        (Some("viewer"), Some("user"))
    );
    // Route x role table (lesson 8).
    let table: &[(&str, Role)] = &[
        ("/api/v1/endpoints", Role::Viewer),
        ("/api/v1/health/live", Role::Viewer),
        ("/api/v1/jobs", Role::Operator),
        ("/api/v1/audit", Role::Admin),
    ];
    for (user, role) in [
        ("viewer", Role::Viewer),
        ("op", Role::Operator),
        ("admin", Role::Admin),
    ] {
        for (path, need) in table {
            let (s, _, _) = call(&t.app, get(path, &basic(user, &t.pw))).await;
            let want = if role.allows(*need) {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            assert_eq!(s, want, "GET {path} as {user}");
        }
    }
    let (s, _, b) = call(&t.app, get("/api/v1/nope", &basic("viewer", &t.pw))).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::NOT_FOUND, Some("not_found"))
    );
    let (_, _, b) = call(&t.app, get("/api/v1/endpoints", &basic("viewer", &t.pw))).await;
    assert_eq!(b[0]["name"], "default");
    assert!(b[0].get("address").is_none(), "no hostnames");
}

#[tokio::test]
async fn basic_writes_need_session_csrf() {
    let t = setup(&["--scan-roots", "/nonexistent-root"]).await;
    let auth = basic("op", &t.pw);
    let post = |cookie: Option<&str>, csrf: Option<&str>| {
        let mut b = Request::post("/api/v1/scans/paths")
            .header(header::AUTHORIZATION, &auth)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(c) = cookie {
            b = b.header(header::COOKIE, c);
        }
        if let Some(c) = csrf {
            b = b.header("X-CSRF-TOKEN", c);
        }
        b.body(Body::from(r#"{"path":"/etc"}"#)).expect("req")
    };
    let (s, _, _) = call(&t.app, post(None, None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, cookie, b) = call(&t.app, get("/api/v1/csrf", &auth)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["headerName"], "X-CSRF-TOKEN");
    let token = b["token"].as_str().expect("token").to_owned();
    let cookie = cookie.expect("session cookie");
    let (s, _, _) = call(&t.app, post(Some(&cookie), Some("wrong"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // CSRF passes; the path is then refused by policy.
    let (s, _, b) = call(&t.app, post(Some(&cookie), Some(&token))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    // Another user's session cannot back this user's CSRF token.
    let (_, viewer_cookie, vb) = call(&t.app, get("/api/v1/csrf", &basic("admin", &t.pw))).await;
    let vt = vb["token"].as_str().expect("token").to_owned();
    let (s, _, _) = call(&t.app, post(viewer_cookie.as_deref(), Some(&vt))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tokens_are_scoped_and_restricted() {
    let t = setup(&[]).await;
    let ep2 =
        t.st.db
            .create_endpoint("second", "tcp://127.0.0.1:2", false)
            .await
            .expect("ep");
    let (secret, tok) =
        t.st.db
            .create_token(NewToken {
                label: "ci",
                scopes: &["jobs:read".to_owned(), "endpoints:read".to_owned()],
                endpoint_ids: Some(&[ep2.id]),
                path_roots: None,
                created_by: "admin",
                expires_at: None,
                ..Default::default()
            })
            .await
            .expect("token");
    let bearer = format!("Bearer {secret}");
    let (s, _, b) = call(&t.app, get("/api/v1/auth", &bearer)).await;
    assert_eq!(
        (s, b["authentication"].as_str()),
        (StatusCode::OK, Some("token"))
    );
    let (_, _, b) = call(&t.app, get("/api/v1/endpoints", &bearer)).await;
    assert_eq!(b.as_array().map(Vec::len), Some(1), "only its endpoint");
    assert_eq!(b[0]["id"], ep2.id);
    let (s, _, _) = call(&t.app, get("/api/v1/audit", &bearer)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "scope not granted");
    let (s, _, _) = call(&t.app, get("/api/v1/jobs?endpointId=1", &bearer)).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "endpoint not granted");
    let (s, _, _) = call(&t.app, get("/api/v1/jobs", &bearer)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = call(&t.app, get("/api/v1/jobs?size=1000", &bearer)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Tokens cannot mint tokens; only admins may list them.
    let (s, _, _) = call(&t.app, get("/api/v1/tokens", &bearer)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = call(&t.app, get("/api/v1/tokens", &basic("op", &t.pw))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = call(&t.app, get("/api/v1/tokens", &basic("admin", &t.pw))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(t.st.db.revoke_token(tok.id).await.expect("revoke"));
    let (s, _, b) = call(&t.app, get("/api/v1/auth", &bearer)).await;
    assert_eq!(
        (s, b["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid_token"))
    );
    let (s, _, _) = call(&t.app, get("/api/v1/auth", "Bearer pal_not-a-real-token")).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn basic_auth_is_throttled_like_the_form() {
    let t = setup(&[]).await;
    let mut last = StatusCode::OK;
    for _ in 0..6 {
        let (s, _, _) = call(
            &t.app,
            get("/api/v1/auth", &basic("op", "definitely-wrong")),
        )
        .await;
        last = s;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let (s, _, _) = call(&t.app, get("/api/v1/auth", &basic("op", &t.pw))).await;
    assert_eq!(
        s,
        StatusCode::TOO_MANY_REQUESTS,
        "locked even with the right password"
    );
}

#[tokio::test]
async fn admin_session_issues_tokens() {
    let t = setup(&[]).await;
    let admin =
        t.st.db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("u");
    let (raw, s) =
        t.st.db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
    let req = |body: &str, csrf: &str| {
        Request::post("/api/v1/tokens")
            .header(header::COOKIE, format!("palisade_session={raw}"))
            .header("sec-fetch-site", "same-origin")
            .header("X-CSRF-TOKEN", csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("req")
    };
    let (st, _, _) = call(
        &t.app,
        req(r#"{"label":"x","scopes":["jobs:read"]}"#, "bad"),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    let good = r#"{"label":"cli","scopes":["jobs:read","health:read"],"expiresAt":"2099-01-01T00:00:00Z"}"#;
    // A session needs a fresh "Confirm it's you" before it may mint a credential (step-up).
    let (st, _, b) = call(&t.app, req(good, &s.csrf_token)).await;
    assert_eq!(
        (st, b["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("confirmation_required"))
    );
    assert!(t.st.db.list_tokens().await.expect("list").is_empty());
    let pw: String =
        t.pw.bytes()
            .map(|c| match c {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' => (c as char).to_string(),
                _ => format!("%{c:02X}"),
            })
            .collect();
    let res = t
        .app
        .clone()
        .oneshot(
            Request::post("/account/confirm")
                .header(header::COOKIE, format!("palisade_session={raw}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "_csrf={}&next=/admin/api-tokens&proof={pw}",
                    s.csrf_token
                )))
                .expect("req"),
        )
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/admin/api-tokens");
    let (st, _, b) = call(
        &t.app,
        req(r#"{"label":"x","scopes":["root"]}"#, &s.csrf_token),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST, "{b}");
    let (st, _, b) = call(&t.app, req(good, &s.csrf_token)).await;
    assert_eq!(st, StatusCode::CREATED, "{b}");
    let secret = b["secret"].as_str().expect("secret").to_owned();
    assert_eq!(b["token"]["label"], "cli");
    assert!(secret.starts_with("pal_"));
    let (st, _, _) = call(&t.app, get("/api/v1/jobs", &format!("Bearer {secret}"))).await;
    assert_eq!(st, StatusCode::OK);
    let (_, _, list) = call(
        &t.app,
        Request::get("/api/v1/tokens")
            .header(header::COOKIE, format!("palisade_session={raw}"))
            .body(Body::empty())
            .expect("req"),
    )
    .await;
    assert!(list[0].get("token").is_none(), "secret is shown only once");
    assert_eq!(list[0]["expiresAt"], "2099-01-01T00:00:00.000Z");
}

/// A token made through the API with HTTP Basic: the password on the request is the fresh proof.
#[tokio::test]
async fn basic_auth_issues_tokens_with_its_csrf_session() {
    let t = setup(&[]).await;
    let auth = basic("admin", &t.pw);
    let (s, cookie, b) = call(&t.app, get("/api/v1/csrf", &auth)).await;
    assert_eq!(s, StatusCode::OK);
    let csrf = b["token"].as_str().expect("csrf").to_owned();
    let cookie = cookie.expect("session cookie");
    let (s, _, b) = call(
        &t.app,
        Request::post("/api/v1/tokens")
            .header(header::AUTHORIZATION, &auth)
            .header(header::COOKIE, &cookie)
            .header("X-CSRF-TOKEN", &csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"label":"basic","scopes":["jobs:read"]}"#))
            .expect("req"),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{b}");
}

async fn token_for(t: &T, creator: &str) -> String {
    t.st.db
        .create_token(NewToken {
            label: "ci",
            scopes: &["jobs:read".to_owned()],
            endpoint_ids: None,
            path_roots: None,
            created_by: creator,
            expires_at: None,
            ..Default::default()
        })
        .await
        .expect("token")
        .0
}

async fn token_works(t: &T, secret: &str) -> bool {
    let (s, _, _) = call(&t.app, get("/api/v1/auth", &format!("Bearer {secret}"))).await;
    s == StatusCode::OK
}

/// A token follows the admin who made it, by user id (A2): disabling, demoting or
/// deleting them stops it, and a new user with the same name does not revive it.
#[tokio::test]
async fn tokens_stop_when_their_creator_goes() {
    let t = setup(&[]).await;
    let h = palisade::auth::password::hash(&t.pw).expect("hash");
    let bob =
        t.st.db
            .create_user("bob", &h, Role::Admin, false)
            .await
            .expect("bob");
    let secret = token_for(&t, "bob").await;
    let tok = t.st.db.list_tokens().await.expect("list").remove(0);
    assert_eq!(tok.created_by_user_id.as_deref(), Some(bob.id.as_str()));
    assert!(token_works(&t, &secret).await);
    t.st.db
        .set_role_enabled(&bob.id, Role::Admin, false)
        .await
        .expect("disable");
    assert!(!token_works(&t, &secret).await, "creator disabled");
    t.st.db
        .set_role_enabled(&bob.id, Role::Admin, true)
        .await
        .expect("enable");
    let secret = token_for(&t, "bob").await;
    assert!(token_works(&t, &secret).await);
    t.st.db
        .set_role_enabled(&bob.id, Role::Operator, true)
        .await
        .expect("demote");
    assert!(!token_works(&t, &secret).await, "creator no longer admin");
    t.st.db
        .set_role_enabled(&bob.id, Role::Admin, true)
        .await
        .expect("restore");
    let secret = token_for(&t, "bob").await;
    assert!(token_works(&t, &secret).await);
    assert!(t.st.db.delete_user(&bob.id).await.expect("delete"));
    assert!(!token_works(&t, &secret).await, "creator deleted");
    t.st.db
        .create_user("bob", &h, Role::Admin, false)
        .await
        .expect("new bob");
    // Even with the revocation undone, the token belongs to the old bob's id, not the name.
    sqlx::query("UPDATE api_tokens SET revoked_at = NULL")
        .execute(t.st.db.pool())
        .await
        .expect("unrevoke");
    assert!(
        !token_works(&t, &secret).await,
        "a new bob does not revive it"
    );
    // A token for a name that does not resolve is stored without an owner and refused.
    let orphan = token_for(&t, "nobody").await;
    assert!(!token_works(&t, &orphan).await);
}

/// An SSO or LDAP creator must have signed in at the provider within SSO_TOKEN_IDLE_DAYS:
/// Palisade cannot see an account removed there, but it stops vouching once sign-ins stop.
#[tokio::test]
async fn tokens_from_sso_admins_need_recent_provider_sign_ins() {
    let t = setup(&["--sso-token-idle-days", "7"]).await;
    let ext =
        t.st.db
            .create_user(
                "sso:carol",
                palisade::db::users::NO_PASSWORD,
                Role::Admin,
                false,
            )
            .await
            .expect("carol");
    let secret = token_for(&t, "sso:carol").await;
    assert!(!token_works(&t, &secret).await, "no identity: refused");
    t.st.db
        .link_identity("oidc:carol", &ext.id, "OIDC", "https://idp", "carol-sub")
        .await
        .expect("link");
    assert!(token_works(&t, &secret).await, "signed in just now");
    let old = palisade::db::now_ms() - 8 * 86_400_000;
    sqlx::query("UPDATE external_identities SET last_seen_at = ? WHERE user_id = ?")
        .bind(old)
        .bind(&ext.id)
        .execute(t.st.db.pool())
        .await
        .expect("age");
    assert!(!token_works(&t, &secret).await, "no sign-in for 8 days");
    // Signing in again (the provider vouches) brings it back.
    assert!(
        t.st.db
            .identity_user("oidc:carol")
            .await
            .expect("seen")
            .is_some()
    );
    assert!(token_works(&t, &secret).await);
}
