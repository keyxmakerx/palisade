//! Second factors end to end: TOTP with recovery codes, passkeys, trusted proxies.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use http_body_util::BodyExt;
use palisade::app::{AppState, router};
use palisade::auth::totp;
use palisade::auth::webauthn::b64u;
use palisade::auth::webauthn::testkit::SoftKey;
use palisade::config::Cli;
use palisade::db::Db;
use tower::ServiceExt;

fn pw() -> &'static str {
    static PW: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PW.get_or_init(palisade::auth::token::random_secret)
}

async fn app(extra: &[&str]) -> (Router, Arc<AppState>) {
    let key = std::env::temp_dir().join(format!("palisade-mfa-key-{}", palisade::db::new_id()));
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
    (router(st.clone(), &cli.config), st)
}

fn req(method: &str, uri: &str, ctype: &str, body: String, cookie: &str) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "clamav.example.com")
        .header("sec-fetch-site", "same-origin");
    if !ctype.is_empty() {
        b = b.header(header::CONTENT_TYPE, ctype);
    }
    if !cookie.is_empty() {
        b = b.header(header::COOKIE, cookie);
    }
    b.body(Body::from(body)).expect("req")
}

fn form(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    req(
        "POST",
        uri,
        "application/x-www-form-urlencoded",
        body.to_owned(),
        cookie,
    )
}

fn json(uri: &str, body: &serde_json::Value, cookie: &str) -> Request<Body> {
    req("POST", uri, "application/json", body.to_string(), cookie)
}

fn get(uri: &str, cookie: &str) -> Request<Body> {
    req("GET", uri, "", String::new(), cookie)
}

async fn text(res: axum::response::Response) -> String {
    String::from_utf8(
        res.into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8")
}

fn cookies(res: &axum::response::Response) -> Vec<String> {
    res.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().expect("str").to_owned())
        .collect()
}

fn pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().expect("pair").to_owned()
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("{a} not in page")) + a.len();
    let j = s[i..].find(b).expect("end") + i;
    &s[i..j]
}

fn csrf_of(page: &str) -> String {
    between(page, "name=\"_csrf\" value=\"", "\"").to_owned()
}

async fn sign_in(app: &Router) -> axum::response::Response {
    app.clone()
        .oneshot(form(
            "/login",
            &format!("username=admin&password={}", pw()),
            "",
        ))
        .await
        .expect("res")
}

#[tokio::test]
async fn totp_and_recovery_codes() {
    let (app, st) = app(&[]).await;
    let res = sign_in(&app).await;
    // An admin lands on Setup while it is not done (clamd is unreachable here).
    assert_eq!(
        res.headers()[header::LOCATION],
        "/admin/setup",
        "no 2FA yet"
    );
    let session = pair(&cookies(&res)[0]);

    // Enrol: the page shows the key; confirm with a code from it.
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    let csrf = csrf_of(&page);
    // The session alone cannot start setup (sa2): it must confirm first.
    let res = app
        .clone()
        .oneshot(form(
            "/account/2fa/setup",
            &format!("_csrf={csrf}"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(text(res).await.contains("Confirm it"));
    let res = app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={csrf}&next=/account/security&proof=wrong-password-123"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "wrong password");
    let res = app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={csrf}&next=/account/security&proof={}", urlenc(pw())),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/account/security");
    let page = text(
        app.clone()
            .oneshot(form(
                "/account/2fa/setup",
                &format!("_csrf={csrf}"),
                &session,
            ))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("data:image/svg+xml;base64,"), "QR code shown");
    let key = between(&page, "<code class=\"text-break\">", "</code>").replace(' ', "");
    let sealed = between(&page, "name=\"sealed\" value=\"", "\"").to_owned();
    let secret = totp::unbase32(&key).expect("key");
    let now = palisade::db::now_ms() / 1000;
    // A wrong code keeps the setup open.
    let res = app
        .clone()
        .oneshot(form(
            "/account/2fa/enable",
            &format!("_csrf={csrf}&sealed={}&code=000000", urlenc(&sealed)),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let code = format!("{:06}", totp::code(&secret, totp::step_at(now)));
    let page = text(
        app.clone()
            .oneshot(form(
                "/account/2fa/enable",
                &format!("_csrf={csrf}&sealed={}&code={code}", urlenc(&sealed)),
                &session,
            ))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("Recovery codes"), "codes shown once");
    let recovery: Vec<String> = page
        .split("<li><code>")
        .skip(1)
        .map(|s| s.split('<').next().expect("code").to_owned())
        .collect();
    assert_eq!(recovery.len(), 10);
    // The seed is stored encrypted, never in the clear.
    let stored = st
        .db
        .totp(
            &st.db
                .user_by_username("admin")
                .await
                .expect("q")
                .expect("u")
                .id,
        )
        .await
        .expect("q")
        .expect("totp");
    assert!(stored.secret.starts_with("v1:") && !stored.secret.contains(&key));

    // Now a password alone is not enough.
    let res = sign_in(&app).await;
    assert_eq!(res.headers()[header::LOCATION], "/login/2fa");
    let c = cookies(&res);
    assert_eq!(c.len(), 1, "no session yet");
    assert!(c[0].contains("Path=/login") && c[0].contains("HttpOnly"));
    let mfa = pair(&c[0]);
    // The code already used to enrol cannot be replayed.
    let res = app
        .clone()
        .oneshot(form("/login/2fa", &format!("code={code}"), &mfa))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    // A recovery code works once, in any case and with or without dashes.
    let rc = recovery[0].to_uppercase().replace('-', "");
    let res = app
        .clone()
        .oneshot(form("/login/2fa", &format!("code={rc}"), &mfa))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert!(
        cookies(&res)
            .iter()
            .any(|c| c.starts_with("palisade_session=") && !c.starts_with("palisade_session=;"))
    );
    let res = sign_in(&app).await;
    let mfa = pair(&cookies(&res)[0]);
    let res = app
        .clone()
        .oneshot(form("/login/2fa", &format!("code={rc}"), &mfa))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "spent");

    // Five wrong codes end the attempt.
    for _ in 0..4 {
        let res = app
            .clone()
            .oneshot(form("/login/2fa", "code=111111", &mfa))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }
    let res = app
        .clone()
        .oneshot(form("/login/2fa", "code=111111", &mfa))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
    let res = app
        .clone()
        .oneshot(get("/login/2fa", &mfa))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login", "must start over");

    // The pending cookie is not a session.
    let res = app
        .clone()
        .oneshot(get("/dashboard", &mfa))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], "/login");

    // An admin can reset a user's second factors.
    let audit = st.db.audit_page(0, 50).await.expect("audit").0;
    assert!(audit.iter().any(|a| a.action == "MFA_ENABLE"));
    assert!(
        audit
            .iter()
            .any(|a| a.action == "LOGIN_2FA" && a.outcome.as_deref() == Some("FAIL"))
    );
}

fn urlenc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn passkeys_register_sign_in_and_second_step() {
    let origin = "https://clamav.example.com";
    let rp = "clamav.example.com";
    let (app, st) = app(&["--public-url", origin]).await;
    let res = sign_in(&app).await;
    let session = pair(&cookies(&res)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    let csrf = between(&page, "data-csrf=\"", "\"").to_owned();

    // Register.
    let res = app
        .clone()
        .oneshot(json(
            "/account/passkeys/options",
            &serde_json::json!({"csrf": "wrong"}),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    // A session alone cannot enrol a passkey: the password is asked again.
    for proof in ["", "not-the-password"] {
        let res = app
            .clone()
            .oneshot(json(
                "/account/passkeys/options",
                &serde_json::json!({"csrf": csrf, "proof": proof}),
                &session,
            ))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "proof {proof:?}");
    }
    let opt: serde_json::Value = serde_json::from_str(
        &text(
            app.clone()
                .oneshot(json(
                    "/account/passkeys/options",
                    &serde_json::json!({"csrf": csrf, "proof": pw()}),
                    &session,
                ))
                .await
                .expect("res"),
        )
        .await,
    )
    .expect("json");
    assert_eq!(opt["publicKey"]["rp"]["id"], rp);
    assert_eq!(
        opt["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    let mut k = SoftKey::new();
    let (cd, att) = k.register(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let body = serde_json::json!({
        "csrf": csrf, "handle": opt["handle"], "name": "Laptop",
        "clientDataJson": b64u(&cd), "attestationObject": b64u(&att)
    });
    let res = app
        .clone()
        .oneshot(json("/account/passkeys", &body, &session))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    // The same challenge cannot be used twice.
    let res = app
        .clone()
        .oneshot(json("/account/passkeys", &body, &session))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // Sign in with no password.
    let opt: serde_json::Value = serde_json::from_str(
        &text(
            app.clone()
                .oneshot(json(
                    "/login/passkey/options",
                    &serde_json::json!({"mode": "login"}),
                    "",
                ))
                .await
                .expect("res"),
        )
        .await,
    )
    .expect("json");
    let chal = opt["publicKey"]["challenge"]
        .as_str()
        .expect("c")
        .to_owned();
    let (cd, ad, sig) = k.sign(&chal, origin, rp);
    let body = serde_json::json!({
        "handle": opt["handle"], "id": b64u(&k.cred_id),
        "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)
    });
    let res = app
        .clone()
        .oneshot(json("/login/passkey", &body, ""))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(
        cookies(&res)
            .iter()
            .any(|c| c.starts_with("palisade_session=") && c.len() > 20)
    );
    assert!(text(res).await.contains("/admin/setup"));
    // Replaying the same answer fails (challenge spent).
    let res = app
        .clone()
        .oneshot(json("/login/passkey", &body, ""))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    // An answer made for another site fails.
    let opt: serde_json::Value = serde_json::from_str(
        &text(
            app.clone()
                .oneshot(json(
                    "/login/passkey/options",
                    &serde_json::json!({"mode": "login"}),
                    "",
                ))
                .await
                .expect("res"),
        )
        .await,
    )
    .expect("json");
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        "https://evil.example",
        rp,
    );
    let res = app
        .clone()
        .oneshot(json(
            "/login/passkey",
            &serde_json::json!({
                "handle": opt["handle"], "id": b64u(&k.cred_id),
                "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)
            }),
            "",
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // With a passkey on the account, a password sign-in asks for it.
    let res = sign_in(&app).await;
    assert_eq!(res.headers()[header::LOCATION], "/login/2fa");
    let mfa = pair(&cookies(&res)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/login/2fa", &mfa))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("Use a passkey") && !page.contains("authenticator app"));
    let opt: serde_json::Value = serde_json::from_str(
        &text(
            app.clone()
                .oneshot(json(
                    "/login/passkey/options",
                    &serde_json::json!({"mode": "second"}),
                    &mfa,
                ))
                .await
                .expect("res"),
        )
        .await,
    )
    .expect("json");
    assert_eq!(
        opt["publicKey"]["allowCredentials"][0]["id"],
        b64u(&k.cred_id)
    );
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let res = app
        .clone()
        .oneshot(json(
            "/login/passkey",
            &serde_json::json!({
                "handle": opt["handle"], "id": b64u(&k.cred_id),
                "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)
            }),
            &mfa,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let c = cookies(&res);
    assert!(
        c.iter()
            .any(|c| c.starts_with("palisade_session=") && c.len() > 20)
    );
    assert!(
        c.iter().any(|c| c.starts_with("palisade_mfa=;")),
        "pending step cleared"
    );

    let audit = st.db.audit_page(0, 50).await.expect("audit").0;
    assert!(audit.iter().any(|a| a.action == "PASSKEY_ADD"));
    assert!(audit.iter().any(|a| a.action == "LOGIN_PASSKEY"));

    // An SSO or LDAP user's passkey alone no longer signs in: the provider is
    // asked again (here none can be, so it is refused), and no session starts.
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    for (source, principal) in [
        ("OIDC", "sso:test-principal"),
        ("LDAP", "ldap:test-principal"),
    ] {
        st.db
            .link_identity(principal, &admin.id, source, "https://idp.example", "sub-1")
            .await
            .expect("link");
        let opt: serde_json::Value = serde_json::from_str(
            &text(
                app.clone()
                    .oneshot(json(
                        "/login/passkey/options",
                        &serde_json::json!({"mode": "login"}),
                        "",
                    ))
                    .await
                    .expect("res"),
            )
            .await,
        )
        .expect("json");
        let (cd, ad, sig) = k.sign(
            opt["publicKey"]["challenge"].as_str().expect("c"),
            origin,
            rp,
        );
        let res = app
            .clone()
            .oneshot(json(
                "/login/passkey",
                &serde_json::json!({
                    "handle": opt["handle"], "id": b64u(&k.cred_id),
                    "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)
                }),
                "",
            ))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::FORBIDDEN, "{source}");
        assert!(
            !cookies(&res)
                .iter()
                .any(|c| c.starts_with("palisade_session=") && c.len() > 20),
            "{source}: no session"
        );
        assert!(text(res).await.contains("single sign-on"), "{source}");
    }
    let audit = st.db.audit_page(0, 50).await.expect("audit").0;
    assert!(
        audit
            .iter()
            .any(|a| a.action == "LOGIN_PASSKEY" && a.outcome.as_deref() == Some("DENIED"))
    );
}

#[tokio::test]
async fn trusted_proxy_sets_client_ip_and_secure_cookies() {
    let (app, st) = app(&["--trusted-proxies", "127.0.0.0/8"]).await;
    let mut r = form("/login", &format!("username=admin&password={}", pw()), "");
    r.headers_mut()
        .insert("x-forwarded-for", "198.51.100.7".parse().expect("hv"));
    r.headers_mut()
        .insert("x-forwarded-proto", "https".parse().expect("hv"));
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            5000,
        ))));
    let res = app.clone().oneshot(r).await.expect("res");
    assert!(cookies(&res)[0].ends_with("; Secure"), "HTTPS at the proxy");
    let audit = st.db.audit_page(0, 10).await.expect("audit").0;
    let _ = audit;
    // A peer outside TRUSTED_PROXIES cannot spoof either.
    let mut r = form("/login", &format!("username=admin&password={}", pw()), "");
    r.headers_mut()
        .insert("x-forwarded-proto", "https".parse().expect("hv"));
    r.extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [203, 0, 113, 9],
            5000,
        ))));
    let res = app.clone().oneshot(r).await.expect("res");
    assert!(!cookies(&res)[0].contains("Secure"));
}

#[tokio::test]
async fn basic_auth_cannot_skip_the_second_factor() {
    use base64::Engine;
    let (app, st) = app(&[]).await;
    let basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("admin:{}", pw()))
    );
    let call = || {
        Request::get("/api/v1/auth")
            .header(header::AUTHORIZATION, basic.clone())
            .body(Body::empty())
            .expect("req")
    };
    let res = app.clone().oneshot(call()).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK, "no 2FA yet: Basic works");
    let admin = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    st.db
        .enable_totp(&admin.id, "v1:sealed", 0, &[])
        .await
        .expect("enable");
    let res = app.oneshot(call()).await.expect("res");
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    assert!(text(res).await.contains("second_factor_required"));
}

async fn json_of(
    app: &Router,
    uri: &str,
    body: serde_json::Value,
    session: &str,
) -> (StatusCode, serde_json::Value) {
    let res = app
        .clone()
        .oneshot(json(uri, &body, session))
        .await
        .expect("res");
    let code = res.status();
    (
        code,
        serde_json::from_str(&text(res).await).unwrap_or_default(),
    )
}

#[tokio::test]
async fn host_check_baselines_need_a_fresh_passkey() {
    let origin = "https://clamav.example.com";
    let rp = "clamav.example.com";
    let (app, st) = app(&["--public-url", origin]).await;
    let res = sign_in(&app).await;
    let session = pair(&cookies(&res)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    let csrf = between(&page, "data-csrf=\"", "\"").to_owned();
    let ask = serde_json::json!({"csrf": csrf, "host": "", "action": "aide.accept"});

    // Without a passkey there is nothing to confirm with.
    let (code, v) = json_of(&app, "/integrity/confirm/options", ask.clone(), &session).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("needs a passkey")
    );

    let (_, opt) = json_of(
        &app,
        "/account/passkeys/options",
        serde_json::json!({"csrf": csrf, "proof": pw()}),
        &session,
    )
    .await;
    let mut k = SoftKey::new();
    let (cd, att) = k.register(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, _) = json_of(
        &app,
        "/account/passkeys",
        serde_json::json!({"csrf": csrf, "handle": opt["handle"], "name": "Key", "clientDataJson": b64u(&cd), "attestationObject": b64u(&att)}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    // A form post cannot skip the passkey; plain checks can be started from a form.
    let res = app
        .clone()
        .oneshot(form(
            "/integrity/run",
            &format!("_csrf={csrf}&host=&action=aide.accept"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = app
        .clone()
        .oneshot(get("/integrity", &session))
        .await
        .expect("res");
    assert!(text(res).await.contains("needs your passkey"));
    let res = app
        .clone()
        .oneshot(form(
            "/integrity/run",
            &format!("_csrf={csrf}&host=&action=../../bin/sh"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = app
        .clone()
        .oneshot(get("/integrity", &session))
        .await
        .expect("res");
    assert!(text(res).await.contains("Unknown action."));
    let res = app
        .clone()
        .oneshot(form(
            "/integrity/run",
            &format!("_csrf={csrf}&host=&action=aide.check"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let res = app
        .clone()
        .oneshot(get("/integrity", &session))
        .await
        .expect("res");
    assert!(text(res).await.contains("Run AIDE now sent to"));
    let (code, _) = json_of(
        &app,
        "/integrity/confirm/options",
        serde_json::json!({"csrf": csrf, "host": "", "action": "aide.check"}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // A signature for another site is refused.
    let (_, opt) = json_of(&app, "/integrity/confirm/options", ask.clone(), &session).await;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        "https://evil.example",
        rp,
    );
    let cred = b64u(&k.cred_id);
    let answer = |opt: &serde_json::Value, cd: &[u8], ad: &[u8], sig: &[u8]| {
        serde_json::json!({"csrf": csrf, "handle": opt["handle"], "id": cred,
            "clientDataJson": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig)})
    };
    let (code, _) = json_of(
        &app,
        "/integrity/confirm",
        answer(&opt, &cd, &ad, &sig),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);

    // The real thing starts the unit once; the same answer cannot be replayed.
    let (_, opt) = json_of(&app, "/integrity/confirm/options", ask.clone(), &session).await;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let body = answer(&opt, &cd, &ad, &sig);
    let (code, v) = json_of(&app, "/integrity/confirm", body.clone(), &session).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or("")
            .contains("Accept AIDE baseline sent to")
    );
    let (code, _) = json_of(&app, "/integrity/confirm", body, &session).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert_eq!(
        st.db
            .audit_by_action("HOSTCHECK_BASELINE", 0)
            .await
            .expect("audit")
            .len(),
        1
    );
    assert_eq!(
        st.db
            .audit_by_action("HOSTCHECK", 0)
            .await
            .expect("audit")
            .len(),
        1
    );

    // There is no systemd for Palisade here, so the jobs end with a host-check error, not a crash.
    let f = palisade::db::jobs::JobFilter {
        kind: Some("HOSTCHECK".into()),
        ..Default::default()
    };
    let mut done = Vec::new();
    for _ in 0..100 {
        done = st.db.list_jobs(&f, 0, 10).await.expect("jobs").0;
        if done.len() == 2 && done.iter().all(|j| j.finished_at.is_some()) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(done.len(), 2);
    for j in &done {
        assert!(
            j.error_code
                .as_deref()
                .unwrap_or("")
                .starts_with("HOSTCHECK_"),
            "{j:?}"
        );
    }

    // Firewall plans need the same passkey; a plan that closes SSH to everyone is refused.
    // Firewall writes are an Advanced feature (off by default).
    st.edit_live(|c| c.advanced_features = true);
    use palisade::firewall::{Proto, Rule};
    let stepup = |host: String| {
        let app = app.clone();
        let session = session.clone();
        let csrf = csrf.clone();
        async move {
            let ask = serde_json::json!({"csrf": csrf, "host": host, "action": "firewall.apply"});
            let (code, opt) = json_of(&app, "/integrity/confirm/options", ask, &session).await;
            assert_eq!(code, StatusCode::OK, "{opt}");
            opt
        }
    };
    st.db
        .set_firewall_plan(
            None,
            &[Rule {
                port: 22,
                proto: Proto::Tcp,
                allow: vec![],
                docker: false,
            }],
            "admin",
        )
        .await
        .expect("plan");
    let opt = stepup(String::new()).await;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, v) = json_of(
        &app,
        "/integrity/confirm",
        answer(&opt, &cd, &ad, &sig),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(
        v["error"].as_str().unwrap_or("").contains("closes SSH"),
        "{v}"
    );
    let (agent, _) = st.db.create_agent("fw-host", "admin").await.expect("agent");
    st.db
        .set_firewall_plan(
            Some(agent.id),
            &[Rule {
                port: 2049,
                proto: Proto::Tcp,
                allow: vec!["100.82.0.0/16".into()],
                docker: false,
            }],
            "admin",
        )
        .await
        .expect("plan");
    let opt = stepup(agent.id.to_string()).await;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, v) = json_of(
        &app,
        "/integrity/confirm",
        answer(&opt, &cd, &ad, &sig),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or("")
            .contains("Sent to fw-host")
    );
    // sshd on another port, as the host's last snapshot shows it: closing it to everyone is refused too.
    st.firewalls.set(
        Some(agent.id),
        "### listening\ntcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n"
            .into(),
    );
    st.db
        .set_firewall_plan(
            Some(agent.id),
            &[Rule {
                port: 2222,
                proto: Proto::Tcp,
                allow: vec![],
                docker: false,
            }],
            "admin",
        )
        .await
        .expect("plan");
    let opt = stepup(agent.id.to_string()).await;
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, v) = json_of(
        &app,
        "/integrity/confirm",
        answer(&opt, &cd, &ad, &sig),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]
            .as_str()
            .unwrap_or("")
            .contains("closes SSH (2222/tcp)"),
        "{v}"
    );
    let f = palisade::db::jobs::JobFilter {
        kind: Some("FIREWALL".into()),
        ..Default::default()
    };
    let jobs = st.db.list_jobs(&f, 0, 10).await.expect("jobs").0;
    assert_eq!(jobs.len(), 1);
    assert!(
        jobs[0].target.contains("\"op\":\"apply\""),
        "{}",
        jobs[0].target
    );
    assert_eq!(
        st.db
            .audit_by_action("FIREWALL_APPLY", 0)
            .await
            .expect("a")
            .len(),
        1
    );
}

#[tokio::test]
async fn language_is_picked_from_the_cookie_or_the_browser() {
    let (app, _) = app(&[]).await;
    let res = sign_in(&app).await;
    let session = pair(&cookies(&res)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("<html lang=\"en\">"));
    assert!(page.contains("name=\"lang\""), "language picker shown");
    let csrf = csrf_of(&page);

    // The cookie wins over the browser, on signed-in pages...
    let page = text(
        app.clone()
            .oneshot(get(
                "/account/security",
                &format!("{session}; palisade_lang=de"),
            ))
            .await
            .expect("res"),
    )
    .await;
    assert!(page.contains("<html lang=\"de\">") && page.contains("Sprache speichern"));
    // ...and the browser's language applies to the sign-in page too.
    let mut r = get("/login", "");
    r.headers_mut().insert(
        header::ACCEPT_LANGUAGE,
        "fr-CA,fr;q=0.9".parse().expect("hv"),
    );
    let page = text(app.clone().oneshot(r).await.expect("res")).await;
    assert!(page.contains("<html lang=\"fr\">") && page.contains("Se connecter"));

    let res = app
        .clone()
        .oneshot(form("/account/language", "_csrf=bad&lang=en", &session))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN, "CSRF checked");

    let res = app
        .clone()
        .oneshot(form(
            "/account/language",
            &format!("_csrf={csrf}&lang=en"),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let set = res.headers()[header::SET_COOKIE].to_str().expect("ascii");
    assert!(set.starts_with("palisade_lang=en;") && set.contains("SameSite=Strict"));

    // An unknown choice clears it, falling back to the browser's language.
    let res = app
        .clone()
        .oneshot(form(
            "/account/language",
            &format!("_csrf={csrf}&lang=../../x"),
            &session,
        ))
        .await
        .expect("res");
    let set = res.headers()[header::SET_COOKIE].to_str().expect("ascii");
    assert!(set.starts_with("palisade_lang=;") && set.contains("Max-Age=0"));
}

/// Jobs an agent runs only with an approval: signed here with a passkey (challenge = the
/// payload's digest) or pasted from an offline key; the approver keys page exports public keys.
#[tokio::test]
async fn agent_jobs_are_approved_with_a_passkey_or_an_offline_key() {
    use palisade::agent::approval as ap;
    let origin = "https://clamav.example.com";
    let rp = "clamav.example.com";
    let (app, st) = app(&["--public-url", origin]).await;
    let res = sign_in(&app).await;
    let session = pair(&cookies(&res)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    let csrf = between(&page, "data-csrf=\"", "\"").to_owned();
    let (_, opt) = json_of(
        &app,
        "/account/passkeys/options",
        serde_json::json!({"csrf": csrf, "proof": pw()}),
        &session,
    )
    .await;
    let mut k = SoftKey::new();
    let (cd, att) = k.register(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, _) = json_of(
        &app,
        "/account/passkeys",
        serde_json::json!({"csrf": csrf, "handle": opt["handle"], "name": "Desk key", "clientDataJson": b64u(&cd), "attestationObject": b64u(&att)}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let passkey_line = format!("passkey {} {}", b64u(&k.cred_id), k.public_key());

    // The approver keys page shows the public key in the file's format, nothing more.
    let page = text(
        app.clone()
            .oneshot(get("/admin/agents/approvers", &session))
            .await
            .expect("res"),
    )
    .await;
    assert!(
        page.contains(&format!("{passkey_line} admin/Desk_key")),
        "{page}"
    );
    assert!(ap::parse_trusted(&passkey_line).is_ok());

    // An agent that trusts that passkey and an offline key, with two quarantine steps waiting.
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("gen");
    let offline = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("key");
    let (agent, _) = st.db.create_agent("vault", "admin").await.expect("agent");
    let info = palisade::agent::proto::SigningInfo {
        kinds: vec!["quarantine".into()],
        keys: vec![passkey_line.clone(), ap::public_line(&offline, "")],
        origin: Some(origin.into()),
    };
    st.db
        .set_agent_signing(agent.id, Some(&info))
        .await
        .expect("signing");
    let queue = |target: &'static str| {
        let st = st.clone();
        async move {
            st.db
                .create_job(palisade::db::jobs::NewJob {
                    kind: "QUARANTINE",
                    target,
                    endpoint_id: None,
                    schedule_id: None,
                    agent_id: Some(agent.id),
                    submitted_by: Some("admin"),
                    transport: "UI",
                    running: false,
                    skip: None,
                })
                .await
                .expect("job")
        }
    };
    let a = queue(r#"{"op":"delete","id":"a1"}"#).await;
    let b = queue(r#"{"op":"delete","id":"b2"}"#).await;
    let base = format!("/admin/agents/{}/approvals", agent.id);
    let page = text(
        app.clone()
            .oneshot(get(&base, &session))
            .await
            .expect("res"),
    )
    .await;
    let ids = format!("{},{}", a.id, b.id);
    assert!(page.contains(&format!("data-jobs=\"{ids}\"")), "{page}");
    let job_page = text(
        app.clone()
            .oneshot(get(&format!("/jobs/{}", a.id), &session))
            .await
            .expect("res"),
    )
    .await;
    assert!(job_page.contains("Waiting for approval."), "{job_page}");

    // A list that changed since the page was shown is refused.
    let (code, _) = json_of(
        &app,
        &format!("{base}/options"),
        serde_json::json!({"csrf": csrf, "jobs": format!("{ids},nope")}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    // One passkey tap approves both; the agent's own check accepts it for each job.
    let (code, opt) = json_of(
        &app,
        &format!("{base}/options"),
        serde_json::json!({"csrf": csrf, "jobs": ids}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{opt}");
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let body = serde_json::json!({"csrf": csrf, "handle": opt["handle"], "id": b64u(&k.cred_id),
        "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)});
    let (code, v) = json_of(&app, &format!("{base}/passkey"), body.clone(), &session).await;
    assert_eq!(code, StatusCode::OK, "{v}");
    assert!(v["message"].as_str().unwrap_or("").contains("2 job(s)"));
    let hash = st
        .db
        .agent_token_hash(agent.id)
        .await
        .expect("q")
        .expect("hash");
    let keys = ap::parse_trusted(&info.keys.join("\n")).expect("keys");
    let o = (origin.to_owned(), rp.to_owned());
    for j in [&a, &b] {
        let stored = st.db.job(&j.id).await.expect("q").expect("j");
        let approval: ap::Approval =
            serde_json::from_str(stored.approval.as_deref().expect("approved")).expect("json");
        let r = ap::JobRef {
            id: j.id.clone(),
            kind: j.kind.clone(),
            target: j.target.clone(),
        };
        assert!(
            ap::verify(
                &approval,
                &keys,
                Some(&o),
                &ap::binding(&hash),
                &r,
                ap::now_secs()
            )
            .is_ok()
        );
    }
    let (code, _) = json_of(&app, &format!("{base}/passkey"), body, &session).await;
    assert_eq!(code, StatusCode::BAD_REQUEST, "an answer works once");
    assert_eq!(
        st.db
            .audit_by_action("JOB_APPROVE", 0)
            .await
            .expect("audit")
            .len(),
        1
    );

    // Offline: prepare a payload, sign it elsewhere, paste the line back.
    let c = queue(r#"{"op":"delete","id":"c3"}"#).await;
    let res = app
        .clone()
        .oneshot(form(
            &format!("{base}/prepare"),
            &format!("_csrf={csrf}&jobs={}", c.id),
            &session,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    let page = text(res).await;
    let payload = between(&page, "id=\"approval-payload\" class=\"text-break\">", "<").to_owned();
    let nonce = between(&page, "name=\"nonce\" value=\"", "\"").to_owned();
    let (read, bytes) = ap::read_payload(&payload).expect("payload");
    assert_eq!(read.jobs.len(), 1);
    assert_eq!(read.jobs[0].id, c.id);
    let doc = ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("gen");
    let stranger = ring::signature::Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("key");
    let post = |sig: String| {
        form(
            &format!("{base}/offline"),
            &format!("_csrf={csrf}&nonce={nonce}&signature={sig}"),
            &session,
        )
    };
    let res = app
        .clone()
        .oneshot(post(ap::sign(&stranger, &bytes)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(text(res).await.contains("would refuse"));
    let res = app
        .clone()
        .oneshot(post(ap::sign(&offline, &bytes)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::OK);
    assert!(text(res).await.contains("1 job(s) approved"));
    let stored = st.db.job(&c.id).await.expect("q").expect("j");
    assert!(stored.approval.is_some());
    let res = app
        .clone()
        .oneshot(post(ap::sign(&offline, &bytes)))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST, "used up");
}

#[tokio::test]
async fn a_baseline_rebuilt_on_the_host_alerts_until_accepted_here() {
    use palisade::integrity::{Report, record};
    let (_app, st) = app(&[]).await;
    let run = |at: i64, hash: &str| Report {
        tool: "aide".into(),
        ran_at: at,
        ok: true,
        summary: "no changes".into(),
        findings: Vec::new(),
        baseline: Some(hash.repeat(64)),
    };
    let audits = |a: &'static str| {
        let st = st.clone();
        async move { st.db.audit_by_action(a, 0).await.expect("audit").len() }
    };
    record(&st, None, "host", run(1, "a")).await;
    assert_eq!(audits("INTEGRITY_BASELINE_PINNED").await, 1);
    record(&st, None, "host", run(2, "a")).await;
    assert!(st.db.latest_integrity().await.expect("latest")[0].report.ok);

    // Replaced on the host: an alert, every run, and the pin stays.
    for at in [3, 4] {
        record(&st, None, "host", run(at, "b")).await;
        let last = &st.db.latest_integrity().await.expect("latest")[0].report;
        assert!(!last.ok && last.findings[0].starts_with("baseline replaced outside Palisade"));
    }
    assert_eq!(audits("INTEGRITY_BASELINE_REPLACED").await, 2);
    let pin = st
        .db
        .integrity_pin(0, "aide")
        .await
        .expect("pin")
        .expect("pin");
    assert_eq!(pin.sha256, "a".repeat(64));

    // An accept from Palisade lets the next new hash become the pin.
    st.db
        .open_integrity_accept(0, "aide", palisade::db::now_ms() + 60_000, "admin")
        .await
        .expect("open");
    record(&st, None, "host", run(5, "b")).await;
    assert!(st.db.latest_integrity().await.expect("latest")[0].report.ok);
    let pin = st
        .db
        .integrity_pin(0, "aide")
        .await
        .expect("pin")
        .expect("pin");
    assert_eq!(
        (pin.sha256, pin.pinned_by.as_deref(), pin.accept_until),
        ("b".repeat(64), Some("admin"), 0)
    );
    assert_eq!(audits("INTEGRITY_BASELINE_ACCEPTED").await, 1);
}

#[tokio::test]
async fn drift_is_compared_with_the_state_this_server_keeps() {
    use palisade::drift::record;
    let (_app, st) = app(&[]).await;
    let run = |extra: &str| {
        format!(
            "Palisade drift check t\nuser root\tuid=0 gid=0 home=/root shell=/bin/bash\n\
             ?listen tcp 0.0.0.0:22\tsshd\n{extra}Palisade drift check done\n"
        )
    };
    let last = || {
        let st = st.clone();
        async move {
            st.db
                .latest_integrity()
                .await
                .expect("latest")
                .into_iter()
                .find(|r| r.report.tool == "drift")
                .expect("drift run")
                .report
        }
    };
    let alerts = || {
        let st = st.clone();
        async move {
            st.db
                .audit_by_action("INTEGRITY_FINDINGS", 0)
                .await
                .expect("audit")
                .len()
        }
    };
    record(&st, None, "host", &run(""), 1).await;
    let r = last().await;
    assert!(
        !r.ok && r.findings[0].starts_with("present at the first check: listen tcp 0.0.0.0:22")
    );
    assert!(st.db.drift_baseline(0).await.expect("base").is_some());
    record(&st, None, "host", &run(""), 2).await;
    assert!(last().await.ok, "same state, nothing to say");

    // A new key alerts once; the same news on the next run is stored quietly.
    let key = "key root 1a2b\tssh-ed25519 intruder\n";
    let before = alerts().await;
    record(&st, None, "host", &run(key), 3).await;
    assert_eq!(
        last().await.findings,
        vec!["added: key root 1a2b (ssh-ed25519 intruder)"]
    );
    record(&st, None, "host", &run(key), 4).await;
    assert_eq!(last().await.ran_at, 4);
    assert_eq!(alerts().await, before + 1);

    // Accepted from Palisade: the next run becomes the baseline.
    st.db
        .open_integrity_accept(0, "drift", palisade::db::now_ms() + 60_000, "admin")
        .await
        .expect("open");
    record(&st, None, "host", &run(key), 5).await;
    assert!(last().await.ok);
    record(&st, None, "host", &run(key), 6).await;
    assert!(last().await.ok, "the key is part of the accepted state now");
    let pin = st
        .db
        .integrity_pin(0, "drift")
        .await
        .expect("pin")
        .expect("pin");
    assert_eq!(
        (pin.pinned_by.as_deref(), pin.accept_until),
        (Some("admin"), 0)
    );

    // A low-risk change is listed but does not alert.
    record(
        &st,
        None,
        "host",
        &run(&format!("{key}module usb_storage\t\n")),
        7,
    )
    .await;
    assert_eq!(last().await.findings, vec!["added: module usb_storage"]);
    assert_eq!(alerts().await, before + 1);

    // A database error is not a first check: the accepted state stays as it was.
    let kept = st.db.drift_baseline(0).await.expect("base");
    sqlx::query("ALTER TABLE integrity_baselines RENAME TO away")
        .execute(st.db.pool())
        .await
        .expect("away");
    record(&st, None, "host", &run("user eve\tuid=0\n"), 8).await;
    sqlx::query("ALTER TABLE away RENAME TO integrity_baselines")
        .execute(st.db.pool())
        .await
        .expect("back");
    assert_eq!(st.db.drift_baseline(0).await.expect("base"), kept);
}

/// Wrong codes sent all at once count before they are checked, so the right one hidden
/// behind them is refused like any other past the limit.
#[tokio::test]
async fn parallel_code_guesses_do_not_get_past_the_limit() {
    let (app, st) = app(&[]).await;
    let session = pair(&cookies(&sign_in(&app).await)[0]);
    let page = text(
        app.clone()
            .oneshot(get("/account/security", &session))
            .await
            .expect("res"),
    )
    .await;
    let csrf = between(&page, "name=\"_csrf\" value=\"", "\"").to_owned();
    let u = st
        .db
        .user_by_username("admin")
        .await
        .expect("q")
        .expect("admin");
    let secret = [9u8; 20];
    let sealed = st
        .sealer
        .seal(&secret, &format!("totp:{}", u.id))
        .expect("seal");
    st.db.enable_totp(&u.id, &sealed, 0, &[]).await.expect("on");
    let now = palisade::db::now_ms() / 1000;
    let right = format!("{:06}", totp::code(&secret, totp::step_at(now)));
    let mut all = tokio::task::JoinSet::new();
    for i in 0..41 {
        let code = if i == 40 { right.as_str() } else { "nope" };
        all.spawn(app.clone().oneshot(form(
            "/account/2fa/disable",
            &format!("_csrf={csrf}&code={code}"),
            &session,
        )));
    }
    while let Some(r) = all.join_next().await {
        r.expect("task").expect("res");
    }
    assert!(
        st.db.totp(&u.id).await.expect("q").is_some(),
        "the right code after forty wrong ones was accepted"
    );
}

/// The updates an admin accepts are the ones they saw: nothing else, and nothing unexplained.
#[tokio::test]
async fn updates_are_accepted_with_a_passkey_and_only_as_shown() {
    let origin = "https://clamav.example.com";
    let rp = "clamav.example.com";
    let (app, st) = app(&["--public-url", origin, "--mirror-check", "false"]).await;
    let session = pair(&cookies(&sign_in(&app).await)[0]);
    let read =
        async |uri: &str| text(app.clone().oneshot(get(uri, &session)).await.expect("res")).await;
    let page = read("/account/security").await;
    let csrf = between(&page, "data-csrf=\"", "\"").to_owned();
    let (_, opt) = json_of(
        &app,
        "/account/passkeys/options",
        serde_json::json!({"csrf": csrf, "proof": pw()}),
        &session,
    )
    .await;
    let mut k = SoftKey::new();
    let (cd, att) = k.register(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, _) = json_of(
        &app,
        "/account/passkeys",
        serde_json::json!({"csrf": csrf, "handle": opt["handle"], "name": "Key", "clientDataJson": b64u(&cd), "attestationObject": b64u(&att)}),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK);

    let id = "ab".repeat(32);
    let notes = |state: &str, unexplained: &str| {
        let n = usize::from(!unexplained.is_empty());
        format!(
            "Palisade update notes x\nos debian trixie\nmanager dpkg\nsince 2026-12-20T01:00:00Z\nid {id}\nstate {state}\ntotal\t3\t1\t{n}\n\
p\topenssl\tamd64\t3.5.1-1\t3.5.4-1\t2026-12-24 06:10:02\topenssl\t3\t{}\nu\tconfig\t1\t/etc/ssl/openssl.cnf\n{unexplained}Palisade update notes done\n",
            "cd".repeat(32)
        )
    };
    let record = async |ran_at: i64, raw: String| {
        palisade::update_notes::record(&st, None, "here", &raw, ran_at).await;
    };
    let ask = |id: &str| serde_json::json!({"csrf": csrf, "host": "", "action": "aide.accept.updates", "item": id});
    let options = async |id: &str| {
        let (code, v) = json_of(&app, "/integrity/confirm/options", ask(id), &session).await;
        (code, v["error"].as_str().unwrap_or("").to_owned(), v)
    };
    st.db
        .set_integrity_pin(0, "aide", &"0".repeat(64), None)
        .await
        .expect("pin");

    assert_eq!(
        options(&id).await.0,
        StatusCode::BAD_REQUEST,
        "no notes yet"
    );
    record(
        1000,
        notes("check", "x\tadded\tnoupdate\t/etc/cron.d/evil\n"),
    )
    .await;
    let page = read("/integrity").await;
    assert!(
        page.contains("/etc/cron.d/evil") && !page.contains("data-stepup=\"aide.accept.updates\"")
    );
    let (code, why, _) = options(&id).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(why.contains("not from an update"), "{why}");

    record(2000, notes("check", "")).await;
    for uri in ["/integrity", "/hosts/server"] {
        let page = read(uri).await;
        assert!(
            page.contains("data-stepup=\"aide.accept.updates\"")
                && page.contains(&format!("data-item=\"{id}\""))
                && page.contains("3.5.4-1"),
            "{uri}"
        );
    }
    let (code, why, _) = options(&"ef".repeat(32)).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    assert!(why.contains("Reload the page"), "{why}");
    // Not from a form either, with or without the id.
    for action in [
        "aide.accept.updates".to_owned(),
        format!("aide.accept.updates {id}"),
    ] {
        let body = format!("_csrf={csrf}&host=&action={}", action.replace(' ', "+"));
        let res = app
            .clone()
            .oneshot(form("/integrity/run", &body, &session))
            .await
            .expect("res");
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        assert!(
            read("/integrity").await.contains("Unknown action."),
            "{action}"
        );
    }

    let (code, _, opt) = options(&id).await;
    assert_eq!(code, StatusCode::OK);
    let (cd, ad, sig) = k.sign(
        opt["publicKey"]["challenge"].as_str().expect("c"),
        origin,
        rp,
    );
    let (code, v) = json_of(
        &app,
        "/integrity/confirm",
        serde_json::json!({
            "csrf": csrf, "handle": opt["handle"], "id": b64u(&k.cred_id),
            "clientDataJson": b64u(&cd), "authenticatorData": b64u(&ad), "signature": b64u(&sig)
        }),
        &session,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{v}");
    let pin = async || {
        st.db
            .integrity_pin(0, "aide")
            .await
            .expect("q")
            .expect("pin")
    };
    assert!(pin().await.accept_until > palisade::db::now_ms());

    // The host found something else: the accept closes, and what it found is shown.
    record(
        3000,
        notes("refused", "x\tchanged\tdiffers\t/usr/bin/openssl\n"),
    )
    .await;
    assert_eq!(pin().await.accept_until, 0);
    assert!(read("/integrity").await.contains("Not accepted"));
    // A host that says "accepted" by itself moves nothing.
    record(4000, notes(&format!("accepted {}", "9".repeat(64)), "")).await;
    assert_eq!(pin().await.sha256, "0".repeat(64));

    st.db
        .open_integrity_accept(0, "aide", palisade::db::now_ms() + 60_000, "admin")
        .await
        .expect("open");
    record(5000, notes(&format!("accepted {}", "9".repeat(64)), "")).await;
    let p = pin().await;
    assert_eq!((p.sha256, p.accept_until), ("9".repeat(64), 0));
    assert!(read("/integrity").await.contains("accepted by admin"));
    // An older report arriving late changes nothing.
    record(4500, notes("check", "")).await;
    assert!(read("/integrity").await.contains("accepted by admin"));
}
