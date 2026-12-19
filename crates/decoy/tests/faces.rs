//! decoyd end to end on loopback: bait, sign-in, dashboard, API, budgets.

use std::sync::Arc;

use palisade_decoy::daemon::{Live, Shared, server};
use palisade_decoy::persona::{CredKind, Seed};
use palisade_decoy::proto::Signal;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn start(internet: bool) -> (std::net::SocketAddr, Arc<Shared>) {
    let shared = Arc::new(Shared::default());
    *shared.live.write().expect("w") = Some(Arc::new(Live::new(Seed::new([9; 32]), internet)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(server::serve(l, shared.clone()));
    (addr, shared)
}

async fn send(addr: std::net::SocketAddr, raw: String) -> String {
    let mut s = tokio::net::TcpStream::connect(addr).await.expect("connect");
    s.write_all(raw.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn get(path: &str, extra: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8.5\r\n{extra}Connection: close\r\n\r\n"
    )
}

fn status(r: &str) -> &str {
    r.split(' ').nth(1).unwrap_or("")
}

#[tokio::test]
async fn bait_login_dashboard_and_api() {
    let (addr, shared) = start(false).await;
    let live = shared.live().expect("live");
    let p = &live.persona;

    let r = send(addr, get("/", "")).await;
    assert_eq!(status(&r), "302");
    assert!(r.contains(&format!("location: {}", p.login_path)));
    assert!(!r.to_ascii_lowercase().contains("server:"));

    let r = send(addr, get("/.env", "")).await;
    assert_eq!(status(&r), "200");
    let login = p
        .creds
        .iter()
        .find(|c| c.source == "env" && c.kind == CredKind::Login)
        .expect("env login");
    assert!(r.contains(&login.secret));
    assert!(r.contains("x-robots-tag: noindex"));

    let r = send(addr, get("/nothing-here", "")).await;
    assert_eq!(status(&r), "404");

    // The login page carries the token the form needs.
    let page = send(addr, get(p.login_path, "")).await;
    let token = page
        .split(&format!("name=\"{}\" value=\"", p.csrf_field))
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("csrf")
        .to_owned();
    let form = |u: &str, pw: &str| {
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair(p.user_field, u)
            .append_pair(p.pass_field, pw)
            .append_pair(p.csrf_field, &token)
            .finish();
        format!(
            "POST {} HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            p.login_path,
            body.len()
        )
    };
    let r = send(addr, form("nobody", "guess")).await;
    assert_eq!(status(&r), "200");
    assert!(r.contains("Invalid username or password."));
    assert!(!r.contains("nobody"), "visitor text is never echoed");

    let r = send(addr, form(&login.user, &login.secret)).await;
    assert_eq!(status(&r), "302");
    let cookie = r
        .lines()
        .find_map(|l| l.strip_prefix("set-cookie: "))
        .and_then(|c| c.split(';').next())
        .expect("cookie")
        .to_owned();
    let r = send(
        addr,
        get(
            &format!("{}/keys", p.home),
            &format!("Cookie: {cookie}\r\n"),
        ),
    )
    .await;
    assert_eq!(status(&r), "200");
    let key = p.keys_in("dashboard").next().expect("key").secret.clone();
    assert!(r.contains(&key));
    let r = send(addr, get(&format!("{}/keys", p.home), "")).await;
    assert_eq!(status(&r), "302", "no cookie, no dashboard");

    let r = send(
        addr,
        get(
            &format!("{}/users", p.api),
            &format!("Authorization: Bearer {key}\r\n"),
        ),
    )
    .await;
    assert_eq!(status(&r), "200");
    let r = send(
        addr,
        get(
            &format!("{}/users", p.api),
            "Authorization: Bearer nope\r\n",
        ),
    )
    .await;
    assert_eq!(status(&r), "401");

    let (events, _) = shared.spool.peek(100);
    let strong: Vec<_> = events
        .iter()
        .filter(|e| e.signal == Signal::Strong)
        .collect();
    assert!(
        strong
            .iter()
            .any(|e| e.face == "login" && e.source == "env" && e.user == login.user)
    );
    assert!(
        strong
            .iter()
            .any(|e| e.face == "api" && e.key == key && e.source == "dashboard")
    );
    assert!(
        events
            .iter()
            .any(|e| e.face == "bait" && e.signal == Signal::Medium)
    );
    let failed = events
        .iter()
        .find(|e| e.face == "login" && e.signal == Signal::Medium)
        .expect("failed login");
    assert_eq!(failed.pw.len(), 8);
    assert!(
        !serde_json::to_string(&events)
            .expect("json")
            .contains("guess"),
        "passwords never leave"
    );
    assert!(events.iter().all(|e| e.tags.contains(&"script".to_owned())
        || e.user_agent.is_empty()
        || !e.user_agent.starts_with("curl")));
}

#[tokio::test]
async fn closed_while_stopped() {
    let (addr, shared) = start(false).await;
    *shared.live.write().expect("w") = None;
    let r = send(addr, get("/.env", "")).await;
    assert!(r.is_empty(), "stopped decoy answers nothing: {r}");
}
