//! Protection status, one-click protection and health alerts, through the router
//! and the alert path.

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{JobFilter, NewJob};
use palisade::health::{JobAlert, Observation, Observed};
use tower::ServiceExt;

mod common;

async fn state_on(db: Db, extra: &[&str]) -> (Router, Arc<AppState>) {
    let mut args = vec!["palisade", "--clamd-endpoint", "tcp://127.0.0.1:1"];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    (router(st.clone(), &cli.config), st)
}

async fn app_with(extra: &[&str]) -> (Router, Arc<AppState>) {
    let mut args = vec!["palisade"];
    if !extra.contains(&"--clamd-endpoint") {
        args.extend_from_slice(&["--clamd-endpoint", "tcp://127.0.0.1:1"]);
    }
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::auth::bootstrap::ensure_admin(
        &db,
        &std::env::temp_dir(),
        Some(&palisade::auth::token::random_secret()),
    )
    .await
    .expect("bootstrap");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    (router(st.clone(), &cli.config), st)
}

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

fn get(uri: &str, cookie: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("req")
}

fn form(uri: &str, body: &str, cookie: &str) -> Request<Body> {
    Request::post(uri)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::HOST, "nas:8080")
        .header(header::COOKIE, cookie)
        .body(Body::from(body.to_owned()))
        .expect("req")
}

async fn body(res: axum::response::Response) -> String {
    let b = http_body_util::BodyExt::collect(res.into_body())
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8_lossy(&b).into_owned()
}

async fn page(app: &Router, uri: &str, cookie: &str) -> String {
    let res = app.clone().oneshot(get(uri, cookie)).await.expect("res");
    assert_eq!(res.status(), StatusCode::OK, "{uri}");
    body(res).await
}

/// Post a form and follow its redirect, like a browser.
async fn post(app: &Router, uri: &str, data: &str, cookie: &str) -> String {
    let res = app
        .clone()
        .oneshot(form(uri, data, cookie))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER, "{uri}");
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("loc")
        .to_owned();
    page(app, &to, cookie).await
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn temp_root(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-health-{name}-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&d).expect("mkdir");
    std::fs::canonicalize(&d).expect("canon")
}

async fn controls(st: &AppState) -> Vec<palisade::db::jobs::Job> {
    st.db
        .list_jobs(
            &JobFilter {
                kind: Some("CONTROL".into()),
                ..Default::default()
            },
            0,
            50,
        )
        .await
        .expect("jobs")
        .0
}

#[tokio::test]
async fn a_fresh_install_says_not_protected_and_links_each_fix() {
    let root = temp_root("fresh");
    let (app, st) = app_with(&["--scan-roots", root.to_str().expect("utf8")]).await;
    let (c, _) = session_as(&st, palisade::auth::Role::Admin).await;
    let html = page(&app, "/dashboard", &c).await;
    assert!(html.contains("Not protected yet"), "{html}");
    assert!(!html.contains(">Protected<") && !html.contains("All clear"));
    assert!(html.contains("dash-status is-warn"));
    // Each check that is not fine links to its fix.
    assert!(html.contains("href=\"/admin/protect\""), "root uncovered");
    assert!(
        html.contains("href=\"/admin/setup#clamd\""),
        "clamd unknown"
    );
    // The confirm panel lists what it adds before anything changes.
    assert!(html.contains("id=\"protect\"") && html.contains("action=\"/admin/protect\""));
    assert!(html.contains("Weekly scan") && html.contains("Weekly, Sunday at 03:00"));
    assert!(html.contains("Between runs, new files are only scanned in watched folders."));
    assert!(st.db.list_schedules().await.expect("q").is_empty());

    // Viewers see the same honest headline, without fix buttons or the action.
    let (vc, _) = session_as(&st, palisade::auth::Role::Viewer).await;
    let html = page(&app, "/dashboard", &vc).await;
    assert!(html.contains("Not protected yet"));
    assert!(!html.contains("/admin/protect") && !html.contains("health-fix"));

    // Setup offers it too.
    let html = page(&app, "/admin/setup", &c).await;
    assert!(
        html.contains("Nothing is protected yet") && html.contains("action=\"/admin/protect\"")
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn protect_this_server_is_admin_only_csrf_checked_audited_and_idempotent() {
    let port = common::fake_clamd().await;
    let ep = format!("tcp://127.0.0.1:{port}");
    let root = temp_root("protect");
    std::fs::create_dir_all(root.join("media/Downloads")).expect("mkdir");
    let dl = root
        .join("media/Downloads")
        .to_str()
        .expect("utf8")
        .to_owned();
    let (app, st) = app_with(&[
        "--clamd-endpoint",
        &ep,
        "--scan-roots",
        root.to_str().expect("utf8"),
    ])
    .await;
    let (c, t) = session_as(&st, palisade::auth::Role::Admin).await;
    let html = page(&app, "/admin/protect", &c).await;
    assert!(
        html.contains(&format!("value=\"{dl}\"")),
        "downloads suggested: {html}"
    );
    assert!(
        html.contains("checked"),
        "a visible, ticked box: never silent"
    );

    // No form token, or not an admin: refused, nothing created.
    let res = app
        .clone()
        .oneshot(form("/admin/protect", "", &c))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let (oc, ot) = session_as(&st, palisade::auth::Role::Operator).await;
    let res = app
        .clone()
        .oneshot(form("/admin/protect", &format!("_csrf={ot}"), &oc))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    assert!(st.db.list_schedules().await.expect("q").is_empty());

    // A folder that was not offered is ignored.
    let html = post(
        &app,
        "/admin/protect",
        &format!("_csrf={t}&watch={}", enc("/etc")),
        &c,
    )
    .await;
    assert!(html.contains("Protected this server"), "{html}");
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 1);
    let s = &list[0];
    assert_eq!(s.cron, "0 3 * * 0");
    assert!(s.eicar_check && s.enabled && s.agent_id.is_none());
    assert_eq!(s.paths, vec![root.to_str().expect("utf8").to_owned()]);
    assert!(st.db.list_watches().await.expect("q").is_empty());

    // The self-test runs at once, in the background.
    let mut passed = false;
    for _ in 0..50 {
        if controls(&st)
            .await
            .iter()
            .any(|j| j.verdict.as_deref() == Some("OK"))
        {
            passed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(passed, "EICAR self-test ran and passed");

    // Again, with the box ticked: only the watch is new.
    let html = post(
        &app,
        "/admin/protect",
        &format!("_csrf={t}&watch={}", enc(&dl)),
        &c,
    )
    .await;
    assert!(html.contains(&format!("now watching {dl}")), "{html}");
    assert_eq!(st.db.list_schedules().await.expect("q").len(), 1);
    assert_eq!(st.db.list_watches().await.expect("q").len(), 1);
    // And again: nothing to add but the self-test.
    let html = post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    assert!(!html.contains("added the schedule"), "{html}");
    assert_eq!(st.db.list_schedules().await.expect("q").len(), 1);
    assert_eq!(st.db.list_watches().await.expect("q").len(), 1);
    let html = page(&app, "/admin/protect", &c).await;
    assert!(html.contains("Already scheduled:") && !html.contains("name=\"watch\""));

    // Audited, and the dashboard no longer says "Not protected yet".
    let audit = st
        .db
        .audit_by_action("PROTECT_SERVER", 0)
        .await
        .expect("audit");
    assert_eq!(audit.len(), 3);
    assert!(audit[0].1.contains("added the schedule Weekly scan"));
    let html = page(&app, "/dashboard", &c).await;
    assert!(!html.contains("Not protected yet") && !html.contains("id=\"protect\""));

    // A paused equivalent schedule is resumed, never duplicated.
    st.db
        .set_schedule_enabled(&s.id, false)
        .await
        .expect("pause");
    let html = page(&app, "/admin/protect", &c).await;
    assert!(html.contains("Resume the paused schedule"));
    post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 1);
    assert!(list[0].enabled);
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn protect_this_host_targets_the_agent_once() {
    let (app, st) = app_with(&[]).await;
    let (c, t) = session_as(&st, palisade::auth::Role::Admin).await;
    let (a, _) = st.db.create_agent("nas", "admin").await.expect("agent");
    // Not offered before it has connected.
    let html = page(&app, "/admin/agents", &c).await;
    assert!(!html.contains(&format!("/admin/protect?agent={}", a.id)));
    st.db
        .heartbeat_agent(
            a.id,
            &palisade::db::agents::Heartbeat {
                ip: "10.0.0.5",
                version: palisade::VERSION,
                clamd_version: None,
                roots: &["/data".to_owned()],
                slots: 2,
            },
        )
        .await
        .expect("heartbeat");
    let html = page(&app, "/admin/agents", &c).await;
    assert!(html.contains(&format!("href=\"/admin/protect?agent={}\"", a.id)));
    let html = page(&app, &format!("/admin/protect?agent={}", a.id), &c).await;
    assert!(html.contains("Weekly scan on nas") && html.contains("<code>/data</code>"));
    assert!(html.contains(&format!("name=\"agent\" value=\"{}\"", a.id)));
    // The dashboard's coverage check for this host links to it.
    let html = page(&app, "/dashboard", &c).await;
    assert!(html.contains(&format!("href=\"/admin/protect?agent={}\"", a.id)));

    for _ in 0..2 {
        post(
            &app,
            "/admin/protect",
            &format!("_csrf={t}&agent={}", a.id),
            &c,
        )
        .await;
    }
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 1, "not duplicated");
    assert_eq!(list[0].agent_id, Some(a.id));
    assert_eq!(list[0].cron, "0 3 * * 0");
    assert!(list[0].eicar_check);
    // The self-test is queued for the agent each time it is asked for.
    let queued = controls(&st).await;
    assert!(!queued.is_empty() && queued.iter().all(|j| j.agent_id == Some(a.id)));
    let html = page(&app, "/admin/agents", &c).await;
    assert!(!html.contains(&format!("href=\"/admin/protect?agent={}\"", a.id)));
    assert_eq!(
        st.db
            .audit_by_action("PROTECT_HOST", 0)
            .await
            .expect("audit")
            .len(),
        2
    );
}

#[tokio::test]
async fn protect_keeps_a_nightly_schedule_and_shows_a_paused_ones_times() {
    let root = temp_root("nightly");
    let paths = [root.to_str().expect("utf8").to_owned()];
    let (app, st) = app_with(&["--scan-roots", &paths[0]]).await;
    let (c, t) = session_as(&st, palisade::auth::Role::Admin).await;
    let s = st
        .db
        .create_schedule(palisade::db::schedules::NewSchedule {
            name: "Nightly scan",
            cron: "0 2 * * *",
            paths: &paths,
            endpoint_id: None,
            agent_id: None,
            eicar_check: true,
            exclusions: &[],
            window: None,
            time_zone: Some("Europe/Berlin"),
            skip_unchanged: false,
        })
        .await
        .expect("schedule");

    // Enabled: named as already there, and pressing changes nothing about it.
    let html = page(&app, "/admin/protect", &c).await;
    assert!(html.contains("Already scheduled:") && !html.contains("Weekly scan"));
    post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].cron, "0 2 * * *");

    // Paused: its own times are shown before the press resumes it unchanged.
    st.db
        .set_schedule_enabled(&s.id, false)
        .await
        .expect("pause");
    let html = page(&app, "/admin/protect", &c).await;
    assert!(
        html.contains("Resume the paused schedule")
            && html.contains("(Nightly at 02:00 Europe/Berlin)"),
        "{html}"
    );
    post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 1);
    assert!(list[0].enabled && list[0].cron == "0 2 * * *");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn protect_counts_one_schedule_per_folder_and_adds_only_missing_ones() {
    let (a, b) = (temp_root("docs"), temp_root("media"));
    let paths = [&a, &b].map(|p| p.to_str().expect("utf8").to_owned());
    let (app, st) = app_with(&["--scan-roots", &paths.join(",")]).await;
    let (c, t) = session_as(&st, palisade::auth::Role::Admin).await;
    let add = |name: &'static str, path: &str| {
        let (st, path) = (st.clone(), vec![path.to_owned()]);
        async move {
            st.db
                .create_schedule(palisade::db::schedules::NewSchedule {
                    name,
                    cron: "0 3 * * 0",
                    paths: &path,
                    endpoint_id: None,
                    agent_id: None,
                    eicar_check: true,
                    exclusions: &[],
                    window: None,
                    time_zone: None,
                    skip_unchanged: false,
                })
                .await
                .expect("schedule")
        }
    };

    // One folder is covered: only the other is offered and added.
    add("Docs", &paths[0]).await;
    let html = page(&app, "/admin/protect", &c).await;
    assert!(
        html.contains("Already scheduled:") && html.contains("<strong>Docs</strong>"),
        "{html}"
    );
    assert!(html.contains("<strong>Weekly scan</strong>"));
    post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    let list = st.db.list_schedules().await.expect("q");
    assert_eq!(list.len(), 2);
    let new = list
        .iter()
        .find(|s| s.name == "Weekly scan")
        .expect("added");
    assert_eq!(new.paths, vec![paths[1].clone()]);

    // Together they cover everything: both are named and nothing is added.
    let html = page(&app, "/admin/protect", &c).await;
    assert!(
        html.contains("<strong>Docs</strong>") && html.contains("<strong>Weekly scan</strong>")
    );
    assert!(!html.contains("Add the schedule"));
    post(&app, "/admin/protect", &format!("_csrf={t}"), &c).await;
    assert_eq!(st.db.list_schedules().await.expect("q").len(), 2);
    for d in [a, b] {
        let _ = std::fs::remove_dir_all(d);
    }
}

fn obs(key: &str, bad: Option<bool>) -> Observed {
    let mut o = Observed::default();
    o.known.insert(key.to_owned());
    o.items.push(Observation {
        key: key.to_owned(),
        bad,
        subject: "default".into(),
        problem: "clamd at tcp://127.0.0.1:1 is not answering.".into(),
        recovery: "clamd at tcp://127.0.0.1:1 answers again.".into(),
    });
    o
}

fn events(st: &AppState) -> Vec<&'static str> {
    let mut v: Vec<_> = st.health.recent().iter().map(|s| s.event).collect();
    v.reverse();
    v
}

const T0: i64 = 1_800_000_000_000;
const MIN: i64 = 60_000;

#[tokio::test]
async fn alerts_are_debounced_once_per_state_and_survive_a_restart() {
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let (_, st) = state_on(db.clone(), &[]).await;
    let k = "clamd:default";
    palisade::health::apply(&st, &obs(k, Some(true)), T0).await;
    palisade::health::apply(&st, &obs(k, Some(true)), T0 + 4 * MIN).await;
    assert!(events(&st).is_empty(), "not before 5 minutes");
    palisade::health::apply(&st, &obs(k, Some(true)), T0 + 5 * MIN).await;
    palisade::health::apply(&st, &obs(k, Some(true)), T0 + 30 * MIN).await;
    assert_eq!(events(&st), vec!["health.clamd_down"]);
    // Unknown changes nothing.
    palisade::health::apply(&st, &obs(k, None), T0 + 31 * MIN).await;
    assert_eq!(events(&st).len(), 1);

    // Restart: the alerted state is remembered, so nothing alerts again...
    let (_, st2) = state_on(db.clone(), &[]).await;
    palisade::health::apply(&st2, &obs(k, Some(true)), T0 + 40 * MIN).await;
    palisade::health::apply(&st2, &obs(k, Some(true)), T0 + 90 * MIN).await;
    assert!(events(&st2).is_empty(), "no re-alert after restart");
    // ...and the recovery alerts at once.
    palisade::health::apply(&st2, &obs(k, Some(false)), T0 + 91 * MIN).await;
    assert_eq!(events(&st2), vec!["health.clamd_up"]);
    assert!(db.list_health_alerts().await.expect("q").is_empty());

    // A third start after the recovery: a healthy endpoint stays quiet.
    let (_, st3) = state_on(db.clone(), &[]).await;
    palisade::health::apply(&st3, &obs(k, Some(false)), T0 + 92 * MIN).await;
    assert!(events(&st3).is_empty());

    // An endpoint that disappears while alerted is forgotten without an alert.
    let (_, st4) = state_on(db.clone(), &["--health-alert-delay-secs", "0"]).await;
    palisade::health::apply(&st4, &obs(k, Some(true)), T0).await;
    assert_eq!(events(&st4), vec!["health.clamd_down"]);
    palisade::health::apply(&st4, &Observed::default(), T0 + MIN).await;
    assert_eq!(events(&st4).len(), 1);
    assert!(db.list_health_alerts().await.expect("q").is_empty());
}

#[tokio::test]
async fn a_clamd_outage_sends_one_alert_instead_of_one_per_job() {
    let (_, st) = app_with(&[]).await;
    let k = "clamd:default";
    let failed = |st: Arc<AppState>| async move {
        let job = st
            .db
            .create_job(NewJob {
                kind: palisade::scan::KIND_PATH,
                target: "/scan/a",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: None,
                transport: "SCHEDULER",
                running: true,
                skip: None,
            })
            .await
            .expect("job");
        let o = palisade::scan::failure(
            palisade::scan::SCAN_FAILED,
            "clamd did not complete the scan.",
        );
        let e = palisade::scan::event("scan.finished", &job, "default", &o);
        palisade::health::notify_job(&st, &job, "default", e).await
    };
    // clamd fine: failures alert as before.
    assert_eq!(failed(st.clone()).await, JobAlert::Sent);
    // clamd seen down (not alerted yet): the first failure proves it, one alert.
    palisade::health::apply(&st, &obs(k, Some(true)), palisade::db::now_ms()).await;
    for _ in 0..5 {
        assert_eq!(failed(st.clone()).await, JobAlert::Held);
    }
    assert_eq!(events(&st), vec!["health.clamd_down"]);
    assert!(st.health.recent()[0].detail.contains("scans fail"));
    // The monitor does not alert it a second time.
    palisade::health::apply(&st, &obs(k, Some(true)), palisade::db::now_ms() + 60 * MIN).await;
    assert_eq!(events(&st).len(), 1);
    // Recovery says how many were held back.
    palisade::health::apply(&st, &obs(k, Some(false)), palisade::db::now_ms() + 61 * MIN).await;
    assert_eq!(events(&st), vec!["health.clamd_down", "health.clamd_up"]);
    assert!(
        st.health.recent()[0]
            .detail
            .contains("5 failed-scan alert(s)")
    );
    assert_eq!(failed(st.clone()).await, JobAlert::Sent);
}

#[tokio::test]
async fn a_paused_endpoint_holds_job_alerts_before_the_sampler_looks() {
    let (_, st) = app_with(&[]).await;
    let ep = st.db.list_endpoints().await.expect("eps")[0].clone();
    let failed = |st: Arc<AppState>| async move {
        let job = st
            .db
            .create_job(NewJob {
                kind: palisade::scan::KIND_PATH,
                target: "/scan/a",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: None,
                transport: "SCHEDULER",
                running: true,
                skip: None,
            })
            .await
            .expect("job");
        let o = palisade::scan::failure(
            palisade::scan::CLAMD_UNREACHABLE,
            "clamd could not be reached.",
        );
        let e = palisade::scan::event("scan.finished", &job, "default", &o);
        palisade::health::notify_job(&st, &job, "default", e).await
    };
    // The sampler has said nothing; the runner has paused the endpoint.
    st.runner
        .health
        .failed_with(ep.id, palisade::scan::CLAMD_UNREACHABLE);
    let seen = palisade::health::clamd_reachability(&st).await;
    assert!(
        seen.iter().any(|s| s.name == ep.name && !s.available),
        "{seen:?}"
    );
    for _ in 0..3 {
        assert_eq!(failed(st.clone()).await, JobAlert::Held);
    }
    assert_eq!(events(&st), vec!["health.clamd_down"]);
}

#[tokio::test]
async fn eicar_failures_alert_once_and_recoveries_once() {
    let (_, st) = app_with(&[]).await;
    let new = |st: Arc<AppState>| async move {
        st.db
            .create_job(NewJob {
                kind: palisade::schedule::KIND_CONTROL,
                target: "EICAR test file",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("schedule:nightly"),
                transport: "SCHEDULER",
                running: true,
                skip: None,
            })
            .await
            .expect("job")
    };
    let report = |found: bool| {
        Some(Ok(clamd::ScanReport {
            detections: if found {
                vec![clamd::Detection {
                    path: "stream".into(),
                    signature: "Eicar-Test-Signature".into(),
                    sha256: None,
                }]
            } else {
                Vec::new()
            },
            errors: Vec::new(),
            ok: u64::from(!found),
        }))
    };
    for _ in 0..3 {
        let j = new(st.clone()).await;
        assert!(!palisade::schedule::control_done(&st, &j, "default", report(false)).await);
    }
    assert_eq!(events(&st), vec!["eicar.control_failed"]);
    let j = new(st.clone()).await;
    assert!(palisade::schedule::control_done(&st, &j, "default", report(true)).await);
    let j = new(st.clone()).await;
    palisade::schedule::control_done(&st, &j, "default", report(true)).await;
    assert_eq!(
        events(&st),
        vec!["eicar.control_failed", "health.eicar_passing"]
    );
    // No answer while clamd is known down: the clamd alert covers it.
    let (_, st) = app_with(&["--health-alert-delay-secs", "0"]).await;
    palisade::health::apply(
        &st,
        &obs("clamd:default", Some(true)),
        palisade::db::now_ms(),
    )
    .await;
    let j = new(st.clone()).await;
    palisade::schedule::control_done(&st, &j, "default", None).await;
    assert_eq!(events(&st), vec!["health.clamd_down"]);
}

#[tokio::test]
async fn coverage_cells_link_their_fix_and_quiet_sensors_are_grey() {
    // `=` form: a random secret may start with "-".
    let pw = format!(
        "--crowdsec-password={}",
        palisade::auth::token::random_secret()
    );
    let (app, st) = app_with(&["--crowdsec-lapi-url", "http://127.0.0.1:1", &pw]).await;
    let (c, _) = session_as(&st, palisade::auth::Role::Admin).await;
    let (a, _) = st.db.create_agent("nas", "admin").await.expect("agent");
    st.db
        .heartbeat_agent(
            a.id,
            &palisade::db::agents::Heartbeat {
                ip: "10.0.0.5",
                version: palisade::VERSION,
                clamd_version: None,
                roots: &["/data".to_owned()],
                slots: 2,
            },
        )
        .await
        .expect("heartbeat");
    let html = page(&app, "/coverage", &c).await;
    // Every host's cells link to the page that fixes them, agents included.
    assert!(
        html.contains(&format!("href=\"/admin/protect?agent={}\"", a.id)),
        "{html}"
    );
    assert!(html.contains("href=\"/admin/canaries\""));
    assert!(html.contains("href=\"/admin/setup#falco\""));
    assert!(html.contains("no Falco reports from this host"));
    let (vc, _) = session_as(&st, palisade::auth::Role::Viewer).await;
    let html = page(&app, "/coverage", &vc).await;
    assert!(!html.contains("cov-fix"));
}

#[tokio::test]
async fn the_monitor_reads_agents_and_their_clamd() {
    let (_, st) = app_with(&["--health-alert-delay-secs", "0"]).await;
    let (a, _) = st.db.create_agent("nas", "admin").await.expect("agent");
    let beat = |clamd: Option<String>| {
        let st = st.clone();
        async move {
            st.db
                .heartbeat_agent(
                    a.id,
                    &palisade::db::agents::Heartbeat {
                        ip: "10.0.0.5",
                        version: palisade::VERSION,
                        clamd_version: clamd.as_deref(),
                        roots: &["/data".to_owned()],
                        slots: 2,
                    },
                )
                .await
                .expect("heartbeat");
        }
    };
    // Never connected: nothing to say yet.
    palisade::health::tick_at(&st, palisade::db::now_ms()).await;
    assert!(events(&st).is_empty());
    // Online, but its clamd does not answer it.
    beat(None).await;
    palisade::health::tick_at(&st, palisade::db::now_ms()).await;
    assert_eq!(events(&st), vec!["health.clamd_down"]);
    assert_eq!(st.health.recent()[0].subject, "nas");
    // Gone quiet for ten minutes: offline, once.
    for m in [10, 20] {
        palisade::health::tick_at(&st, palisade::db::now_ms() + m * MIN).await;
    }
    assert_eq!(
        events(&st),
        vec!["health.clamd_down", "health.agent_offline"]
    );
    // Back, with a working clamd: both recover.
    let fresh = jiff::Timestamp::now()
        .strftime("ClamAV 1.4.0/27000/%a %b %e %H:%M:%S %Y")
        .to_string();
    beat(Some(fresh)).await;
    palisade::health::tick_at(&st, palisade::db::now_ms()).await;
    let ev = events(&st);
    assert_eq!(ev.len(), 4, "{ev:?}");
    assert!(ev.contains(&"health.agent_online") && ev.contains(&"health.clamd_up"));
    // Disabled agents are dropped without an alert.
    st.db.set_agent_enabled(a.id, false).await.expect("disable");
    palisade::health::tick_at(&st, palisade::db::now_ms()).await;
    assert_eq!(events(&st).len(), 4);
}

/// HEARTBEAT_URL: a plain GET to the monitor while healthy; nothing while not; the
/// webhook address policy applies, so a monitor on loopback must be allowed.
#[tokio::test]
async fn heartbeat_calls_the_monitor_only_while_healthy() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let monitor = axum::Router::new().route(
        "/api/push/tok",
        axum::routing::get(move || {
            let h = h.clone();
            async move {
                h.fetch_add(1, Ordering::SeqCst);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/api/push/tok", l.local_addr().expect("addr"));
    tokio::spawn(async move { axum::serve(l, monitor).await });

    let (_, st) = app_with(&["--heartbeat-url", &url]).await;
    let t = palisade::heartbeat::target(&st.cfg)
        .expect("ok")
        .expect("set");
    assert!(
        t.ping()
            .await
            .expect_err("loopback")
            .contains("not allowed")
    );

    let (_, st) = app_with(&[
        "--heartbeat-url",
        &url,
        "--webhook-allowed-cidrs",
        "127.0.0.1/32",
    ])
    .await;
    let t = palisade::heartbeat::target(&st.cfg)
        .expect("ok")
        .expect("set");
    // A fresh install protects nothing, so it stays quiet and the monitor alerts.
    let e = palisade::heartbeat::beat(&st, &t).await.expect_err("quiet");
    assert!(e.starts_with("not healthy"), "{e}");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(t.ping().await, Ok(200));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
