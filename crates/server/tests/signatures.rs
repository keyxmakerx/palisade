//! Extra signatures end to end: the admin page (step-up, uploads, refusals, rules
//! switched off), installing into a clamd that really reloads, rolling back when it
//! does not, false-positive marks, and agents that opt in with AGENT_SIGNATURES_DIR.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{NewJob, Outcome};
use palisade::db::sigsets::NewSigSet;
use palisade::db::triage::FALSE_POSITIVE;
use palisade::sigsets::install::{LEGACY_IGNORE_FILE, MARKER_FILE};
use tower::ServiceExt;

mod common;
use common::{fake_clamd, loading_clamd};

const PW: &str = "correct horse battery staple 42";
const PAGE: &str = "/admin/signatures";
/// Two body signatures in clamd's `.ndb` form.
const NDB: &[u8] = b"# local rules\r\nLocal.Test.Hello:0:*:68656c6c6f20776f726c64\r\n\r\nLocal.Test.Bye:0:*:676f6f64627965\r\n";

struct Env {
    st: Arc<AppState>,
    app: Router,
    /// clamd's database folder, shared with the server.
    sigdir: PathBuf,
    url: String,
    /// RELOADs the shared clamd received.
    reloads: Arc<std::sync::Mutex<u32>>,
}

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("palisade-sigs-{tag}-{}", palisade::db::new_id()));
    std::fs::create_dir_all(&d).expect("mkdir");
    d
}

/// A server on a socket, with DATA_DIR in a temp folder and, with `shared`, SIGNATURES_DIR
/// shared with a clamd that loads it.
async fn env(shared: bool, extra: &[&str]) -> Env {
    let data = tmp("data");
    let sigdir = tmp("clamdb");
    let (clamd, reloads) = if shared {
        loading_clamd(sigdir.clone()).await
    } else {
        (fake_clamd().await, Arc::default())
    };
    let ep = format!("tcp://127.0.0.1:{clamd}");
    let data_s = data.to_str().expect("utf8").to_owned();
    let sig_s = sigdir.to_str().expect("utf8").to_owned();
    let mut args = vec![
        "palisade",
        "--clamd-endpoint",
        ep.as_str(),
        "--data-dir",
        data_s.as_str(),
        "--signatures-reload-secs",
        "10",
    ];
    if shared {
        args.extend_from_slice(&["--signatures-dir", sig_s.as_str()]);
    }
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open(&format!("sqlite://{}", data.join("t.db").display()), 1)
        .await
        .expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let app = router(st.clone(), &cli.config);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    let svc = app
        .clone()
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(l, svc).await;
    });
    Env {
        st,
        app,
        sigdir,
        url,
        reloads,
    }
}

async fn user(st: &AppState, name: &str, role: palisade::auth::Role) -> (String, String) {
    let h = palisade::auth::password::hash(PW).expect("hash");
    let u = st
        .db
        .create_user(name, &h, role, false)
        .await
        .expect("user");
    let (raw, s) = st
        .db
        .create_session(&u.id, 3_600_000, None, None)
        .await
        .expect("session");
    (format!("palisade_session={raw}"), s.csrf_token)
}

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

/// Follow a 303 and load the page it sends back to, with its flash message.
async fn follow(app: &Router, req: Request<Body>, cookie: &str) -> String {
    let res = app.clone().oneshot(req).await.expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    let to = res.headers()[header::LOCATION]
        .to_str()
        .expect("loc")
        .to_owned();
    html(app, get(&to, cookie)).await.1
}

async fn post(app: &Router, uri: &str, body: &str, cookie: &str) -> String {
    follow(app, form(uri, body, cookie), cookie).await
}

/// The add form as a browser sends it: the CSRF token first, then the fields and the file.
fn add_form(
    csrf: &str,
    fields: &[(&str, &str)],
    file: Option<(&str, &[u8])>,
    cookie: &str,
) -> Request<Body> {
    const B: &str = "----palisade-test-boundary";
    let mut body = Vec::new();
    let mut field = |name: &str, value: &[u8], filename: Option<&str>| {
        body.extend_from_slice(format!("--{B}\r\n").as_bytes());
        match filename {
            Some(f) => body.extend_from_slice(
                format!(
                    "Content-Disposition: form-data; name=\"{name}\"; filename=\"{f}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            ),
            None => body.extend_from_slice(
                format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
            ),
        }
        body.extend_from_slice(value);
        body.extend_from_slice(b"\r\n");
    };
    field("_csrf", csrf.as_bytes(), None);
    for (k, v) in fields {
        field(k, v.as_bytes(), None);
    }
    if let Some((name, bytes)) = file {
        field("file", bytes, Some(name));
    }
    body.extend_from_slice(format!("--{B}--\r\n").as_bytes());
    Request::post("/admin/signatures/add")
        .header(
            header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={B}"),
        )
        .header(header::HOST, "nas:8080")
        .header(header::COOKIE, cookie)
        .body(Body::from(body))
        .expect("req")
}

async fn confirm(app: &Router, csrf: &str, cookie: &str) {
    let res = app
        .clone()
        .oneshot(form(
            "/account/confirm",
            &format!("_csrf={csrf}&next={PAGE}&proof={}", PW.replace(' ', "+")),
            cookie,
        ))
        .await
        .expect("res");
    assert_eq!(res.headers()[header::LOCATION], PAGE);
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .expect("dir")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Record one finished job whose files hit `signature` `n` times.
async fn hits(st: &AppState, signature: &str, n: usize) {
    let tag = palisade::db::new_id();
    let target = format!("/data/{tag}");
    let j = st
        .db
        .create_job(NewJob {
            kind: "WATCH",
            target: &target,
            endpoint_id: None,
            schedule_id: None,
            agent_id: None,
            submitted_by: Some("watcher"),
            transport: "WATCH",
            running: true,
            skip: None,
        })
        .await
        .expect("job");
    let mut det = std::collections::BTreeMap::new();
    for i in 0..n {
        det.insert(format!("{target}/f{i}"), vec![signature.to_owned()]);
    }
    let o = Outcome {
        verdict: "VIRUS_FOUND",
        files_scanned: n as i64,
        detections: det,
        errors: Vec::new(),
        error_code: None,
        error_message: None,
        sha256: None,
        size_bytes: None,
        hashes: Default::default(),
        happened_at: None,
        ..Default::default()
    };
    assert!(
        st.db
            .finish_job_if(&j.id, "RUNNING", &o)
            .await
            .expect("finish")
    );
}

#[tokio::test]
async fn admins_add_checked_sets_after_confirming_and_clamd_loads_them() {
    let e = env(true, &["--signatures-max-mb", "1"]).await;
    let (c, t) = user(&e.st, "boss", palisade::auth::Role::Admin).await;
    let (s, page) = html(&e.app, get(PAGE, &c)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(page.contains("Confirm it"), "step-up box");
    assert!(page.contains("Sanesecurity"), "free sets are offered");

    // Without a fresh confirmation nothing is added.
    let upload =
        |fields: &[(&str, &str)], file: Option<(&str, &[u8])>| add_form(&t, fields, file, &c);
    let p = follow(
        &e.app,
        upload(
            &[("name", "Local"), ("enabled", "1")],
            Some(("local.ndb", NDB)),
        ),
        &c,
    )
    .await;
    assert!(p.contains("Confirm it&#39;s you first"), "{p}");
    assert_eq!(e.st.db.count_sigsets().await.expect("n"), 0);
    // A forged form (no token first) is refused before the file is read.
    let res = e
        .app
        .clone()
        .oneshot(add_form(
            "wrong",
            &[("name", "Local")],
            Some(("local.ndb", NDB)),
            &c,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::FORBIDDEN);

    confirm(&e.app, &t, &c).await;
    // Refusals, each with its reason, and nothing stored.
    for (fields, file, why) in [
        (
            vec![("name", "Plain"), ("url", "http://example.com/x.ndb")],
            None,
            "Only https:// URLs",
        ),
        (
            vec![("name", "Inside"), ("url", "https://127.0.0.1/x.ndb")],
            None,
            "private or special",
        ),
        (
            vec![("name", "Meta"), ("url", "https://169.254.169.254/x.ndb")],
            None,
            "private or special",
        ),
        (
            vec![("name", "Creds"), ("url", "https://u:p@example.com/x.ndb")],
            None,
            "user name or password",
        ),
        (
            vec![("name", "Prog")],
            Some(("tool.exe", b"MZ\x90\x00".as_slice())),
            "could not be told from the file name",
        ),
        (
            vec![("name", "Ign")],
            Some(("allow.ign2", b"Eicar-Test-Signature\n".as_slice())),
            "could not be told from the file name",
        ),
        (
            vec![("name", "Ign"), ("kind", "ign2")],
            Some(("allow.txt", b"Eicar-Test-Signature\n".as_slice())),
            "not accepted",
        ),
        (
            vec![("name", "Junk")],
            Some(("junk.ndb", b"this is not a signature\n".as_slice())),
            "Line 1",
        ),
        (
            vec![("name", "Mine")],
            Some(("mine.ndb", b"Palisade.Fake:0:*:6869\n".as_slice())),
            "Line 1",
        ),
        (
            vec![("name", "Both"), ("url", "https://example.com/x.ndb")],
            Some(("x.ndb", NDB)),
            "not both",
        ),
        (
            vec![("name", "bad/name")],
            Some(("x.ndb", NDB)),
            "Name the set",
        ),
        (
            vec![("name", "Pinned"), ("pin", "abc")],
            Some(("x.ndb", NDB)),
            "64 hex digits",
        ),
    ] {
        let p = follow(&e.app, upload(&fields, file), &c).await;
        assert!(p.contains(why), "{why}: {p}");
    }
    // Larger than SIGNATURES_MAX_MB.
    let mut big = NDB.to_vec();
    big.resize(1024 * 1024 + 10, b'\n');
    let p = follow(
        &e.app,
        upload(&[("name", "Big")], Some(("big.ndb", &big))),
        &c,
    )
    .await;
    assert!(p.contains("larger than 1 MiB"), "{p}");
    assert_eq!(
        e.st.db.count_sigsets().await.expect("n"),
        0,
        "nothing refused was kept"
    );

    // A good file: added, checked, kept, then installed and confirmed by clamd.
    let p = follow(
        &e.app,
        upload(
            &[("name", "Local"), ("enabled", "1")],
            Some(("local.ndb", NDB)),
        ),
        &c,
    )
    .await;
    assert!(p.contains("Added Local with 2 signatures"), "{p}");
    let set = e.st.db.list_sigsets().await.expect("list").remove(0);
    assert!(set.enabled && set.kind == "ndb" && set.rules == Some(2));
    palisade::sigsets::sync(&e.st, true).await;
    let st = e.st.sigsets.status();
    assert_eq!(st.error, None);
    let hash = e.st.sigsets.current_hash().expect("hash");
    assert_eq!(st.applied.as_deref(), Some(hash.as_str()));
    let file = format!("palisade-set{}.ndb", set.id);
    assert_eq!(names(&e.sigdir), vec![MARKER_FILE.to_owned(), file.clone()]);
    let installed = std::fs::read_to_string(e.sigdir.join(&file)).expect("read");
    assert_eq!(
        installed,
        "Local.Test.Hello:0:*:68656c6c6f20776f726c64\nLocal.Test.Bye:0:*:676f6f64627965\n",
        "line ends fixed, comments and blank lines dropped"
    );
    let page = html(&e.app, get(PAGE, &c)).await.1;
    assert!(page.contains("loaded"), "this server's clamd has it");

    // Switching a rule off leaves it out of clamd's copy; the kept set is untouched.
    let p = post(
        &e.app,
        "/admin/signatures/ignore",
        &format!("_csrf={t}&signature=Local.Test.Hello.UNOFFICIAL&reason=noisy"),
        &c,
    )
    .await;
    assert!(p.contains("Local.Test.Hello is off"), "{p}");
    let p = post(
        &e.app,
        "/admin/signatures/ignore",
        &format!("_csrf={t}&signature=Win.Test.EICAR_HDB-1"),
        &c,
    )
    .await;
    assert!(
        p.contains("Only rules from extra sets"),
        "official rules stay: {p}"
    );
    let p = post(
        &e.app,
        "/admin/signatures/ignore",
        &format!("_csrf={t}&signature=Other.Rule.UNOFFICIAL"),
        &c,
    )
    .await;
    assert!(p.contains("in none of the extra sets"), "{p}");
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(e.st.sigsets.status().error, None);
    assert_eq!(
        names(&e.sigdir),
        vec![MARKER_FILE.to_owned(), file.clone()],
        "no ignore file is written"
    );
    assert_eq!(
        std::fs::read_to_string(e.sigdir.join(&file)).expect("set"),
        "Local.Test.Bye:0:*:676f6f64627965\n"
    );
    assert_eq!(
        std::fs::read(palisade::sigsets::content_path(&e.st, &set)).expect("kept"),
        installed.as_bytes(),
        "the kept set is unchanged"
    );
    let p = post(
        &e.app,
        "/admin/signatures/unignore",
        &format!("_csrf={t}&signature=Local.Test.Hello"),
        &c,
    )
    .await;
    assert!(
        e.st.db
            .list_signature_ignores()
            .await
            .expect("i")
            .is_empty(),
        "{p}"
    );
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(
        std::fs::read_to_string(e.sigdir.join(&file)).expect("set"),
        installed,
        "back in full"
    );

    // Off: clamd drops it, and with no set on nothing of Palisade's is left in its folder.
    let p = post(
        &e.app,
        &format!("/admin/signatures/{}/enabled", set.id),
        &format!("_csrf={t}&enabled=0"),
        &c,
    )
    .await;
    assert!(p.contains("Local is off"), "{p}");
    palisade::sigsets::sync(&e.st, true).await;
    assert!(names(&e.sigdir).is_empty(), "{:?}", names(&e.sigdir));
    assert_eq!(e.st.sigsets.status().error, None);
    let p = post(
        &e.app,
        &format!("/admin/signatures/{}/delete", set.id),
        &format!("_csrf={t}"),
        &c,
    )
    .await;
    assert!(p.contains("Removed Local"), "{p}");
    assert_eq!(e.st.db.count_sigsets().await.expect("n"), 0);
    let audit = e.st.db.audit_page(0, 50).await.expect("audit").0;
    for a in [
        "SIGSET_CREATE",
        "SIGNATURE_IGNORE",
        "SIGNATURE_UNIGNORE",
        "SIGSET_DISABLE",
        "SIGSET_DELETE",
    ] {
        assert!(audit.iter().any(|x| x.action == a), "{a} audited");
    }
}

#[tokio::test]
async fn a_set_clamd_cannot_load_is_rolled_back() {
    let e = env(true, &[]).await;
    let (c, t) = user(&e.st, "boss", palisade::auth::Role::Admin).await;
    confirm(&e.app, &t, &c).await;
    let p = follow(
        &e.app,
        add_form(
            &t,
            &[("name", "Good"), ("enabled", "1")],
            Some(("good.ndb", NDB)),
            &c,
        ),
        &c,
    )
    .await;
    assert!(p.contains("Added Good"), "{p}");
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(e.st.sigsets.status().error, None);
    let good = names(&e.sigdir);
    let marker = std::fs::read(e.sigdir.join(MARKER_FILE)).expect("marker");

    // Valid to Palisade, but this clamd fails to load it (and keeps its old engine).
    let bad = b"Local.POISON.Rule:0:*:706f69736f6e\n";
    let p = follow(
        &e.app,
        add_form(
            &t,
            &[("name", "Bad"), ("enabled", "1")],
            Some(("bad.ndb", bad.as_slice())),
            &c,
        ),
        &c,
    )
    .await;
    assert!(p.contains("Added Bad"), "{p}");
    palisade::sigsets::sync(&e.st, true).await;
    let st = e.st.sigsets.status();
    assert!(st.error.is_some(), "the failure is reported");
    assert!(st.rolled_back, "the last good set is back");
    assert_eq!(names(&e.sigdir), good, "the folder is as it was");
    assert_eq!(
        std::fs::read(e.sigdir.join(MARKER_FILE)).expect("marker"),
        marker
    );

    // Not tried again at every round: each try reloads clamd twice.
    let n = *e.reloads.lock().expect("lock");
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(*e.reloads.lock().expect("lock"), n);
    assert!(e.st.sigsets.status().error.is_some());

    // Protection status shows it, as a warning with the page that fixes it.
    let i = palisade::health::gather(&e.st, palisade::db::now_ms()).await;
    let c2 = palisade::health::compute(&i, palisade::db::now_ms());
    let row = c2
        .iter()
        .find(|x| x.key == "extra_signatures:clamd")
        .expect("row");
    assert_eq!(row.level, palisade::health::Level::Warn);
    assert_eq!(row.fix, "/admin/signatures");
    let page = html(&e.app, get(PAGE, &c)).await.1;
    assert!(page.contains("not loaded"), "{page}");

    // Turning the bad set off is a change: it is applied at once and the warning goes.
    let bad_id =
        e.st.db
            .list_sigsets()
            .await
            .expect("list")
            .into_iter()
            .find(|s| s.name == "Bad")
            .expect("bad")
            .id;
    let p = post(
        &e.app,
        &format!("/admin/signatures/{bad_id}/enabled"),
        &format!("_csrf={t}&enabled=0"),
        &c,
    )
    .await;
    assert!(p.contains("Bad is off"), "{p}");
    palisade::sigsets::sync(&e.st, true).await;
    let st = e.st.sigsets.status();
    assert_eq!((st.error, st.failed), (None, None));
    assert_eq!(names(&e.sigdir), good);
}

#[tokio::test]
async fn false_positives_are_marked_by_operators_and_counted_per_rule() {
    let e = env(false, &[]).await;
    let (ca, ta) = user(&e.st, "boss", palisade::auth::Role::Admin).await;
    let (co, to) = user(&e.st, "op", palisade::auth::Role::Operator).await;
    let (cv, tv) = user(&e.st, "viewer", palisade::auth::Role::Viewer).await;
    // A set that holds the rule, so the counts name it and it can be switched off.
    let set =
        e.st.db
            .create_sigset(
                &NewSigSet {
                    name: "Local",
                    kind: "ndb",
                    source: "upload",
                    url: None,
                    pin_sha256: None,
                    enabled: true,
                },
                "boss",
            )
            .await
            .expect("set");
    let v = palisade::sigsets::format::validate("ndb", NDB, 1 << 20).expect("valid");
    palisade::sigsets::store(&e.st, &set, &v)
        .await
        .expect("store");
    hits(&e.st, "Local.Test.Hello.UNOFFICIAL", 4).await;
    hits(&e.st, "Win.Test.Official", 1).await;
    let f = palisade::db::stats::DetectionFilter {
        signature: Some("Local.Test.Hello.UNOFFICIAL".into()),
        ..Default::default()
    };
    let rows = e.st.db.list_detections(&f, 0, 10).await.expect("rows");
    let id = rows[0].id;

    // Viewers cannot mark; a forged form cannot either.
    let (s, _) = html(
        &e.app,
        form(
            "/detections/triage",
            &format!("_csrf={tv}&id={id}&state=false_positive"),
            &cv,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = html(
        &e.app,
        form(
            "/detections/triage",
            &format!("_csrf=nope&id={id}&state=false_positive"),
            &co,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(
        e.st.db.detection(id).await.expect("q").expect("row").triage,
        None
    );

    // An operator marks it; the way back is only ever the detections list.
    let res = e
        .app
        .clone()
        .oneshot(form(
            "/detections/triage",
            &format!("_csrf={to}&id={id}&state=false_positive&back=https%3A%2F%2Fevil.example%2F"),
            &co,
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SEE_OTHER);
    assert_eq!(res.headers()[header::LOCATION], "/detections");
    assert_eq!(
        e.st.db
            .detection(id)
            .await
            .expect("q")
            .expect("row")
            .triage
            .as_deref(),
        Some(FALSE_POSITIVE)
    );
    let list = html(&e.app, get("/detections", &co)).await.1;
    assert!(
        list.contains("value=\"false_positive\" selected"),
        "the mark shows and can be undone"
    );

    // Counted per rule and per set: 4 hits, 1 false positive, 25 %.
    let page = html(&e.app, get(PAGE, &ca)).await.1;
    assert!(page.contains("Local.Test.Hello.UNOFFICIAL"), "{page}");
    assert!(page.contains("25%"), "{page}");
    assert!(
        !page.contains("Win.Test.Official"),
        "official rules are not listed"
    );
    // Opened again.
    let p = post(
        &e.app,
        "/detections/triage",
        &format!("_csrf={to}&id={id}&state=open&back=/detections"),
        &co,
    )
    .await;
    assert!(p.contains("1 detection(s) open again."), "{p}");
    let counts = e.st.db.extra_signature_counts(10).await.expect("counts");
    assert_eq!((counts[0].hits, counts[0].false_positives), (4, 0));
    let audit = e.st.db.audit_page(0, 20).await.expect("audit").0;
    assert!(audit.iter().any(|a| a.action == "DETECTION_FALSE_POSITIVE"));
    assert!(audit.iter().any(|a| a.action == "DETECTION_REOPENED"));
    let _ = ta;
}

#[tokio::test]
async fn agents_install_sets_only_when_their_host_opts_in() {
    let e = env(false, &[]).await;
    let (c, _) = user(&e.st, "boss", palisade::auth::Role::Admin).await;
    let set =
        e.st.db
            .create_sigset(
                &NewSigSet {
                    name: "Local",
                    kind: "ndb",
                    source: "upload",
                    url: None,
                    pin_sha256: None,
                    enabled: true,
                },
                "boss",
            )
            .await
            .expect("set");
    let v = palisade::sigsets::format::validate("ndb", NDB, 1 << 20).expect("valid");
    palisade::sigsets::store(&e.st, &set, &v)
        .await
        .expect("store");
    e.st.db
        .add_signature_ignore("Local.Test.Bye", None, "boss")
        .await
        .expect("ignore");
    let g = palisade::sigsets::build(&e.st).await.expect("build");
    assert_eq!(g.files.len(), 1, "the set without the rule switched off");

    let root = tmp("root");
    let root_s = root.to_str().expect("utf8").to_owned();
    let agent_data = tmp("agent-data");
    let agent_cli = |token: &str, clamd: u16, extra: &[&str]| {
        let ep = format!("tcp://127.0.0.1:{clamd}");
        let mut args = vec![
            "palisade",
            "agent",
            "--listen",
            "127.0.0.1:0",
            "--agent-server-url",
            e.url.as_str(),
            "--agent-token",
            token,
            "--clamd-endpoint",
            ep.as_str(),
            "--scan-roots",
            root_s.as_str(),
        ];
        args.extend_from_slice(extra);
        let mut cli = Cli::parse_from(args);
        cli.config.agent_allow_plaintext = true;
        cli.config.agent_signatures_jitter_secs = 0;
        cli.config.data_dir = agent_data.join(token);
        cli
    };

    // Opted in: its clamd's folder gets the same files, checked again on the host.
    let (yes, ytok) =
        e.st.db
            .create_agent("nas-yes", "boss")
            .await
            .expect("agent");
    let ydir = tmp("agent-db");
    // What older versions left in clamd's folder goes; the agent's copies live in its DATA_DIR.
    std::fs::write(ydir.join(LEGACY_IGNORE_FILE), "Win.Test.EICAR_HDB-1\n").expect("old");
    std::fs::create_dir_all(ydir.join(".palisade-good")).expect("old good");
    let (yclamd, reloads) = loading_clamd(ydir.clone()).await;
    let ydir_s = ydir.to_str().expect("utf8").to_owned();
    let cli = agent_cli(&ytok, yclamd, &["--agent-signatures-dir", ydir_s.as_str()]);
    let h1 = tokio::spawn(palisade::agent::client::run(cli.config));
    // Not opted in: nothing is fetched or written, and the page says so.
    let (no, ntok) = e.st.db.create_agent("nas-no", "boss").await.expect("agent");
    let (nclamd, nreloads) = loading_clamd(tmp("agent-no")).await;
    let cli = agent_cli(&ntok, nclamd, &[]);
    let h2 = tokio::spawn(palisade::agent::client::run(cli.config));

    let file = format!("palisade-set{}.ndb", set.id);
    let mut reported = None;
    for _ in 0..150 {
        reported = e.st.sigsets.agent(yes.id).and_then(|r| r.applied);
        if reported.is_some() {
            break;
        }
        // Make waiting polls come back so the report arrives sooner.
        e.st.agents.poke();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(
        reported.as_deref(),
        Some(g.hash.as_str()),
        "the agent confirmed the same generation"
    );
    assert_eq!(names(&ydir), vec![MARKER_FILE.to_owned(), file.clone()]);
    assert!(!ydir.join(".palisade-good").exists());
    assert!(!ydir.join(".palisade-staging").exists());
    let ydata = agent_data.join(&ytok);
    assert!(
        ydata.join("signatures/good").join(&file).is_file(),
        "the last good copy is in the agent's DATA_DIR"
    );
    assert_eq!(
        std::fs::read(ydir.join(&file)).expect("set"),
        std::fs::read(&g.files.iter().find(|f| f.name == file).expect("f").src).expect("src")
    );
    assert_eq!(
        std::fs::read_to_string(ydir.join(&file)).expect("set"),
        "Local.Test.Hello:0:*:68656c6c6f20776f726c64\n",
        "the rule switched off is not in the agent's copy either"
    );
    assert!(*reloads.lock().expect("lock") >= 1);
    assert_eq!(
        *nreloads.lock().expect("lock"),
        0,
        "an agent that did not opt in never reloads clamd"
    );
    assert!(e.st.sigsets.agent(no.id).is_none());
    let page = html(&e.app, get(PAGE, &c)).await.1;
    assert!(
        page.contains("nas-no") && page.contains("not applied on this host"),
        "{page}"
    );
    assert!(page.contains("nas-yes"));

    // A change on the server reaches the agent: the set off, its file gone there too.
    e.st.db
        .set_sigset_enabled(set.id, false)
        .await
        .expect("off");
    let g2 = palisade::sigsets::build(&e.st).await.expect("build");
    assert!(g2.is_empty());
    let mut gone = false;
    for _ in 0..150 {
        if !ydir.join(&file).exists()
            && e.st.sigsets.agent(yes.id).and_then(|r| r.applied) == Some(g2.hash.clone())
        {
            gone = true;
            break;
        }
        e.st.agents.poke();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(gone, "the agent removed the set: {:?}", names(&ydir));
    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn agent_endpoints_need_an_agent_and_serve_only_listed_files() {
    let e = env(false, &[]).await;
    let (_, token) = e.st.db.create_agent("nas", "boss").await.expect("agent");
    let set =
        e.st.db
            .create_sigset(
                &NewSigSet {
                    name: "Local",
                    kind: "ndb",
                    source: "upload",
                    url: None,
                    pin_sha256: None,
                    enabled: true,
                },
                "boss",
            )
            .await
            .expect("set");
    let v = palisade::sigsets::format::validate("ndb", NDB, 1 << 20).expect("valid");
    palisade::sigsets::store(&e.st, &set, &v)
        .await
        .expect("store");
    let g = palisade::sigsets::build(&e.st).await.expect("build");
    let call = |uri: String, tok: Option<String>| {
        let mut r = Request::get(uri);
        if let Some(t) = tok {
            r = r.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        r.body(Body::empty()).expect("req")
    };
    let (s, _) = html(&e.app, call("/agent/v1/signatures".into(), None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, body) = html(
        &e.app,
        call("/agent/v1/signatures".into(), Some(token.clone())),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let m: palisade::sigsets::Manifest = serde_json::from_str(&body).expect("json");
    assert_eq!(m.hash, g.hash);
    let name = format!("palisade-set{}.ndb", set.id);
    let (s, b) = html(
        &e.app,
        call(
            format!("/agent/v1/signatures/files/{name}"),
            Some(token.clone()),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b.as_bytes(), v.content.as_slice());
    // Only a few downloads at once: the next agent is asked to come back later.
    let slots: Vec<_> = (0..palisade::sigsets::MAX_DOWNLOADS)
        .map(|_| e.st.sigsets.download_slot().expect("slot"))
        .collect();
    let res = e
        .app
        .clone()
        .oneshot(call(
            format!("/agent/v1/signatures/files/{name}"),
            Some(token.clone()),
        ))
        .await
        .expect("res");
    assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        res.headers()[header::RETRY_AFTER],
        palisade::sigsets::BUSY_RETRY_SECS.to_string()
    );
    drop(slots);
    // A big file is sent in pieces, whole, and its slot is free again afterwards.
    let big = "Local.Big:0:*:4142\n".repeat(60_000);
    let v2 = palisade::sigsets::format::validate("ndb", big.as_bytes(), 4 << 20).expect("big");
    palisade::sigsets::store(&e.st, &set, &v2)
        .await
        .expect("store");
    let set = e.st.db.list_sigsets().await.expect("l").remove(0);
    assert_eq!(set.content_sha256.as_deref(), Some(v2.sha256.as_str()));
    palisade::sigsets::build(&e.st).await.expect("build");
    let (s, b) = html(
        &e.app,
        call(
            format!("/agent/v1/signatures/files/{name}"),
            Some(token.clone()),
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b.len(), v2.content.len());
    assert_eq!(b.as_bytes(), v2.content.as_slice());
    let all: Vec<_> = (0..palisade::sigsets::MAX_DOWNLOADS)
        .map(|_| e.st.sigsets.download_slot())
        .collect();
    assert!(all.iter().all(Option::is_some), "every slot was given back");
    drop(all);
    for bad in ["palisade-set999.ndb", "..%2F..%2Ft.db", "t.db"] {
        let (s, _) = html(
            &e.app,
            call(
                format!("/agent/v1/signatures/files/{bad}"),
                Some(token.clone()),
            ),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{bad}");
    }
}

/// A set may name a rule like an official signature. Switching it off must only drop it
/// from that set's copy, never write a list clamd would apply to every database.
#[tokio::test]
async fn switching_off_a_rule_named_like_an_official_one_spares_the_official_one() {
    let e = env(true, &[]).await;
    std::fs::write(e.sigdir.join("main.cvd"), "Win.Test.EICAR_HDB-1 official").expect("cvd");
    let set =
        e.st.db
            .create_sigset(
                &NewSigSet {
                    name: "Shady",
                    kind: "ndb",
                    source: "upload",
                    url: None,
                    pin_sha256: None,
                    enabled: true,
                },
                "boss",
            )
            .await
            .expect("set");
    let v = palisade::sigsets::format::validate(
        "ndb",
        b"Win.Test.EICAR_HDB-1:0:*:4142\nShady.Other:0:*:4143\n",
        1 << 20,
    )
    .expect("valid");
    palisade::sigsets::store(&e.st, &set, &v)
        .await
        .expect("store");
    e.st.db
        .add_signature_ignore("Win.Test.EICAR_HDB-1", None, "boss")
        .await
        .expect("ignore");
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(e.st.sigsets.status().error, None);
    let file = format!("palisade-set{}.ndb", set.id);
    assert_eq!(
        names(&e.sigdir),
        vec!["main.cvd".to_owned(), MARKER_FILE.to_owned(), file.clone()]
    );
    for n in names(&e.sigdir) {
        let ext = n.rsplit('.').next().unwrap_or("");
        assert!(
            !["ign", "ign2", "fp", "sfp"].contains(&ext),
            "{n} could switch signatures off"
        );
    }
    assert_eq!(
        std::fs::read_to_string(e.sigdir.join(&file)).expect("set"),
        "Shady.Other:0:*:4143\n"
    );
    // Every rule of a set off: the set is left out, not installed empty.
    e.st.db
        .add_signature_ignore("Shady.Other", None, "boss")
        .await
        .expect("ignore");
    palisade::sigsets::sync(&e.st, true).await;
    assert_eq!(e.st.sigsets.status().error, None);
    assert_eq!(names(&e.sigdir), vec!["main.cvd".to_owned()]);
}
