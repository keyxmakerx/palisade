//! Triage through the web pages: states and notes for one, several or every matching
//! detection, and quarantining several files with the checks a single one gets.

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::auth::Role;
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{NewJob, Outcome};
use palisade::db::stats::DetectionRow;
use tower::ServiceExt;

mod common;
use common::{EICAR, fake_clamd};

struct Env {
    st: Arc<AppState>,
    app: Router,
    /// The scan root.
    root: PathBuf,
    base: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// A server with a scan root, quarantine on, and `root/keep` in QUARANTINE_NEVER.
async fn env() -> Env {
    let base = std::env::temp_dir().join(format!("palisade-triage-{}", palisade::db::new_id()));
    let (root, qdir) = (base.join("root"), base.join("q"));
    std::fs::create_dir_all(root.join("keep")).expect("root");
    std::fs::create_dir_all(&qdir).expect("q");
    let ep = format!("tcp://127.0.0.1:{}", fake_clamd().await);
    let cli = Cli::parse_from([
        "palisade",
        "--clamd-endpoint",
        &ep,
        "--scan-roots",
        &root.display().to_string(),
        "--quarantine-dir",
        &qdir.display().to_string(),
        "--quarantine-never",
        &root.join("keep").display().to_string(),
        "--quarantine-min-free-mb",
        "0",
    ]);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    palisade::app::seed_endpoint(&db, &cli.config)
        .await
        .expect("seed");
    let st = Arc::new(AppState::new(cli.config.clone(), db));
    let app = router(st.clone(), &cli.config);
    Env {
        st,
        app,
        root,
        base,
    }
}

impl Env {
    async fn user(&self, name: &str, role: Role) -> (String, String) {
        let h = palisade::auth::password::hash("correct horse battery staple 42").expect("hash");
        let u = self
            .st
            .db
            .create_user(name, &h, role, false)
            .await
            .expect("user");
        let (raw, s) = self
            .st
            .db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        (format!("palisade_session={raw}"), s.csrf_token)
    }

    /// A finished scan that reported `files` (path, signature); returns its detections.
    async fn found(&self, files: &[(&str, &str)]) -> Vec<DetectionRow> {
        let job = self
            .st
            .db
            .create_job(NewJob {
                kind: "PATH",
                target: "/x",
                endpoint_id: None,
                schedule_id: None,
                agent_id: None,
                submitted_by: Some("op"),
                transport: "UI",
                running: true,
                skip: None,
            })
            .await
            .expect("job");
        let mut o = Outcome {
            verdict: "VIRUS_FOUND",
            files_scanned: 1,
            ..Outcome::default()
        };
        for (p, s) in files {
            o.detections
                .entry((*p).to_owned())
                .or_default()
                .push((*s).to_owned());
        }
        self.st.db.finish_job(&job.id, &o).await.expect("finish");
        self.st.db.detections_for_job(&job.id).await.expect("rows")
    }

    async fn post(&self, uri: &str, body: &str, cookie: &str) -> (StatusCode, String) {
        let res = self
            .app
            .clone()
            .oneshot(
                Request::post(uri)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(header::COOKIE, cookie)
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::from(body.to_owned()))
                    .expect("req"),
            )
            .await
            .expect("res");
        let status = res.status();
        match res.headers().get(header::LOCATION) {
            // The page that follows shows the message.
            Some(l) => {
                let to = l.to_str().expect("location").to_owned();
                (status, self.page(&to, cookie).await)
            }
            None => (status, text(res).await),
        }
    }

    async fn page(&self, uri: &str, cookie: &str) -> String {
        let res = self
            .app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .expect("req"),
            )
            .await
            .expect("res");
        text(res).await
    }

    async fn state(&self, id: i64) -> Option<String> {
        let d = self.st.db.detection(id).await.expect("q");
        d.expect("row").triage
    }

    async fn audited(&self, action: &str) -> Vec<String> {
        let rows = self.st.db.audit_by_action(action, 0).await.expect("audit");
        rows.into_iter().map(|(_, details)| details).collect()
    }
}

async fn text(res: axum::response::Response) -> String {
    let b = axum::body::to_bytes(res.into_body(), 1 << 22)
        .await
        .expect("body");
    String::from_utf8_lossy(&b).into_owned()
}

#[tokio::test]
async fn ticked_detections_change_together_and_leave_the_attention_list() {
    let e = env().await;
    let (c, t) = e.user("op", Role::Operator).await;
    let d = e
        .found(&[("/x/a", "Win.A"), ("/x/b", "Win.B"), ("/x/c", "Win.C")])
        .await;
    let (s, page) = e
        .post(
            "/detections/triage",
            &format!(
                "_csrf={t}&id={}&id={}&state=acknowledged&note=%3Cb%3Eknown%3C%2Fb%3E&back=/detections%3Fstate%3Dopen",
                d[0].id, d[1].id
            ),
            &c,
        )
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(page.contains("2 detection(s) acknowledged."), "{page}");
    assert!(
        page.contains("x/<wbr>c") && !page.contains("x/<wbr>a"),
        "only the untouched one still needs attention"
    );
    let page = e.page("/detections?state=acknowledged", &c).await;
    assert!(page.contains("x/<wbr>a") && !page.contains("x/<wbr>c"));
    assert!(!page.contains("<b>known</b>"), "the note is escaped");
    assert!(!page.contains("/detections/quarantine"), "admins only");
    let a = e.audited("DETECTION_ACKNOWLEDGED").await;
    assert_eq!(a.len(), 1, "one entry for the whole change");
    assert!(a[0].starts_with("2 detections: ") && a[0].contains("note: <b>known</b>"));

    // The dashboard counts what is left, and the export carries the state.
    let page = e.page("/dashboard", &c).await;
    assert!(page.contains("/detections?state=open"), "{page}");
    let csv = e.page("/detections.csv?state=acknowledged", &c).await;
    assert_eq!(csv.lines().count(), 3);
    assert!(csv.contains("\"acknowledged\",\"op\",\"<b>known</b>\""));

    // Nothing ticked, an unknown state and a vanished id change nothing.
    for (body, want) in [
        ("state=resolved".to_owned(), "Tick at least one"),
        (format!("id={}&state=gone", d[2].id), "Pick a state."),
        ("id=999999&state=resolved".to_owned(), "no longer exist"),
    ] {
        let (_, p) = e
            .post("/detections/triage", &format!("_csrf={t}&{body}"), &c)
            .await;
        assert!(p.contains(want), "{want}");
    }
    assert_eq!(e.state(d[2].id).await, None);
}

#[tokio::test]
async fn every_match_means_what_the_page_showed() {
    let e = env().await;
    let (c, t) = e.user("op", Role::Operator).await;
    let files: Vec<String> = (0..60).map(|n| format!("/x/many/{n}")).collect();
    let mut v: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), "Win.Many")).collect();
    v.push(("/x/one", "Win.One"));
    let d = e.found(&v).await;
    let one = d.iter().find(|d| d.path == "/x/one").expect("one").id;
    let list = "/detections?signature=Win.Many";
    let page = e.page(list, &c).await;
    assert!(page.contains("name=\"all\""), "offered past one page");
    let upto = page
        .split("name=\"upto\" value=\"")
        .nth(1)
        .and_then(|p| p.split('"').next())
        .expect("upto")
        .to_owned();
    // Found after the page was made: not something the operator saw.
    let late = e.found(&[("/x/late", "Win.Many")]).await[0].id;

    // Filters that can't be read exactly are refused, never widened to everything.
    for back in [
        "https://evil.example/",
        "/admin",
        "/detections%3Fq%3Dbogus%253Ax",
        &format!("/detections%3Fq%3D{}", "a".repeat(2100)),
    ] {
        let body = format!("_csrf={t}&all=1&upto={upto}&state=resolved&back={back}");
        let (_, p) = e.post("/detections/triage", &body, &c).await;
        assert!(p.contains("could not be read"), "{back}");
    }
    let body = format!(
        "_csrf={t}&all=1&state=resolved&back={}",
        "/detections%3Fq%3D"
    );
    let (_, p) = e.post("/detections/triage", &body, &c).await;
    assert!(p.contains("could not be read"), "no upto");
    assert_eq!(e.audited("DETECTION_RESOLVED").await.len(), 0);

    let body = format!(
        "_csrf={t}&all=1&upto={upto}&state=resolved&back=/detections%3Fsignature%3DWin.Many"
    );
    let (_, p) = e.post("/detections/triage", &body, &c).await;
    assert!(p.contains("60 detection(s) resolved."), "{p}");
    assert_eq!(e.state(one).await, None, "outside the filter");
    assert_eq!(e.state(late).await, None, "came in later");
    let a = e.audited("DETECTION_RESOLVED").await;
    assert!(a[0].contains("and 10 more") && a[0].contains("all matching /detections?signature="));
}

#[tokio::test]
async fn bulk_quarantine_keeps_every_check() {
    let e = env().await;
    let (c, t) = e.user("boss", Role::Admin).await;
    let (co, to) = e.user("op", Role::Operator).await;
    let p = |n: &str| e.root.join(n).display().to_string();
    for (n, data) in [
        ("bad1", EICAR),
        ("bad2", EICAR),
        ("fp", EICAR),
        ("clean", b"fine now".as_slice()),
        ("keep/photo", EICAR),
    ] {
        std::fs::write(e.root.join(n), data).expect("write");
    }
    let (bad1, bad2, fp, clean, keep) =
        (p("bad1"), p("bad2"), p("fp"), p("clean"), p("keep/photo"));
    let first = e.found(&[(&bad1, "Eicar")]).await[0].id;
    let d = e
        .found(&[
            (&bad1, "Eicar"),
            (&bad1, "Other"),
            (&bad2, "Eicar"),
            (&fp, "Eicar"),
            (&clean, "Eicar"),
            (&keep, "Eicar"),
        ])
        .await;
    let fp_id = d.iter().find(|d| d.path == fp).expect("fp").id;
    e.st.db
        .triage_detections(&[fp_id], Some("false_positive"), None, "boss")
        .await
        .expect("fp");
    let ids: String = d.iter().map(|d| format!("&id={}", d.id)).collect();

    let (s, _) = e
        .post("/detections/quarantine", &format!("_csrf={to}{ids}"), &co)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "operators cannot");
    let (s, _) = e
        .post("/detections/quarantine", &format!("_csrf=nope{ids}"), &c)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "nor can a forged form");
    let (_, page) = e
        .post(
            "/detections/quarantine",
            &format!("_csrf={t}{ids}&all=1"),
            &c,
        )
        .await;
    assert!(page.contains("only takes ticked"), "never every match");
    assert!(e.st.db.list_quarantine(10).await.expect("q").is_empty());

    let (_, page) = e
        .post("/detections/quarantine", &format!("_csrf={t}{ids}"), &c)
        .await;
    assert!(page.contains("Quarantine started for 2 file(s)."), "{page}");
    assert!(page.contains("1 not moved: clamd no longer finds"));
    assert!(page.contains("QUARANTINE_NEVER"));
    assert!(page.contains("1 skipped: marked as a false positive"));
    for (path, there) in [
        (&bad1, false),
        (&bad2, false),
        (&fp, true),
        (&clean, true),
        (&keep, true),
    ] {
        assert_eq!(std::path::Path::new(path).exists(), there, "{path}");
    }
    assert_eq!(e.audited("QUARANTINE").await.len(), 2);

    // What was moved is dealt with, older reports of it too; the rest still needs a look.
    assert_eq!(e.state(first).await.as_deref(), Some("resolved"));
    for x in &d {
        let want = match &x.path {
            p if *p == bad1 || *p == bad2 => Some("resolved"),
            p if *p == fp => Some("false_positive"),
            _ => None,
        };
        assert_eq!(e.state(x.id).await.as_deref(), want, "{}", x.path);
    }
}
