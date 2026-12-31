//! Scheduled scans that leave out unchanged files: the scan itself, the monthly full
//! scan, agents old and new, and what the pages and the API say.
//!
//! The test folders are in the temporary folder, which has to be on ext4, XFS, Btrfs, ZFS
//! or F2FS: elsewhere every file is scanned every time, on purpose.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::jobs::{self, Job, JobFilter};
use palisade::db::now_ms;
use palisade::db::schedules::{NewSchedule, Schedule};
use palisade::skip::{self, Done, FULL_EVERY_MS, FULL_LATE_MS, Local, Plan};
use tower::ServiceExt;

mod common;
use common::{EICAR, Sessions, session_clamd};

const DAY: i64 = 86_400_000;

struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(what: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("palisade-skip-{what}-{}", palisade::db::new_id()));
    std::fs::create_dir_all(d.join("data/sub")).expect("mkdir");
    Tmp(std::fs::canonicalize(&d).expect("real"))
}

fn put(p: &Path, b: &[u8]) {
    std::fs::write(p, b).expect("write");
}

/// Files changed in the last two seconds are not remembered.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(2_200)).await;
}

/// A scanner's side: a folder of files, a memory folder and a clamd.
struct Bed {
    t: Tmp,
    clamd: clamd::Client,
    seen: Arc<Sessions>,
    conf: Option<Arc<palisade::clamdconf::ConfFile>>,
    max_file: Option<u64>,
}

fn conf(text: &str) -> Option<Arc<palisade::clamdconf::ConfFile>> {
    Some(Arc::new(palisade::clamdconf::parse(
        Path::new("clamd.conf"),
        text.into(),
        None,
    )))
}

impl Bed {
    async fn new(what: &str) -> Self {
        let t = tmp(what);
        for f in ["a.txt", "b.txt", "sub/c.txt"] {
            put(&t.0.join("data").join(f), f.as_bytes());
        }
        put(&t.0.join("data/bad.com"), EICAR);
        let (port, seen) = session_clamd().await;
        let ep = format!("tcp://127.0.0.1:{port}").parse().expect("ep");
        settle().await;
        Self {
            t,
            clamd: clamd::Client::new(ep, clamd::Limits::default()),
            seen,
            conf: conf("AlertExceedsMax yes\n"),
            max_file: None,
        }
    }

    fn file(&self, f: &str) -> PathBuf {
        self.t.0.join("data").join(f)
    }

    async fn scan(&self, plan: &Plan) -> Done {
        let health = palisade::outage::ClamdHealth::default();
        let l = Local {
            clamd: &self.clamd,
            health: &health,
            endpoint_id: 0,
            max_wait: Duration::ZERO,
            dir: Some(self.t.0.join("memory")),
            conf: self.conf.clone(),
            max_file: self.max_file,
        };
        skip::scan(&l, plan, &self.t.0.join("data"))
            .await
            .expect("clamd answers")
    }
}

fn plan(cycle: i64) -> Plan {
    Plan {
        schedule: "s1".into(),
        cycle,
        sets: String::new(),
    }
}

const ALL: [&str; 4] = ["a.txt", "b.txt", "bad.com", "c.txt"];

#[tokio::test]
async fn only_new_and_changed_files_are_scanned_again() {
    let b = Bed::new("changes").await;
    let d = b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ALL);
    assert_eq!(
        (d.report.ok, d.skipped, d.report.detections.len()),
        (3, Some(0), 1)
    );
    assert_eq!((d.stopped, d.note.limit), (None, None));
    assert!(
        d.note.skipping() == skip::Skipping::On,
        "{:?}: see the top of this file",
        d.note
    );

    // Clean files are left out; the infected one is found again, every time.
    let d = b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
    assert_eq!(
        (d.report.ok, d.skipped, d.report.detections.len()),
        (0, Some(3), 1)
    );

    // Same size, date put back: the change time gives it away.
    let a = b.file("a.txt");
    let date = std::fs::metadata(&a)
        .and_then(|m| m.modified())
        .expect("mtime");
    put(&a, b"A.TXT");
    std::fs::File::options()
        .write(true)
        .open(&a)
        .and_then(|f| f.set_modified(date))
        .expect("set date");
    // Renamed, replaced by another file, and new.
    std::fs::rename(b.file("b.txt"), b.file("b2.txt")).expect("mv");
    put(&b.file("sub/new.txt"), b"new");
    let d = b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["a.txt", "b2.txt", "bad.com", "new.txt"]);
    assert_eq!(d.skipped, Some(1));

    // They were changed too recently to be remembered; now they settle.
    settle().await;
    b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["a.txt", "b2.txt", "bad.com", "new.txt"]);
    b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
}

#[tokio::test]
async fn a_new_cycle_or_other_settings_scan_everything() {
    let mut b = Bed::new("settings").await;
    b.scan(&plan(1)).await;
    b.seen.take();
    let version = |v: &str| *b.seen.version.lock().expect("lock") = v.to_owned();

    // The daily signatures alone change nothing.
    version("ClamAV 1.4.0/27001/Fri Nov 13 09:00:00 2026");
    b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
    // The next full scan.
    b.scan(&plan(2)).await;
    assert_eq!(b.seen.take(), ALL);
    // Another engine.
    version("ClamAV 1.4.1/27001/Fri Nov 13 09:00:00 2026");
    b.scan(&plan(2)).await;
    assert_eq!(b.seen.take(), ALL);
    // Another choice of extra signature sets.
    let sets = Plan {
        sets: "x".into(),
        ..plan(2)
    };
    b.scan(&sets).await;
    assert_eq!(b.seen.take(), ALL);
    b.scan(&sets).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
    // Another schedule remembers for itself.
    let other = Plan {
        schedule: "s2".into(),
        ..sets.clone()
    };
    b.scan(&other).await;
    assert_eq!(b.seen.take(), ALL);
    // An engine that can't be told: nothing is skipped, now or next time.
    version("odd");
    for _ in 0..2 {
        assert_eq!(b.scan(&sets).await.skipped, None);
        assert_eq!(b.seen.take(), ALL);
    }
    version("");
    b.scan(&sets).await;
    b.seen.take();
    // clamd.conf changed, then out of sight.
    b.conf = conf("AlertExceedsMax no\n");
    let d = b.scan(&sets).await;
    assert_eq!((b.seen.take().len(), d.note.limit), (4, Some(100 << 20)));
    b.conf = None;
    let d = b.scan(&sets).await;
    assert_eq!((b.seen.take().len(), d.note.guessed), (4, true));
    b.scan(&sets).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
}

#[tokio::test]
async fn a_damaged_or_missing_memory_scans_everything() {
    let b = Bed::new("damage").await;
    b.scan(&plan(1)).await;
    b.seen.take();
    let dir = b.t.0.join("memory");
    let file = std::fs::read_dir(&dir)
        .expect("dir")
        .flatten()
        .next()
        .expect("a memory")
        .path();
    let good = std::fs::read(&file).expect("read");
    for i in [0, 9, 45, 50, 60, good.len() - 1] {
        let mut bad = good.clone();
        bad[i] ^= 1;
        put(&file, &bad);
        b.scan(&plan(1)).await;
        assert_eq!(b.seen.take(), ALL, "byte {i}");
    }
    for cut in [0, 10, 60, good.len() - 32] {
        put(&file, &good[..cut]);
        b.scan(&plan(1)).await;
        assert_eq!(b.seen.take(), ALL, "cut to {cut}");
    }
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(&file).expect("m").permissions().mode();
    std::fs::remove_file(&file).expect("rm");
    b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ALL);
    let fresh = std::fs::metadata(&file).expect("m").permissions().mode();
    assert_eq!((mode & 0o777, fresh & 0o777), (0o600, 0o600));
}

#[tokio::test]
async fn a_scan_that_was_cut_off_carries_on() {
    let b = Bed::new("cut").await;
    for i in 0..20 {
        put(&b.file(&format!("f{i:02}")), b"x");
    }
    settle().await;
    b.seen.die_after.store(10, Ordering::SeqCst);
    let d = b.scan(&plan(1)).await;
    assert!(d.stopped.is_some(), "clamd went away: {d:?}");
    let first = b.seen.take();
    assert_eq!(first.len(), 10);
    b.seen.die_after.store(0, Ordering::SeqCst);
    let d = b.scan(&plan(1)).await;
    assert_eq!(d.stopped, None);
    // Only what the first run did not find clean (and what clamd never answered for).
    let second = b.seen.take();
    assert!(second.len() < 20, "{second:?}");
    assert_eq!(d.skipped.unwrap_or(0) + d.report.ok, 23);
    let mut both: Vec<String> = first.into_iter().chain(second).collect();
    both.sort();
    both.dedup();
    assert_eq!(both.len(), 24, "every file was scanned in one of the two");
}

#[tokio::test]
async fn one_file_clamd_hangs_on_does_not_hide_the_others() {
    let mut b = Bed::new("hang").await;
    b.clamd = clamd::Client::new(
        b.clamd.endpoint().clone(),
        clamd::Limits {
            scan_timeout: Duration::from_millis(300),
            ..clamd::Limits::default()
        },
    );
    put(&b.file("hang-1"), b"x");
    let d = b.scan(&plan(1)).await;
    assert_eq!(
        (d.stopped, d.report.ok, d.report.errors.len()),
        (None, 3, 1)
    );
    // A clamd that answers nothing any more ends the run.
    for i in 2..9 {
        put(&b.file(&format!("hang-{i}")), b"x");
    }
    let d = b.scan(&plan(1)).await;
    assert_eq!(d.stopped, Some(palisade::scan::CLAMD_TIMEOUT));
}

/// clamd often runs as root, Palisade as uid 10001. Root can open anything, so this only
/// tests something when run as another user, as CI does.
#[tokio::test]
async fn folders_only_clamd_may_open_are_handed_over_whole() {
    use std::os::unix::fs::PermissionsExt;
    let b = Bed::new("private").await;
    let mode = |f: &str, m: u32| {
        std::fs::set_permissions(b.file(f), std::fs::Permissions::from_mode(m)).expect("chmod");
    };
    for d in ["closed", "listed"] {
        std::fs::create_dir(b.file(d)).expect("mkdir");
        put(&b.file(d).join("x"), b"x");
    }
    mode("closed", 0o000);
    // Its names can be read, its files can't be looked at.
    mode("listed", 0o400);
    if std::fs::read_dir(b.file("closed")).is_ok() {
        eprintln!("skipped: this user can open everything");
        return;
    }
    for run in 0..2 {
        let d = b.scan(&plan(1)).await;
        let seen = b.seen.take();
        assert!(seen.contains(&"closed".to_owned()) && seen.contains(&"listed".to_owned()));
        assert_eq!(seen.len(), if run == 0 { 6 } else { 3 }, "{seen:?}");
        let hits: Vec<&str> = d
            .report
            .detections
            .iter()
            .map(|h| h.path.as_str())
            .collect();
        assert!(hits.iter().any(|p| p.ends_with("/closed/hidden.com")));
        assert!(hits.iter().any(|p| p.ends_with("/listed/hidden.com")));
        // The error names the file, not the folder, and is not Palisade's own.
        assert_eq!(d.report.errors.len(), 2);
        assert!(d.report.errors.iter().all(|e| e.path.ends_with("/locked")));
        assert_eq!(d.stopped, None);
    }
    mode("closed", 0o700);
    mode("listed", 0o700);
}

#[tokio::test]
async fn links_pipes_and_odd_names() {
    let mut b = Bed::new("links").await;
    std::os::unix::fs::symlink("/etc/passwd", b.file("link")).expect("ln");
    let fifo = std::process::Command::new("mkfifo")
        .arg(b.file("pipe"))
        .status()
        .expect("mkfifo");
    assert!(fifo.success());
    // clamd's path commands can't carry this name: Palisade sends the bytes.
    put(&b.file("odd\nname"), EICAR);
    let d = b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ALL);
    assert_eq!((d.report.ok, d.report.detections.len()), (3, 2));

    // A clamd told to follow links goes through everything itself, every time.
    for key in ["FollowFileSymlinks", "FollowDirectorySymlinks"] {
        b.conf = conf(&format!("{key} yes\n"));
        for _ in 0..2 {
            let d = b.scan(&plan(1)).await;
            assert_eq!((b.seen.take(), d.skipped), (vec!["data".to_owned()], None));
        }
    }
}

// ---- the server ----

struct Srv {
    st: Arc<AppState>,
    app: Router,
    cookie: String,
    csrf: String,
    seen: Arc<Sessions>,
    t: Tmp,
}

impl Srv {
    async fn new(what: &str) -> Self {
        let t = tmp(what);
        for f in ["a.txt", "b.txt", "sub/c.txt"] {
            put(&t.0.join("data").join(f), f.as_bytes());
        }
        let (port, seen) = session_clamd().await;
        let ep = format!("tcp://127.0.0.1:{port}");
        let state = t.0.join("state");
        std::fs::create_dir_all(&state).expect("mkdir");
        let cli = Cli::parse_from([
            "palisade",
            "--clamd-endpoint",
            &ep,
            "--data-dir",
            state.to_str().expect("utf8"),
            "--scan-roots",
            t.0.join("data").to_str().expect("utf8"),
        ]);
        let db = Db::open("sqlite::memory:", 1).await.expect("db");
        let pw = palisade::auth::token::random_secret();
        palisade::auth::bootstrap::ensure_admin(&db, &state, Some(&pw))
            .await
            .expect("bootstrap");
        palisade::app::seed_endpoint(&db, &cli.config)
            .await
            .expect("seed");
        let st = Arc::new(AppState::new(cli.config.clone(), db));
        let admin = st
            .db
            .user_by_username("admin")
            .await
            .expect("q")
            .expect("admin");
        st.db
            .set_password(&admin.id, &admin.password_hash, false, false)
            .await
            .expect("clear");
        let (raw, s) = st
            .db
            .create_session(&admin.id, 3_600_000, None, None)
            .await
            .expect("session");
        palisade::scan::start(st.clone()).await;
        settle().await;
        Self {
            app: router(st.clone(), &cli.config),
            st,
            cookie: format!("palisade_session={raw}"),
            csrf: s.csrf_token,
            seen,
            t,
        }
    }

    fn data(&self) -> String {
        self.t.0.join("data").to_str().expect("utf8").to_owned()
    }

    async fn schedule(&self, skip_unchanged: bool, agent_id: Option<i64>) -> Schedule {
        self.st
            .db
            .create_schedule(NewSchedule {
                name: "weekly",
                cron: "0 3 * * 0",
                paths: &[self.data()],
                endpoint_id: None,
                agent_id,
                eicar_check: false,
                exclusions: &[],
                window: None,
                time_zone: None,
                skip_unchanged,
            })
            .await
            .expect("schedule")
    }

    async fn now(&self, id: &str) -> Schedule {
        self.st.db.schedule(id).await.expect("q").expect("s")
    }

    async fn queue(&self, id: &str) -> Job {
        let s = self.now(id).await;
        assert_eq!(
            palisade::schedule::run(&self.st, &s, "test")
                .await
                .expect("run"),
            1
        );
        let last = self.now(id).await.last_job_id.expect("job");
        self.st.db.job(&last).await.expect("q").expect("job")
    }

    /// Run the schedule once and wait for its job.
    async fn run(&self, id: &str) -> (Job, Schedule) {
        let j = self.queue(id).await;
        (self.done(&j.id).await, self.now(id).await)
    }

    async fn done(&self, id: &str) -> Job {
        for _ in 0..200 {
            let j = self.st.db.job(id).await.expect("q").expect("job");
            if j.status == jobs::FINISHED {
                // The schedule is settled right after the job is stored.
                tokio::time::sleep(Duration::from_millis(100)).await;
                return j;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("job {id} did not finish");
    }

    /// Pretend the last full scan was `ago` earlier.
    async fn age(&self, id: &str, column: &str, ago: i64) {
        sqlx::query(self.st.db.sql(match column {
            "full_done_at" => "UPDATE scan_schedules SET full_done_at = ? WHERE id = ?",
            _ => "UPDATE scan_schedules SET full_since = ? WHERE id = ?",
        }))
        .bind(now_ms() - ago)
        .bind(id)
        .execute(self.st.db.pool())
        .await
        .expect("update");
    }

    async fn send(&self, r: Request<Body>) -> (StatusCode, String) {
        let res = self.app.clone().oneshot(r).await.expect("res");
        let code = res.status();
        let b = http_body_util::BodyExt::collect(res.into_body())
            .await
            .expect("body")
            .to_bytes();
        (code, String::from_utf8_lossy(&b).into_owned())
    }

    async fn page(&self, path: &str) -> String {
        let r = Request::get(path)
            .header(header::COOKIE, &self.cookie)
            .body(Body::empty())
            .expect("req");
        let (code, html) = self.send(r).await;
        assert_eq!(code, StatusCode::OK, "{path}");
        html
    }

    async fn post(&self, path: &str, fields: &str) -> StatusCode {
        let r = Request::post(path)
            .header(header::COOKIE, &self.cookie)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("_csrf={}&{fields}", self.csrf)))
            .expect("req");
        self.send(r).await.0
    }

    async fn api(&self, method: &str, path: &str, body: &str) -> (StatusCode, serde_json::Value) {
        let r = Request::builder()
            .method(method)
            .uri(path)
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .expect("req");
        let (code, text) = self.send(r).await;
        (code, serde_json::from_str(&text).unwrap_or_default())
    }
}

#[tokio::test]
async fn a_full_scan_then_changes_then_a_full_scan_a_month_later() {
    let s = Srv::new("month").await;
    let id = s.schedule(true, None).await.id;
    let (j, sch) = s.run(&id).await;
    assert!(j.full_scan && !j.incomplete, "the first run is a full one");
    assert_eq!((j.files_scanned, j.files_skipped), (3, Some(0)));
    let first = sch.full_done_at.expect("finished");
    assert_eq!((sch.full_since, Some(first)), (None, j.skip_cycle));
    let html = s.page("/admin/schedules").await;
    assert!(
        html.contains("Full scan: 3 scanned, 0 unchanged and skipped"),
        "{html}"
    );
    assert!(
        html.contains("Skipping on") && html.contains("That is clamd&#39;s default."),
        "{html}"
    );

    let (j, sch) = s.run(&id).await;
    assert!(!j.full_scan);
    assert_eq!((j.files_scanned, j.files_skipped), (0, Some(3)));
    assert_eq!(j.verdict.as_deref(), Some(jobs::OK));
    assert_eq!(sch.full_done_at, Some(first));
    let html = s.page("/admin/schedules").await;
    assert!(html.contains("(3 files)"), "one run, not both: {html}");
    assert!(html.contains("Changes only: 0 scanned, 3 unchanged and skipped"));
    let html = s.page(&format!("/jobs/{}", j.id)).await;
    assert!(html.contains("0 scanned, 3 unchanged and skipped · new and changed files only"));
    assert!(s.page("/coverage").await.contains("last full scan"));

    // The third weekly run after it still looks for changes only, the fourth is full.
    s.age(&id, "full_done_at", 21 * DAY).await;
    s.seen.take();
    let (j, _) = s.run(&id).await;
    assert!(!j.full_scan);
    s.age(&id, "full_done_at", 28 * DAY).await;
    let (j, sch) = s.run(&id).await;
    assert!(j.full_scan);
    assert_eq!((j.files_scanned, j.files_skipped), (3, Some(0)));
    assert!(sch.full_done_at.is_some_and(|t| now_ms() - t < DAY));
}

#[tokio::test]
async fn an_unfinished_full_scan_stays_due_and_warns() {
    let s = Srv::new("late").await;
    let id = s.schedule(true, None).await.id;
    // clamd goes away in the middle; the runner is told not to wait for it here.
    let j = s.queue(&id).await;
    let since = s.now(&id).await.full_since;
    assert_eq!(since, j.skip_cycle);
    s.done(&j.id).await;
    let _ = s.st.db.forget_full_scan(&id).await;

    // Cancelled: the next run carries on with the same full scan.
    let one =
        s.st.db
            .create_job(palisade::db::jobs::NewJob {
                kind: "PATH",
                target: &s.data(),
                endpoint_id: None,
                schedule_id: Some(&id),
                // Nobody picks it up.
                agent_id: Some(99),
                submitted_by: None,
                transport: "SCHEDULER",
                running: false,
                skip: Some((7, true)),
            })
            .await
            .expect("job");
    s.st.db.begin_skip_run(&id, Some(7)).await.expect("begin");
    s.st.db.set_run_jobs(&id, 1).await.expect("n");
    assert_eq!(
        s.post(&format!("/jobs/{}/cancel", one.id), "").await,
        StatusCode::SEE_OTHER
    );
    let one = s.done(&one.id).await;
    assert!(one.incomplete);
    assert!(!s.st.db.settle_full_scan(&id, 7).await.expect("settle"));
    assert_eq!(s.now(&id).await.full_since, Some(7));

    // A week later it is overdue, everywhere.
    let late = |sch: &Schedule| palisade::schedule::full_scan_late(&s.st.live(), sch, now_ms());
    s.age(&id, "full_since", FULL_LATE_MS - DAY).await;
    assert!(!late(&s.now(&id).await));
    s.age(&id, "full_since", FULL_LATE_MS + DAY).await;
    assert!(late(&s.now(&id).await));
    let r = palisade::health::evaluate(&s.st).await;
    let c = r
        .checks
        .iter()
        .find(|c| c.kind == "full_scan")
        .expect("a warning");
    assert!(c.reason.contains("No full scan has finished yet"));
    let (_, v) = s.api("GET", "/api/v1/schedules", "").await;
    assert_eq!(v[0]["fullScanOverdue"], true);

    // The next run is still that full scan, and clears it.
    let since = s.now(&id).await.full_since;
    let (j, sch) = s.run(&id).await;
    assert!(j.full_scan && j.skip_cycle == since);
    assert_eq!((sch.full_done_at, sch.full_since), (since, None));
    assert!(!late(&sch));

    // Runs that stop coming are noticed as well: 28 days, the next Sunday and a week.
    s.age(&id, "full_done_at", FULL_EVERY_MS + 6 * DAY).await;
    assert!(!late(&s.now(&id).await));
    s.age(&id, "full_done_at", FULL_EVERY_MS + FULL_LATE_MS + 8 * DAY)
        .await;
    assert!(late(&s.now(&id).await));
    // Not for a paused one, or one that scans everything.
    s.st.db
        .set_schedule_enabled(&id, false)
        .await
        .expect("pause");
    assert!(!late(&s.now(&id).await));
}

#[tokio::test]
async fn schedules_without_it_scan_everything_as_before() {
    let s = Srv::new("plain").await;
    let id = s.schedule(false, None).await.id;
    for _ in 0..2 {
        let (j, sch) = s.run(&id).await;
        assert_eq!(
            (j.skip_cycle, j.full_scan, j.files_skipped),
            (None, false, None)
        );
        assert_eq!((sch.full_since, sch.full_done_at), (None, None));
        assert_eq!(s.seen.take(), ["data"], "one MULTISCAN");
    }
    assert!(!s.t.0.join("state/scan-memory").exists());
    let html = s.page("/admin/schedules").await;
    assert!(!html.contains("Last full scan:"));
}

#[tokio::test]
async fn forms_api_and_edits_set_it() {
    let s = Srv::new("forms").await;
    // Ticked in the form and on the Protect panel; nothing is on without its field.
    let html = s.page("/admin/schedules").await;
    assert!(html.contains("name=\"skip_unchanged\" value=\"1\" checked"));
    let html = s.page("/admin/protect").await;
    assert!(html.contains("name=\"skip_unchanged\" value=\"1\" checked"));
    assert!(html.contains("even when newer signatures know it."));
    let fields = format!("name=one&preset=0+3+*+*+0&paths={}", s.data());
    assert!(s.post("/admin/schedules", &fields).await.is_redirection());
    let one = s.st.db.list_schedules().await.expect("q").remove(0);
    assert!(!one.skip_unchanged);

    let edit = format!("/admin/schedules/{}/edit", one.id);
    let on = format!("{fields}&skip_unchanged=1");
    assert!(s.post(&edit, &on).await.is_redirection());
    let (_, sch) = s.run(&one.id).await;
    assert!(sch.skip_unchanged && sch.full_done_at.is_some());
    // A new name keeps the full scan, other folders don't.
    let renamed = on.replace("name=one", "name=two");
    assert!(s.post(&edit, &renamed).await.is_redirection());
    assert_eq!(s.now(&one.id).await.full_done_at, sch.full_done_at);
    let other = renamed.replace("/data", "/data/sub");
    assert!(s.post(&edit, &other).await.is_redirection());
    assert_eq!(s.now(&one.id).await.full_done_at, None);
    let log = s.st.db.recent_audit(50).await.expect("audit");
    assert!(log.iter().any(|a| {
        a.details
            .as_deref()
            .is_some_and(|d| d.contains("skipping unchanged files"))
    }));

    // The API: off unless asked for, and changed with PATCH.
    let body = |n: &str, more: &str| {
        format!(
            r#"{{"name":"{n}","cron":"0 3 * * 0","paths":["{}"]{more}}}"#,
            s.data()
        )
    };
    let (code, v) = s.api("POST", "/api/v1/schedules", &body("api", "")).await;
    assert_eq!(
        (code, &v["skipUnchanged"]),
        (StatusCode::CREATED, &false.into())
    );
    let (_, w) = s
        .api(
            "POST",
            "/api/v1/schedules",
            &body("api2", r#","skipUnchanged":true"#),
        )
        .await;
    assert_eq!(
        (&w["skipUnchanged"], &w["fullScanOverdue"]),
        (&true.into(), &false.into())
    );
    let at = format!("/api/v1/schedules/{}", v["id"].as_str().expect("id"));
    let (code, v) = s.api("PATCH", &at, r#"{"skipUnchanged":true}"#).await;
    assert_eq!(
        (code, &v["skipUnchanged"], &v["enabled"]),
        (StatusCode::OK, &true.into(), &true.into())
    );
    let (code, _) = s.api("PATCH", &at, "{}").await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let (j, _) = s.run(v["id"].as_str().expect("id")).await;
    let (_, v) = s.api("GET", &format!("/api/v1/jobs/{}", j.id), "").await;
    assert_eq!(
        (&v["scanMode"], &v["filesSkipped"]),
        (&"FULL".into(), &0.into())
    );
}

#[tokio::test]
async fn protect_adds_it_only_when_ticked() {
    for (fields, on) in [("skip_unchanged=1", true), ("x=1", false)] {
        let s = Srv::new("protect").await;
        assert!(s.post("/admin/protect", fields).await.is_redirection());
        let sch = s.st.db.list_schedules().await.expect("q").remove(0);
        assert_eq!(sch.skip_unchanged, on);
    }
}

#[tokio::test]
async fn one_folder_can_be_scanned_whole_while_the_others_skip() {
    let s = Srv::new("folders").await;
    let (all, sub) = (s.data(), format!("{}/sub", s.data()));
    let id = s.schedule(true, None).await.id;
    let html = s.page("/admin/schedules").await;
    assert!(html.contains("is known after its next scan"), "{html}");
    let edit = |paths: &str| format!("name=weekly&preset=0+3+*+*+0&skip_unchanged=1&paths={paths}");
    let at = format!("/admin/schedules/{id}");
    let both = edit(&format!("{all}%0A{sub}"));
    assert!(s.post(&format!("{at}/edit"), &both).await.is_redirection());
    let toggle = |path: &str, on: bool| format!("path={path}{}", if on { "&on=1" } else { "" });
    let skip = format!("{at}/skip");
    assert!(s.post(&skip, &toggle(&sub, false)).await.is_redirection());
    let sch = s.now(&id).await;
    assert_eq!(sch.skip_off, [sub.as_str()]);
    assert!(sch.skips(&all) && !sch.skips(&sub) && !sch.skips(&format!("{sub}/x")));

    let run = async || {
        let sch = s.now(&id).await;
        let n = palisade::schedule::run(&s.st, &sch, "test").await;
        assert_eq!(n.expect("run"), 2);
        for j in
            s.st.db
                .list_jobs(&JobFilter::default(), 0, 2)
                .await
                .expect("jobs")
                .0
        {
            s.done(&j.id).await;
        }
        s.seen.take()
    };
    // The folder that is off goes to clamd whole and doesn't hold up the full scan.
    assert_eq!(run().await, ["a.txt", "b.txt", "c.txt", "sub"]);
    assert!(s.now(&id).await.full_done_at.is_some());
    assert_eq!(run().await, ["sub"]);
    let html = s.page("/admin/schedules").await;
    assert!(html.contains("Skipping on") && html.contains("turned off for this folder"));
    let (_, v) = s.api("GET", "/api/v1/schedules", "").await;
    assert_eq!(v[0]["skipOffPaths"][0], sub.as_str());

    // Off everywhere is like a schedule that never skips; on again starts with a full scan.
    assert!(s.post(&skip, &toggle(&all, false)).await.is_redirection());
    assert!(!s.now(&id).await.skips_any());
    assert_eq!(run().await, ["data", "sub"]);
    assert!(s.post(&skip, &toggle(&sub, true)).await.is_redirection());
    let sch = s.now(&id).await;
    assert_eq!((sch.skips_any(), sch.full_done_at), (true, None));
    // An edit keeps the choice for folders that stay.
    assert!(s.post(&format!("{at}/edit"), &both).await.is_redirection());
    assert_eq!(s.now(&id).await.skip_off, [all.as_str()]);
    let only = edit(&sub);
    assert!(s.post(&format!("{at}/edit"), &only).await.is_redirection());
    // Not a folder of this schedule.
    assert!(s.post(&skip, &toggle("/etc", false)).await.is_redirection());
    assert!(s.now(&id).await.skip_off.is_empty());
}

/// Without a clamd.conf to look at, files larger than clamd may read are not remembered.
#[tokio::test]
async fn files_over_the_size_limit_are_never_remembered() {
    let mut b = Bed::new("large").await;
    b.conf = None;
    b.max_file = Some(8);
    put(&b.file("large.bin"), b"123456789");
    settle().await;
    for _ in 0..2 {
        let d = b.scan(&plan(1)).await;
        assert!(b.seen.take().contains(&"large.bin".to_owned()));
        assert_eq!((d.note.limit, d.note.guessed), (Some(8), false));
        let large = d.note.places.iter().find(|p| p.why == skip::why::LARGE);
        // So are EICAR and sub/c.txt, by a byte.
        assert_eq!(large.map(|p| p.files), Some(3));
    }
    b.conf = conf("AlertExceedsMax yes\n");
    b.scan(&plan(1)).await;
    b.seen.take();
    b.scan(&plan(1)).await;
    assert_eq!(b.seen.take(), ["bad.com"]);
}

/// clamd reads no file of 2 GiB or more, so its "clean" is not believed whatever it is set to.
#[tokio::test]
async fn files_of_two_gib_are_never_remembered() {
    let mut b = Bed::new("huge").await;
    b.conf = conf("AlertExceedsMax yes\nMaxFileSize 0\nMaxScanSize 0\n");
    std::fs::File::create(b.file("huge.bin"))
        .and_then(|f| f.set_len(1 << 31))
        .expect("sparse");
    settle().await;
    for _ in 0..2 {
        let d = b.scan(&plan(1)).await;
        assert!(b.seen.take().contains(&"huge.bin".to_owned()));
        assert_eq!(d.note.limit, None);
        let large = d.note.places.iter().find(|p| p.why == skip::why::LARGE);
        assert_eq!(large.map(|p| p.files), Some(1));
    }
}

/// An agent's words are cut down to what this server knows.
#[test]
fn a_note_from_an_agent_is_cleaned() {
    let place = |why: &str| skip::Place {
        fs: "x\n".repeat(50),
        why: why.into(),
        files: 1,
    };
    let n = skip::Note {
        off: Some("<b>".into()),
        places: vec![place("bogus"); 100],
        limit: None,
        guessed: false,
    }
    .cleaned();
    assert_eq!((n.off.as_deref(), n.places.len()), (Some("engine"), 32));
    assert_eq!(
        (n.places[0].fs.len(), n.places[0].why.as_str()),
        (24, "times")
    );
}

// ---- agents ----

async fn serve(s: &Srv) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", l.local_addr().expect("addr"));
    let svc = s
        .app
        .clone()
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move {
        let _ = axum::serve(l, svc).await;
    });
    url
}

#[tokio::test]
async fn an_agent_skips_too_and_remembers_across_restarts() {
    let s = Srv::new("agent").await;
    let url = serve(&s).await;
    let (a, token) = s.st.db.create_agent("nas", "admin").await.expect("agent");
    let (port, seen) = session_clamd().await;
    let queue = s.t.0.join("queue");
    std::fs::create_dir_all(&queue).expect("mkdir");
    let start = || {
        let mut cli = Cli::parse_from([
            "palisade",
            "agent",
            "--listen",
            "127.0.0.1:0",
            "--agent-server-url",
            &url,
            "--agent-token",
            &token,
            "--clamd-endpoint",
            &format!("tcp://127.0.0.1:{port}"),
            "--scan-roots",
            &s.data(),
            "--agent-queue-dir",
            queue.to_str().expect("utf8"),
        ]);
        cli.config.agent_allow_plaintext = true;
        tokio::spawn(palisade::agent::client::run(cli.config))
    };
    let agent = start();
    let id = s.schedule(true, Some(a.id)).await.id;
    let (j, sch) = s.run(&id).await;
    assert_eq!(
        (j.files_scanned, j.files_skipped, j.full_scan),
        (3, Some(0), true)
    );
    assert!(sch.full_done_at.is_some());
    assert_eq!(seen.take(), ["a.txt", "b.txt", "c.txt"]);
    agent.abort();
    let _ = agent.await;
    let agent = start();
    let (j, _) = s.run(&id).await;
    assert_eq!(
        (j.files_scanned, j.files_skipped, j.full_scan),
        (0, Some(3), false)
    );
    assert!(seen.take().is_empty());
    agent.abort();
}

/// An agent from before this feature ignores the wish, scans everything and says nothing
/// about skipped files.
#[tokio::test]
async fn an_old_agent_scans_everything_and_the_page_says_so() {
    let s = Srv::new("old").await;
    let (a, token) = s.st.db.create_agent("old", "admin").await.expect("agent");
    let id = s.schedule(true, Some(a.id)).await.id;
    let call = |path: &str, body: String| {
        Request::post(path)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body))
            .expect("req")
    };
    for full in [true, false] {
        let j = s.queue(&id).await;
        let hello = format!(
            r#"{{"protocol":2,"version":"0.6.0","roots":["{}"],"slots":1,"free":1,"kinds":["PATH"]}}"#,
            s.data()
        );
        let (code, text) = s.send(call("/agent/v1/poll", hello)).await;
        assert_eq!(code, StatusCode::OK, "{text}");
        let v: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(v["jobs"][0]["id"], j.id.as_str(), "{text}");
        assert_eq!(v["jobs"][0]["skip"]["schedule"], id.as_str());
        let (code, text) = s
            .send(call(
                &format!("/agent/v1/jobs/{}/result", j.id),
                r#"{"report":{"ok":3}}"#.into(),
            ))
            .await;
        assert!(code.is_success(), "{code} {text}");
        let j = s.done(&j.id).await;
        assert_eq!(
            (j.files_scanned, j.files_skipped, j.full_scan),
            (3, None, full)
        );
        assert_eq!(j.verdict.as_deref(), Some(jobs::OK));
    }
    let html = s.page("/admin/schedules").await;
    assert!(html.contains("the agent there is too old"), "{html}");
}

/// The jobs of other kinds are untouched.
#[tokio::test]
async fn a_scan_by_hand_never_skips() {
    let s = Srv::new("hand").await;
    let id = s.schedule(true, None).await.id;
    s.run(&id).await;
    s.seen.take();
    let fields = format!("path={}", s.data());
    assert!(s.post("/scan/path", &fields).await.is_redirection());
    let (list, _) =
        s.st.db
            .list_jobs(&JobFilter::default(), 0, 5)
            .await
            .expect("jobs");
    let j = s.done(&list[0].id).await;
    assert_eq!((j.schedule_id, j.skip_cycle), (None, None));
    assert_eq!(s.seen.take(), ["data"]);
}
