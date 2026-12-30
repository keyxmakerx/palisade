//! Stored cases: what joins which case, what starts a new one, what alerts again, and
//! that ids outlive a restart, a rename and a deleted agent. The rules run on SQLite and on
//! every database in `TEST_DATABASE_URLS`.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use clap::Parser;
use palisade::app::{AppState, router};
use palisade::auth::Role;
use palisade::cases::{self, Alarm, Fact, Origin, Recorded};
use palisade::config::Cli;
use palisade::db::cases::{Case, CaseFilter, Closing};
use palisade::db::jobs::{NewJob, Outcome};
use palisade::db::{Db, new_id, now_ms};
use palisade::falco;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

const MIN: i64 = 60_000;
const HOUR: i64 = 60 * MIN;
const DAY: i64 = 24 * HOUR;

fn state(db: Db, args: &[&str]) -> Arc<AppState> {
    let cli = Cli::parse_from(["palisade"].iter().chain(args));
    Arc::new(AppState::new(cli.config, db))
}

async fn states() -> Vec<Arc<AppState>> {
    static OPEN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one = OPEN.lock().await;
    let mut out = vec![state(
        Db::open("sqlite::memory:", 1).await.expect("db"),
        &[],
    )];
    for url in std::env::var("TEST_DATABASE_URLS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        out.push(state(Db::open(url, 4).await.expect("external db"), &[]));
    }
    out
}

/// One agent on one server, with its own clock.
struct Host {
    st: Arc<AppState>,
    agent: i64,
    name: String,
    id: String,
}

impl Host {
    async fn new(st: &Arc<AppState>) -> Self {
        let name = format!("nas {}", new_id());
        let (a, _) = st.db.create_agent(&name, "admin").await.expect("agent");
        let id = st.db.host_id(Some(a.id), &name).await.expect("id");
        Self {
            st: st.clone(),
            agent: a.id,
            name,
            id,
        }
    }

    async fn send(&self, at: i64, a: Alarm) -> Recorded {
        cases::record_at(&self.st, Some(self.agent), &self.name, a, at).await
    }

    /// Newest first.
    async fn cases(&self) -> Vec<Case> {
        let f = CaseFilter {
            open: None,
            host_id: Some(self.id.clone()),
        };
        self.st.db.list_cases(&f, 0, 100).await.expect("cases")
    }

    /// The incident alerts that went out for this host.
    async fn told(&self) -> Vec<String> {
        let rows = self.st.db.audit_by_action("INCIDENT", 0).await.expect("q");
        let mine = format!("{}|", self.name);
        let mut out: Vec<String> = rows
            .into_iter()
            .filter(|(_, d)| d.starts_with(&mine))
            .map(|(_, d)| d.rsplit(' ').next().unwrap_or_default().to_owned())
            .collect();
        out.sort();
        out
    }

    async fn close(&self, id: &str) {
        let c = Closing {
            outcome: "expected",
            evidence_enough: Some(true),
            note: "",
            by: "op",
        };
        assert!(cases::close(&self.st, id, &c).await.expect("close"));
    }
}

fn alarm(sensor: &'static str, severity: i64, opens: bool, key: &str) -> Alarm {
    Alarm {
        sensor,
        severity,
        opens,
        standing: false,
        happened_at: 5,
        key: key.into(),
        fact: Fact::Falco {
            rule: key.into(),
            priority: "x".into(),
            container: None,
            output: "o".into(),
        },
    }
}

fn canary(key: &str) -> Alarm {
    alarm(cases::CANARY, 5, true, key)
}

/// A Falco warning: too weak for a case of its own.
fn weak(key: &str) -> Alarm {
    alarm(cases::FALCO, 3, false, key)
}

fn malware(key: &str) -> Alarm {
    Alarm {
        standing: true,
        ..alarm(cases::CLAMAV, 4, true, key)
    }
}

#[tokio::test]
async fn a_case_and_its_host_keep_their_ids() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        h.send(t, canary("/a")).await;
        let first = h.cases().await.remove(0);
        // Activity for longer than the timeline's four hours, and a new name on the way.
        for i in 1..=8 {
            h.send(t + i * HOUR, weak("shell")).await;
        }
        let new_name = format!("renamed {}", new_id());
        assert!(st.db.rename_agent(h.agent, &new_name).await.expect("q"));
        cases::record_at(&st, Some(h.agent), &new_name, canary("/b"), t + 9 * HOUR).await;
        // A restart: nothing of this lives in memory.
        let st2 = state(st.db.clone(), &[]);
        cases::record_at(&st2, Some(h.agent), &new_name, canary("/c"), t + 10 * HOUR).await;
        let all = h.cases().await;
        assert_eq!(all.len(), 1);
        assert_eq!((&all[0].id, &all[0].host_id), (&first.id, &h.id));
        assert!(all[0].changed > first.changed);
        let events = st.db.case_events(&first.id).await.expect("events");
        assert_eq!(events.len(), 4);
        let shell = events.iter().find(|e| e.sensor == "Falco").expect("falco");
        assert_eq!((shell.times, shell.happened_at), (8, 5));
        assert_eq!(shell.received_at, t + HOUR, "arrival, not the host's claim");
        // The id is not the agent's to choose, and a deleted agent leaves its cases.
        assert!(st.db.delete_agent(h.agent).await.expect("delete"));
        assert_eq!(h.cases().await.len(), 1);
        let row = st.db.host_ids().await.expect("ids");
        let row = row.iter().find(|x| x.id == h.id).expect("kept");
        assert_eq!((row.agent_id, &row.name), (None, &new_name));
    }
}

#[tokio::test]
async fn a_forgotten_case_does_not_swallow_a_new_attack() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        h.send(t, malware("trojan /a")).await;
        let old = h.cases().await.remove(0);
        assert!(!old.strong && old.severity == 4);
        // Weak events don't keep it awake, and the file still being there is no news.
        assert!(h.send(t + 12 * HOUR, weak("noise")).await.news);
        h.send(t + 35 * HOUR, weak("noise")).await;
        assert!(!h.send(t + 36 * HOUR, malware("trojan /a")).await.news);
        assert_eq!(h.cases().await.len(), 1);
        // The noise brought a new sensor at 12 h, so the quiet day ends 24 h after that.
        assert!(h.send(t + 37 * HOUR, canary("/x")).await.news);
        let all = h.cases().await;
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].previous_id.as_deref(), Some(old.id.as_str()));
        assert!(all[0].strong && all[0].severity == 5);
        assert!(
            all.iter().all(|c| c.closed_at.is_none()),
            "only people close"
        );
        // Steady strong noise can't keep one case going for ever either.
        for d in 1..=9 {
            h.send(t + 37 * HOUR + d * 20 * HOUR, canary("/x")).await;
        }
        assert_eq!(h.cases().await.len(), 3);
    }
}

#[tokio::test]
async fn a_new_sensor_or_a_higher_severity_is_news() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        h.send(t, malware("a")).await;
        assert!(h.told().await.is_empty(), "its own alert is enough");
        assert!(!h.send(t + 1, malware("b")).await.news);
        assert!(h.send(t + 2, weak("w")).await.news);
        assert!(!h.send(t + 3, weak("w2")).await.news);
        assert_eq!(h.told().await, ["ClamAV+Falco"]);
        let c = h.cases().await.remove(0);
        assert!(c.strong && c.severity == 5, "two sensors agree");
        h.send(t + 4, canary("/x")).await;
        assert_eq!(h.told().await, ["Canary+ClamAV+Falco", "ClamAV+Falco"]);

        // Same sensor, more severe: news without a second kind of sensor.
        let h = Host::new(&st).await;
        h.send(t, malware("a")).await;
        let worse = alarm(cases::CLAMAV, 5, false, "worse");
        assert!(h.send(t + 1, worse).await.news);
        assert!(h.told().await.is_empty());

        // A scanner fault joins, but one sensor and a fault are not two that agree.
        let h = Host::new(&st).await;
        h.send(t, malware("a")).await;
        h.send(t + 1, alarm(cases::HEALTH, 4, true, "clamd")).await;
        let c = h.cases().await.remove(0);
        assert!(!c.strong && c.severity == 4 && c.sensors == ["ClamAV", "Health"]);
        assert!(h.told().await.is_empty());
    }
}

#[tokio::test]
async fn weak_events_need_a_second_sensor_within_the_hour() {
    for st in states().await {
        let h = Host::new(&st).await;
        let other = Host::new(&st).await;
        let t = now_ms();
        let drift = |k: &str| alarm(cases::INTEGRITY, 3, false, k);
        h.send(t, weak("w")).await;
        h.send(t + 1, weak("w2")).await;
        other.send(t + 2, drift("d")).await;
        h.send(t + 61 * MIN, drift("late")).await;
        assert!(h.cases().await.is_empty() && other.cases().await.is_empty());
        h.send(t + 90 * MIN, weak("w3")).await;
        let c = h.cases().await.remove(0);
        assert!(c.strong && c.sensors == ["Falco", "Integrity"]);
        assert_eq!(c.first_at, t + 61 * MIN);
        assert_eq!(st.db.case_events(&c.id).await.expect("e").len(), 2);
        assert_eq!(h.told().await, ["Falco+Integrity"]);
        assert!(other.cases().await.is_empty());
    }
}

#[tokio::test]
async fn a_flood_stays_within_its_limits_and_still_alerts() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        h.send(t, malware("m")).await;
        for i in 0..cases::PER_SENSOR + 5 {
            h.send(t + i, weak(&format!("rule {i}"))).await;
        }
        h.send(t + 100, canary("/x")).await;
        let c = h.cases().await.remove(0);
        assert!(c.incomplete);
        let e = st.db.case_events(&c.id).await.expect("events");
        assert_eq!(e.len() as i64, cases::PER_SENSOR + 2);
        assert!(e.iter().any(|e| e.sensor == "Canary"), "others still fit");
        // Weak events leave room for the same sensor's worst, though the case is at 5 already.
        let worst = |key: &str| alarm(cases::FALCO, 5, true, key);
        h.send(t + 101, worst("critical")).await;
        h.send(t + 102, weak("one more")).await;
        let e = st.db.case_events(&c.id).await.expect("events");
        assert_eq!(e.len() as i64, cases::PER_SENSOR + 3);
        assert!(e.iter().any(|e| e.sensor == "Falco" && e.severity == 5));
        // The worst have a limit too, and use up the weak ones' room.
        for i in 0..cases::PER_SENSOR + 5 {
            h.send(t + 200 + i, worst(&format!("critical {i}"))).await;
        }
        let e = st.db.case_events(&c.id).await.expect("events");
        assert_eq!(e.len() as i64, 2 * cases::PER_SENSOR + 2);

        // The same before there is a case.
        let h = Host::new(&st).await;
        for i in 0..cases::PER_SENSOR + 5 {
            h.send(t + i, weak(&format!("rule {i}"))).await;
        }
        h.send(t + 100, alarm(cases::FALCO, 4, false, "error"))
            .await;
        h.send(t + 101, canary("/x")).await;
        let c = h.cases().await.remove(0);
        let e = st.db.case_events(&c.id).await.expect("events");
        assert_eq!(e.len() as i64, cases::PER_SENSOR + 2);
        assert!(e.iter().any(|e| e.severity == 4));

        // New cases per day.
        let h = Host::new(&st).await;
        for i in 0..cases::PER_DAY {
            h.send(t + i, canary(&format!("/{i}"))).await;
            h.close(&h.cases().await[0].id).await;
        }
        let n = h.cases().await.len();
        assert_eq!(n as i64, cases::PER_DAY);
        assert!(h.send(t + 50, canary("/more")).await.news);
        assert!(h.send(t + 51, malware("more")).await.news);
        h.send(t + 52, malware("again")).await;
        assert_eq!(h.cases().await.len(), n);
        assert_eq!(h.told().await, ["Canary+ClamAV"], "told of, once");
        let said = st.db.audit_by_action(cases::LIMIT_ACTION, 0).await;
        let said = said.expect("q");
        assert_eq!(said.iter().filter(|(_, d)| d.starts_with(&h.id)).count(), 1);
        // One host's limit is not another's, and it ends after a day.
        let other = Host::new(&st).await;
        other.send(t + 53, canary("/x")).await;
        assert_eq!(other.cases().await.len(), 1);
        h.send(t + DAY + HOUR, canary("/more")).await;
        assert_eq!(h.cases().await.len(), n + 1);
    }
}

#[tokio::test]
async fn closing_correcting_counting_and_pruning() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        h.send(t, malware("still there")).await;
        let c = h.cases().await.remove(0);
        h.close(&c.id).await;
        let closed = st.db.case(&c.id).await.expect("q").expect("case");
        assert!(closed.changed > c.changed && closed.closed_by.as_deref() == Some("op"));
        let fix = Closing {
            outcome: "real",
            evidence_enough: None,
            note: "n",
            by: "admin",
        };
        assert!(cases::close(&st, &c.id, &fix).await.expect("q"));
        let again = st.db.case(&c.id).await.expect("q").expect("case");
        assert_eq!(again.closed_at, closed.closed_at);
        assert_eq!(
            (again.outcome.as_deref(), again.evidence_enough),
            (Some("real"), None)
        );
        assert!(!cases::close(&st, "nope", &fix).await.expect("q"));
        // Closed is done: the same file found again is a new case.
        h.send(t + 1, malware("still there")).await;
        assert_eq!(st.db.count_cases(Some(&h.id)).await.expect("q"), (1, 1));
        for open in [true, false] {
            let f = CaseFilter {
                open: Some(open),
                host_id: Some(h.id.clone()),
            };
            let l = st.db.list_cases(&f, 0, 10).await.expect("q");
            assert!(l.len() == 1 && l[0].closed_at.is_none() == open);
        }
        assert_eq!(st.db.prune_cases(t - DAY).await.expect("prune"), 0);
        // Old ones go with their events (a server of its own: others share the external ones).
        let own = state(Db::open("sqlite::memory:", 1).await.expect("db"), &[]);
        let h = Host::new(&own).await;
        h.send(t - 10 * DAY, canary("/x")).await;
        let id = h.cases().await.remove(0).id;
        assert_eq!(own.db.prune_cases(t - DAY).await.expect("prune"), 1);
        assert!(own.db.case_events(&id).await.expect("q").is_empty());
    }
}

/// Two events at the same moment still make one case.
#[tokio::test]
async fn events_at_once_share_a_case() {
    for st in states().await {
        let h = Host::new(&st).await;
        let t = now_ms();
        let (a, b, c) = tokio::join!(
            h.send(t, canary("/a")),
            h.send(t, malware("m")),
            h.send(t, canary("/b"))
        );
        assert_eq!([a, b, c].iter().filter(|r| r.news).count(), 2);
        assert_eq!(h.cases().await.len(), 1);
        assert_eq!(h.told().await.len(), 1);
    }
}

async fn scan(st: &AppState, agent: i64, host: &str, kind: &str, found: &[(&str, &str)]) {
    let job = st
        .db
        .create_job(NewJob {
            kind,
            target: "/data",
            endpoint_id: None,
            schedule_id: None,
            agent_id: Some(agent),
            submitted_by: None,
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
    for (p, s) in found {
        o.detections.insert((*p).into(), vec![(*s).into()]);
    }
    palisade::scan::finish(st, &job, host, o).await;
}

#[tokio::test]
async fn only_malware_that_needs_a_look_opens_a_case() {
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    let st = state(db, &["--webhook-ignore-signatures", "PUA."]);
    let h = Host::new(&st).await;
    scan(&st, h.agent, &h.name, "UPLOAD", &[("a.exe", "Win.Trojan")]).await;
    scan(&st, h.agent, &h.name, "PATH", &[("/data/t", "PUA.Tool")]).await;
    assert!(h.cases().await.is_empty());
    scan(&st, h.agent, &h.name, "PATH", &[("/data/x", "Win.Trojan")]).await;
    let c = h.cases().await.remove(0);
    assert_eq!((c.severity, c.sensors.len()), (4, 1));
    // An upload of the same name joins as what it is: a file that was not on the host.
    for kind in ["UPLOAD", "APP"] {
        scan(&st, h.agent, &h.name, kind, &[("/data/x", "Win.Trojan")]).await;
    }
    let origins: Vec<Origin> = st
        .db
        .case_events(&c.id)
        .await
        .expect("events")
        .into_iter()
        .filter_map(|e| match e.fact {
            Some(Fact::Malware { origin, path, .. }) if path == "/data/x" => Some(origin),
            _ => None,
        })
        .collect();
    assert_eq!(origins, [Origin::Host, Origin::Upload, Origin::App]);
    // Acknowledged, and the case is closed: the nightly report of it stays quiet.
    let ids: Vec<i64> = st
        .db
        .list_detections(&Default::default(), 0, 10)
        .await
        .expect("q")
        .iter()
        .filter(|d| d.path == "/data/x")
        .map(|d| d.id)
        .collect();
    st.db
        .triage_detections(&ids, Some("acknowledged"), None, "op")
        .await
        .expect("triage");
    h.close(&c.id).await;
    scan(&st, h.agent, &h.name, "PATH", &[("/data/x", "Win.Trojan")]).await;
    assert_eq!(h.cases().await.len(), 1);
    scan(&st, h.agent, &h.name, "PATH", &[("/data/y", "Win.Trojan")]).await;
    assert_eq!(h.cases().await.len(), 2);
}

/// Bodies of the webhook calls that arrive here.
async fn receiver() -> (u16, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = l.local_addr().expect("addr").port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let tx = tx.clone();
            tokio::spawn(async move {
                let (mut buf, mut b) = (Vec::new(), [0u8; 4096]);
                while !buf.ends_with(b"}") {
                    match s.read(&mut b).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                    .await;
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
            });
        }
    });
    (port, rx)
}

#[tokio::test]
async fn the_falco_throttle_lets_news_through() {
    let (port, mut rx) = receiver().await;
    let url = format!("http://127.0.0.1:{port}/hook");
    let args = ["--webhook-url", &url, "--webhook-allow-private"];
    let st = state(Db::open("sqlite::memory:", 1).await.expect("db"), &args);
    palisade::webhook::spawn(st.clone());
    let h = Host::new(&st).await;
    let shell = || falco::Alert {
        at: now_ms(),
        priority: "critical".into(),
        rule: "Shell in container".into(),
        output: "o".into(),
        container: None,
    };
    let send = |a| falco::record(&st, Some(h.agent), &h.name, vec![a]);
    send(shell()).await;
    send(shell()).await; // held back: nothing new
    h.close(&h.cases().await[0].id).await;
    send(shell()).await; // a new case
    let mut got = 0;
    while let Ok(Some(b)) = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv()).await
    {
        assert!(b.contains("falco.alert"), "{b}");
        got += 1;
    }
    assert_eq!(got, 2);
    assert_eq!(h.cases().await.len(), 2);
}

#[tokio::test]
async fn faults_belong_to_the_host_they_name() {
    let st = state(Db::open("sqlite::memory:", 1).await.expect("db"), &[]);
    let h = Host::new(&st).await;
    let key = format!("agent_clamd:{}", h.agent);
    let ep = "clamd:default";
    cases::health(&st, "health.agent_offline", "agent:1", &h.name, "d").await;
    cases::health(&st, "health.clamd_up", &key, &h.name, "d").await;
    assert_eq!(st.db.count_cases(None).await.expect("q"), (0, 0));
    cases::health(&st, "health.clamd_down", &key, &h.name, "d").await;
    cases::health(&st, "health.clamd_down", ep, "default", "d").await;
    assert_eq!(h.cases().await.len(), 1);
    assert_eq!(st.db.count_cases(None).await.expect("q"), (2, 0));
}

#[tokio::test]
async fn a_fresh_ubuntu_opens_no_case_but_a_firewall_switched_off_does() {
    let st = state(Db::open("sqlite::memory:", 1).await.expect("db"), &[]);
    let h = Host::new(&st).await;
    let check = async |ufw: &str, alert: &str, at: i64| {
        let raw = format!(
            "Palisade drift check t\nfile /etc/sudoers\taa\nfirewall ufw\t{ufw}\n{alert}Palisade drift check done\n"
        );
        palisade::drift::record(&st, Some(h.agent), &h.name, &raw, at).await;
        h.cases().await.len()
    };
    let off = "! ufw's service is active but ufw itself is off (ENABLED=no in /etc/ufw/ufw.conf)\n";
    let (no, yes) = ("enabled=no service=active", "enabled=yes service=active");
    let t = now_ms();
    assert_eq!(check(no, off, t).await, 0, "first check");
    assert_eq!(check(no, off, t + 1).await, 0, "second check");
    assert_eq!(check(yes, "", t + 2).await, 0, "switched on");
    assert_eq!(check(no, off, t + 3).await, 1, "switched off");
}

#[tokio::test]
async fn the_pages_show_and_close_cases() {
    let st = state(Db::open("sqlite::memory:", 1).await.expect("db"), &[]);
    let app = router(st.clone(), &st.cfg);
    let h = Host::new(&st).await;
    cases::canary(
        &st,
        Some(h.agent),
        &h.name,
        "/srv/<b>x",
        "opened by /bin/cat (uid 0, pid 7)",
        None,
    )
    .await;
    cases::canary(
        &st,
        Some(h.agent),
        &h.name,
        "/srv/<b>x",
        "opened by /bin/cat (uid 0, pid 8)",
        None,
    )
    .await;
    let id = h.cases().await.remove(0).id;
    let hash = palisade::auth::password::hash("correct horse battery staple 42").expect("hash");
    let mut who = Vec::new();
    for (n, r) in [("op", Role::Operator), ("view", Role::Viewer)] {
        let u = st.db.create_user(n, &hash, r, false).await.expect("user");
        let (raw, s) = st
            .db
            .create_session(&u.id, 3_600_000, None, None)
            .await
            .expect("session");
        who.push((format!("palisade_session={raw}"), s.csrf_token));
    }
    let call = |method: &'static str, uri: String, cookie: String, body: String| {
        let app = app.clone();
        async move {
            let r = Request::builder()
                .method(method)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body))
                .expect("req");
            let r = app.oneshot(r).await.expect("res");
            let s = r.status();
            let b = axum::body::to_bytes(r.into_body(), 1 << 20)
                .await
                .expect("b");
            (s, String::from_utf8_lossy(&b).into_owned())
        }
    };
    let (op, csrf) = who[0].clone();
    let one = format!("/cases/{id}");
    let get = |uri: &str, c: &str| call("GET", uri.to_owned(), c.to_owned(), String::new());
    let post = |c: &str, b: String| call("POST", one.clone(), c.to_owned(), b);

    let (s, html) = get("/cases", &op).await;
    assert!(s == StatusCode::OK && html.contains(&one) && html.contains(&h.name));
    let (s, html) = get(&one, &op).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("/bin/cat") && html.contains("2×"), "{html}");
    assert!(!html.contains("<b>x") && html.contains(&h.id));
    let (_, html) = get(&format!("/hosts/{}", h.agent), &op).await;
    assert!(html.contains(&h.id) && html.contains("Open cases:"));
    assert_eq!(get("/cases/nope", &op).await.0, StatusCode::NOT_FOUND);

    // A viewer sees and changes nothing; neither does a forged or half-filled form.
    let (view, vcsrf) = who[1].clone();
    for uri in ["/cases", one.as_str()] {
        assert_eq!(get(uri, &view).await.0, StatusCode::FORBIDDEN);
    }
    let real = |t: &str| format!("_csrf={t}&outcome=real&enough=no&note=stolen+key");
    assert_eq!(post(&view, real(&vcsrf)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(post(&op, real("x")).await.0, StatusCode::FORBIDDEN);
    post(&op, format!("_csrf={csrf}&outcome=fine")).await;
    assert!(h.cases().await[0].closed_at.is_none());

    assert_eq!(post(&op, real(&csrf)).await.0, StatusCode::SEE_OTHER);
    let c = h.cases().await.remove(0);
    assert_eq!(c.closed_by.as_deref(), Some("op"));
    assert_eq!(
        (c.outcome.as_deref(), c.evidence_enough),
        (Some("real"), Some(false))
    );
    let (_, html) = get(&one, &op).await;
    assert!(html.contains("stolen key") && html.contains("Correct the verdict"));
    let log = st.db.audit_by_action("CASE_CLOSED", 0).await.expect("q");
    assert_eq!(log.len(), 1);
    let (_, html) = get("/cases", &op).await;
    assert!(!html.contains(&one), "closed ones are under Closed");
}

#[tokio::test]
async fn a_drift_run_waits_when_the_last_one_cannot_be_read() {
    let st = state(Db::open("sqlite::memory:", 1).await.expect("db"), &[]);
    let h = Host::new(&st).await;
    let run = |ufw: &str| {
        format!("Palisade drift check t\nfirewall ufw\t{ufw}\nPalisade drift check done\n")
    };
    let (no, yes) = ("enabled=no service=active", "enabled=yes service=active");
    let sql = async |q: &'static str| {
        sqlx::query(q).execute(st.db.pool()).await.expect("sql");
    };
    let t = now_ms();
    for (i, v) in [no, yes].iter().enumerate() {
        let at = t + i64::try_from(i).expect("small");
        palisade::drift::record(&st, Some(h.agent), &h.name, &run(v), at).await;
    }
    sql("ALTER TABLE integrity_reports RENAME TO away").await;
    palisade::drift::record(&st, Some(h.agent), &h.name, &run(no), t + 2).await;
    sql("ALTER TABLE away RENAME TO integrity_reports").await;
    assert_eq!(h.cases().await.len(), 0);
    // Not lost: the next run still knows that it was on.
    palisade::drift::record(&st, Some(h.agent), &h.name, &run(no), t + 3).await;
    assert_eq!(h.cases().await.len(), 1);
}
