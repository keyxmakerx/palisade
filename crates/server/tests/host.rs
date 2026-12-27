//! Palisade against a real host: systemd, polkit, nftables, Docker, gVisor, CrowdSec, AIDE and rkhunter.
//!
//! These change the machine they run on, so they are ignored by default and run only on the
//! throwaway VMs of .github/workflows/host-checks.yml, as the `palisade` user, one at a time.
//! That workflow runs host-setup, adds the `visitor` network namespace, lets `palisade` use
//! sudo and builds the two images named below. Every credential is made here and never printed.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use clap::Parser;
use palisade::app::AppState;
use palisade::banset::{self, Change, HostSets, Listing, Net};
use palisade::config::Cli;
use palisade::db::Db;
use palisade::db::honeytokens::NewHoneytoken;
use palisade::firewall::{self, Proto, Rule};
use palisade::hostchecks;
use palisade::install::{Cred, Form, Plan};
use palisade::integrity::{self, Report};
use palisade::response::{self as engine, Act, Mode, Source, Trip};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// This host as the visitor reaches it, over a veth pair.
const HOST4: &str = "10.99.0.1";
const HOST6: &str = "[fd00:99::1]";
/// The visitor's address on that link, a private one.
const LAN: &str = "10.99.0.2";
const V4: &str = "203.0.113.9";
const V4_OTHER: &str = "203.0.113.10";
const V6: &str = "2001:db8:7:8::9";
const V6_SAME_64: &str = "2001:db8:7:8::a";
const V6_OTHER_64: &str = "2001:db8:7:9::9";
const V6_NET: &str = "2001:db8:7:8::/64";

/// Answered by this process (input hook) and by a container's published port (forward hook).
const HOST_PORT: u16 = 18480;
const DOCKER_PORT: u16 = 18481;
const SERVER_PORT: u16 = 18443;
const DECOY_PORT: u16 = 8081;

const SERVER_IMAGE: &str = "ghcr.io/keyxmakerx/palisade:latest";
const DECOY_IMAGE: &str = "ghcr.io/keyxmakerx/palisade-decoy:latest";

// ---- the host ----

fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let o = Command::new(cmd).args(args).output().expect(cmd);
    let mut out = String::from_utf8_lossy(&o.stdout).into_owned();
    if !o.status.success() {
        out.push_str(&String::from_utf8_lossy(&o.stderr));
    }
    (o.status.success(), out)
}

fn sudo(args: &[&str]) -> (bool, String) {
    let mut a = vec!["-n"];
    a.extend_from_slice(args);
    run("sudo", &a)
}

fn must(args: &[&str]) -> String {
    let (ok, out) = sudo(args);
    assert!(ok, "{} {}: {out}", args[0], args.get(1).unwrap_or(&""));
    out
}

/// What containers with the system bus get under security_opt: our own profile where host-setup
/// could load it, as on every Ubuntu.
fn apparmor() -> &'static str {
    let loaded = "grep -qs '^palisade-container ' /sys/kernel/security/apparmor/profiles";
    if sudo(&["sh", "-c", loaded]).0 {
        "apparmor=palisade-container"
    } else {
        "apparmor=unconfined"
    }
}

fn table(name: &str) -> bool {
    sudo(&["nft", "list", "table", "inet", name]).0
}

/// Whether the visitor gets an HTTP answer from `url` when it comes from `from`.
fn reaches(from: &str, url: &str) -> bool {
    let (ok, _) = sudo(&[
        "ip",
        "netns",
        "exec",
        "visitor",
        "curl",
        "-gsk",
        "-o",
        "/dev/null",
        "-m",
        "3",
        "--interface",
        from,
        url,
    ]);
    ok
}

fn urls(from: &str) -> [String; 2] {
    let host = if from.contains(':') { HOST6 } else { HOST4 };
    [HOST_PORT, DOCKER_PORT].map(|p| format!("http://{host}:{p}/"))
}

/// `from` is let through to, or kept from, both the host's own port and the Docker one.
#[track_caller]
fn expect(from: &str, open: bool, why: &str) {
    for u in urls(from) {
        assert_eq!(reaches(from, &u), open, "{from} to {u}: {why}");
    }
}

async fn until<F: Future<Output = bool>>(what: &str, secs: u64, mut f: impl FnMut() -> F) {
    let began = Instant::now();
    while !f().await {
        assert!(
            began.elapsed() < Duration::from_secs(secs),
            "waited {secs} s: {what}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Something that answers on the host itself, and the same behind a published port.
async fn listeners() {
    let l = tokio::net::TcpListener::bind(("::", HOST_PORT))
        .await
        .expect("listen");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    sudo(&["docker", "rm", "-f", "hc-web"]);
    let publish = format!("{DOCKER_PORT}:80");
    must(&[
        "docker",
        "run",
        "-d",
        "--name",
        "hc-web",
        "--network",
        "hostcheck",
        "-p",
        &publish,
        "busybox:latest",
        "httpd",
        "-f",
        "-p",
        "80",
    ]);
    until("the published port answers", 20, || async {
        urls(V4)
            .iter()
            .chain(&urls(V6))
            .all(|u| reaches(if u.contains('[') { V6 } else { V4 }, u))
    })
    .await;
}

/// No blocks and no plan, whatever an earlier check left.
fn clean() {
    for t in ["palisade", "palisade_ban"] {
        sudo(&["nft", "delete", "table", "inet", t]);
    }
    assert_eq!(run("id", &["-un"]).1.trim(), "palisade", "run as palisade");
}

fn dir() -> &'static Path {
    firewall::dir()
}

fn net(s: &str) -> Net {
    Net::parse(s).expect("net")
}

async fn change(changes: &[(&str, u32)]) -> Listing {
    let c: Vec<Change> = changes
        .iter()
        .map(|(n, secs)| Change {
            net: net(n),
            secs: *secs,
        })
        .collect();
    banset::run(dir(), &c)
        .await
        .unwrap_or_else(|e| panic!("the ban unit: {}", e.message()))
}

// ---- Palisade ----

async fn state(extra: &[&str]) -> Arc<AppState> {
    let mut args = vec![
        "palisade",
        "--clamd-endpoint",
        "tcp://127.0.0.1:1",
        "--scan-roots",
        "/tmp",
    ];
    args.extend_from_slice(extra);
    let cli = Cli::parse_from(args);
    let db = Db::open("sqlite::memory:", 1).await.expect("db");
    Arc::new(AppState::new(cli.config, db))
}

/// What 14 days of simulate and a passkey lead to.
async fn go_live(st: &AppState, tier1: Act) {
    let mut cfg = engine::config(st).await;
    cfg.mode = Mode::Live;
    cfg.tier1 = tier1;
    engine::save(st, &cfg, None).await.expect("save");
}

fn trip(ip: &str) -> Trip {
    Trip {
        source: Source::Honeytoken,
        source_id: palisade::db::new_id(),
        decoy_id: None,
        agent_id: None,
        label: "host check".into(),
        ip: ip.parse::<IpAddr>().expect("ip"),
        tier: 1,
    }
}

async fn block(st: &Arc<AppState>, ip: &str, via: &str) -> palisade::db::response::Decision {
    let id = engine::process(st, trip(ip)).await.expect("a decision");
    let d = st.db.decision(&id).await.expect("q").expect("row");
    assert_eq!(d.outcome, "applied", "{ip}: {:?}", d.reason);
    assert_eq!(d.via.as_deref(), Some(via), "{ip}: {:?}", d.reason);
    d
}

fn secret_file(path: &Path, body: &str) {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .and_then(|mut f| f.write_all(body.as_bytes()))
        .expect("secret file");
}

/// A container's log for a failed check, without any line that could hold a secret.
fn log_of(name: &str) -> String {
    let (_, out) = sudo(&["sh", "-c", &format!("docker logs --tail 80 {name} 2>&1")]);
    out.lines()
        .filter(|l| {
            let l = l.to_lowercase();
            !["password", "token", "secret"]
                .iter()
                .any(|w| l.contains(w))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The real server image on this host's network, with a database prepared first. It gets no
/// firewall folder, like a server on another machine.
struct Server {
    st: Arc<AppState>,
    data: PathBuf,
}

impl Server {
    async fn prepare(name: &str) -> Self {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let data = std::env::temp_dir().join(format!("hc-{name}-{}", palisade::db::new_id()));
        std::fs::create_dir(&data).expect("data");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let cli = Cli::parse_from([
            "palisade",
            "--clamd-endpoint",
            "tcp://127.0.0.1:1",
            "--scan-roots",
            "/tmp",
            "--data-dir",
            data.to_str().expect("path"),
            // As the container is started, so codes made here carry its fingerprint.
            "--tls-self-signed",
        ]);
        let db = Db::open(&cli.config.database_url().expect("url"), 2)
            .await
            .expect("db");
        let st = Arc::new(AppState::new(cli.config, db));
        st.sealer.prepare(&st.db, &data, false).await.expect("key");
        Self { st, data }
    }

    /// Start it and return its certificate's fingerprint.
    async fn start(&self) -> String {
        sudo(&["docker", "rm", "-f", "hc-server"]);
        let mount = format!("{}:/app/data", self.data.display());
        let listen = format!("LISTEN_ADDR=[::]:{SERVER_PORT}");
        must(&[
            "docker",
            "run",
            "-d",
            "--name",
            "hc-server",
            "--network",
            "host",
            "--read-only",
            "--tmpfs",
            "/tmp",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "-v",
            &mount,
            "-e",
            &listen,
            "-e",
            "HEALTH_PORT=18444",
            "-e",
            "TLS_SELF_SIGNED=true",
            "-e",
            "SCAN_ROOTS=/tmp",
            "-e",
            "CLAMD_ENDPOINT=tcp://127.0.0.1:1",
            "-e",
            "UPDATE_CHECK=false",
            SERVER_IMAGE,
        ]);
        let url = format!("https://{HOST4}:{SERVER_PORT}/healthz");
        let began = Instant::now();
        while !reaches(LAN, &url) {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "the server did not start:\n{}",
                log_of("hc-server")
            );
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        palisade::tls::fingerprint(&self.data.join("tls/cert.pem")).expect("fingerprint")
    }
}

// ---- the checks ----

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a1_the_ban_unit_blocks_lists_and_lifts() {
    clean();
    listeners().await;
    for a in [V4, V4_OTHER, V6, V6_SAME_64, V6_OTHER_64] {
        expect(a, true, "before any block");
    }

    // One IPv4 address, and only that.
    let l = change(&[(V4, 3600)]).await;
    assert!(l.holds(net(V4)), "{l:?}");
    let left = l.held[0].left.expect("a time");
    assert!((3590..=3600).contains(&left), "{left}");
    expect(V4, false, "blocked");
    expect(V4_OTHER, true, "not the blocked address");
    assert!(change(&[(V4, 0)]).await.held.is_empty());
    expect(V4, true, "lifted");

    // One IPv6 address, then its whole /64.
    assert!(change(&[(V6, 3600)]).await.holds(net(V6)));
    expect(V6, false, "blocked");
    expect(V6_SAME_64, true, "only one address is blocked");
    let l = change(&[(V6, 0), (V6_NET, 3600)]).await;
    assert_eq!(l.held.len(), 1, "{l:?}");
    assert!(l.holds(net(V6_NET)) && l.rules_ok, "{l:?}");
    expect(V6, false, "its /64 is blocked");
    expect(V6_SAME_64, false, "its /64 is blocked");
    expect(V6_OTHER_64, true, "another /64");

    // A list only reads, and names everything.
    let l = change(&[(V4, 600)]).await;
    assert_eq!(change(&[]).await.held.len(), l.held.len());
    assert!(change(&[(V4, 0), (V6_NET, 0)]).await.held.is_empty());
    for a in [V4, V6, V6_SAME_64] {
        expect(a, true, "all lifted");
    }

    // The kernel lets go by itself.
    change(&[(V4, 60)]).await;
    expect(V4, false, "blocked for a minute");
    tokio::time::sleep(Duration::from_secs(62)).await;
    expect(V4, true, "the minute is over");
    assert!(change(&[]).await.held.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a2_many_starts_in_a_row_are_not_held_back() {
    clean();
    let began = Instant::now();
    for i in 0..engine::MAX_ACTIVE {
        let a = format!("198.51.100.{i}");
        assert!(change(&[(&a, 3600)]).await.holds(net(&a)), "start {i}");
    }
    let took = began.elapsed();
    println!("{} starts in {took:?}", engine::MAX_ACTIVE);
    assert_eq!(change(&[]).await.held.len(), engine::MAX_ACTIVE);
    assert!(
        took < Duration::from_secs(60),
        "systemd held the starts back"
    );
    clean();
}

fn fw_status() -> String {
    std::fs::read_to_string(dir().join("status")).unwrap_or_default()
}

fn plan(allow: &str) -> Vec<Rule> {
    [(HOST_PORT, false), (DOCKER_PORT, true)]
        .map(|(port, docker)| Rule {
            port,
            proto: Proto::Tcp,
            // Its `add` is part of an address, not an nft command.
            allow: vec![allow.to_owned(), "2001:db8:add::add".to_owned()],
            docker,
        })
        .to_vec()
}

async fn load(rules: Vec<Rule>) -> String {
    let hash = firewall::apply(dir(), rules)
        .await
        .unwrap_or_else(|e| panic!("apply: {}", e.message));
    let h = &hash;
    until("the plan is loaded", 20, || async move {
        firewall::waiting(dir(), h)
    })
    .await;
    hash
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a3_a_plan_applies_and_rolls_back_unconfirmed() {
    clean();
    listeners().await;
    let raw = firewall::snapshot(dir())
        .await
        .unwrap_or_else(|e| panic!("snapshot: {}", e.message));
    let s = firewall::parse(&raw);
    assert_eq!(s.backend(), "nftables", "{:?}", s.backend());
    assert!(s.listening.iter().any(|l| l.port == HOST_PORT));
    assert!(
        s.listening
            .iter()
            .any(|l| l.port == DOCKER_PORT && firewall::is_docker(l))
    );

    // Not confirmed: in force while it waits, then gone.
    load(plan(V4_OTHER)).await;
    expect(V4, false, "not in the plan's list");
    expect(V6, false, "not in the plan's list");
    expect(V4_OTHER, true, "in the plan's list");
    until("the plan is rolled back", 120, || async {
        fw_status().starts_with("rolled_back ")
    })
    .await;
    assert!(!table("palisade"), "nothing was there before the plan");
    expect(V4, true, "rolled back");

    // Confirmed: it stays.
    let hash = load(plan(V4_OTHER)).await;
    firewall::confirm(dir(), &hash);
    until("the plan is confirmed", 20, || async {
        fw_status().starts_with("applied ")
    })
    .await;
    expect(V4, false, "confirmed plan");

    // The next one is not, so the confirmed one comes back.
    load(plan(V4)).await;
    expect(V4, true, "the second plan lets it in");
    until("the second plan is rolled back", 120, || async {
        fw_status().starts_with("rolled_back ")
    })
    .await;
    expect(V4, false, "back to the confirmed plan");
    expect(V4_OTHER, true, "back to the confirmed plan");

    firewall::remove()
        .await
        .unwrap_or_else(|e| panic!("remove: {}", e.message));
    until("the plan is removed", 20, || async { !table("palisade") }).await;
    expect(V4, true, "removed");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a4_the_drift_check_puts_a_removed_block_back() {
    clean();
    listeners().await;
    let st = state(&[]).await;
    go_live(&st, Act::Local).await;
    let d4 = block(&st, V4, "nft").await;
    let d6 = block(&st, V6, "nft").await;
    assert_eq!(d6.scope.as_deref(), Some(V6_NET));
    expect(V4, false, "blocked by the engine");
    expect(V6_SAME_64, false, "its /64 is blocked by the engine");
    let sets = HostSets(dir().to_path_buf());
    let none = engine::check_here(&st, &sets).await.expect("check");
    assert!(none.is_empty(), "{}", none.summary());

    // Someone removes one block, then the rules, then the whole table (as a reboot does).
    must(&[
        "nft",
        "delete",
        "element",
        "inet",
        "palisade_ban",
        "v4",
        "{",
        V4,
        "}",
    ]);
    expect(V4, true, "removed by hand");
    let d = engine::check_here(&st, &sets).await.expect("check");
    assert_eq!(d.missing, vec![net(V4)]);
    expect(V4, false, "put back");

    must(&["nft", "flush", "chain", "inet", "palisade_ban", "input"]);
    must(&["nft", "flush", "chain", "inet", "palisade_ban", "forward"]);
    expect(V4, true, "the rules are gone");
    assert!(engine::check_here(&st, &sets).await.expect("check").rules);
    expect(V4, false, "the rules are back");

    must(&["nft", "delete", "table", "inet", "palisade_ban"]);
    expect(V6, true, "the table is gone");
    let d = engine::check_here(&st, &sets).await.expect("check");
    assert_eq!(d.missing.len(), 2, "{}", d.summary());
    expect(V4, false, "the table is back");
    expect(V6, false, "the table is back");

    // An entry nobody decided goes, and undo lifts for good.
    change(&[(V4_OTHER, 3600)]).await;
    let d = engine::check_here(&st, &sets).await.expect("check");
    assert_eq!(d.extra, vec![net(V4_OTHER)]);
    for d in [&d4, &d6] {
        engine::undo(&st, d, "admin").await.expect("undo");
    }
    let d = engine::check_here(&st, &sets).await.expect("check");
    assert!(d.is_empty(), "{}", d.summary());
    for a in [V4, V4_OTHER, V6] {
        expect(a, true, "undone");
    }
    clean();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a5_the_decoy_runs_under_gvisor() {
    clean();
    let srv = Server::prepare("decoy").await;
    let id = palisade::db::new_id();
    let sealed = palisade::decoyd::seal_seed(&srv.st, &id, &palisade::decoyd::new_seed());
    let token = srv
        .st
        .db
        .create_decoy_service(&id, "host-check", None, &sealed.expect("seal"), "admin")
        .await
        .expect("decoy");
    srv.st.db.set_decoy_enabled(&id, true).await.expect("on");
    let fp = srv.start().await;

    // As docs/DECOY-SERVICE.md says, with the compose file it gives.
    let w = srv.data.join("compose");
    std::fs::create_dir(&w).expect("dir");
    let script = must(&["docker", "run", "--rm", DECOY_IMAGE, "preflight-script"]);
    std::fs::write(w.join("decoy-preflight.sh"), script).expect("script");
    let path = w.join("decoy-preflight.sh");
    let facts = must(&["sh", path.to_str().expect("path")]);
    println!("preflight: {facts}");
    let v: serde_json::Value = serde_json::from_str(&facts).expect("preflight is JSON");
    assert_eq!(v["facts"]["runsc_runtime"], true);
    assert_eq!(v["facts"]["directfs_off"], true);
    assert_eq!(v["facts"]["sandbox_ok"], true, "the probes did not run");
    for k in ["idle_pct", "req_ms", "file_us"] {
        assert!(v["facts"][k].is_number(), "{k} was not measured");
    }
    std::fs::write(w.join("preflight.json"), &facts).expect("facts");
    secret_file(&w.join("decoy_token"), &token);
    let compose = include_str!("../../../docker-compose.decoy.yml")
        .replace(
            "https://100.82.0.5:8080",
            &format!("https://{HOST4}:{SERVER_PORT}"),
        )
        .replace("AB:CD:EF:...", &fp);
    assert!(compose.contains(&fp) && compose.contains("runtime: runsc"));
    let file = w.join("docker-compose.decoy.yml");
    std::fs::write(&file, compose).expect("compose");
    let file = file.to_str().expect("path");
    must(&["docker", "compose", "-f", file, "up", "-d"]);

    // What gVisor shows of the routes: decoyd reads its gateway there.
    for net in ["bridge", "hostcheck"] {
        let route = must(&[
            "docker",
            "run",
            "--rm",
            "--runtime",
            "runsc",
            "--network",
            net,
            "busybox:latest",
            "sh",
            "-c",
            "for f in route ipv6_route; do echo \"/proc/net/$f:\"; cat /proc/net/$f 2>&1; done; echo 'ip route:'; ip route 2>&1; true",
        ]);
        println!("under runsc, network {net}:\n{route}");
    }

    let url = format!("http://{HOST4}:{DECOY_PORT}/");
    let began = Instant::now();
    while !reaches(LAN, &url) {
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "the decoy does not answer:\n{}",
            log_of("palisade-decoy")
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(!reaches(V4, &url), "LAN only");
    must(&[
        "docker",
        "exec",
        "palisade-decoy",
        "/app/decoyd",
        "healthcheck",
    ]);
    let (st, url) = (&srv.st, format!("{url}.env"));
    assert!(reaches(LAN, &url), "bait");
    until("Palisade hears who took the bait", 60, || async {
        let ev = st.db.recent_decoy_events(50).await.expect("events");
        ev.iter()
            .any(|e| e.ip == LAN && e.path.as_deref() == Some("/.env"))
    })
    .await;
    let svc = st.db.decoy_service(&id).await.expect("q").expect("svc");
    println!(
        "verdict {:?}, runtime {:?}, kernel {:?}, no_gateway {}, hidden {}",
        svc.verdict, svc.runtime, svc.kernel, svc.no_gateway, svc.hidden
    );
    println!("decoyd's log:\n{}", log_of("palisade-decoy"));
    assert_eq!(svc.runtime.as_deref(), Some("gvisor"));
    must(&["docker", "compose", "-f", file, "down"]);
    must(&["docker", "rm", "-f", "hc-server"]);
}

/// Values with an active decision, as CrowdSec's own tool lists them.
fn cscli() -> Vec<String> {
    let raw = must(&[
        "docker",
        "exec",
        "hc-crowdsec",
        "cscli",
        "decisions",
        "list",
        "-o",
        "json",
    ]);
    let v: serde_json::Value = serde_json::from_str(&raw).expect("cscli prints JSON");
    v.as_array()
        .into_iter()
        .flatten()
        .flat_map(|a| a["decisions"].as_array().into_iter().flatten())
        .filter_map(|d| d["value"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a6_crowdsec_takes_and_drops_bans() {
    clean();
    // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
    let w = std::env::temp_dir().join(format!("hc-crowdsec-{}", palisade::db::new_id()));
    std::fs::create_dir(&w).expect("dir");
    let pass: String = palisade::decoyd::new_seed()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let (env, file) = (w.join("env"), w.join("password"));
    secret_file(
        &env,
        &format!("AGENT_USERNAME=palisade\nAGENT_PASSWORD={pass}\n"),
    );
    secret_file(&file, &pass);
    sudo(&["docker", "rm", "-f", "hc-crowdsec"]);
    must(&[
        "docker",
        "run",
        "-d",
        "--name",
        "hc-crowdsec",
        "-p",
        "127.0.0.1:18482:8080",
        "-e",
        "DISABLE_ONLINE_API=true",
        "-v",
        "/var/lib/crowdsec/data", // it exits without a volume here
        "--env-file",
        env.to_str().expect("path"),
        "crowdsecurity/crowdsec:latest",
    ]);
    let st = state(&[
        "--crowdsec-lapi-url",
        "http://127.0.0.1:18482",
        "--crowdsec-password-file",
        file.to_str().expect("path"),
        "--crowdsec-read-only",
        "false",
        "--advanced-features",
    ])
    .await;
    let began = Instant::now();
    loop {
        st.crowdsec.refresh(true).await;
        let s = st.crowdsec.status();
        if s.up {
            break;
        }
        assert!(
            began.elapsed() < Duration::from_secs(180),
            "CrowdSec does not let Palisade in: {:?}\n{}",
            s.error,
            log_of("hc-crowdsec")
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // By hand, as the CrowdSec page does.
    for v in ["198.51.100.7", "2001:db8:5:6::/64"] {
        let b = palisade::crowdsec::check_ban(v, "ban", "4h", "host check", None).expect("ban");
        st.crowdsec.ban(&b, "admin").await.expect("ban");
        assert_eq!(cscli(), [v]);
        st.crowdsec.refresh(false).await;
        assert!(st.crowdsec.active().iter().any(|d| d.value == v), "{v}");
        assert_eq!(st.crowdsec.unban_value(v).await.expect("unban"), 1, "{v}");
        assert!(cscli().is_empty(), "{v}");
    }

    // By the engine, fleet-wide, and undone.
    go_live(&st, Act::Fleet).await;
    let mut made = Vec::new();
    for a in [V4, V6] {
        made.push(block(&st, a, "nft+crowdsec").await);
    }
    let mut have = cscli();
    have.sort();
    assert_eq!(have, [V6_NET, V4]);
    for d in &made {
        engine::undo(&st, d, "admin").await.expect("undo");
    }
    assert!(cscli().is_empty());
    assert!(change(&[]).await.held.is_empty());
    must(&["docker", "rm", "-f", "hc-crowdsec"]);
    clean();
}

/// The lines of the Connect page: Palisade's network reaches a CrowdSec on 127.0.0.1, others don't.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a8_only_palisades_network_reaches_crowdsec_on_the_host() {
    const PORT: u16 = 18483;
    let l = tokio::net::TcpListener::bind(("127.0.0.1", PORT))
        .await
        .expect("listen");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await;
            let r = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = s.write_all(r).await;
        }
    });
    let inspect = |what: &str| {
        let f = format!("{{{{range .IPAM.Config}}}}{{{{.{what}}}}} {{{{end}}}}");
        let all = must(&["docker", "network", "inspect", "bridge", "-f", &f]);
        all.split_whitespace()
            .find(|a| !a.contains(':'))
            .map(str::to_owned)
    };
    // Docker leaves the gateway out when it chose the address itself.
    let subnet = inspect("Subnet").expect("a subnet");
    let gateway = inspect("Gateway").unwrap_or_else(|| "172.17.0.1".into());
    let f = palisade::crowdsec::Forward::new(gateway.parse().expect("IPv4"), &subnet, PORT);
    let from = |network: &str| {
        let url = format!("{}/", f.url);
        let run = [
            "docker",
            "run",
            "--rm",
            "--network",
            network,
            "busybox",
            "timeout",
            "8",
            "wget",
            "-qO-",
            "-T",
            "5",
            &url,
        ];
        sudo(&run)
    };
    // What systemd and SELinux say when it fails.
    let words = || {
        let said = "journalctl -u 'crowdsec-for-docker.*' -n 30 --no-pager
            { ausearch -m avc -ts recent || journalctl -k; } 2>/dev/null | grep -i avc | tail -n 20
            p=$(systemctl show -p MainPID --value crowdsec-for-docker.service)
            ps -Z -o user,args -p \"$p\"; grep -E 'NoNewPrivs|CapBnd' \"/proc/$p/status\"
            getsebool systemd_socket_proxyd_bind_any systemd_socket_proxyd_connect_any 2>/dev/null";
        sudo(&["sh", "-c", said]).1
    };
    assert!(!from("bridge").0, "nothing listens there yet");
    // Twice: it is safe to repeat.
    for _ in 0..2 {
        let (ok, out) = install(&f.script, &[]);
        assert!(ok, "{out}\n{}", words());
        let (ok, out) = from("bridge");
        assert!(ok && out == "ok", "{out}\n{}", words());
    }
    assert!(!from("hostcheck").0, "another Docker network");
    // The visitor routes everything through this host, so it can try the gateway's address too.
    for at in [HOST4, &gateway] {
        let url = format!("http://{at}:{PORT}/");
        assert!(!reaches(V4, &url) && !reaches(LAN, &url), "{url}");
    }
    let pid = "systemctl show -p MainPID --value crowdsec-for-docker.service";
    let user = format!("ps -o user:20= -p $({pid})");
    let user = must(&["sh", "-c", &user]);
    assert_eq!(user.trim(), "crowdsec-forward", "never root");
    let (ok, out) = install(palisade::crowdsec::FORWARD_UNDO, &[]);
    assert!(ok, "{out}");
    assert!(!from("bridge").0, "taken away");
    let left = "ls /etc/systemd/system/crowdsec-for-docker* /etc/systemd/system/*.wants/crowdsec-for-docker*";
    assert_eq!(sudo(&["sh", "-c", &format!("{left} 2>/dev/null")]).1, "");
    assert!(!run("getent", &["passwd", "crowdsec-forward"]).0);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn a7_an_agent_blocks_end_to_end() {
    clean();
    listeners().await;
    let srv = Server::prepare("agent").await;
    let db = &srv.st.db;
    let (agent, token) = db.create_agent("host-check", "admin").await.expect("agent");
    go_live(&srv.st, Act::Fleet).await;
    // The credential a thief finds.
    let bait = palisade::web::decoys::mint(palisade::web::decoys::AGENT_TOKEN, "").expect("bait");
    db.add_honeytoken(NewHoneytoken {
        agent_id: None,
        kind: bait.kind,
        label: "host check",
        lookup: bait.lookup(),
        hint: "",
        by: "admin",
        kit_id: None,
    })
    .await
    .expect("honeytoken");
    let fp = srv.start().await;

    let token_file = srv.data.join("agent_token");
    secret_file(&token_file, &token);
    let start_agent = |mode: &str| {
        sudo(&["docker", "rm", "-f", "hc-agent"]);
        let env = [
            format!("AGENT_SERVER_URL=https://{HOST4}:{SERVER_PORT}"),
            format!("AGENT_SERVER_FINGERPRINT={fp}"),
            "AGENT_TOKEN_FILE=/run/secrets/agent_token".to_owned(),
            "CLAMD_ENDPOINT=tcp://127.0.0.1:1".to_owned(),
            "SCAN_ROOTS=/tmp".to_owned(),
            format!("AUTOBLOCK={mode}"),
            format!("AUTOBLOCK_PROTECT={V4_OTHER}"),
        ];
        let mounts = [
            format!("{}:/run/secrets/agent_token:ro", token_file.display()),
            "/run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro".to_owned(),
            format!("{0}:{0}", dir().display()),
        ];
        // As docker-compose.agent.yml runs it, on the host's network.
        let mut args = vec![
            "docker",
            "run",
            "-d",
            "--name",
            "hc-agent",
            "--network",
            "host",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--security-opt",
            apparmor(),
        ];
        env.iter().for_each(|e| args.extend(["-e", e]));
        mounts.iter().for_each(|m| args.extend(["-v", m]));
        args.extend([SERVER_IMAGE, "agent"]);
        must(&args);
    };
    start_agent("fleet");
    // Also where CrowdSec has the port of the agent's own health check.
    let began = Instant::now();
    while db
        .agent(agent.id)
        .await
        .expect("q")
        .expect("agent")
        .autoblock
        != palisade::agent::autoblock::Autoblock::Fleet
    {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "the agent does not say that it takes fleet blocks:\n{}",
            log_of("hc-agent")
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // The header comes from a file, so the credential is in no command line.
    let header = srv.data.join("header");
    secret_file(&header, &format!("Authorization: Bearer {}", bait.secret));
    let steal = |from: &str| {
        let host = if from.contains(':') { HOST6 } else { HOST4 };
        let h = format!("@{}", header.display());
        let url = format!("https://{host}:{SERVER_PORT}/agent/v1/poll");
        let out = must(&[
            "ip",
            "netns",
            "exec",
            "visitor",
            "curl",
            "-gsk",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "-m",
            "10",
            "--interface",
            from,
            "-H",
            &h,
            "-X",
            "POST",
            &url,
        ]);
        assert_eq!(out, "401", "{from}");
    };
    let gone = |a: &'static str, blocked: bool| async move {
        urls(a).iter().all(|u| reaches(a, u) != blocked)
    };
    let mut took = HashMap::new();
    for a in [V4, V6] {
        steal(a);
        let began = Instant::now();
        while !gone(a, true).await {
            assert!(
                began.elapsed() < Duration::from_secs(60),
                "{a} still gets in.\nagent:\n{}\nserver:\n{}",
                log_of("hc-agent"),
                log_of("hc-server")
            );
        }
        took.insert(a, began.elapsed());
    }
    println!("from the stolen credential to the block: {took:?}");
    expect(V6_SAME_64, false, "the /64 is blocked");
    let active = db
        .active_decisions(palisade::db::now_ms())
        .await
        .expect("q");
    assert_eq!(active.len(), 2, "{active:?}");

    // What the host protects is never blocked, whatever the server says.
    steal(V4_OTHER);
    until(
        "the server decides on the protected address",
        30,
        || async {
            let all = db
                .active_decisions(palisade::db::now_ms())
                .await
                .expect("q");
            all.iter().any(|d| d.ip == V4_OTHER)
        },
    )
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    expect(V4_OTHER, true, "AUTOBLOCK_PROTECT");

    // Undone on the server, lifted on the host.
    let d = active.iter().find(|d| d.ip == V4).expect("the block");
    assert!(db.undo_decision(&d.id, "admin").await.expect("undo"));
    until("the undone block is lifted", 90, || gone(V4, false)).await;
    expect(V6, false, "the other block stays");

    // Turned off on the host: the agent takes back what it did.
    start_agent("off");
    until("AUTOBLOCK=off lifts the rest", 30, || gone(V6, false)).await;
    must(&["docker", "rm", "-f", "hc-agent", "hc-server"]);
    clean();
}

// ---- AIDE, rkhunter and the package check, as the installer and host-setup leave them ----

/// How each start of `unit` ended, in systemd's own words. systemd forgets a unit that is
/// done, so its journal is asked, not its state.
fn ends(unit: &str) -> Vec<String> {
    let of = format!("UNIT={unit}");
    let mut args = vec!["journalctl", "--no-pager", "-q", "-o", "cat", &of];
    args.extend(["JOB_RESULT=done", "JOB_RESULT=failed", "JOB_RESULT=timeout"]);
    must(&args).lines().map(str::to_owned).collect()
}

/// Start a host check as the Host Checks page does, and wait until its unit has ended well.
async fn check(action: &str) {
    let a = hostchecks::check_action(action).expect("a known check");
    let before = ends(a.unit).len();
    let began = Instant::now();
    hostchecks::run(a)
        .await
        .unwrap_or_else(|e| panic!("{action}: {} {}", e.code, e.message));
    until(action, 600, || async { ends(a.unit).len() > before }).await;
    let end = ends(a.unit).pop().expect("an end");
    println!("{action}: {end} {:?}", began.elapsed());
    let journal = must(&["journalctl", "-u", a.unit, "--no-pager", "-n", "40"]);
    assert!(end.starts_with("Finished "), "{action}: {end}\n{journal}");
}

/// The newest report, read as the server or an agent reads it: as uid 10001, at the default places.
fn report(tool: &str) -> Report {
    let cfg = Cli::parse_from(["palisade"]).config;
    let (_, paths) = integrity::sources(&cfg)
        .into_iter()
        .find(|(t, _)| *t == tool)
        .expect("a source");
    let r = integrity::read_newest(tool, &paths).unwrap_or_else(|| {
        let ls = must(&["ls", "-la", "/var/log/palisade", "/var/log/aide"]);
        panic!("no {tool} report this user can read in {paths:?}:\n{ls}")
    });
    println!("{tool}: {}", r.summary);
    for f in r.findings.iter().take(40) {
        println!("    {f}");
    }
    r
}

/// The installer's script, run as an admin would without a terminal; what it printed.
fn install(script: &str, args: &[&str]) -> (bool, String) {
    install_in(
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        script,
        args,
    )
}

fn install_in(env: &str, script: &str, args: &[&str]) -> (bool, String) {
    // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
    let f = std::env::temp_dir().join(format!("hc-install-{}.sh", palisade::db::new_id()));
    secret_file(&f, &format!("exec 2>&1\n{script}"));
    let mut a = vec![
        "env",
        env,
        "setsid",
        "-w",
        "bash",
        f.to_str().expect("path"),
    ];
    a.extend_from_slice(args);
    let r = sudo(&a);
    std::fs::remove_file(&f).expect("remove");
    r
}

/// What systemd says about whether a unit starts by itself: "enabled", "disabled" or nothing.
fn enabled(unit: &str) -> String {
    sudo(&["systemctl", "is-enabled", unit])
        .1
        .lines()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// CrowdSec as an admin set it up before Palisade came, where the host has it.
fn crowdsec_there() -> Option<String> {
    if !sudo(&["test", "-x", "/usr/bin/cscli"]).0 {
        return None;
    }
    must(&["systemctl", "is-active", "crowdsec.service"]);
    Some(must(&[
        "sha256sum",
        "/etc/crowdsec/config.yaml",
        "/etc/crowdsec/local_api_credentials.yaml",
    ]))
}

const DAILY: [&str; 4] = [
    "palisade-aide-check.timer",
    "palisade-rkhunter-check.timer",
    "palisade-packages-check.timer",
    "palisade-drift-check.timer",
];

/// The entries of AIDE's baseline on or below a folder.
fn in_baseline(folder: &str) -> usize {
    let cmd = format!(
        "for f in /var/lib/aide/aide.db.gz /var/lib/aide/aide.db; do if [ -f $f ]; then zcat -f $f; fi; done | grep -cE '^{folder}(/| )'"
    );
    sudo(&["sh", "-c", &cmd]).1.trim().parse().expect("a count")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn b1_the_installer_sets_the_host_up() {
    // The images are this commit's own; the registry's must not replace them.
    must(&[
        "sh",
        "-c",
        "grep -q ' ghcr.io' /etc/hosts || echo '127.0.0.1 ghcr.io' >>/etc/hosts",
    ]);
    let srv = Server::prepare("install").await;
    let fp = srv.start().await;
    let on = || Some("1".to_owned());
    let crowdsec = crowdsec_there();
    let mut form = Form {
        name: "host-check".into(),
        scanner: "none".into(),
        scan_roots: String::new(),
        aide: on(),
        aide_exclude: "/usr/share/doc".into(),
        rkhunter: on(),
        baseline: on(),
        firewall: on(),
        auditd: on(),
        crowdsec: crowdsec.as_ref().and_then(|_| on()),
        ..Form::defaults(format!("https://{HOST4}:{SERVER_PORT}"))
    };
    let plan = Plan::from_form(&form, Some(fp.clone())).expect("plan");
    let (code, _) = palisade::agent::enroll::create_code(
        &srv.st,
        palisade::agent::enroll::CodeRequest {
            uses: Some(1),
            ttl_minutes: Some(120),
            name: Some(&plan.name),
            allow: Some(&plan.allow()),
            created_by: "admin",
            created_by_id: None,
            agent_id: None,
        },
    )
    .await
    .expect("code");
    let pin = code.split_once('.').expect("the code carries the pin").1;
    let shown = palisade::db::enrollments::normalise_fingerprint(&fp);
    assert_eq!(Some(pin), shown.as_deref(), "as the page makes it");
    let script = plan.script(&Cred::Code(code.clone()));

    // App data on the system disk, as many servers have it.
    must(&["sh", "-c", "mkdir -p /srv/app && echo x >/srv/app/data"]);
    // It says what it would do and changes nothing.
    let (ok, out) = install(&script, &["--plan"]);
    println!("{out}");
    assert!(ok && out.contains("Nothing was changed"));
    for p in [
        "/home",
        "/srv",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/usr/share/doc",
    ] {
        assert!(out.lines().any(|l| l == format!("  - {p}")), "{p}");
    }
    assert!(!sudo(&["test", "-e", "/opt/palisade-agent"]).0);
    let data = std::env::var("DATA_MOUNT").unwrap_or_default();
    assert!(
        data.is_empty() || out.lines().any(|l| l == format!("  - {data}")),
        "{data}"
    );

    let began = Instant::now();
    let (ok, out) = install(&script, &[]);
    println!("{out}\ninstalled in {:?}", began.elapsed());
    assert!(
        ok && out.contains("ok: connected"),
        "{}",
        log_of("palisade-agent")
    );
    assert!(
        !out.contains(code.split('.').next().expect("code")),
        "the code was printed"
    );
    // EPEL 9 has no unhide, and the registry is out of reach on purpose.
    let known = ["could not install unhide", "could not fetch newer images"];
    let odd: Vec<_> = out
        .lines()
        .filter(|l| l.contains("warning: ") && !known.iter().any(|k| l.contains(k)))
        .collect();
    assert!(odd.is_empty(), "{odd:?}");
    let a = srv.st.db.list_agents().await.expect("q");
    assert!(a.len() == 1 && a[0].checks_only(), "{a:?}");

    let opts = "{{.HostConfig.SecurityOpt}}";
    let opts = must(&["docker", "inspect", "-f", opts, "palisade-agent"]);
    assert!(opts.contains(apparmor()), "{opts}");

    // AIDE's baseline has the system, and none of what was left out.
    assert!(in_baseline("/etc") > 100);
    for p in [
        "/home",
        "/srv",
        "/var/lib/docker",
        "/var/lib/containerd",
        "/usr/share/doc",
    ] {
        assert_eq!(in_baseline(p), 0, "{p}");
    }
    for t in DAILY {
        assert_eq!(enabled(t), "enabled", "{t}");
        must(&["systemctl", "is-active", t]);
    }
    assert_ne!(enabled("dailyaidecheck.timer"), "enabled");
    assert_eq!(crowdsec_there(), crowdsec, "CrowdSec is as it was");

    // Again, as an update of the same agent: it keeps its token and AIDE's baseline.
    let kept = "sha256sum /opt/palisade-agent/state/agent_token /var/lib/aide/aide.db*";
    let before = must(&["sh", "-c", kept]);
    form.timers = None;
    let update = Plan::from_form(&form, Some(fp)).expect("plan");
    let (ok, out) = install(&update.script(&Cred::Keep), &["--yes"]);
    assert!(ok && out.contains("kept AIDE's baseline"), "{out}");
    assert_eq!(must(&["sh", "-c", kept]), before);
    must(&["docker", "rm", "-f", "hc-server"]);
}

/// Last: the other checks need what the installer set up.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn c1_the_uninstaller_takes_the_agent_away() {
    let crowdsec = crowdsec_there();
    let script = "/opt/palisade-agent/uninstall.sh";
    let (ok, out) = sudo(&["setsid", "-w", script]);
    assert!(!ok && out.contains("--yes"), "it asks first: {out}");
    must(&[
        "sh",
        "-c",
        "mkdir -p /opt/palisade-agent/quarantine && echo x >/opt/palisade-agent/quarantine/held",
    ]);
    let out = must(&[script, "--plan"]);
    assert!(out.contains("Nothing was changed"), "{out}");

    // With a server next to it, what that one needs stays.
    must(&[
        "docker",
        "create",
        "--name",
        "hc-neighbour",
        "-v",
        "/run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro",
        "-v",
        "/var/log/audit:/var/log/audit:ro",
        SERVER_IMAGE,
    ]);
    let audit_acl = || {
        must(&["getfacl", "-p", "/var/log/audit"])
            .lines()
            .any(|l| l.starts_with("user:10001:r-x") || l.starts_with("user:palisade:r-x"))
    };
    let rkhunter = "/etc/rkhunter.conf.local";
    let hidden = || sudo(&["grep", "-q", "Palisade: hidden-process", rkhunter]).0;
    let (had_acl, had_hidden) = (audit_acl(), hidden());
    assert!(had_acl, "the installer gave the agent the audit log");
    let out = must(&[script, "--yes"]);
    println!("{out}");
    assert!(out.contains("because hc-neighbour on this host needs it"));
    assert!(audit_acl(), "the audit log");
    assert_eq!(hidden(), had_hidden, "rkhunter's settings");
    assert_ne!(enabled("dailyaidecheck.timer"), "enabled");
    for t in DAILY {
        assert_eq!(enabled(t), "enabled", "{t}");
    }
    must(&["test", "-s", "/etc/palisade/aide-exclude"]);
    assert!(!sudo(&["test", "-e", "/opt/palisade-agent/state"]).0);

    // Once that one is gone, the same script takes the rest.
    must(&["docker", "rm", "hc-neighbour"]);
    let out = must(&[script, "--yes"]);
    println!("{out}");
    assert!(!audit_acl() && !hidden());
    let group = ["grep", "-q", "^log_group = 10001", "/etc/audit/auditd.conf"];
    assert!(!sudo(&group).0, "auditd's logs are root's again");
    assert_eq!(
        must(&["ls", "-A", "/opt/palisade-agent"]).trim(),
        "quarantine"
    );
    let left = must(&[
        "sh",
        "-c",
        "docker ps -aq --filter name=palisade-; find /etc/systemd/system /etc/polkit-1/rules.d /usr/local/libexec/palisade /etc/palisade -name '*palisade*' ! -type d 2>/dev/null; true",
    ]);
    assert_eq!(left.trim(), "");
    for t in DAILY {
        assert_ne!(enabled(t), "enabled", "{t}");
    }
    must(&["test", "-s", "/var/log/palisade/aide.log"]);
    assert_eq!(crowdsec_there(), crowdsec, "CrowdSec is as it was");
}

/// Palisade's own container as an admin runs it: a compose project in a folder of its own. AIDE looks
/// there, so the scan folder in it has to be left out by name.
const PROJECT: &str = "/opt/palisade host check";
const PROJECT_FILE: &str = "/opt/palisade host check/docker-compose.yml";
const ADDED_FILE: &str = "/opt/palisade host check/docker-compose.override.yml";

/// Where the server's container mounts something, and what AppArmor option it has.
fn server_mounts() -> String {
    let out = must(&[
        "docker",
        "inspect",
        "-f",
        "{{range .Mounts}}{{.Destination}} {{end}}{{.HostConfig.SecurityOpt}}",
        "palisade",
    ]);
    let mut all: Vec<&str> = out.split_whitespace().collect();
    all.sort_unstable(); // Docker lists them in any order
    all.join(" ")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn d1_the_server_setup_connects_its_own_container() {
    let crowdsec = crowdsec_there();
    must(&["mkdir", "-p", &format!("{PROJECT}/scan")]);
    let compose = format!(
        "services:\n  palisade:\n    image: {SERVER_IMAGE}\n    container_name: palisade\n    environment:\n      SCAN_ROOTS: /scan\n    read_only: true\n    tmpfs: [\"/tmp:size=64m,mode=1777\"]\n    cap_drop: [ALL]\n    security_opt: [\"no-new-privileges:true\"]\n    volumes:\n      - palisade-data:/app/data\n      - ./scan:/scan:ro\nvolumes:\n  palisade-data:\n"
    );
    must(&[
        "sh",
        "-c",
        &format!("cat >'{PROJECT_FILE}' <<'E'\n{compose}E"),
    ]);
    let up = format!("cd '{PROJECT}' && docker compose up -d 2>&1");
    must(&["sh", "-c", &up]);
    let healthy = || sudo(&["docker", "exec", "palisade", "/app/palisade", "healthcheck"]).0;
    until("the server", 60, || async { healthy() }).await;
    let before = server_mounts();

    let on = || Some("1".to_owned());
    let script = palisade::install::server::Plan::from_form(&palisade::install::server::Form {
        firewall: on(),
        ..palisade::install::server::Form::defaults()
    })
    .expect("plan")
    .script();
    let (ok, out) = install(&script, &["--plan"]);
    assert!(ok && out.contains("Nothing was changed"), "{out}");
    assert!(out.contains(ADDED_FILE) && out.contains(&format!("{PROJECT}/scan")));
    assert!(!sudo(&["test", "-e", "/opt/palisade-server"]).0);

    // A Docker that says Palisade is ill as soon as the file is there, and one whose backup fails.
    let shim = "/opt/palisade-host-check"; // Debian runs nothing from /run
    let no_backup = "/opt/palisade-host-check/no-backup";
    must(&[
        "sh",
        "-c",
        &format!(
            "mkdir -p {shim} && cat >{shim}/docker <<'E' && chmod 0755 {shim}/docker\n#!/bin/sh\ncase \"$*\" in 'exec '*healthcheck) [ ! -e '{ADDED_FILE}' ] || exit 1 ;; 'exec '*' backup') [ ! -e {no_backup} ] || {{ echo 'the disk is full' >&2; exit 1; }} ;; esac\nexec /usr/bin/docker \"$@\"\nE"
        ),
    ]);
    let quick = script.replace("$(seq 1 60)", "$(seq 1 5)");
    let env = format!("PATH={shim}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let found = must(&["env", &env, "bash", "-c", "command -v docker"]);
    assert_eq!(found.trim(), format!("{shim}/docker"));
    let id = || must(&["docker", "inspect", "-f", "{{.Id}}", "palisade"]);

    // Without a backup the container is not touched.
    let untouched = id();
    must(&["touch", no_backup]);
    let (ok, out) = install_in(&env, &quick, &["--yes"]);
    println!("{out}");
    assert!(!ok && out.contains("the backup failed"), "{out}");
    assert_eq!(id(), untouched, "started again without a backup");
    assert!(healthy() && !sudo(&["test", "-e", ADDED_FILE]).0);
    must(&["rm", no_backup]);

    // Started and not healthy: all goes back.
    let (ok, out) = install_in(&env, &quick, &["--yes"]);
    println!("{out}");
    assert!(!ok && out.contains("it runs as before"), "{out}");
    assert!(healthy() && !sudo(&["test", "-e", ADDED_FILE]).0);
    assert_eq!(server_mounts(), before);

    let (ok, out) = install(&script, &["--yes"]);
    println!("{out}");
    assert!(
        ok && out.contains("Backup written to") && healthy(),
        "{out}"
    );
    assert!(!out.contains("Important:"), "Compose finds the file itself");
    let with = server_mounts();
    for m in [
        "/run/dbus/system_bus_socket",
        "/var/lib/palisade/firewall",
        "/var/log/palisade",
        apparmor(),
    ] {
        assert!(with.contains(m), "{m}: {with}");
    }
    assert_eq!(
        must(&["cat", PROJECT_FILE]),
        compose,
        "the admin's own file"
    );
    for t in DAILY {
        assert_eq!(enabled(t), "enabled", "{t}");
    }
    // The usual command keeps it, and so does running the script again.
    let same = id();
    must(&["sh", "-c", &up]);
    let (ok, out) = install(&script, &["--yes"]);
    assert!(ok && out.contains("every line it needs"), "{out}");
    assert_eq!(id(), same, "started again for nothing");

    // With an agent next to it, what that one needs stays.
    let uninstall = &["/opt/palisade-server/uninstall.sh", "--yes"];
    must(&[
        "docker",
        "create",
        "--name",
        "palisade-agent",
        "-v",
        "/run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro",
        SERVER_IMAGE,
    ]);
    let out = must(uninstall);
    println!("{out}");
    assert!(out.contains("because palisade-agent on this host needs it"));
    assert_eq!(server_mounts(), before);
    assert!(healthy() && !sudo(&["test", "-e", ADDED_FILE]).0);
    for t in DAILY {
        assert_eq!(enabled(t), "enabled", "{t}");
    }
    must(&["docker", "rm", "palisade-agent"]);

    let out = must(uninstall);
    println!("{out}");
    assert_eq!(server_mounts(), before);
    assert!(healthy() && !sudo(&["test", "-e", "/opt/palisade-server"]).0);
    for t in DAILY {
        assert_ne!(enabled(t), "enabled", "{t}");
    }
    assert_eq!(crowdsec_there(), crowdsec, "CrowdSec is as it was");
    must(&[
        "sh",
        "-c",
        &format!("cd '{PROJECT}' && docker compose down -v 2>&1"),
    ]);

    // Started with docker run, so there is no file to add lines to: the admin gets them.
    must(&[
        "docker",
        "run",
        "-d",
        "--name",
        "palisade",
        "-e",
        "SCAN_ROOTS=/tmp",
        "-v",
        "hc-plain:/app/data",
        SERVER_IMAGE,
    ]);
    until("the server without compose", 60, || async { healthy() }).await;
    let plain = id();
    let (ok, out) = install(&script, &["--yes"]);
    println!("{out}");
    assert!(
        ok && out.contains("the lines to add are at the end"),
        "{out}"
    );
    let lines = out.rsplit("the lines to add").next().expect("the end");
    for l in [
        "- /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro",
        "- /var/lib/palisade/firewall:/var/lib/palisade/firewall",
        &format!("- {}", apparmor()),
    ] {
        assert!(lines.contains(l), "{l}: {out}");
    }
    assert_eq!(id(), plain, "not touched");
    must(uninstall);
    assert_eq!(id(), plain, "not touched");
    assert!(healthy() && !sudo(&["test", "-e", "/opt/palisade-server"]).0);
    must(&["docker", "rm", "-f", "palisade"]);
    must(&["docker", "volume", "rm", "hc-plain"]);
    must(&["rm", "-r", PROJECT, shim]);
    // remove.sh wants them.
    must(&[
        "docker",
        "run",
        "--rm",
        "--user",
        "0",
        "--security-opt",
        "apparmor=unconfined",
        "-v",
        "/:/host",
        SERVER_IMAGE,
        "host-setup",
    ]);
}

/// A program the checks add to the host.
const ADDED: &str = "/usr/bin/palisade-host-check";
/// Units planted under /run, one of them named like a container's.
const PLANTED: [&str; 2] = [
    "/run/systemd/system/hc-planted.service",
    "/run/systemd/transient/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.service",
];

/// A container that only sleeps, as Docker starts any other; its id.
fn sleeper(name: &str) -> String {
    sudo(&["docker", "rm", "-f", name]);
    let args = ["-d", "--name", name, "--memory", "64m", "busybox:latest"];
    let run = ["docker", "run"]
        .iter()
        .chain(&args)
        .chain(&["sleep", "infinity"]);
    must(&run.copied().collect::<Vec<_>>()).trim().to_owned()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn b2_aide_finds_a_new_program_until_it_is_accepted() {
    let mut containers = vec![sleeper("hc-sleep-1"), sleeper("hc-sleep-2")];
    must(&["cp", "/bin/true", ADDED]);
    check("aide.check").await;
    let first = report(integrity::AIDE);
    let added = format!("added: {ADDED}");
    assert!(!first.ok && first.findings.contains(&added));
    // On the first day after the setup, nothing new is Palisade's own.
    for f in first.findings.iter().filter(|f| f.starts_with("added: ")) {
        assert!(*f == added || !f.contains("palisade"), "{f}");
    }
    // The installer made the baseline outside the unit's sandbox, which hides this.
    assert!(!first.findings.iter().any(|f| f.contains("/dev/kmsg")));
    let was = first.baseline.expect("the baseline is named");

    check("aide.accept").await;
    assert_eq!(
        report(integrity::AIDE).ran_at,
        first.ran_at,
        "accepting is not a check"
    );
    // Palisade writes into its own folders, and has ufw take its lock.
    let r = firewall::snapshot(dir()).await;
    r.unwrap_or_else(|e| panic!("snapshot: {}", e.message));
    check("drift.check").await;
    // Where auditd runs, a full log is turned over. Palisade has to read the new one too.
    const LOG: &str = "/var/log/audit/audit.log";
    let inode = || sudo(&["stat", "-c", "%i", LOG]);
    let full = inode();
    if sudo(&["pkill", "-USR1", "-x", "auditd"]).0 {
        until("uid 10001 reads the new audit log", 30, || async {
            let new = inode();
            let read = [
                "setpriv",
                "--reuid=10001",
                "--regid=10001",
                "--clear-groups",
            ];
            new.0 && new != full && sudo(&[&read[..], &["head", "-c1", LOG]].concat()).0
        })
        .await;
    }
    // Containers that end, start and restart are a host's daily life; a planted unit is not.
    must(&["docker", "rm", "-f", "hc-sleep-1"]);
    must(&["docker", "restart", "-t", "0", "hc-sleep-2"]);
    containers.push(sleeper("hc-sleep-3"));
    // systemd-networkd notes each interface by its number, which grows with every container start.
    must(&[
        "ip", "link", "add", "name", "hc-link", "index", "1234", "type", "bridge",
    ]);
    // systemd notes when each daily timer last ran.
    must(&["sh", "-c", "touch /var/lib/systemd/timers/stamp-*.timer"]);
    for unit in PLANTED {
        must(&[
            "cp",
            "/etc/systemd/system/palisade-aide-check.service",
            unit,
        ]);
    }
    check("aide.check").await;
    let second = report(integrity::AIDE);
    assert!(second.ran_at > first.ran_at);
    // The AIDE config of RPM distros does not watch /run.
    if Path::new("/etc/debian_version").exists() {
        for unit in PLANTED {
            let unit = format!("added: {unit}");
            assert!(second.findings.contains(&unit), "no {unit}");
        }
    }
    // Nor may a check find what Palisade, the logs it needs or a container write all day.
    let mut not = [
        "palisade",
        "/var/lib/aide",
        "/run/credentials/",
        "/run/docker/",
        "/run/containerd/",
        "/run/systemd/netif/",
        "/var/lib/systemd/timers",
        "/run/ufw.lock",
        "/tmp",
        "/var/log/audit",
        "/crowdsec",
    ]
    .map(String::from)
    .to_vec();
    not.append(&mut containers);
    let found: Vec<_> = (second.findings.iter())
        .filter(|f| not.iter().any(|n| f.contains(n.as_str())))
        .collect();
    assert!(found.is_empty(), "{found:?}");
    // The drift check names the planted unit on every distro.
    check("drift.check").await;
    let drift = must(&["cat", "/var/log/palisade/drift.txt"]);
    assert!(drift.contains(&format!("unit {}\t", PLANTED[0])));
    for unit in PLANTED {
        must(&["rm", unit]);
    }
    must(&["ip", "link", "del", "hc-link"]);
    must(&["docker", "rm", "-f", "hc-sleep-2", "hc-sleep-3"]);
    assert_ne!(second.baseline.expect("the baseline is named"), was);
    must(&["rm", ADDED]);
}

/// The packaged program the checks change and put back. On Ubuntu 26.04 its name is a link to
/// one of the many names of a single file, so the file behind it is meant.
fn program() -> String {
    must(&["readlink", "-e", "/usr/bin/uniq"]).trim().to_owned()
}

/// Swapped by renaming, as an upgrade or an intruder would: it may be running.
fn alter() {
    let p = program();
    must(&["ln", &p, &format!("{p}.kept")]);
    must(&["cp", "-a", &p, &format!("{p}.new")]);
    must(&["sh", "-c", &format!("echo >>{p}.new")]);
    must(&["mv", "-f", &format!("{p}.new"), &p]);
}

fn restore() {
    let p = program();
    must(&["mv", "-f", &format!("{p}.kept"), &p]);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn b3_rkhunter_finds_a_changed_program() {
    // By its own hashes, or on RPM distros by asking rpm.
    let changed = [
        "The file properties have changed:",
        "Package manager verification has failed:",
    ];
    let said = |r: &Report| r.findings.iter().any(|f| changed.contains(&f.as_str()));
    check("rkhunter.check").await;
    let clean = report(integrity::RKHUNTER);
    assert!(!said(&clean), "nothing was changed yet");
    let was = clean.baseline.clone().expect("the baseline is named");

    alter();
    check("rkhunter.check").await;
    let changed = report(integrity::RKHUNTER);
    assert!(said(&changed) && !changed.ok);
    assert_eq!(changed.baseline.as_deref(), Some(was.as_str()));

    restore();
    check("rkhunter.propupd").await;
    assert_eq!(
        report(integrity::RKHUNTER).ran_at,
        changed.ran_at,
        "updating the properties is not a check"
    );
    check("rkhunter.check").await;
    let after = report(integrity::RKHUNTER);
    assert!(!said(&after));
    assert!(after.baseline.is_some());
}

/// Only in the guests: this takes minutes over the build tools of GitHub's own image.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn b4_the_package_check_finds_a_changed_program() {
    let changed = format!("changed: {}", program());
    check("packages.check").await;
    let r = report(integrity::PACKAGES);
    let wrong = |f: &String| *f == changed || f.contains("points to");
    assert!(!r.findings.iter().any(wrong), "{:?}", r.findings);
    alter();
    // A link its package installs, now a program of its own: dpkg's own check says nothing to that.
    let link = "/usr/bin/captoinfo";
    must(&["test", "-L", link]);
    must(&["mv", link, &format!("{link}.kept")]);
    must(&["cp", "/bin/true", link]);
    check("packages.check").await;
    let r = report(integrity::PACKAGES);
    restore();
    must(&["mv", "-f", &format!("{link}.kept"), link]);
    assert!(r.findings.contains(&changed) && !r.ok);
    assert!(r.findings.iter().any(|f| f.contains(link)));
}

/// What the AIDE unit says about package updates, read as the server or an agent reads it.
fn notes() -> palisade::update_notes::Notes {
    let path = Cli::parse_from(["palisade"]).config.aide_updates;
    let (raw, _) = palisade::drift::read(&path, palisade::update_notes::DONE).expect("the notes");
    let n = palisade::update_notes::parse(&raw).expect("whole notes");
    println!("{raw}");
    n
}

/// Ask for the updates with this id, and wait for the host's answer.
async fn accept(id: &str) -> palisade::update_notes::State {
    let unit = hostchecks::action(hostchecks::ACCEPT_UPDATES)
        .expect("the action")
        .unit;
    let before = ends(unit).len();
    hostchecks::accept_updates(id)
        .await
        .unwrap_or_else(|e| panic!("{} {}", e.code, e.message));
    until("the accept", 600, || async { ends(unit).len() > before }).await;
    println!("{:?}", ends(unit).last());
    notes().state
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "changes the host; see host-checks.yml"]
async fn b5_updates_are_told_from_other_changes_and_accepted_as_seen() {
    use palisade::update_notes::State;
    const TREE: &str = "/usr/bin/tree";
    let apt = sudo(&["test", "-x", "/usr/bin/apt-get"]).0;
    let package = |what: &str| {
        let tool = if apt { "apt-get" } else { "dnf" };
        must(&[
            "env",
            "DEBIAN_FRONTEND=noninteractive",
            tool,
            "-y",
            "-q",
            what,
            "tree",
        ]);
    };
    if Path::new(TREE).exists() {
        package("remove"); // new to the baseline
    }
    check("aide.accept").await;
    package("install");
    check("aide.check").await;
    let r = report(integrity::AIDE);
    assert!(r.findings.contains(&format!("added: {TREE}")));
    let n = notes();
    let tree = n.packages.iter().find(|p| p.name == "tree").expect("tree");
    assert!(tree.old.is_none() && tree.new.is_some() && tree.files > 0);
    assert_eq!(tree.list.is_some(), apt, "dpkg keeps a list to compare");
    assert_eq!(n.hold(), None, "{:?}", n.unexplained);
    assert!(r.summary.contains("package updates"), "{}", r.summary);

    // Changed after the admin looked: nothing is accepted, and the change is named.
    must(&["cp", "-a", TREE, "/usr/bin/tree.kept"]);
    must(&["sh", "-c", &format!("echo >>{TREE}")]);
    assert_eq!(accept(&n.id).await, State::Refused);
    let after = notes();
    for path in [TREE, "/usr/bin/tree.kept"] {
        assert!(after.unexplained.iter().any(|x| x.path == path), "{path}");
    }
    must(&["mv", "-f", "/usr/bin/tree.kept", TREE]);

    let State::Accepted(hash) = accept(&n.id).await else {
        panic!("not accepted: {:?}", notes().unexplained);
    };

    // Gone with its package: the list kept at the baseline says whose files they were.
    // AIDE names a file as removed only if the accepted baseline has it.
    package("remove");
    check("aide.check").await;
    let r = report(integrity::AIDE);
    assert_eq!(r.baseline, Some(hash));
    assert!(
        r.findings.contains(&format!("removed: {TREE}")),
        "{:?}",
        r.findings
    );
    let n = notes();
    let tree = n.packages.iter().find(|p| p.name == "tree").expect("tree");
    assert!(tree.old.is_some() && tree.new.is_none() && tree.files > 0);
    assert!(!n.unexplained.iter().any(|x| x.path.contains("tree")));
}
