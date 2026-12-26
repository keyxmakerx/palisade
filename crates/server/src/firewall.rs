//! Host firewall. Palisade reads each host's rules through a fixed snapshot unit,
//! shows who owns them (Docker, CrowdSec, ufw, firewalld...), and writes only
//! its own nftables table, `inet palisade`, through a fixed apply unit that checks
//! the plan in an empty network namespace and rolls back unless Palisade confirms
//! it can still reach the host. On an agent that confirmation goes out over a new
//! outgoing connection, which inbound rules never block, so the rollback does not
//! guard agent hosts; the agent refuses plans that close its SSH port instead
//! (`agent_guard`). See examples/host-checks.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::app::AppState;

pub const KIND: &str = "FIREWALL";
pub const MAX_RULES: usize = 50;
pub const MAX_SOURCES: usize = 16;
/// Bytes of snapshot kept per host.
pub const MAX_SNAPSHOT: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Only `allow` may reach `port`; everyone else is dropped. An empty list closes the port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub port: u16,
    pub proto: Proto,
    #[serde(default)]
    pub allow: Vec<String>,
    /// Also filter traffic Docker forwards to a container published on `port`
    /// (opt-in; nftables hosts only). Docker's DNAT sends it through the forward hook,
    /// where the input chain never sees it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub docker: bool,
}

/// Check rules and put them in a stable order.
pub fn check(mut rules: Vec<Rule>) -> Result<Vec<Rule>, String> {
    if rules.len() > MAX_RULES {
        return Err(format!("At most {MAX_RULES} ports per host."));
    }
    for r in &mut rules {
        if r.port == 0 {
            return Err("Port must be 1 to 65535.".into());
        }
        if r.allow.len() > MAX_SOURCES {
            return Err(format!("At most {MAX_SOURCES} sources per port."));
        }
        let mut clean = Vec::new();
        for s in &r.allow {
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            crate::webhook::Cidr::parse(s)?;
            let (ip, bits) = s.split_once('/').unwrap_or((s, ""));
            let ip: IpAddr = ip.parse().map_err(|_| format!("bad source {s:?}"))?;
            // The prefix as a number: "+8" or "08" parse, but only "8" may reach the plan.
            let canon = if bits.is_empty() {
                ip.to_string()
            } else {
                let n: u8 = bits.parse().map_err(|_| format!("bad source {s:?}"))?;
                format!("{ip}/{n}")
            };
            if !clean.contains(&canon) {
                clean.push(canon);
            }
        }
        clean.sort();
        r.allow = clean;
    }
    rules.sort_by_key(|r| (r.port, r.proto.as_str()));
    rules.dedup_by_key(|r| (r.port, r.proto));
    Ok(rules)
}

/// Whether any rule covers Docker-published traffic, which only the nftables backend can load.
pub fn covers_docker(rules: &[Rule]) -> bool {
    rules.iter().any(|r| r.docker)
}

/// TCP ports where SSH may listen, from a snapshot: sshd's own, and systemd's, which
/// holds the socket for a socket-activated ssh.socket (Ubuntu 22.10 and later).
pub fn ssh_listeners(s: &Snapshot) -> Vec<u16> {
    let mut v: Vec<u16> = s
        .listening
        .iter()
        .filter(|l| l.proto == "tcp" && matches!(l.process.as_str(), "sshd" | "systemd"))
        .map(|l| l.port)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// A listener that is Docker's proxy for a published container port.
pub fn is_docker(l: &Listen) -> bool {
    l.process == "docker-proxy"
}

fn saddr_lines(s: &mut String, prefix: &str, allow: &[String]) {
    let (v4, v6): (Vec<&String>, Vec<&String>) = allow.iter().partition(|a| !a.contains(':'));
    for (fam, list) in [("ip", v4), ("ip6", v6)] {
        if !list.is_empty() {
            s.push_str(&format!(
                "    {prefix} {fam} saddr {{ {} }} accept\n",
                list.iter()
                    .map(|x| x.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
}

/// The inside of `table inet palisade`, exactly as written to plan.nft.
pub fn body(rules: &[Rule]) -> String {
    let mut s = String::from(
        "  chain input {\n    type filter hook input priority -5; policy accept;\n    ct state established,related accept\n    iif \"lo\" accept\n",
    );
    for r in rules {
        let p = r.proto.as_str();
        let prefix = format!("{p} dport {}", r.port);
        saddr_lines(&mut s, &prefix, &r.allow);
        s.push_str(&format!("    {prefix} drop\n"));
    }
    s.push_str("  }\n");
    if covers_docker(rules) {
        // Only connections Docker DNATed, matched on the port they were sent to (the
        // published one); a container's own outgoing connections are never touched.
        s.push_str(
            "  chain forward {\n    type filter hook forward priority -5; policy accept;\n    ct state established,related accept\n",
        );
        for r in rules.iter().filter(|r| r.docker) {
            let prefix = format!(
                "ct status dnat meta l4proto {} ct original proto-dst {}",
                r.proto.as_str(),
                r.port
            );
            saddr_lines(&mut s, &prefix, &r.allow);
            s.push_str(&format!("    {prefix} drop\n"));
        }
        s.push_str("  }\n");
    }
    s
}

pub fn hash(body: &str) -> String {
    Sha256::digest(body.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Who manages a table or chain, from its name.
pub fn owner(family: &str, table: &str, chains: &[String]) -> &'static str {
    let any = |p: &str| chains.iter().any(|c| c.starts_with(p));
    match (family, table) {
        ("inet", "palisade" | "palisade_ban") => "palisade",
        (_, t) if t.starts_with("crowdsec") => "CrowdSec",
        (_, "firewalld") => "firewalld",
        _ if any("CROWDSEC") => "CrowdSec",
        _ if any("DOCKER") => "Docker",
        _ if any("ufw") => "ufw",
        _ if any("f2b-") => "fail2ban",
        _ if any("KUBE-") || any("cali-") => "Kubernetes",
        _ if any("LIBVIRT") => "libvirt",
        _ => "host",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    pub family: String,
    pub name: String,
    pub owner: &'static str,
    pub chains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listen {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub process: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyStatus {
    /// applied, pending, rolled_back, refused, failed or removed.
    pub state: String,
    pub at: i64,
    pub hash: String,
    /// nft, ufw or firewalld: the tool the host wrote through; empty when not said.
    pub via: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Snapshot {
    pub nft: bool,
    pub tables: Vec<Table>,
    pub legacy_rules: usize,
    pub ufw: String,
    pub firewalld: String,
    pub selinux: String,
    pub listening: Vec<Listen>,
    pub status: Option<ApplyStatus>,
}

fn sections(raw: &str) -> HashMap<&str, Vec<&str>> {
    let mut out: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut cur = "";
    for line in raw.lines() {
        if let Some(name) = line.strip_prefix("### ") {
            cur = name.trim();
            out.entry(cur).or_default();
        } else if !cur.is_empty() {
            out.entry(cur).or_default().push(line);
        }
    }
    out
}

/// `0.0.0.0:22`, `[::]:8080`, `*:53`, `127.0.0.53%lo:53` → (address, port).
fn split_addr(s: &str) -> Option<(String, u16)> {
    let (a, p) = s.rsplit_once(':')?;
    let port = p.parse().ok()?;
    let a = a.trim_start_matches('[').trim_end_matches(']');
    let a = a.split('%').next().unwrap_or(a);
    Some((a.to_owned(), port))
}

pub fn parse(raw: &str) -> Snapshot {
    let sec = sections(raw);
    let mut snap = Snapshot::default();
    if let Some(lines) = sec.get("nft") {
        snap.nft = true;
        let mut cur: Option<Table> = None;
        for l in lines {
            let t = l.trim();
            if let Some(rest) = t.strip_prefix("table ") {
                if let Some(done) = cur.take() {
                    snap.tables.push(done);
                }
                let mut it = rest.trim_end_matches('{').split_whitespace();
                if let (Some(f), Some(n)) = (it.next(), it.next()) {
                    cur = Some(Table {
                        family: crate::agent::proto::clean(f, 16),
                        name: crate::agent::proto::clean(n, 64),
                        owner: "host",
                        chains: Vec::new(),
                    });
                }
            } else if let Some(rest) = t.strip_prefix("chain ")
                && let Some(c) = cur.as_mut()
                && c.chains.len() < 200
            {
                c.chains.push(crate::agent::proto::clean(
                    rest.trim_end_matches('{').trim(),
                    64,
                ));
            }
        }
        if let Some(done) = cur.take() {
            snap.tables.push(done);
        }
        for t in &mut snap.tables {
            t.owner = owner(&t.family, &t.name, &t.chains);
        }
    }
    snap.legacy_rules = sec
        .get("iptables-legacy")
        .map_or(0, |l| l.iter().filter(|x| x.starts_with("-A ")).count());
    let first = |k: &str| {
        sec.get(k)
            .and_then(|l| l.iter().find(|x| !x.trim().is_empty()))
            .map(|s| crate::agent::proto::clean(s.trim(), 80))
            .unwrap_or_default()
    };
    snap.ufw = first("ufw")
        .strip_prefix("Status: ")
        .map(str::to_owned)
        .unwrap_or_else(|| first("ufw"));
    snap.firewalld = first("firewalld");
    snap.selinux = first("selinux");
    if let Some(lines) = sec.get("listening") {
        for l in lines.iter().take(500) {
            let f: Vec<&str> = l.split_whitespace().collect();
            // Netid State Recv-Q Send-Q Local Peer [Process]
            if f.len() < 5 {
                continue;
            }
            let Some((addr, port)) = split_addr(f[4]) else {
                continue;
            };
            let process = f
                .get(6..)
                .map(|p| p.join(" "))
                .and_then(|p| {
                    p.split("((\"")
                        .nth(1)
                        .and_then(|x| x.split('"').next())
                        .map(str::to_owned)
                })
                .unwrap_or_default();
            let item = Listen {
                proto: crate::agent::proto::clean(f[0], 8),
                addr: crate::agent::proto::clean(&addr, 64),
                port,
                process: crate::agent::proto::clean(&process, 64),
            };
            if !snap
                .listening
                .iter()
                .any(|x| x.proto == item.proto && x.port == item.port && x.addr == item.addr)
            {
                snap.listening.push(item);
            }
        }
        snap.listening.sort_by_key(|l| (l.port, l.proto.clone()));
    }
    if let Some(l) = sec.get("status").and_then(|l| l.first()) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 3 {
            snap.status = Some(ApplyStatus {
                state: crate::agent::proto::clean(f[0], 16),
                at: f[1].parse::<i64>().unwrap_or(0).saturating_mul(1000),
                hash: crate::agent::proto::clean(f[2], 64),
                via: f
                    .get(3)
                    .filter(|v| matches!(**v, "nft" | "ufw" | "firewalld"))
                    .map(|v| (*v).to_owned())
                    .unwrap_or_default(),
            });
        }
    }
    snap
}

impl Snapshot {
    /// The tool the host's apply unit will write through: an active ufw, a running firewalld, else nftables.
    pub fn backend(&self) -> &'static str {
        if self.ufw == "active" {
            "ufw"
        } else if self.firewalld == "running" {
            "firewalld"
        } else {
            "nftables"
        }
    }
}

/// Is this listener reachable from outside (not loopback)?
pub fn exposed(l: &Listen) -> bool {
    match l.addr.parse::<IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

// ---- what a host does (this server, or an agent) ----

/// What the server asks an agent to do, as a job target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
pub enum Op {
    Snapshot,
    Apply { rules: Vec<Rule> },
    Remove,
}

fn unit(name: &str) -> &'static crate::hostchecks::Action {
    crate::hostchecks::action(name).unwrap_or(&crate::hostchecks::ACTIONS[0])
}

/// Run the snapshot unit and read what it wrote.
pub async fn snapshot(dir: &Path) -> Result<String, crate::hostchecks::RunError> {
    let file = dir.join("snapshot.txt");
    let before = std::fs::metadata(&file).and_then(|m| m.modified()).ok();
    crate::hostchecks::run(unit("firewall.snapshot")).await?;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let now = std::fs::metadata(&file).and_then(|m| m.modified()).ok();
        if now.is_some() && now != before {
            break;
        }
    }
    read_snapshot(dir).ok_or_else(|| crate::hostchecks::RunError {
        code: crate::hostchecks::FAILED,
        message: "the snapshot unit wrote nothing".into(),
    })
}

pub fn read_snapshot(dir: &Path) -> Option<String> {
    use std::io::Read;
    let f = std::fs::File::open(dir.join("snapshot.txt")).ok()?;
    let mut s = Vec::new();
    f.take(MAX_SNAPSHOT as u64).read_to_end(&mut s).ok()?;
    let mut out = String::from_utf8_lossy(&s).into_owned();
    // The apply status is read here, unprivileged: the root snapshot unit reads nothing from this folder.
    if let Ok(f) = std::fs::File::open(dir.join("status")) {
        let mut st = String::new();
        if f.take(200).read_to_string(&mut st).is_ok() {
            out.push_str("\n### status\n");
            out.push_str(st.lines().next().unwrap_or_default());
            out.push('\n');
        }
    }
    Some(out)
}

/// Write the plan for the apply unit and start it. Returns the hash to confirm.
pub async fn apply(dir: &Path, rules: Vec<Rule>) -> Result<String, crate::hostchecks::RunError> {
    let rules = check(rules).map_err(|m| crate::hostchecks::RunError {
        code: crate::hostchecks::FAILED,
        message: m,
    })?;
    let b = body(&rules);
    let io = |e: std::io::Error| crate::hostchecks::RunError {
        code: crate::hostchecks::FAILED,
        message: format!("cannot write the plan to {}: {e}", dir.display()),
    };
    let tmp = dir.join(".plan.nft.tmp");
    std::fs::write(&tmp, &b).map_err(io)?;
    std::fs::rename(&tmp, dir.join("plan.nft")).map_err(io)?;
    let _ = std::fs::remove_file(dir.join("confirm"));
    crate::hostchecks::run(unit("firewall.apply")).await?;
    Ok(hash(&b))
}

/// Whether the apply unit has loaded this plan and now waits for a confirmation.
/// Confirming earlier would prove nothing about the new rules.
pub fn waiting(dir: &Path, hash: &str) -> bool {
    std::fs::read_to_string(dir.join("status")).is_ok_and(|s| {
        let f: Vec<&str> = s.split_whitespace().collect();
        f.len() >= 3 && f[0] == "pending" && f[2] == hash
    })
}

/// Tell the waiting apply unit that Palisade still reaches this host.
pub fn confirm(dir: &Path, hash: &str) {
    let tmp = dir.join(".confirm.tmp");
    if std::fs::write(&tmp, hash).is_ok() {
        let _ = std::fs::rename(&tmp, dir.join("confirm"));
    }
}

/// One ban request at a time: every caller shares the request and answer files.
static BAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
/// How long the ban unit may take to answer, and how often an unread request starts it again.
const BAN_WAIT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 15 });
const BAN_KICK: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2000 });
/// Most bytes read of the list the ban unit writes next to its answer.
const MAX_BAN_SET: u64 = 512 * 1024;

/// What the ban unit wrote back.
pub(crate) struct BanAnswer {
    pub status: String,
    /// What the sets held afterwards; a unit from before lists writes none.
    pub set: std::io::Result<String>,
}

/// Drop every packet from `ip` for `secs` through Palisade's own timed set,
/// `inet palisade_ban`, which the ban unit adds next to (never inside) the plan's table.
/// Replaces an earlier ban on the address, so asking again is always safe.
pub async fn ban(dir: &Path, ip: IpAddr, secs: u32) -> Result<(), crate::hostchecks::RunError> {
    let ip = ip.to_canonical();
    if !(60..=7 * 86_400).contains(&secs) {
        return Err(crate::hostchecks::RunError {
            code: crate::hostchecks::FAILED,
            message: "a ban lasts one minute to seven days".into(),
        });
    }
    banned(ip, &ban_request(dir, ban_line(ip, secs)).await?.status)
}

/// Whether the unit's status line says `ip` is banned.
fn banned(ip: IpAddr, status: &str) -> Result<(), crate::hostchecks::RunError> {
    let want = ip.to_string();
    let f: Vec<&str> = status.split_whitespace().collect();
    match f.as_slice() {
        ["ok", _, a, ..] if *a == want => Ok(()),
        _ => Err(crate::hostchecks::RunError {
            code: crate::hostchecks::FAILED,
            message: format!(
                "the ban unit said: {}",
                status.lines().next().unwrap_or_default()
            ),
        }),
    }
}

/// Hand the ban unit a request and wait for its answer.
pub(crate) async fn ban_request(
    dir: &Path,
    body: String,
) -> Result<BanAnswer, crate::hostchecks::RunError> {
    let dir = dir.to_path_buf();
    // Its own task: a request that times out must not leave the files half used.
    tokio::spawn(async move {
        ban_with(&dir, &body, || crate::hostchecks::run(unit("firewall.ban"))).await
    })
    .await
    .unwrap_or_else(|_| {
        Err(crate::hostchecks::RunError {
            code: crate::hostchecks::FAILED,
            message: "the ban was interrupted".into(),
        })
    })
}

/// [`ban_request`] with the unit's start passed in.
async fn ban_with<F, Fut>(
    dir: &Path,
    body: &str,
    start: F,
) -> Result<BanAnswer, crate::hostchecks::RunError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), crate::hostchecks::RunError>>,
{
    let _one = BAN_LOCK.lock().await;
    let tmp = dir.join(".ban.tmp");
    let req = dir.join("ban");
    let io = |e: std::io::Error| crate::hostchecks::RunError {
        code: crate::hostchecks::FAILED,
        message: format!("cannot write the ban to {}: {e}", dir.display()),
    };
    let (body, want) = named(body);
    std::fs::write(&tmp, body).map_err(io)?;
    for old in ["ban-status", "ban-set"] {
        let _ = std::fs::remove_file(dir.join(old));
    }
    std::fs::rename(&tmp, &req).map_err(io)?;
    match ban_answer(dir, &req, &want, &start).await {
        Ok(status) => Ok(BanAnswer {
            status,
            set: read_ban_set(dir),
        }),
        Err(e) => {
            // A request reported as failed must not be carried out by a later start.
            let _ = std::fs::remove_file(&req);
            Err(e)
        }
    }
}

fn read_ban_set(dir: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut raw = String::new();
    std::fs::File::open(dir.join("ban-set"))?
        .take(MAX_BAN_SET)
        .read_to_string(&mut raw)?;
    Ok(raw)
}

/// The request as sent, and the name its answer must carry: a list gets its own
/// tag, a single ban is answered with its address.
fn named(body: &str) -> (String, String) {
    match body.strip_prefix("v2\n") {
        Some(rest) => {
            let want = format!("v2 {}", uuid::Uuid::now_v7().simple());
            (format!("{want}\n{rest}"), want)
        }
        None => {
            let addr = body.split_whitespace().nth(1).unwrap_or_default();
            (body.to_owned(), addr.to_owned())
        }
    }
}

/// Start the ban unit and wait for the status line that answers `want`; a refusal names nothing.
async fn ban_answer<F, Fut>(
    dir: &Path,
    req: &Path,
    want: &str,
    start: &F,
) -> Result<String, crate::hostchecks::RunError>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<(), crate::hostchecks::RunError>>,
{
    start().await?;
    let began = tokio::time::Instant::now();
    let mut kicked = began;
    while began.elapsed() < BAN_WAIT {
        if let Ok(s) = std::fs::read_to_string(dir.join("ban-status")) {
            let f: Vec<&str> = s.split_whitespace().skip(2).collect();
            if f.join(" ") == want || matches!(f.as_slice(), [] | ["-"]) {
                return Ok(s);
            }
            // A slow run answering for the request before this one.
            let _ = std::fs::remove_file(dir.join("ban-status"));
        }
        // Still unread: the start merged into a run that was ending, or systemd held it back.
        if kicked.elapsed() >= BAN_KICK && req.exists() {
            start().await?;
            kicked = tokio::time::Instant::now();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let secs = BAN_WAIT.as_secs();
    Err(crate::hostchecks::RunError {
        code: crate::hostchecks::FAILED,
        message: if req.exists() {
            format!("the ban unit did not answer within {secs} seconds")
        } else {
            let what = if want.starts_with("v2 ") {
                "the changes may have been made".to_owned()
            } else {
                format!("{want} may be blocked until the ban runs out")
            };
            format!(
                "the ban unit took the request but did not answer within {secs} seconds; {what}"
            )
        },
    })
}

/// What the ban unit reads: family, canonical address, seconds.
pub fn ban_line(ip: IpAddr, secs: u32) -> String {
    let ip = ip.to_canonical();
    let fam = if ip.is_ipv4() { "ip" } else { "ip6" };
    format!("{fam} {ip} {secs}\n")
}

pub async fn remove() -> Result<(), crate::hostchecks::RunError> {
    crate::hostchecks::run(unit("firewall.remove")).await
}

// ---- the server's view ----

/// Latest snapshot per host (None is this server), with when it arrived.
#[derive(Default)]
pub struct Snapshots {
    raw: Mutex<HashMap<Option<i64>, (String, i64)>>,
    /// This server's apply waiting for an admin's browser to come back: (hash, user, started).
    pub pending: Mutex<Option<(String, String, i64)>>,
}

impl Snapshots {
    pub fn set(&self, host: Option<i64>, mut raw: String) {
        if raw.len() > MAX_SNAPSHOT {
            let mut cut = MAX_SNAPSHOT;
            while !raw.is_char_boundary(cut) {
                cut -= 1;
            }
            raw.truncate(cut);
        }
        if let Ok(mut g) = self.raw.lock() {
            g.insert(host, (raw, crate::db::now_ms()));
        }
    }

    pub fn get(&self, host: Option<i64>) -> Option<(Snapshot, i64)> {
        let g = self.raw.lock().ok()?;
        let (raw, at) = g.get(&host)?;
        Some((parse(raw), *at))
    }
}

/// Shared with the host's firewall units, which use this fixed path too.
pub const DIR: &str = "/var/lib/palisade/firewall";

pub fn dir() -> &'static Path {
    Path::new(DIR)
}

/// Refresh this server's snapshot.
pub async fn refresh_here(st: &AppState) -> Result<(), crate::hostchecks::RunError> {
    let raw = snapshot(dir()).await?;
    st.firewalls.set(None, raw);
    Ok(())
}

/// Failure code when an agent refuses a plan that would restrict a protected port.
pub const PROTECTED: &str = "FIREWALL_PROTECTED";

/// What an agent's firewall guard keeps open: the sshd ports from its sshd_config,
/// or, when none is readable, 22 plus AGENT_FIREWALL_PROTECT if that is set.
/// Err (refuse every plan) when neither tells it which port is SSH.
pub fn guard_ports(etc_ssh: &Path, protect: &[u16]) -> Result<Vec<u16>, String> {
    match sshd_ports(etc_ssh) {
        Ok(p) => Ok(p),
        Err(_) if !protect.is_empty() => Ok(vec![22]),
        Err(why) => Err(format!(
            "{why}; without sshd_config this agent cannot tell which port SSH uses. Mount /etc/ssh/sshd_config and /etc/ssh/sshd_config.d into it read-only, or set AGENT_FIREWALL_PROTECT"
        )),
    }
}

/// Failure code when an agent cannot tell which port its sshd uses and has no
/// AGENT_FIREWALL_PROTECT either: it refuses firewall plans rather than guess.
pub const NO_SSHD: &str = "FIREWALL_NO_SSHD";

/// Most files and bytes read through `Include` (sshd's own depth limit is 16).
const SSHD_MAX_FILES: usize = 64;
const SSHD_MAX_DEPTH: usize = 16;

/// The ports sshd listens on, read the way sshd reads `<etc_ssh>/sshd_config`:
/// keywords in any case, `Keyword value` or `Keyword=value`, quoted values,
/// `Include` (globs, relative to `etc_ssh`), and `Match` blocks skipped (`Port`
/// and `ListenAddress` are not allowed there). Every `Port` (22 when none is
/// set) counts, plus the port of each `ListenAddress host:port`, so a bare
/// `ListenAddress` next to `host:port` ones keeps the `Port` lines guarded.
/// Err when sshd_config (or a file it includes) cannot be read: the caller then
/// must not guess (an agent in a container sees its own /etc/ssh, if any).
pub fn sshd_ports(etc_ssh: &Path) -> Result<Vec<u16>, String> {
    let main = etc_ssh.join("sshd_config");
    let mut st = SshdScan {
        etc: etc_ssh.to_path_buf(),
        ports: Vec::new(),
        listen: Vec::new(),
        files: 0,
    };
    let text = read_sshd(&main).map_err(|e| format!("cannot read {}: {e}", main.display()))?;
    st.parse(&text, 0, false)?;
    let mut out = if st.ports.is_empty() {
        vec![22]
    } else {
        st.ports
    };
    for p in st.listen {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    Ok(out)
}

fn read_sshd(p: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(p)?
        .take(256 * 1024)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// One line of sshd_config: its keyword and arguments, quotes removed, comments dropped.
fn sshd_line(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // The keyword ends at white space or `=`; one `=` may sit between it and the value.
    let end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(line.len());
    let key = line[..end].to_ascii_lowercase();
    let mut rest = line[end..].trim_start();
    if let Some(r) = rest.strip_prefix('=') {
        rest = r.trim_start();
    }
    let mut args = Vec::new();
    let mut chars = rest.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '#' {
            break;
        }
        let mut arg = String::new();
        if c == '"' {
            chars.next();
            for c in chars.by_ref() {
                if c == '"' {
                    break;
                }
                arg.push(c);
            }
        } else {
            while let Some(&c) = chars.peek() {
                if c.is_whitespace() {
                    break;
                }
                arg.push(c);
                chars.next();
            }
        }
        args.push(arg);
    }
    Some((key, args))
}

/// The port of `host:port` or `[v6]:port`; None for a bare address.
fn listen_port(v: &str) -> Option<u16> {
    let (host, port) = v.rsplit_once(':')?;
    if host.contains(':') && !host.ends_with(']') {
        return None; // a bare IPv6 address
    }
    port.parse().ok()
}

/// `*` and `?` in one path component.
fn glob_match(pat: &str, name: &str) -> bool {
    fn m(p: &[u8], n: &[u8]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => m(&p[1..], n) || (!n.is_empty() && m(p, &n[1..])),
            (Some(b'?'), Some(_)) => m(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => m(&p[1..], &n[1..]),
            _ => false,
        }
    }
    m(pat.as_bytes(), name.as_bytes())
}

struct SshdScan {
    etc: std::path::PathBuf,
    ports: Vec<u16>,
    listen: Vec<u16>,
    files: usize,
}

impl SshdScan {
    /// Where an Include path is in this view of the host: `/etc/ssh/...` and relative
    /// paths under `etc`, anything else as it is.
    fn place(&self, p: &str) -> std::path::PathBuf {
        if let Some(r) = p.strip_prefix("/etc/ssh/") {
            self.etc.join(r)
        } else if p.starts_with('/') {
            std::path::PathBuf::from(p)
        } else {
            self.etc.join(p)
        }
    }

    fn include(&mut self, pattern: &str, depth: usize) -> Result<(), String> {
        let path = self.place(pattern);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        if parent.to_string_lossy().contains(['*', '?']) {
            return Err(format!(
                "Include {pattern}: globs in folder names are not read"
            ));
        }
        let mut found = Vec::new();
        let literal = !name.contains(['*', '?']);
        if !literal {
            match std::fs::read_dir(&parent) {
                Ok(rd) => {
                    for e in rd.flatten() {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if glob_match(&name, &n) {
                            found.push(e.path());
                        }
                    }
                }
                // No folder, no match: sshd reads nothing either.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("cannot read {}: {e}", parent.display())),
            }
            found.sort();
        } else {
            found.push(path);
        }
        for f in found {
            self.files += 1;
            if self.files > SSHD_MAX_FILES {
                return Err("sshd_config includes too many files".into());
            }
            let text = match read_sshd(&f) {
                Ok(t) => t,
                // sshd skips an Include that matches nothing, a named file too.
                Err(e) if literal && e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("cannot read {}: {e}", f.display())),
            };
            self.parse(&text, depth + 1, false)?;
        }
        Ok(())
    }

    fn parse(&mut self, text: &str, depth: usize, mut in_match: bool) -> Result<(), String> {
        if depth > SSHD_MAX_DEPTH {
            return Err("sshd_config includes nest too deep".into());
        }
        for line in text.lines() {
            let Some((key, args)) = sshd_line(line) else {
                continue;
            };
            match key.as_str() {
                "match" => {
                    in_match = !args.first().is_some_and(|a| a.eq_ignore_ascii_case("all"));
                }
                // Port and ListenAddress are not allowed inside Match; sshd would refuse them.
                _ if in_match => {}
                "include" => {
                    for a in &args {
                        self.include(a, depth)?;
                    }
                }
                "port" => {
                    for a in &args {
                        if let Ok(p) = a.parse::<u16>()
                            && p != 0
                            && !self.ports.contains(&p)
                        {
                            self.ports.push(p);
                        }
                    }
                }
                "listenaddress" => {
                    if let Some(p) = args.first().and_then(|a| listen_port(a))
                        && p != 0
                        && !self.listen.contains(&p)
                    {
                        self.listen.push(p);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// The agent's own last check before it loads a plan: never close a port sshd
/// listens on to everyone, and never restrict a port in AGENT_FIREWALL_PROTECT
/// at all. The server checks too, but a plan reaches the agent from the server,
/// so this check must not depend on it.
pub fn agent_guard(rules: &[Rule], ssh: &[u16], protect: &[u16]) -> Result<(), String> {
    for r in rules {
        if protect.contains(&r.port) {
            return Err(format!(
                "{}/{} is in AGENT_FIREWALL_PROTECT on this host; Palisade may not restrict it",
                r.port,
                r.proto.as_str()
            ));
        }
        if r.proto == Proto::Tcp && r.allow.is_empty() && ssh.contains(&r.port) {
            return Err(format!(
                "the plan closes {}/tcp, where this host's sshd listens, to everyone",
                r.port
            ));
        }
    }
    Ok(())
}

/// Every 15 minutes, read this server's firewall when the folder is mounted.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(Duration::from_secs(900));
        loop {
            t.tick().await;
            if dir().is_dir()
                && let Err(e) = refresh_here(&st).await
            {
                tracing::debug!(error = %e.message, "firewall snapshot failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn agents_refuse_plans_that_close_ssh_or_touch_protected_ports() {
        use super::{Proto, Rule, agent_guard, sshd_ports};
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-sshd-{}", crate::db::new_id()));
        std::fs::create_dir_all(d.join("sshd_config.d")).expect("dir");
        assert!(sshd_ports(&d).is_err(), "nothing readable: no guess");
        std::fs::write(
            d.join("sshd_config"),
            "# Port 2200\nInclude /etc/ssh/sshd_config.d/*.conf\nport 2222\nListenAddress 10.0.0.5\n",
        )
        .expect("main");
        std::fs::write(
            d.join("sshd_config.d/10-extra.conf"),
            "ListenAddress [::1]:2223\nListenAddress 0.0.0.0:2224\n",
        )
        .expect("drop-in");
        std::fs::write(d.join("sshd_config.d/ignored.txt"), "Port 9999\n").expect("other");
        let ssh = sshd_ports(&d).expect("ports");
        assert_eq!(ssh, vec![2222, 2223, 2224]);
        let rule = |port, proto, allow: &[&str]| Rule {
            port,
            proto,
            allow: allow.iter().map(|s| (*s).to_owned()).collect(),
            docker: false,
        };
        // Closing the real SSH port to everyone is refused; narrowing it is the admin's call.
        assert!(agent_guard(&[rule(2222, Proto::Tcp, &[])], &ssh, &[]).is_err());
        assert!(agent_guard(&[rule(2222, Proto::Tcp, &["10.0.0.0/8"])], &ssh, &[]).is_ok());
        assert!(agent_guard(&[rule(2222, Proto::Udp, &[])], &ssh, &[]).is_ok());
        assert!(agent_guard(&[rule(22, Proto::Tcp, &[])], &[22], &[]).is_err());
        // Protected ports may not appear in a plan at all.
        assert!(agent_guard(&[rule(8443, Proto::Tcp, &["10.0.0.0/8"])], &ssh, &[8443]).is_err());
        assert!(agent_guard(&[rule(8443, Proto::Udp, &[])], &ssh, &[8443]).is_err());
        assert!(agent_guard(&[rule(80, Proto::Tcp, &[])], &ssh, &[8443]).is_ok());
        // No sshd_config to read: refuse unless the host names its ports itself.
        let none = d.join("nothing-here");
        let why = super::guard_ports(&none, &[]).expect_err("fail closed");
        assert!(
            why.contains("AGENT_FIREWALL_PROTECT") && why.contains("read-only"),
            "{why}"
        );
        assert_eq!(super::guard_ports(&none, &[2222]), Ok(vec![22]));
        assert_eq!(super::guard_ports(&d, &[]), Ok(ssh));
        let _ = std::fs::remove_dir_all(&d);
    }

    use super::*;

    fn sshd(main: &str, extra: &[(&str, &str)]) -> Result<Vec<u16>, String> {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-sshd-{}", crate::db::new_id()));
        std::fs::create_dir_all(d.join("sshd_config.d")).expect("dir");
        std::fs::write(d.join("sshd_config"), main).expect("main");
        for (n, t) in extra {
            std::fs::write(d.join(n), t).expect("extra");
        }
        let r = sshd_ports(&d);
        let _ = std::fs::remove_dir_all(&d);
        r
    }

    #[test]
    fn sshd_config_is_read_the_way_sshd_reads_it() {
        for (cfg, want) in [
            ("Port=2222\n", vec![2222]),
            ("Port = 2222\n", vec![2222]),
            ("  PORT\t\"2222\"\n", vec![2222]),
            ("port 2222 # old one was 22\n", vec![2222]),
            ("Port 2222\nPort 2200\n", vec![2222, 2200]),
            ("# Port 2200\n", vec![22]),
            ("", vec![22]),
            // A bare ListenAddress uses Port; host:port adds its own; 22 is not dropped.
            (
                "ListenAddress 10.0.0.5\nListenAddress 0.0.0.0:2224\n",
                vec![22, 2224],
            ),
            (
                "ListenAddress=[::1]:2223\nListenAddress ::1\n",
                vec![22, 2223],
            ),
            // Match blocks cannot hold Port; a stray one is not trusted.
            (
                "Port 2222\nMatch User bob\n  Port 9999\nMatch all\nPort 2200\n",
                vec![2222, 2200],
            ),
        ] {
            assert_eq!(sshd(cfg, &[]).expect(cfg), want, "{cfg:?}");
        }
        // Include, relative or under /etc/ssh, with globs, in order.
        let got = sshd(
            "Include sshd_config.d/*.conf\nInclude /etc/ssh/extra\n",
            &[
                ("sshd_config.d/20-b.conf", "Port 2202\n"),
                ("sshd_config.d/10-a.conf", "Port=2201\n"),
                ("sshd_config.d/x.conf.bak", "Port 9999\n"),
                ("extra", "Port 2203\n"),
            ],
        )
        .expect("include");
        assert_eq!(got, vec![2201, 2202, 2203]);
        // A named file that is missing matches nothing, as for sshd.
        assert_eq!(sshd("Include /etc/ssh/missing.conf\n", &[]), Ok(vec![22]));
        // One that exists but cannot be read (here a folder) is not guessed past.
        assert!(sshd("Include /etc/ssh/sshd_config.d\n", &[]).is_err());
        // An include loop stops.
        assert!(sshd("Include /etc/ssh/sshd_config\n", &[]).is_err());
    }

    const RAW: &str = "### nft
table ip filter {
\tchain DOCKER {
\t}
\tchain DOCKER-USER {
\t}
\tchain INPUT {
\t\ttype filter hook input priority filter; policy accept;
\t}
}
table ip crowdsec {
\tchain crowdsec-chain-input {
\t}
}
table inet firewalld {
\tchain filter_INPUT {
\t}
}
table inet palisade {
\tchain input {
\t}
}
### iptables-legacy
-A INPUT -j ACCEPT
### ufw
Status: inactive
### firewalld
running
### selinux
Enforcing
### listening
tcp   LISTEN 0      4096         0.0.0.0:22        0.0.0.0:*    users:((\"sshd\",pid=812,fd=3))
tcp   LISTEN 0      4096       127.0.0.1:631       0.0.0.0:*    users:((\"cupsd\",pid=900,fd=7))
tcp   LISTEN 0      4096            [::]:8080         [::]:*    users:((\"docker-proxy\",pid=1,fd=4))
udp   UNCONN 0      0      127.0.0.53%lo:53        0.0.0.0:*    users:((\"systemd-resolve\",pid=5,fd=13))
### status
rolled_back 1763100000 abc123
";

    #[test]
    fn snapshots_are_read_with_owners() {
        let s = parse(RAW);
        let owners: Vec<(&str, &str)> = s
            .tables
            .iter()
            .map(|t| (t.name.as_str(), t.owner))
            .collect();
        assert_eq!(
            owners,
            vec![
                ("filter", "Docker"),
                ("crowdsec", "CrowdSec"),
                ("firewalld", "firewalld"),
                ("palisade", "palisade")
            ]
        );
        assert_eq!(s.legacy_rules, 1);
        assert_eq!(s.ufw, "inactive");
        assert_eq!(s.firewalld, "running");
        assert_eq!(s.selinux, "Enforcing");
        assert_eq!(s.listening.len(), 4);
        assert_eq!(s.listening[0].process, "sshd");
        assert_eq!(s.listening[3].addr, "::");
        assert!(exposed(&s.listening[0]) && !exposed(&s.listening[2]));
        let st = s.status.expect("status");
        assert_eq!(
            (st.state.as_str(), st.at),
            ("rolled_back", 1_763_100_000_000)
        );
    }

    #[test]
    fn ssh_ports_come_from_sshd_and_systemd_listeners() {
        let s = parse(
            "### listening\n\
tcp LISTEN 0 128 0.0.0.0:2222 0.0.0.0:* users:((\"sshd\",pid=812,fd=3))\n\
tcp LISTEN 0 128 [::]:2222 [::]:* users:((\"sshd\",pid=812,fd=4))\n\
tcp LISTEN 0 4096 0.0.0.0:2200 0.0.0.0:* users:((\"systemd\",pid=1,fd=50))\n\
tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=5,fd=13))\n\
udp UNCONN 0 0 0.0.0.0:68 0.0.0.0:* users:((\"systemd\",pid=1,fd=9))\n",
        );
        assert_eq!(ssh_listeners(&s), vec![2200, 2222]);
    }

    #[test]
    fn source_prefixes_are_written_as_plain_numbers() {
        // Found by the firewall_plan fuzz target: Rust's u8 parser takes "+8".
        let rules = check(vec![Rule {
            port: 22,
            proto: Proto::Tcp,
            allow: vec!["10.0.0.0/+8".into(), "fd00::/08".into()],
            docker: false,
        }])
        .expect("ok");
        assert_eq!(rules[0].allow, vec!["10.0.0.0/8", "fd00::/8"]);
        assert!(!body(&rules).contains('+'));
    }

    #[test]
    fn a_huge_status_time_does_not_overflow() {
        // Found by the firewall_snapshot fuzz target.
        let s = parse("### status\napplied 99999999999999999 abc nft\n");
        assert_eq!(s.status.expect("status").at, i64::MAX);
    }

    #[test]
    fn docker_rules_filter_only_dnat_traffic_to_the_published_port() {
        let plain = check(vec![Rule {
            port: 22,
            proto: Proto::Tcp,
            allow: vec!["10.0.0.0/8".into()],
            docker: false,
        }])
        .expect("ok");
        assert!(
            !body(&plain).contains("forward"),
            "no forward chain unless asked"
        );
        let rules = check(vec![
            Rule {
                port: 8080,
                proto: Proto::Tcp,
                allow: vec!["192.168.1.0/24".into(), "fd00::/8".into()],
                docker: true,
            },
            Rule {
                port: 53,
                proto: Proto::Udp,
                allow: vec![],
                docker: true,
            },
        ])
        .expect("ok");
        assert!(covers_docker(&rules));
        let b = body(&rules);
        assert!(b.contains("type filter hook forward priority -5; policy accept;"));
        assert!(b.contains(
            "ct status dnat meta l4proto tcp ct original proto-dst 8080 ip saddr { 192.168.1.0/24 } accept"
        ));
        assert!(b.contains("ct status dnat meta l4proto tcp ct original proto-dst 8080 ip6 saddr { fd00::/8 } accept"));
        assert!(b.contains("ct status dnat meta l4proto udp ct original proto-dst 53 drop"));
        // The input chain still has the same rules.
        assert!(b.contains("tcp dport 8080 drop") && b.contains("udp dport 53 drop"));
        let script = include_str!("../../../examples/host-checks/firewall-apply");
        let allowed = script
            .lines()
            .find_map(|l| l.strip_prefix("allowed='"))
            .and_then(|l| l.strip_suffix('\''))
            .expect("allowed pattern");
        let re = regex::Regex::new(allowed).expect("regex");
        for l in b.lines() {
            assert!(re.is_match(l), "the apply script would refuse {l:?}");
        }
        for w in ["table", "ruleset", "include", "flush", "delete", "add "] {
            assert!(!b.contains(w), "{w}");
        }
        assert!(!re.is_match(
            "    ct status dnat meta l4proto tcp ct original proto-dst 80 dnat to 10.0.0.1"
        ));
        assert!(!re.is_match("    type nat hook forward priority -5; policy accept;"));
        // Old plans without the field still read, and new ones without Docker serialise as before.
        let old: Vec<Rule> =
            serde_json::from_str(r#"[{"port":22,"proto":"tcp","allow":[]}]"#).expect("old");
        assert!(!old[0].docker);
        assert!(
            !serde_json::to_string(&old)
                .expect("json")
                .contains("docker")
        );
    }

    #[test]
    fn plans_are_checked_and_written_only_as_our_table() {
        let rules = check(vec![
            Rule {
                port: 8080,
                proto: Proto::Tcp,
                allow: vec![
                    "100.82.0.0/16".into(),
                    " fd00::/8 ".into(),
                    "100.82.0.0/16".into(),
                ],
                docker: false,
            },
            Rule {
                port: 22,
                proto: Proto::Tcp,
                allow: vec![],
                docker: false,
            },
        ])
        .expect("ok");
        assert_eq!(rules[0].port, 22);
        assert_eq!(rules[1].allow, vec!["100.82.0.0/16", "fd00::/8"]);
        let b = body(&rules);
        assert!(b.contains("tcp dport 8080 ip saddr { 100.82.0.0/16 } accept"));
        assert!(b.contains("tcp dport 8080 ip6 saddr { fd00::/8 } accept"));
        assert!(b.contains("tcp dport 22 drop"));
        assert!(b.contains("policy accept;"));
        // The host-side apply script refuses these words; the generator never emits them.
        for w in ["table", "ruleset", "include", "flush", "delete", "add "] {
            assert!(!b.contains(w), "{w}");
        }
        assert_eq!(hash(&b).len(), 64);
        // The apply script accepts only these line shapes; the generator must stay inside them.
        let script = include_str!("../../../examples/host-checks/firewall-apply");
        let allowed = script
            .lines()
            .find_map(|l| l.strip_prefix("allowed='"))
            .and_then(|l| l.strip_suffix('\''))
            .expect("allowed pattern");
        let re = regex::Regex::new(allowed).expect("regex");
        let wide = check(vec![Rule {
            port: 65535,
            proto: Proto::Udp,
            allow: vec![
                "::ffff:10.1.2.3".into(),
                "2001:db8::/32".into(),
                "10.0.0.1".into(),
            ],
            docker: false,
        }])
        .expect("ok");
        for l in b
            .lines()
            .chain(body(&wide).lines())
            .chain(body(&[]).lines())
        {
            assert!(re.is_match(l), "the apply script would refuse {l:?}");
        }
        assert!(!re.is_match("    tcp dport 22 redirect to :2222"));
        // `add` in an IPv6 address is not a command; as a word of its own it is refused.
        let words = script
            .lines()
            .find_map(|l| l.strip_prefix("words='"))
            .and_then(|l| l.strip_suffix('\''))
            .expect("refused words");
        let words = regex::Regex::new(&format!("(?i){words}")).expect("regex");
        let v6 = [
            "add::",
            "::add",
            "::1:add",
            "2001:db8:add::1",
            "add:add::/32",
        ];
        let v6 = check(vec![Rule {
            port: 22,
            proto: Proto::Tcp,
            allow: v6.map(str::to_owned).to_vec(),
            docker: true,
        }])
        .expect("ok");
        for l in body(&v6).lines().chain(b.lines()) {
            assert!(re.is_match(l) && !words.is_match(l), "refused: {l:?}");
        }
        for l in [
            "add table ip x",
            "  ADD rule",
            "x;add chain",
            "{ flush ruleset }",
        ] {
            assert!(words.is_match(l), "not refused: {l:?}");
        }
        assert!(!re.is_match("    type nat hook prerouting priority -100; policy accept;"));
        assert!(
            check(vec![Rule {
                port: 0,
                proto: Proto::Tcp,
                allow: vec![],
                docker: false
            }])
            .is_err()
        );
        assert!(
            check(vec![Rule {
                port: 1,
                proto: Proto::Udp,
                allow: vec!["10.0.0.0/33".into()],
                docker: false
            }])
            .is_err()
        );
        assert!(
            check(vec![Rule {
                port: 1,
                proto: Proto::Udp,
                allow: vec!["x; flush ruleset".into()],
                docker: false
            }])
            .is_err()
        );
    }

    fn ban_dir() -> std::path::PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-ban-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("dir");
        d
    }

    /// Stands in for the ban unit: takes the request, then answers after a moment.
    async fn fake_unit(dir: std::path::PathBuf, log: Arc<Mutex<Vec<String>>>) {
        let Ok(line) = std::fs::read_to_string(dir.join("ban")) else {
            return;
        };
        std::fs::remove_file(dir.join("ban")).expect("take");
        log.lock().expect("log").push(line.trim().to_owned());
        tokio::time::sleep(Duration::from_millis(80)).await;
        let addr = line.split_whitespace().nth(1).expect("addr");
        std::fs::write(dir.join("ban-status"), format!("ok 1 {addr}\n")).expect("status");
    }

    #[tokio::test]
    async fn bans_at_the_same_time_are_all_carried_out() {
        let d = ban_dir();
        let log = Arc::new(Mutex::new(Vec::new()));
        let mut all = tokio::task::JoinSet::new();
        for i in 1..=8u8 {
            let (dir, log) = (d.clone(), log.clone());
            all.spawn(async move {
                let start = || {
                    tokio::spawn(fake_unit(dir.clone(), log.clone()));
                    async { Ok(()) }
                };
                let ip = IpAddr::from([203, 0, 113, i]);
                let a = ban_with(&dir, &ban_line(ip, 60), start).await?;
                banned(ip, &a.status)
            });
        }
        while let Some(r) = all.join_next().await {
            r.expect("task").expect("banned");
        }
        let mut got = log.lock().expect("log").clone();
        got.sort();
        let want: Vec<String> = (1..=8).map(|i| format!("ip 203.0.113.{i} 60")).collect();
        assert_eq!(got, want);
    }

    #[tokio::test]
    async fn an_unread_ban_is_started_again_and_a_failed_one_is_withdrawn() {
        let d = ban_dir();
        let log = Arc::new(Mutex::new(Vec::new()));
        let starts = std::sync::atomic::AtomicUsize::new(0);
        let ip = IpAddr::from([203, 0, 113, 9]);
        // The first start is lost, as when it merges into a run that is ending.
        let start = || {
            if starts.fetch_add(1, std::sync::atomic::Ordering::Relaxed) > 0 {
                tokio::spawn(fake_unit(d.clone(), log.clone()));
            }
            async { Ok(()) }
        };
        ban_with(&d, &ban_line(ip, 60), start)
            .await
            .expect("banned");
        assert_eq!(log.lock().expect("log").len(), 1);

        let e = ban_with(&d, &ban_line(ip, 60), || async { Ok(()) })
            .await
            .err()
            .expect("no answer");
        assert!(e.message.contains("did not answer"), "{}", e.message);
        assert!(!d.join("ban").exists(), "a later start would carry it out");
    }

    #[test]
    fn firewall_units_keep_the_shared_folder_and_allow_a_full_undo() {
        let ban = include_str!("../../../examples/host-checks/palisade-firewall-ban.service");
        for u in [
            ban,
            include_str!("../../../examples/host-checks/palisade-firewall-apply.service"),
            include_str!("../../../examples/host-checks/palisade-firewall-remove.service"),
            include_str!("../../../examples/host-checks/palisade-firewall-snapshot.service"),
        ] {
            assert!(
                u.contains("RuntimeDirectory=palisade-firewall\nRuntimeDirectoryPreserve=yes\n")
            );
        }
        let (unit, _) = ban.split_once("[Service]").expect("sections");
        assert!(unit.contains("StartLimitIntervalSec=60\n"));
        let burst = format!("StartLimitBurst={}\n", crate::hostchecks::BAN_BURST);
        assert!(unit.contains(&burst));
        // Undoing every block in force, plus a minute of new ones, fits in one window.
        assert!(
            crate::hostchecks::BAN_BURST as usize
                >= crate::response::MAX_ACTIVE + crate::response::PER_MINUTE
        );
    }

    #[test]
    fn ban_lines_are_canonical_and_owned_by_palisade() {
        let ip = |s: &str| s.parse::<IpAddr>().expect("ip");
        assert_eq!(ban_line(ip("203.0.113.7"), 14400), "ip 203.0.113.7 14400\n");
        assert_eq!(
            ban_line(ip("::ffff:203.0.113.7"), 60),
            "ip 203.0.113.7 60\n"
        );
        assert_eq!(ban_line(ip("2001:DB8::1"), 600), "ip6 2001:db8::1 600\n");
        assert_eq!(owner("inet", "palisade_ban", &[]), "palisade");
        // The ban unit's own pattern, kept in step with ban_line.
        let script = include_str!("../../../examples/host-checks/firewall-ban");
        assert!(script.contains(
            "(ip [0-9]{1,3}(\\.[0-9]{1,3}){3}|ip6 [0-9a-f:]{2,39}(/64)?) (0|[1-9][0-9]{1,5})"
        ));
    }

    #[test]
    fn ops_round_trip() {
        let op = Op::Apply {
            rules: vec![Rule {
                port: 80,
                proto: Proto::Tcp,
                allow: vec![],
                docker: false,
            }],
        };
        let s = serde_json::to_string(&op).expect("json");
        assert_eq!(serde_json::from_str::<Op>(&s).expect("op"), op);
        assert_eq!(
            serde_json::from_str::<Op>(r#"{"op":"snapshot"}"#).expect("op"),
            Op::Snapshot
        );
    }

    #[tokio::test]
    async fn a_late_answer_for_another_ban_is_not_taken_for_this_one() {
        let d = ban_dir();
        let ip = IpAddr::from([203, 0, 113, 9]);
        // The run before this one is slow: it answers first, then ours is carried out.
        let ran = std::sync::atomic::AtomicBool::new(false);
        let start = || {
            let d = d.clone();
            // Asked again on a slow machine: the first run still answers, once.
            let again = ran.swap(true, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                if again {
                    return;
                }
                std::fs::write(d.join("ban-status"), "ok 1 203.0.113.8\n").expect("status");
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = std::fs::remove_file(d.join("ban"));
                std::fs::write(d.join("ban-status"), "ok 1 203.0.113.9\n").expect("status");
            });
            async { Ok(()) }
        };
        let a = ban_with(&d, &ban_line(ip, 60), start)
            .await
            .expect("answer");
        banned(ip, &a.status).expect("banned");

        // Taken but never answered: the message must not claim nothing happened.
        let e = ban_with(&d, &ban_line(ip, 60), || {
            let _ = std::fs::remove_file(d.join("ban"));
            async { Ok(()) }
        })
        .await
        .err()
        .expect("no answer");
        assert!(e.message.contains("may be blocked"), "{}", e.message);
    }

    #[tokio::test]
    async fn a_late_answer_for_another_list_is_not_taken_for_this_one() {
        let d = ban_dir();
        let ran = std::sync::atomic::AtomicBool::new(false);
        let start = || {
            let d = d.clone();
            // Asked again on a slow machine: the first run still answers, once.
            let again = ran.swap(true, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                if again {
                    return;
                }
                let Ok(req) = std::fs::read_to_string(d.join("ban")) else {
                    return;
                };
                let tag = req.lines().next().expect("tag").to_owned();
                // The earlier list is answered, set and all, before ours is taken.
                std::fs::write(d.join("ban-set"), "earlier").expect("set");
                std::fs::write(d.join("ban-status"), "ok 1 v2 0123\n").expect("status");
                tokio::time::sleep(Duration::from_millis(150)).await;
                let _ = std::fs::remove_file(d.join("ban"));
                std::fs::write(d.join("ban-set"), "ours").expect("set");
                std::fs::write(d.join("ban-status"), format!("failed 1 {tag}\n")).expect("status");
            });
            async { Ok(()) }
        };
        let a = ban_with(&d, "v2\nip 203.0.113.9 0\n", start)
            .await
            .expect("answer");
        assert!(a.status.starts_with("failed"), "{}", a.status);
        assert_eq!(a.set.expect("set"), "ours");

        let e = ban_with(&d, "v2\n", || {
            let _ = std::fs::remove_file(d.join("ban"));
            async { Ok(()) }
        })
        .await
        .err()
        .expect("no answer");
        assert!(e.message.contains("may have been made"), "{}", e.message);
    }
}
