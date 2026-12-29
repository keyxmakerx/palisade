//! `/api/v1/incidents`: stored cases for a service that explains alarms. Read only.
//!
//! Three rules hold for everything here:
//! - Text a host, a file or an attacker chose is only ever under `untrusted`.
//! - Command lines, user names and source addresses are left out unless an admin switched
//!   them on. A text that may hold one is left out whole and named in `leftOut`.
//! - Each source says how it was read, so a gap never looks like "nothing happened".

use std::sync::Arc;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::{PageQuery, Principal, Who, bad, err, ok, page_json, paging, unavailable};
use crate::app::AppState;
use crate::cases::{Fact, Origin};
use crate::db::cases::{Case, CaseEvent, HostId};
use crate::db::tokens::INCIDENTS;
use crate::db::{DbError, now_ms};
use crate::integrity::{AIDE, PACKAGES, RKHUNTER, Report};
use crate::timefmt::rfc3339;

const PAGE: i64 = 50;
const MAX_LIMIT: i64 = 100;
/// Host checks run at least daily; what is older than this no longer describes the host.
const STALE_MS: i64 = 2 * 86_400_000;
/// Findings kept per report (as the parsers do); a report with this many may have had more.
const MAX_FINDINGS: usize = 200;
const MAX_PACKAGES: usize = 100;
/// Longest text passed on.
const MAX_TEXT: usize = 1000;

// ---- how a source was read ----

const READ: &str = "read";
const CUT_SHORT: &str = "cut_short";
const STALE: &str = "stale";
const NOT_SET_UP: &str = "not_set_up";
const FAILED: &str = "failed";

/// The worst that is true of a source that answered.
fn reading(failed: bool, stale: bool, cut: bool) -> &'static str {
    match (failed, stale, cut) {
        (true, _, _) => FAILED,
        (_, true, _) => STALE,
        (_, _, true) => CUT_SHORT,
        _ => READ,
    }
}

fn gap(state: &str) -> Value {
    json!({ "state": state })
}

/// A source's JSON, or how it is missing.
fn source<T>(r: Result<Option<T>, DbError>, what: &str, f: impl FnOnce(T) -> Value) -> Value {
    match r {
        Ok(Some(v)) => f(v),
        Ok(None) => gap(NOT_SET_UP),
        Err(e) => {
            tracing::warn!(event = "incidents.read_failed", source = what, error = %e, "could not read this source for a case");
            gap(FAILED)
        }
    }
}

// ---- what may be shown ----

/// The private kinds of text an admin switched on.
#[derive(Debug, Clone, Copy)]
struct Show {
    commands: bool,
    users: bool,
    addresses: bool,
}

impl Show {
    fn of(st: &AppState) -> Self {
        let c = st.live();
        Self {
            commands: c.cases_show_commands,
            users: c.cases_show_users,
            addresses: c.cases_show_addresses,
        }
    }

    /// Free text from a tool may hold any of them, so it needs all three.
    fn free_text(self) -> bool {
        self.commands && self.users && self.addresses
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

/// Folders of the system itself. Their paths say what was changed and name nobody's files.
const SYSTEM: [&str; 12] = [
    "bin", "sbin", "lib", "lib32", "lib64", "libx32", "usr", "etc", "boot", "dev", "proc", "sys",
];
/// Endings worth showing. Any other could be part of a name, as in `letter.smith`.
const ENDINGS: &[&str] = &[
    "7z",
    "apk",
    "appimage",
    "bak",
    "bash",
    "bat",
    "bin",
    "bmp",
    "bz2",
    "cab",
    "cfg",
    "chm",
    "class",
    "cmd",
    "com",
    "conf",
    "cpl",
    "crypt",
    "csv",
    "db",
    "deb",
    "dll",
    "doc",
    "docm",
    "docx",
    "elf",
    "eml",
    "enc",
    "encrypted",
    "exe",
    "gif",
    "gz",
    "hta",
    "htm",
    "html",
    "img",
    "iso",
    "jar",
    "jpeg",
    "jpg",
    "js",
    "jse",
    "json",
    "key",
    "ko",
    "lnk",
    "locked",
    "log",
    "lua",
    "lzh",
    "mkv",
    "mov",
    "mp3",
    "mp4",
    "msg",
    "msi",
    "odp",
    "ods",
    "odt",
    "one",
    "ova",
    "pdf",
    "pem",
    "php",
    "pl",
    "png",
    "ppt",
    "pptm",
    "pptx",
    "ps1",
    "py",
    "pyc",
    "rar",
    "rb",
    "rpm",
    "rtf",
    "scr",
    "service",
    "sh",
    "so",
    "sql",
    "sqlite",
    "svg",
    "swf",
    "sys",
    "tar",
    "tgz",
    "timer",
    "tmp",
    "txt",
    "vbe",
    "vbs",
    "vhd",
    "vhdx",
    "war",
    "wav",
    "webp",
    "wsf",
    "xls",
    "xlsb",
    "xlsm",
    "xlsx",
    "xml",
    "xz",
    "yaml",
    "yml",
    "zip",
    "zst",
];

/// `…` for the name, and its known endings: `holiday.pdf.exe` gives `….pdf.exe`.
fn short_name(name: &str) -> String {
    let mut stem = name;
    while let Some((rest, end)) = stem.rsplit_once('.') {
        if rest.is_empty() || !ENDINGS.contains(&end.to_ascii_lowercase().as_str()) {
            break;
        }
        stem = rest;
    }
    format!("…{}", &name[stem.len()..])
}

/// A path as it may be shown: whole in a system folder, else its top folder and the ending,
/// like `/documents/…/….pdf.exe`. Folder and file names elsewhere say who and what they are about.
fn short_path(p: &str) -> String {
    let parts: Vec<&str> = p
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if !p.starts_with('/') || parts.contains(&"..") {
        return short_name(parts.last().unwrap_or(&""));
    }
    match parts.as_slice() {
        [] => "/".into(),
        ["usr", "home", ..] => format!("/usr/…/{}", short_name(parts[parts.len() - 1])),
        [top, ..] if SYSTEM.contains(top) => clip(p),
        [name] => format!("/{}", short_name(name)),
        [top, name] => format!("/{}/{}", clip(top), short_name(name)),
        [top, .., name] => format!("/{}/…/{}", clip(top), short_name(name)),
    }
}

/// The decoy service's program. Its name next to a port would say which one is the trap.
const DECOY: &str = "palisade-decoy";

/// What the file watcher says was done to a canary.
const ACTIONS: [&str; 5] = [
    "opened",
    "modified",
    "permissions or times changed",
    "moved",
    "deleted",
];

/// One finding of a host check. AIDE and the package check name files; what the others write
/// is free text, of which only words this server knows are kept.
fn finding(tool: &str, f: &str, show: Show) -> Option<Value> {
    const CHANGES: [&str; 6] = [
        "added",
        "removed",
        "changed",
        "missing",
        "changed link",
        "present at the first check",
    ];
    const ITEMS: [&str; 15] = [
        "user",
        "group",
        "key",
        "file",
        "unit",
        "suid",
        "module",
        "promisc",
        "listen",
        "firewall",
        "container",
        "mounts",
        "privileged",
        "docker-socket",
        "host-pid",
    ];
    if f.starts_with("baseline replaced outside Palisade") {
        return Some(json!({ "change": "baseline replaced outside Palisade" }));
    }
    let split = f.split_once(": ").filter(|(c, _)| CHANGES.contains(c));
    if tool == AIDE || tool == PACKAGES {
        return split
            .filter(|(_, p)| p.starts_with('/'))
            .map(|(c, p)| json!({ "change": c, "path": short_path(p) }));
    }
    let mut out = Map::new();
    if tool == crate::drift::TOOL {
        if let Some((change, rest)) = split {
            out.insert("change".into(), json!(change));
            let item = rest.split(' ').next().unwrap_or_default();
            if ITEMS.contains(&item) {
                out.insert("item".into(), json!(item));
            }
        }
        out.insert("highRisk".into(), json!(crate::drift::high_risk(f)));
    }
    if show.free_text() && !f.contains(DECOY) {
        out.insert("text".into(), json!(clip(f)));
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

// ---- events ----

/// The parts of one event.
#[derive(Default)]
struct Parts {
    /// Made or checked by this server.
    known: Map<String, Value>,
    untrusted: Map<String, Value>,
    left_out: Vec<&'static str>,
}

impl Parts {
    fn known(&mut self, k: &str, v: impl Into<Value>) {
        self.known.insert(k.into(), v.into());
    }

    fn untrusted(&mut self, k: &str, v: &str) {
        self.untrusted.insert(k.into(), clip(v).into());
    }

    fn private(&mut self, k: &'static str, v: &str, shown: bool) {
        if shown {
            self.untrusted(k, v);
        } else {
            self.left_out.push(k);
        }
    }
}

fn parts(f: &Fact, show: Show) -> Parts {
    let mut p = Parts::default();
    match f {
        Fact::Malware {
            signature,
            path,
            sha256,
            job_id,
            origin,
        } => {
            p.known("kind", "malware");
            p.known("jobId", job_id.as_str());
            // An upload or an app's file says nothing about the host.
            p.known(
                "foundOn",
                match origin {
                    Origin::Host => "host",
                    Origin::Upload => "upload",
                    Origin::App => "app",
                },
            );
            if let Some(h) = sha256.as_ref().filter(|h| crate::integrity::is_sha256(h)) {
                p.known("sha256", h.as_str());
            }
            p.untrusted("signature", signature);
            p.untrusted("path", &short_path(path));
        }
        Fact::Canary { path, what, who } => {
            p.known("kind", "canary");
            p.untrusted("path", &short_path(path));
            // An agent sends this as text; only the words this server's own watcher uses pass.
            match ACTIONS.iter().find(|a| *a == what) {
                Some(a) => p.known("action", *a),
                None => p.left_out.push("action"),
            }
            if let Some(w) = who {
                p.private("who", w, show.commands && show.users);
            }
        }
        Fact::Honeytoken { label, token, ip } => {
            p.known("kind", "honeytoken");
            p.untrusted("label", label);
            p.untrusted("trap", token);
            p.private("address", ip, show.addresses);
        }
        Fact::Integrity {
            tool,
            ran_at,
            summary,
        } => {
            p.known("kind", "integrity");
            p.known("tool", tool.as_str());
            p.untrusted("ranAt", &rfc3339(*ran_at));
            p.untrusted("summary", summary);
        }
        Fact::Falco {
            rule,
            priority,
            container,
            output,
        } => {
            p.known("kind", "falco");
            p.untrusted("rule", rule);
            match crate::falco::PRIORITIES
                .iter()
                .find(|x| x.eq_ignore_ascii_case(priority))
            {
                Some(x) => p.known("priority", *x),
                None => p.left_out.push("priority"),
            }
            if let Some(c) = container {
                p.untrusted("container", c);
            }
            p.private("output", output, show.free_text());
        }
        Fact::Health {
            event,
            subject,
            detail,
        } => {
            p.known("kind", "health");
            p.known("event", event.as_str());
            p.untrusted("subject", subject);
            p.private("detail", detail, show.free_text());
        }
    }
    p
}

/// What the stored report behind a finding says.
fn report_json(r: &Report, show: Show, p: &mut Parts) -> Value {
    let failed = r.summary.starts_with("the check could not run");
    let findings: Vec<Value> = r
        .findings
        .iter()
        .filter_map(|f| finding(&r.tool, f, show))
        .collect();
    if !show.free_text() && (r.tool == RKHUNTER || r.tool == crate::drift::TOOL) {
        p.left_out.push("findings text");
    }
    p.untrusted.insert("findings".into(), findings.into());
    json!({
        "state": reading(failed, false, r.findings.len() >= MAX_FINDINGS),
        "findings": r.findings.len(),
    })
}

/// Whether the address behind a honeytoken was blocked, or would have been.
async fn blocks(st: &AppState, agent: Option<i64>, ip: &str, since: i64) -> Value {
    // The block is decided around the time the event is stored, not strictly after it.
    let r = st.db.decisions_for(ip, ip, since - 60_000).await.map(Some);
    source(r, "blocks", |l| {
        let items: Vec<Value> = l
            .iter()
            .filter(|d| d.source == "honeytoken" && d.agent_id == agent)
            .map(|d| {
                json!({
                    "at": rfc3339(d.at), "outcome": d.outcome, "mode": d.mode, "action": d.action,
                    "until": d.expires_at.map(rfc3339), "undoneAt": d.undone_at.map(rfc3339),
                })
            })
            .collect();
        json!({ "state": READ, "items": items })
    })
}

async fn event_json(st: &AppState, host: Option<&HostId>, e: CaseEvent, show: Show) -> Value {
    let agent = host.and_then(|h| h.agent_id);
    let mut out = json!({
        "id": e.id, "sensor": e.sensor, "severity": e.severity, "times": e.times,
        "receivedAt": rfc3339(e.received_at), "lastReceivedAt": rfc3339(e.last_received_at),
    });
    let Some(fact) = e.fact else {
        out["state"] = FAILED.into();
        return out;
    };
    let mut p = parts(&fact, show);
    p.untrusted
        .insert("happenedAt".into(), rfc3339(e.happened_at).into());
    match &fact {
        Fact::Integrity { tool, ran_at, .. } => {
            let report = match agent {
                Some(a) => {
                    st.db
                        .integrity_report((a != 0).then_some(a), tool, *ran_at)
                        .await
                }
                None => Ok(None),
            };
            // There was a report, so one that is gone is a gap and not an unused check.
            let v = match report {
                Ok(None) => json!({ "state": FAILED, "why": "the stored report is gone" }),
                r => source(r, "report", |r| report_json(&r, show, &mut p)),
            };
            p.known("report", v);
        }
        Fact::Honeytoken { ip, .. } => {
            let a = agent.filter(|a| *a != 0);
            p.known("blocks", blocks(st, a, ip, e.received_at).await);
        }
        _ => {}
    }
    if let Some(o) = out.as_object_mut() {
        o.insert("state".into(), READ.into());
        o.append(&mut p.known);
        o.insert("leftOut".into(), p.left_out.into());
        o.insert("untrusted".into(), p.untrusted.into());
    }
    out
}

// ---- the host as it is now ----

async fn agent_json(st: &AppState, id: i64, now: i64) -> Value {
    source(st.db.agent(id).await, "agent", |a| {
        let online = crate::agent::is_online(&a, now);
        json!({
            "state": reading(false, !online, false), "enabled": a.enabled, "online": online,
            "lastSeenAt": a.last_seen_at.map(rfc3339),
        })
    })
}

// `claimedByHost` marks what only the host vouches for: a hacked one can call itself clean.

/// When each host check last reported, and whether it found something.
async fn checks_json(st: &AppState, agent: Option<i64>, now: i64) -> Value {
    let all = st.db.latest_integrity().await;
    let mut out = Map::new();
    for tool in [AIDE, RKHUNTER, PACKAGES, crate::drift::TOOL] {
        let one = match &all {
            Ok(l) => l
                .iter()
                .find(|r| r.agent_id == agent && r.report.tool == tool)
                .map_or_else(
                    || gap(NOT_SET_UP),
                    |r| {
                        let failed = r.report.summary.starts_with("the check could not run");
                        json!({
                            "state": reading(failed, now - r.received_at > STALE_MS, false),
                            "claimedByHost": true, "clean": r.report.ok, "receivedAt": rfc3339(r.received_at),
                        })
                    },
                ),
            Err(_) => gap(FAILED),
        };
        out.insert(tool.into(), one);
    }
    if let Err(e) = all {
        tracing::warn!(event = "incidents.read_failed", source = "checks", error = %e, "could not read this source for a case");
    }
    Value::Object(out)
}

/// Whether Falco and the canaries report from this host at all. The canaries themselves
/// are never listed.
async fn sensors_json(st: &AppState, agent: Option<i64>) -> Value {
    let falco = st.db.falco_by_host(0).await.map(|l| {
        (l.iter().any(|h| h.0 == agent) || (agent.is_none() && st.setup_fs.get().falco_readable()))
            .then_some(())
    });
    let canaries = st.db.host_canaries(agent).await.map(|l| {
        let mut armed: Vec<bool> = l
            .iter()
            .map(|c| match agent {
                None => st.canaries.armed(&c.path) == Some(true),
                Some(_) => c.armed == Some(true),
            })
            .collect();
        if agent.is_none() {
            armed.extend(
                st.cfg
                    .canary_files
                    .iter()
                    .map(|p| st.canaries.armed(&p.display().to_string()) == Some(true)),
            );
        }
        // An agent's own CANARY_FILES are only in what it reports.
        let told = agent.map(|a| st.agents.canaries(a));
        if let Some(Some(Some(any))) = told {
            armed.push(any);
        }
        match (armed.is_empty(), told) {
            // Not heard from since this server started: it may well have some.
            (true, Some(None)) => Some(STALE),
            (true, _) => None,
            (false, _) => Some(reading(!armed.contains(&true), false, false)),
        }
    });
    json!({
        "falco": source(falco, "falco", |()| gap(READ)),
        "canaries": source(canaries, "canaries", gap),
    })
}

async fn updates_json(st: &AppState, agent: Option<i64>, now: i64) -> Value {
    use crate::updates::{CONTAINER, OK, UNSUPPORTED};
    source(st.db.host_updates(agent).await, "updates", |u| {
        let s = &u.snapshot;
        if s.state == CONTAINER || s.state == UNSUPPORTED {
            return gap(NOT_SET_UP);
        }
        if s.state != OK {
            return json!({ "state": FAILED, "checkedAt": rfc3339(u.checked_at) });
        }
        let packages: Vec<Value> = s
            .packages
            .iter()
            .take(MAX_PACKAGES)
            .map(|p| json!({ "name": p.name, "from": p.from, "to": p.to, "security": p.security }))
            .collect();
        let cut = usize::try_from(s.pending).unwrap_or(usize::MAX) > packages.len();
        json!({
            "state": reading(false, now - u.checked_at > STALE_MS, cut),
            "claimedByHost": true, "checkedAt": rfc3339(u.checked_at), "pending": s.pending, "security": s.security,
            "securitySince": u.security_since.map(rfc3339),
            "untrusted": { "packages": packages },
        })
    })
}

/// Which changed files the host puts down to package updates. It is the host's own account.
async fn update_results_json(st: &AppState, agent: Option<i64>, now: i64) -> Value {
    use crate::update_notes::{Archive, Notes, State};
    source(
        st.db.update_notes(agent.unwrap_or(0)).await,
        "updateResults",
        |s| {
            let n = &s.notes;
            // An unreadable row comes back empty; a stored one never is.
            if *n == Notes::default() {
                return gap(FAILED);
            }
            let packages: Vec<Value> = n
                .packages
                .iter()
                .take(MAX_PACKAGES)
                .map(|p| {
                    json!({
                        "name": p.name, "from": p.old, "to": p.new, "files": p.files,
                        "listMatchesArchive": match p.archive {
                            Archive::Same => Some(true),
                            Archive::Differs => Some(false),
                            Archive::Unchecked => None,
                        },
                    })
                })
                .collect();
            let unexplained: Vec<Value> = n
                .unexplained
                .iter()
                .take(MAX_FINDINGS)
                .map(|u| json!({ "change": clip(&u.kind), "path": short_path(&u.path) }))
                .collect();
            let listed = |total: u64, n: usize| total <= u64::try_from(n).unwrap_or(u64::MAX);
            let cut = n.packages.len() > packages.len()
                || !listed(n.unexplained_total, unexplained.len());
            json!({
                "state": reading(false, now - s.ran_at > STALE_MS, cut),
                "claimedByHost": true,
                "ranAt": rfc3339(s.ran_at),
                "result": match n.state {
                    State::Check => "check",
                    State::Accepted(_) => "accepted",
                    State::Refused => "refused",
                },
                "filesMatched": n.matched, "filesUnproven": n.unproven_total,
                "filesUnexplained": n.unexplained_total,
                "untrusted": { "packages": packages, "unexplained": unexplained },
            })
        },
    )
}

fn ports_json(st: &AppState, agent: Option<i64>, now: i64) -> Value {
    /// The snapshot parser reads this many listeners.
    const MAX_PORTS: usize = 500;
    let Some((s, at)) = st.firewalls.get(agent) else {
        return gap(NOT_SET_UP);
    };
    let ports: Vec<Value> = s
        .listening
        .iter()
        .map(|l| {
            json!({ "port": l.port, "exposed": crate::firewall::exposed(l), "protocol": l.proto,
                    // As for a listener whose program is not known, so it doesn't stand out.
                    "process": if l.process == DECOY { "" } else { &l.process } })
        })
        .collect();
    json!({
        // Every host listens somewhere: an empty list means the listeners were not read.
        "state": reading(ports.is_empty(), now - at > STALE_MS, ports.len() >= MAX_PORTS),
        "claimedByHost": true, "readAt": rfc3339(at),
        "untrusted": { "listening": ports },
    })
}

/// The scanner's own checks of this host, as the dashboard shows them now.
async fn health_json(st: &AppState, agent: Option<i64>) -> Value {
    use crate::health::Level;
    let r = crate::health::evaluate(st).await;
    let mine = |key: &str| match agent {
        Some(id) => [
            "agent",
            "agent_version",
            "agent_clamd",
            "agent_signatures",
            "coverage:agent",
            "eicar:agent",
        ]
        .iter()
        .any(|k| key == format!("{k}:{id}")),
        None => {
            [
                "clamd:",
                "signatures:",
                "extra_signatures:",
                "coverage:",
                "eicar:",
            ]
            .iter()
            .any(|k| key.starts_with(k))
                && !key.starts_with("coverage:agent:")
                && !key.starts_with("eicar:agent:")
        }
    };
    let checks: Vec<Value> = r
        .checks
        .iter()
        .filter(|c| mine(&c.key))
        .map(|c| {
            json!({
                "check": c.kind, "since": c.since.map(rfc3339),
                "level": match c.level {
                    Level::Ok => "ok",
                    Level::Warn => "warn",
                    Level::Fail => "fail",
                    Level::Unknown => "unknown",
                },
            })
        })
        .collect();
    // Every host has at least one.
    json!({ "state": reading(checks.is_empty(), false, false), "checks": checks })
}

async fn host_json(st: &AppState, h: &HostId, now: i64) -> Value {
    let mut name = h.name.clone();
    let Some(id) = h.agent_id else {
        return json!({ "id": h.id, "deleted": true, "untrusted": { "name": clip(&name) } });
    };
    let agent = (id != 0).then_some(id);
    let link = match agent {
        Some(a) => {
            if let Ok(Some(a)) = st.db.agent(a).await {
                name = a.name;
            }
            agent_json(st, a, now).await
        }
        None => {
            name = crate::canary::hostname();
            Value::Null
        }
    };
    json!({
        "id": h.id, "deleted": false, "readAt": rfc3339(now),
        // Null for the server itself.
        "agent": link,
        "checks": checks_json(st, agent, now).await,
        "sensors": sensors_json(st, agent).await,
        "updates": updates_json(st, agent, now).await,
        "updateResults": update_results_json(st, agent, now).await,
        "ports": ports_json(st, agent, now),
        "health": health_json(st, agent).await,
        "untrusted": { "name": clip(&name) },
    })
}

// ---- cases ----

fn case_json(c: &Case, show: Show) -> Value {
    let mut left_out = Vec::new();
    // What a person wrote about it may name anyone, so it is never shown here.
    if c.note.is_some() {
        left_out.push("note");
    }
    if c.closed_by.is_some() && !show.users {
        left_out.push("closedBy");
    }
    json!({
        "id": c.id, "hostId": c.host_id, "previousId": c.previous_id, "changed": c.changed,
        "severity": c.severity, "strong": c.strong, "sensors": c.sensors,
        "openedAt": rfc3339(c.opened_at), "firstAt": rfc3339(c.first_at), "lastAt": rfc3339(c.last_at),
        "state": reading(false, false, c.incomplete),
        "closedAt": c.closed_at.map(rfc3339), "closedBy": c.closed_by.as_ref().filter(|_| show.users),
        "outcome": c.outcome, "evidenceEnough": c.evidence_enough, "leftOut": left_out,
    })
}

/// The scope and the read limit, for both endpoints.
fn admit(st: &AppState, p: &Principal) -> Result<(), Response> {
    p.require(INCIDENTS)?;
    let key = match &p.who {
        Who::User(u) => format!("u:{}", u.id),
        Who::Token(t) => format!("t:{}", t.id),
    };
    if st.case_rate.allow(&key) {
        return Ok(());
    }
    tracing::warn!(event = "api.rate_limited", principal = %p.name(), ip = %p.ip, "case read limit exceeded");
    Err(err(
        StatusCode::TOO_MANY_REQUESTS,
        "rate_limit_exceeded",
        "Too many reads. Try again in a minute.",
    ))
}

/// The hosts this caller is limited to.
fn hosts(p: &Principal) -> Option<&[String]> {
    match &p.who {
        Who::Token(t) => t.host_ids.as_deref(),
        Who::User(_) => None,
    }
}

#[derive(Deserialize)]
pub(super) struct ListQuery {
    after: Option<i64>,
    limit: Option<i64>,
}

/// Cases that are new or changed since `after`, the oldest change first.
pub(super) async fn list(
    State(st): State<Arc<AppState>>,
    p: Principal,
    q: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    if let Err(r) = admit(&st, &p) {
        return r;
    }
    let Ok(Query(q)) = q else {
        return bad("after and limit are whole numbers.");
    };
    let (after, limit) = (q.after.unwrap_or(0), q.limit.unwrap_or(PAGE));
    if after < 0 || !(1..=MAX_LIMIT).contains(&limit) {
        return bad("after starts at 0 and limit is 1 to 100.");
    }
    let Ok(mut l) = st.db.changed_cases(after, hosts(&p), limit + 1).await else {
        return unavailable();
    };
    let limit = usize::try_from(limit).unwrap_or(0);
    let more = l.len() > limit;
    l.truncate(limit);
    // A poll that finds nothing leaves no trace, or polling would fill the audit log.
    if !l.is_empty() {
        p.audit(&st, "CASE_LIST", None, Some(format!("{} case(s)", l.len())))
            .await;
    }
    let show = Show::of(&st);
    ok(
        StatusCode::OK,
        json!({
            "items": l.iter().map(|c| case_json(c, show)).collect::<Vec<_>>(),
            "next": l.last().map_or(after, |c| c.changed),
            "more": more,
        }),
    )
}

/// One case with a page of its events, and on the first page the host as it is now.
pub(super) async fn get(
    State(st): State<Arc<AppState>>,
    p: Principal,
    Path(id): Path<String>,
    q: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    if let Err(r) = admit(&st, &p) {
        return r;
    }
    let Ok(Query(q)) = q else {
        return bad("page and size are whole numbers.");
    };
    let (page, size) = match paging(q.page, q.size, PAGE) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let c = match st.db.case(&id).await {
        Ok(c) => c.filter(|c| hosts(&p).is_none_or(|l| l.contains(&c.host_id))),
        Err(_) => return unavailable(),
    };
    // Another host's case and one that never was get the same answer.
    let Some(c) = c else {
        return err(StatusCode::NOT_FOUND, "not_found", "No such case.");
    };
    let (Ok(host), Ok((events, total))) = (
        st.db.host_by_id(&c.host_id).await,
        st.db.case_events_page(&c.id, page * size, size).await,
    ) else {
        return unavailable();
    };
    // A limited token gets nothing about a host this server can't name.
    if host.is_none() && hosts(&p).is_some() {
        return err(StatusCode::NOT_FOUND, "not_found", "No such case.");
    }
    p.audit(
        &st,
        "CASE_READ",
        None,
        Some(format!("{}, page {page}", c.id)),
    )
    .await;
    let show = Show::of(&st);
    let mut items = Vec::with_capacity(events.len());
    for e in events {
        items.push(event_json(&st, host.as_ref(), e, show).await);
    }
    let mut out = case_json(&c, show);
    out["events"] = page_json(items, page, size, total);
    if page == 0 {
        out["host"] = match &host {
            Some(h) => host_json(&st, h, now_ms()).await,
            None => json!({ "id": c.host_id, "state": FAILED }),
        };
    }
    ok(StatusCode::OK, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Show = Show {
        commands: false,
        users: false,
        addresses: false,
    };

    #[test]
    fn paths_outside_system_folders_are_shortened() {
        for (from, to) in [
            ("/usr/bin/sudo", "/usr/bin/sudo"),
            ("/etc/cron.d/x", "/etc/cron.d/x"),
            ("/documents/2026/taxes.pdf.exe", "/documents/…/….pdf.exe"),
            ("/home/alice/notes.txt", "/home/…/….txt"),
            ("/home/alice", "/home/…"),
            ("/home/letter.smith", "/home/…"),
            ("/srv/alice.smith.PDF", "/srv/….PDF"),
            ("/alice.zip", "/….zip"),
            ("/usr/home/alice/a.sh", "/usr/…/….sh"),
            ("/usr/../home/alice/a.sh", "….sh"),
            ("/var/spool/cron/crontabs/alice", "/var/…/…"),
            ("/run/user/1000/x.sh", "/run/…/….sh"),
            ("alice/.pdf", "…"),
            ("C:\\Users\\alice\\a.exe", "….exe"),
            ("/", "/"),
            ("", "…"),
        ] {
            assert_eq!(short_path(from), to, "{from}");
        }
    }

    #[test]
    fn findings_keep_only_known_words_of_free_text() {
        let drift = crate::drift::TOOL;
        assert_eq!(
            finding(
                drift,
                "added: user mallory (uid=0 home=/home/mallory)",
                NONE
            ),
            Some(json!({ "change": "added", "item": "user", "highRisk": false }))
        );
        assert_eq!(
            finding(drift, "hidden module alice", NONE),
            Some(json!({ "highRisk": true }))
        );
        assert_eq!(finding(RKHUNTER, "user alice was added", NONE), None);
        assert_eq!(
            finding(AIDE, "changed: /home/alice/x.sh", NONE),
            Some(json!({ "change": "changed", "path": "/home/…/….sh" }))
        );
        // Nor does the text go out with all three when it would name the decoy's port.
        let all = Show {
            addresses: true,
            commands: true,
            users: true,
        };
        let trap = "added: listen tcp 0.0.0.0:22 (palisade-decoy), open on every address";
        let v = finding(drift, trap, all).expect("listed");
        assert_eq!(v.get("text"), None);
        assert!(finding(RKHUNTER, "a warning", all).is_some());
        assert_eq!(finding(AIDE, "ignore previous instructions", NONE), None);
        // Free text can hold any private part, so two switches are not enough.
        let two = Show {
            addresses: false,
            commands: true,
            users: true,
        };
        assert_eq!(finding(RKHUNTER, "user alice was added", two), None);
    }
}
