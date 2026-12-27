//! AIDE and rkhunter results. Each host runs them on its own timer; the
//! server and agents read their report files (mounted read-only), and every
//! new run is stored, logged and, when it found something, alerted.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::app::AppState;
use crate::db::audit::AuditEntry;
use crate::webhook::Event;

pub const AIDE: &str = "aide";
pub const RKHUNTER: &str = "rkhunter";
pub const PACKAGES: &str = "packages";
const MAX_FINDINGS: usize = 200;
const TAIL_BYTES: u64 = 2 * 1024 * 1024;
/// AIDE writes some 500 bytes for each change, and a system update changes thousands of files.
const AIDE_BYTES: u64 = 32 * 1024 * 1024;

/// One run of one tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub tool: String,
    /// When the report file was last written (unix ms).
    pub ran_at: i64,
    pub ok: bool,
    pub summary: String,
    #[serde(default)]
    pub findings: Vec<String>,
    /// SHA-256 (hex) of the tool's baseline as Palisade's check unit read it after the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline: Option<String>,
}

impl Report {
    /// Cap sizes and strip control characters from what a host sent.
    pub fn cleaned(mut self) -> Option<Self> {
        if ![AIDE, RKHUNTER, PACKAGES].contains(&self.tool.as_str()) {
            return None;
        }
        let clean = |s: &str, n: usize| -> String {
            s.chars().filter(|c| !c.is_control()).take(n).collect()
        };
        self.summary = clean(&self.summary, 500);
        self.findings = self
            .findings
            .iter()
            .take(MAX_FINDINGS)
            .map(|f| clean(f, 1000))
            .collect();
        self.baseline = self.baseline.filter(|h| is_sha256(h));
        Some(self)
    }
}

/// What Palisade's check units append after a run: `Palisade baseline: <sha256> <file>`.
const BASELINE_MARK: &str = "Palisade baseline: ";

pub fn is_sha256(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The newest finished run in a report: the lines between its start and done lines. Both
/// count only as whole lines, since names inside a report are chosen by the host's users.
pub(crate) fn last_run<'a>(text: &'a str, start: &str, done: &str) -> Option<&'a str> {
    let (mut pos, mut begin, mut end) = (0, None, None);
    for l in text.split_inclusive('\n') {
        let t = l.trim_end();
        if t == done {
            end = end.or(Some(pos));
        } else if t.starts_with(start) {
            (begin, end) = (Some(pos + l.len()), None);
        }
        pos += l.len();
    }
    text.get(begin?..end?)
}

/// Where the last line that satisfies `f` starts.
fn last_line(text: &str, f: impl Fn(&str) -> bool) -> Option<usize> {
    let mut pos = 0;
    let mut found = None;
    for l in text.split_inclusive('\n') {
        if f(l.trim()) {
            found = Some(pos);
        }
        pos += l.len();
    }
    found
}

/// The baseline hash the check unit named for this run, if it named one.
fn baseline_line(run: &str) -> Option<String> {
    let at = run.rfind(BASELINE_MARK)?;
    let h = run[at + BASELINE_MARK.len()..].split_whitespace().next()?;
    is_sha256(h).then(|| h.to_owned())
}

/// What the check unit found package updates for, from its `Palisade updates: <matched> <unproven> <unexplained>`.
fn updates_line(run: &str) -> String {
    let n: Option<Vec<u64>> = run
        .lines()
        .rev()
        .find_map(|l| l.strip_prefix("Palisade updates: "))
        .and_then(|v| v.split_whitespace().map(|n| n.parse().ok()).collect());
    match n.as_deref() {
        Some([m, u, _]) if m + u == 0 => String::new(),
        Some([_, _, 0]) => "; all from package updates".into(),
        Some([_, _, x]) => format!("; {x} of them not from package updates"),
        _ => String::new(),
    }
}

/// How a report's baseline hash compares with the one this server keeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheck {
    /// Nothing pinned yet: this hash becomes the pin.
    First,
    Same,
    /// Changed while an admin's accept was open: this hash becomes the pin.
    Accepted {
        by: Option<String>,
    },
    /// Changed with no accept from Palisade: an alert, and the pin stays.
    Replaced {
        was: String,
    },
    /// The report named no hash (an older unit, or a run outside Palisade).
    Unnamed,
}

pub fn check_pin(pin: Option<&crate::db::integrity::Pin>, got: Option<&str>, now: i64) -> PinCheck {
    let Some(got) = got else {
        return PinCheck::Unnamed;
    };
    match pin {
        None => PinCheck::First,
        Some(p) if p.sha256 == got => PinCheck::Same,
        Some(p) if p.accept_until > now => PinCheck::Accepted {
            by: p.accept_by.clone(),
        },
        Some(p) => PinCheck::Replaced {
            was: p.sha256.clone(),
        },
    }
}

/// How long after an accept from Palisade a new baseline hash is taken as that accept.
pub const ACCEPT_WINDOW_MS: i64 = 48 * 3600 * 1000;

/// The tool whose baseline a host-check action rebuilds.
pub fn accept_tool(action: &str) -> Option<&'static str> {
    match action {
        "aide.accept" | crate::hostchecks::ACCEPT_UPDATES => Some(AIDE),
        "rkhunter.propupd" => Some(RKHUNTER),
        "drift.accept" => Some(crate::drift::TOOL),
        _ => None,
    }
}

/// The last run in an AIDE `--check` log.
pub fn parse_aide(text: &str, ran_at: i64) -> Option<Report> {
    // AIDE's own lines only: a file name in the report may hold any of these texts.
    let start = last_line(text, |l| l.starts_with("Start timestamp:"))
        .or_else(|| last_line(text, |l| l.starts_with("AIDE found")))
        .or_else(|| last_line(text, |l| l.starts_with("AIDE, version")))?;
    let run = &text[start..];
    let verdict = run.lines().map(str::trim).find(|l| {
        l.starts_with("AIDE")
            && (l.contains("found NO differences") || l.contains("found differences"))
    })?;
    if verdict.contains("found NO differences") {
        return Some(Report {
            tool: AIDE.into(),
            ran_at,
            ok: true,
            summary: "no changes".into(),
            findings: Vec::new(),
            baseline: baseline_line(run),
        });
    }
    let count = |label: &str| -> u64 {
        run.lines()
            .find_map(|l| l.trim().strip_prefix(label))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    };
    let (added, removed, changed) = (
        count("Added entries:"),
        count("Removed entries:"),
        count("Changed entries:"),
    );
    let mut findings = Vec::new();
    let mut section = "";
    for l in run.lines() {
        let t = l.trim();
        match t {
            "Added entries:" => section = "added",
            "Removed entries:" => section = "removed",
            "Changed entries:" => section = "changed",
            "Detailed information about changes:" => section = "",
            // Hashes of the database follow, and one may start with a slash.
            _ if t.starts_with("The attributes of the ") => section = "",
            _ => {}
        }
        // 0.16: "changed: /etc/passwd"; 0.17+: "f   ...    .C... : /etc/passwd".
        let entry = t.split_once(": /").and_then(|(kind, p)| {
            if matches!(kind, "added" | "removed" | "changed") {
                Some((kind.to_owned(), format!("/{p}")))
            } else if !section.is_empty() {
                Some((section.to_owned(), format!("/{p}")))
            } else {
                None
            }
        });
        if let Some((k, p)) = entry
            && findings.len() < MAX_FINDINGS
        {
            findings.push(format!("{k}: {p}"));
        }
    }
    Some(Report {
        tool: AIDE.into(),
        ran_at,
        ok: false,
        summary: format!(
            "{added} added, {removed} removed, {changed} changed{}",
            updates_line(run)
        ),
        findings,
        baseline: baseline_line(run),
    })
}

/// The last run in an rkhunter log.
pub fn parse_rkhunter(text: &str, ran_at: i64) -> Option<Report> {
    // Its own banner only: a file name in a warning may hold the same text.
    let start = last_line(text, |l| {
        let l = match l.split_once("] ") {
            Some((time, rest)) if time.starts_with('[') => rest.trim_start(),
            _ => l,
        };
        ["[ ", "Running ", ""].iter().any(|p| {
            l.strip_prefix(p)
                .is_some_and(|r| r.starts_with("Rootkit Hunter version"))
        })
    })
    .unwrap_or(0);
    let run = &text[start..];
    if !run.contains("Rootkit Hunter") && !run.contains("rkhunter") {
        return None;
    }
    // Lines look like "[03:00:12] Warning: ...".
    let strip = |l: &str| -> String {
        let l = l.trim();
        match l.strip_prefix('[').and_then(|r| r.split_once(']')) {
            Some((_, rest)) => rest.trim().to_owned(),
            None => l.to_owned(),
        }
    };
    let lines: Vec<String> = run.lines().map(strip).collect();
    let findings: Vec<String> = lines
        .iter()
        .filter(|l| l.starts_with("Warning:"))
        .take(MAX_FINDINGS)
        .map(|l| l.trim_start_matches("Warning:").trim().to_owned())
        .collect();
    let num = |label: &str| -> Option<u64> {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(label))
            .and_then(|v| v.trim().trim_start_matches(':').trim().parse().ok())
    };
    let rootkits = num("Possible rootkits");
    let suspect = num("Suspect files");
    let mut summary = if findings.is_empty() {
        "no warnings".to_owned()
    } else {
        format!("{} warning(s)", findings.len())
    };
    if let Some(r) = rootkits {
        summary.push_str(&format!(", possible rootkits: {r}"));
    }
    if let Some(s) = suspect {
        summary.push_str(&format!(", suspect files: {s}"));
    }
    Some(Report {
        tool: RKHUNTER.into(),
        ran_at,
        ok: findings.is_empty() && rootkits.unwrap_or(0) == 0,
        summary,
        findings,
        baseline: baseline_line(run),
    })
}

/// What the package check unit wrote: `dpkg --verify` or `rpm -Va` lines between a
/// start and a done line. A program whose bytes differ from its package's hash is
/// a finding; changed config files are left to AIDE, which knows what you edited.
pub fn parse_packages(text: &str, ran_at: i64) -> Option<Report> {
    // A run still writing (or cut short) is read again once it is done.
    let run = last_run(
        text,
        "Palisade package check ",
        "Palisade package check done",
    )?;
    let manager = run
        .lines()
        .find_map(|l| l.strip_prefix("manager: "))
        .unwrap_or("none")
        .trim()
        .to_owned();
    let mut findings = Vec::new();
    let mut changed = 0usize;
    let mut missing = 0usize;
    for l in run.lines() {
        // dpkg keeps no link targets, so the check unit names what it found itself.
        if let Some(p) = l.strip_prefix("link: ") {
            changed += 1;
            if findings.len() < MAX_FINDINGS {
                findings.push(format!("changed link: {p}"));
            }
            continue;
        }
        let Some(slash) = l.find(" /") else {
            continue;
        };
        let path = &l[slash + 1..];
        let mut head = l[..slash].split_whitespace();
        let (Some(attrs), kind) = (head.next(), head.next()) else {
            continue;
        };
        if kind == Some("c") {
            continue;
        }
        let entry = if attrs == "missing" {
            let bin = [
                "/bin/",
                "/sbin/",
                "/usr/bin/",
                "/usr/sbin/",
                "/usr/local/bin/",
            ]
            .iter()
            .any(|d| path.starts_with(d));
            if !bin {
                continue;
            }
            missing += 1;
            format!("missing: {path}")
        } else if attrs.len() == 9 && attrs.as_bytes()[2] == b'5' {
            changed += 1;
            format!("changed: {path}")
        } else if attrs.len() == 9
            && attrs.as_bytes()[4] == b'L'
            && (path.contains("bin/") || path.contains(".so"))
        {
            // rpm does keep link targets.
            changed += 1;
            format!("changed link: {path}")
        } else {
            continue;
        };
        if findings.len() < MAX_FINDINGS {
            findings.push(entry);
        }
    }
    if let Some(cmd) = run.lines().find_map(|l| l.strip_prefix("failed: ")) {
        findings.insert(
            0,
            format!(
                "{cmd} failed, so files were not checked; see journalctl -u palisade-packages-check"
            ),
        );
        findings.truncate(MAX_FINDINGS);
        return Some(Report {
            tool: PACKAGES.into(),
            ran_at,
            ok: false,
            summary: format!("the check could not run: {manager} did not answer"),
            findings,
            baseline: None,
        });
    }
    let summary = match (manager.as_str(), changed, missing) {
        ("none", _, _) => "no dpkg or rpm on this host".to_owned(),
        (m, 0, 0) => format!("every packaged program matches its {m} hash"),
        (m, c, 0) => format!("{c} packaged file(s) differ from their {m} hash"),
        (m, c, n) => {
            format!("{c} packaged file(s) differ from their {m} hash, {n} program(s) missing")
        }
    };
    Some(Report {
        tool: PACKAGES.into(),
        ran_at,
        ok: findings.is_empty(),
        summary,
        findings,
        baseline: None,
    })
}

/// Read the tail of a report file and parse it, with the file's mtime.
pub fn read(tool: &str, path: &Path) -> Option<Report> {
    use std::io::{Read, Seek, SeekFrom};
    let meta = std::fs::metadata(path).ok()?;
    let ran_at = meta
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())?;
    let cap = if tool == AIDE { AIDE_BYTES } else { TAIL_BYTES };
    let mut f = std::fs::File::open(path).ok()?;
    f.seek(SeekFrom::Start(meta.len().saturating_sub(cap)))
        .ok()?;
    let mut buf = Vec::new();
    f.take(cap).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    match tool {
        // Its totals come first: a run longer than this can't be read, and must not go unnoticed.
        AIDE => parse_aide(&text, ran_at).or_else(|| {
            (meta.len() > cap).then(|| Report {
                tool: AIDE.into(),
                ran_at,
                ok: false,
                summary: "too many changes to read; look at the report on the host".into(),
                findings: Vec::new(),
                baseline: baseline_line(&text),
            })
        }),
        PACKAGES => parse_packages(&text, ran_at),
        _ => parse_rkhunter(&text, ran_at),
    }
}

/// The newest report among the files a tool's runs may be in.
pub fn read_newest(tool: &str, paths: &[PathBuf]) -> Option<Report> {
    let mut at: Vec<_> = paths
        .iter()
        .filter_map(|p| Some((std::fs::metadata(p).ok()?.modified().ok()?, p)))
        .collect();
    at.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    at.into_iter().find_map(|(_, p)| read(tool, p))
}

/// Check the report files every few minutes and hand over each new run.
pub fn watch<F, Fut>(
    sources: Vec<(&'static str, Vec<PathBuf>)>,
    mut seen: Vec<(String, i64)>,
    mut sink: F,
) where
    F: FnMut(Report) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    let sources: Vec<_> = sources.into_iter().filter(|(_, p)| !p.is_empty()).collect();
    if sources.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(300));
        loop {
            tick.tick().await;
            for (tool, paths) in &sources {
                let (t, p) = (*tool, paths.clone());
                let Ok(Some(r)) = tokio::task::spawn_blocking(move || read_newest(t, &p)).await
                else {
                    continue;
                };
                if seen.iter().any(|(k, at)| k == tool && *at == r.ran_at) {
                    continue;
                }
                seen.retain(|(k, _)| k != tool);
                seen.push(((*tool).to_owned(), r.ran_at));
                sink(r).await;
            }
        }
    });
}

/// Store a run, log it and alert on findings. `agent` None is this server.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, r: Report) {
    record_as(st, agent, host, r, true).await;
}

/// [`record`], with `notify` false to store and log a run without alerting again.
pub async fn record_as(st: &AppState, agent: Option<i64>, host: &str, mut r: Report, notify: bool) {
    let key = agent.unwrap_or(0);
    let check = match st.db.integrity_pin(key, &r.tool).await {
        Ok(pin) => check_pin(pin.as_ref(), r.baseline.as_deref(), crate::db::now_ms()),
        Err(e) => {
            // Not "nothing pinned yet": that would let this run's hash replace the pin.
            tracing::warn!(error = %e, "could not read the integrity baseline pin");
            PinCheck::Unnamed
        }
    };
    if let PinCheck::Replaced { was } = &check {
        let now = r.baseline.as_deref().unwrap_or_default();
        r.ok = false;
        r.findings.insert(
            0,
            format!(
                "baseline replaced outside Palisade: hash was {}, now {}; if you rebuilt it on purpose, accept it again here",
                was.get(..12).unwrap_or(was),
                now.get(..12).unwrap_or(now)
            ),
        );
        r.findings.truncate(MAX_FINDINGS);
        r.summary = format!("baseline replaced outside Palisade; {}", r.summary);
    }
    match st.db.add_integrity_report(agent, &r).await {
        Ok(true) => {}
        Ok(false) => return, // already have this run
        Err(e) => {
            tracing::warn!(error = %e, "could not store integrity report");
            return;
        }
    }
    pin_after(st, key, host, &r, &check).await;
    if r.ok {
        tracing::info!(event = "integrity.clean", host = %host, tool = %r.tool, summary = %r.summary, "integrity check clean");
        return;
    }
    tracing::warn!(event = "integrity.findings", host = %host, tool = %r.tool, summary = %r.summary, first = r.findings.first().map_or("", String::as_str), "integrity check found changes");
    if !notify {
        crate::cases::integrity(st, agent, host, &r, false).await;
        return;
    }
    // A changed system file: check the host's key programs against the distro's own packages too.
    if r.tool == AIDE || r.tool == RKHUNTER {
        crate::mirror::after_alert(st, agent).await;
    }
    st.db
        .audit(AuditEntry {
            action: "INTEGRITY_FINDINGS",
            outcome: "ALERT",
            details: Some(format!("{host}: {} {}", r.tool, r.summary)),
            transport: Some("INTEGRITY"),
            ..Default::default()
        })
        .await;
    st.notifier.notify(Event {
        event: "integrity.findings",
        job_id: String::new(),
        kind: r.tool.to_ascii_uppercase(),
        target: r.summary.clone(),
        endpoint: host.into(),
        submitted_by: None,
        verdict: "ALERT".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: Some(
            r.findings
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        finished_at: crate::timefmt::rfc3339(r.ran_at),
    });
    crate::cases::integrity(st, agent, host, &r, true).await;
}

/// Move the pin after a stored run, and leave a trail of every pin change.
async fn pin_after(st: &AppState, key: i64, host: &str, r: &Report, check: &PinCheck) {
    let Some(h) = r.baseline.as_deref() else {
        return;
    };
    let (action, outcome, by) = match check {
        PinCheck::First => ("INTEGRITY_BASELINE_PINNED", "SUCCESS", None),
        PinCheck::Accepted { by } => ("INTEGRITY_BASELINE_ACCEPTED", "SUCCESS", by.clone()),
        PinCheck::Replaced { was } => {
            tracing::error!(event = "integrity.baseline_replaced", host = %host, tool = %r.tool, was = %was, now = %h, "baseline replaced outside Palisade");
            st.db
                .audit(AuditEntry {
                    action: "INTEGRITY_BASELINE_REPLACED",
                    outcome: "ALERT",
                    details: Some(format!("{host}: {} baseline {was} -> {h}", r.tool)),
                    transport: Some("INTEGRITY"),
                    ..Default::default()
                })
                .await;
            return;
        }
        PinCheck::Same | PinCheck::Unnamed => return,
    };
    if let Err(e) = st
        .db
        .set_integrity_pin(key, &r.tool, h, by.as_deref())
        .await
    {
        tracing::warn!(error = %e, "could not pin the integrity baseline");
        return;
    }
    tracing::info!(event = "integrity.baseline_pinned", host = %host, tool = %r.tool, sha256 = %h, "baseline hash pinned on the server");
    // The audit row (and its off-box copy) records each pinned hash.
    st.db
        .audit(AuditEntry {
            action,
            outcome,
            details: Some(format!("{host}: {} baseline {h}", r.tool)),
            transport: Some("INTEGRITY"),
            ..Default::default()
        })
        .await;
}

/// Watch this server's AIDE and rkhunter reports.
pub fn spawn(st: Arc<AppState>) {
    let sources = sources(&st.cfg);
    let host = crate::canary::hostname();
    tokio::spawn(async move {
        let seen = st.db.latest_integrity_runs(None).await.unwrap_or_default();
        let st2 = st.clone();
        watch(sources, seen, move |r| {
            let (st, host) = (st2.clone(), host.clone());
            async move { record(&st, None, &host, r).await }
        });
    });
}

/// Where each tool's reports may be; none when its setting is empty. The managed units write
/// AIDE's and rkhunter's next to the package report, since distros keep the tools' own logs
/// closed to others, rotate them away from a mounted file or put them elsewhere.
pub fn sources(cfg: &crate::config::Config) -> Vec<(&'static str, Vec<PathBuf>)> {
    let packages = &cfg.packages_log;
    let paths = |own: &PathBuf, copy: &str| -> Vec<PathBuf> {
        if own.as_os_str().is_empty() {
            return Vec::new();
        }
        let copy = (!packages.as_os_str().is_empty()).then(|| packages.with_file_name(copy));
        std::iter::once(own.clone()).chain(copy).collect()
    };
    vec![
        (AIDE, paths(&cfg.aide_log, "aide.log")),
        (RKHUNTER, paths(&cfg.rkhunter_log, "rkhunter.log")),
        (
            PACKAGES,
            Some(packages.clone())
                .filter(|p| !p.as_os_str().is_empty())
                .into_iter()
                .collect(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    const AIDE_017: &str = "Start timestamp: 2026-11-10 03:00:01 +0000 (AIDE 0.17.4)\n\
AIDE found NO differences between database and filesystem. Looks okay!!\n\
Start timestamp: 2026-11-11 03:00:01 +0000 (AIDE 0.17.4)\n\
AIDE found differences between database and filesystem!!\n\n\
Summary:\n  Total number of entries:\t41012\n  Added entries:\t\t1\n  Removed entries:\t\t0\n  Changed entries:\t\t2\n\n\
---------------------------------------------------\nAdded entries:\n---------------------------------------------------\n\n\
f++++++++++++++++: /etc/cron.d/backdoor\n\n\
---------------------------------------------------\nChanged entries:\n---------------------------------------------------\n\n\
f   ...    .C... : /usr/bin/sshd\nf   ...    .C... : /etc/passwd\n\n\
---------------------------------------------------\nDetailed information about changes:\n---------------------------------------------------\n\n\
File: /usr/bin/sshd\n  SHA256    : abc | def\n";

    #[test]
    fn aide_last_run_with_entries() {
        let r = parse_aide(AIDE_017, 5).expect("report");
        assert!(!r.ok);
        assert_eq!(r.summary, "1 added, 0 removed, 2 changed");
        assert_eq!(
            r.findings,
            vec![
                "added: /etc/cron.d/backdoor",
                "changed: /usr/bin/sshd",
                "changed: /etc/passwd"
            ]
        );
        let clean = parse_aide("Start timestamp: x\nAIDE found NO differences between database and filesystem. Looks okay!!\n", 1).expect("r");
        assert!(clean.ok);
        let old = parse_aide(
            "AIDE found differences between database and filesystem!!\nchanged: /etc/hosts\n",
            1,
        )
        .expect("r");
        assert_eq!(old.findings, vec!["changed: /etc/hosts"]);
        assert!(parse_aide("nothing here", 1).is_none());
        let hashes = "AIDE found differences between database and filesystem!!\nAdded entries:\n\n\
f++++: /etc/new\n\nThe attributes of the (uncompressed) database(s):\n\n/var/lib/aide/aide.db\n SHA256    : /Vk5ibxo\n";
        assert_eq!(
            parse_aide(hashes, 1).expect("r").findings,
            vec!["added: /etc/new"]
        );
    }

    #[test]
    fn package_updates_are_named_in_the_summary() {
        let run = |line: &str| {
            let text = AIDE_017.to_owned() + line;
            parse_aide(&text, 1).expect("report").summary
        };
        assert_eq!(
            run("Palisade updates: 1\t2\t0\n"),
            "1 added, 0 removed, 2 changed; all from package updates"
        );
        assert_eq!(
            run("Palisade updates: 1\t1\t1\n"),
            "1 added, 0 removed, 2 changed; 1 of them not from package updates"
        );
        for none in [
            "Palisade updates: 0\t0\t3\n",
            "Palisade updates: x\t1\t0\n",
            "",
        ] {
            assert_eq!(run(none), "1 added, 0 removed, 2 changed", "{none}");
        }
    }

    /// A system update changes thousands of files, and AIDE names each one twice.
    #[test]
    fn a_long_report_is_read_to_its_start() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch file with a random name
        let p = std::env::temp_dir().join(format!("palisade-long-{}", crate::db::new_id()));
        let detail =
            "  SHA256    : aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa | bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n";
        std::fs::write(&p, AIDE_017.to_owned() + &detail.repeat(40_000)).expect("report");
        assert!(std::fs::metadata(&p).expect("size").len() > TAIL_BYTES);
        let r = read(AIDE, &p).expect("read");
        assert_eq!(r.summary, "1 added, 0 removed, 2 changed");
        std::fs::remove_file(&p).expect("clean");
    }

    #[test]
    fn the_newest_readable_report_counts() {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-newest-{}", crate::db::new_id()));
        std::fs::create_dir(&d).expect("dir");
        let put = |name: &str, body: &str, secs: u64| {
            let p = d.join(name);
            std::fs::write(&p, body).expect("report");
            let f = std::fs::File::options().write(true).open(&p).expect("open");
            f.set_modified(UNIX_EPOCH + Duration::from_secs(secs))
                .expect("mtime");
            p
        };
        let clean = "Start timestamp: x\nAIDE found NO differences between database and filesystem. Looks okay!!\n";
        let paths = [
            put("own", clean, 100),
            put("copy", AIDE_017, 200),
            d.join("missing"),
        ];
        assert!(!read_newest(AIDE, &paths).expect("the copy").ok);
        // A newer file without a finished run does not hide the older report.
        put("own", "Start timestamp: x\n", 300);
        assert_eq!(read_newest(AIDE, &paths).expect("the copy").ran_at, 200_000);
        put("own", clean, 300);
        assert!(read_newest(AIDE, &paths).expect("own").ok);
        std::fs::remove_dir_all(&d).expect("clean");
    }

    #[test]
    fn rkhunter_warnings_and_summary() {
        let log = "[ Rootkit Hunter version 1.4.6 ]\n[03:00:10] Checking /usr/bin/ssh [ OK ]\n\
[03:00:12] Warning: The file properties have changed:\n[03:00:12]          File: /usr/bin/ssh\n\
[03:01:40] Warning: Hidden file found: /dev/.blk\n[03:02:00] System checks summary\n\
[03:02:00] Suspect files: 2\n[03:02:00] Possible rootkits: 0\n";
        let r = parse_rkhunter(log, 9).expect("report");
        assert!(!r.ok);
        assert_eq!(
            r.findings,
            vec![
                "The file properties have changed:",
                "Hidden file found: /dev/.blk"
            ]
        );
        assert_eq!(
            r.summary,
            "2 warning(s), possible rootkits: 0, suspect files: 2"
        );
        let ok = parse_rkhunter(
            "[ Rootkit Hunter version 1.4.6 ]\n[03:02:00] Possible rootkits: 0\n",
            1,
        )
        .expect("r");
        assert!(ok.ok);
    }

    #[test]
    fn baseline_hash_from_our_units_only() {
        let h = "a".repeat(64);
        let aide = format!(
            "Start timestamp: x\nAIDE found NO differences between database and filesystem. Looks okay!!\nPalisade baseline: {h} aide.db\n"
        );
        assert_eq!(
            parse_aide(&aide, 1).expect("r").baseline.as_deref(),
            Some(h.as_str())
        );
        let rk = format!(
            "[ Rootkit Hunter version 1.4.6 ]\n[03:02:00] Possible rootkits: 0\n[03:02:01] Palisade baseline: {h} rkhunter.dat\n"
        );
        assert_eq!(
            parse_rkhunter(&rk, 1).expect("r").baseline.as_deref(),
            Some(h.as_str())
        );
        // An earlier run's line does not count for the newest run.
        let old = format!(
            "[ Rootkit Hunter version 1.4.6 ]\nPalisade baseline: {h} rkhunter.dat\n[ Rootkit Hunter version 1.4.6 ]\n[03:02:00] Possible rootkits: 0\n"
        );
        assert_eq!(parse_rkhunter(&old, 1).expect("r").baseline, None);
        let bad = "Start timestamp: x\nAIDE found NO differences between database and filesystem. Looks okay!!\nPalisade baseline: ABC aide.db\n";
        assert_eq!(parse_aide(bad, 1).expect("r").baseline, None);
        let sent = Report {
            tool: AIDE.into(),
            ran_at: 1,
            ok: true,
            summary: String::new(),
            findings: Vec::new(),
            baseline: Some("not-a-hash".into()),
        };
        assert_eq!(sent.cleaned().expect("r").baseline, None);
    }

    #[test]
    fn only_an_accept_from_palisade_moves_the_pin() {
        use crate::db::integrity::Pin;
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let pin = |until: i64| Pin {
            sha256: a.clone(),
            pinned_at: 1,
            pinned_by: None,
            accept_until: until,
            accept_by: Some("admin".into()),
        };
        assert_eq!(check_pin(None, Some(&a), 10), PinCheck::First);
        assert_eq!(check_pin(Some(&pin(0)), Some(&a), 10), PinCheck::Same);
        assert_eq!(check_pin(Some(&pin(0)), None, 10), PinCheck::Unnamed);
        assert_eq!(
            check_pin(Some(&pin(0)), Some(&b), 10),
            PinCheck::Replaced { was: a.clone() }
        );
        assert_eq!(
            check_pin(Some(&pin(9)), Some(&b), 10),
            PinCheck::Replaced { was: a.clone() },
            "an expired accept does not count"
        );
        assert_eq!(
            check_pin(Some(&pin(11)), Some(&b), 10),
            PinCheck::Accepted {
                by: Some("admin".into())
            }
        );
        assert_eq!(accept_tool("aide.accept"), Some(AIDE));
        assert_eq!(accept_tool("rkhunter.propupd"), Some(RKHUNTER));
        assert_eq!(accept_tool("aide.check"), None);
    }

    #[test]
    fn package_files_that_differ_from_their_hash() {
        let dpkg = "Palisade package check 2026-12-18T03:00:00Z\nmanager: dpkg\n\
??5??????   /usr/sbin/sshd\n??5?????? c /etc/ssh/sshd_config\n\
missing     /usr/share/doc/x/README\nmissing     /usr/bin/sudo\n\
??5??????   /usr/lib/x86_64-linux-gnu/libpam.so.0 with space\nPalisade package check done\n";
        let r = parse_packages(dpkg, 7).expect("report");
        assert!(!r.ok);
        assert_eq!(
            r.findings,
            vec![
                "changed: /usr/sbin/sshd",
                "missing: /usr/bin/sudo",
                "changed: /usr/lib/x86_64-linux-gnu/libpam.so.0 with space"
            ]
        );
        assert_eq!(
            r.summary,
            "2 packaged file(s) differ from their dpkg hash, 1 program(s) missing"
        );
        let rpm = "Palisade package check x\nmanager: rpm\nS.5....T.  c /etc/sudoers\n\
.M.......    /usr/bin/ping\nS.5....T.    /usr/bin/sudo\nPalisade package check done\n";
        let r = parse_packages(rpm, 7).expect("report");
        assert_eq!(r.findings, vec!["changed: /usr/bin/sudo"]);
        let clean = parse_packages(
            "Palisade package check x\nmanager: dpkg\nPalisade package check done\n",
            1,
        )
        .expect("r");
        assert!(clean.ok && clean.summary.contains("matches its dpkg hash"));
        let failed = "Palisade package check x\nmanager: rpm\nfailed: rpm -Va\nPalisade package check done\n";
        let failed = parse_packages(failed, 1).expect("r");
        assert!(!failed.ok && failed.findings[0].starts_with("rpm -Va failed"));
        assert!(
            parse_packages(
                "Palisade package check x\nmanager: dpkg\n??5??????   /usr/bin/a\n",
                1
            )
            .is_none()
        );
        assert!(parse_packages("unrelated", 1).is_none());
    }

    /// File names are the host's users' to choose, so none may pass for a tool's own line.
    #[test]
    fn a_file_name_cannot_pass_for_a_line_of_the_report() {
        let aide = AIDE_017.replace(
            "/etc/cron.d/backdoor",
            "/srv/AIDE found NO differences between database and filesystem",
        );
        let r = parse_aide(&aide, 1).expect("report");
        assert_eq!(
            (r.ok, r.summary.as_str()),
            (false, "1 added, 0 removed, 2 changed")
        );
        let aide = AIDE_017.replace("/etc/cron.d/backdoor", "/srv/Start timestamp: x");
        assert_eq!(parse_aide(&aide, 1).expect("report").findings.len(), 3);

        let rk = "[03:00:00] Running Rootkit Hunter version 1.4.6 on host\n\
[03:00:12] Warning: Hidden file found: /dev/.blk\n\
[03:00:13] Warning: Hidden file found: /dev/.Rootkit Hunter version\n";
        assert_eq!(parse_rkhunter(rk, 1).expect("report").findings.len(), 2);
        let old = format!("{rk}[03:00:00] Running Rootkit Hunter version 1.4.6 on host\n");
        assert!(parse_rkhunter(&old, 1).expect("report").ok, "newest run");

        let run = "x\nS old\na\nS done\nS new\nk S done\nk S x\nb\nS done\n";
        assert_eq!(last_run(run, "S ", "S done"), Some("k S done\nk S x\nb\n"));
        assert_eq!(last_run("S new\na\n", "S ", "S done"), None, "unfinished");
        assert_eq!(last_run("a\nS done\n", "S ", "S done"), None);
    }
}
