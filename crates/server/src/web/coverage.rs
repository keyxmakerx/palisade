//! Coverage: which threats each host is protected against, this server and
//! every agent alike. Threat rows on top, host cards below.

use std::sync::Arc;

use askama::Template;
use axum::Router;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;

use super::endpoints::{self, Status};
use super::session::Auth;
use super::{Nav, render};
use crate::app::AppState;
use crate::auth::Role;
use crate::db::now_ms;
use crate::db::stats::HostActivity;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new().route("/coverage", get(page))
}

const DAY: i64 = 86_400_000;
const WEEK: i64 = 7 * DAY;
/// A weekly scan is due after 7 days; a day more lets it finish before a warning.
const SCAN_STALE_MS: i64 = 8 * DAY;

#[derive(Clone)]
pub struct Cell {
    /// ok, warn, off, or quiet (a sensor that is set up but has nothing to report).
    pub state: &'static str,
    pub text: String,
    /// The page that fixes it (admins only), or empty.
    pub fix: String,
}

fn cell(state: &'static str, text: impl Into<String>) -> Cell {
    Cell {
        state,
        text: text.into(),
        fix: String::new(),
    }
}

/// Where to fix threat row `i` for a host (None: this server), unless it is fine or quiet.
fn fix_for(i: usize, c: &Cell, agent: Option<i64>, realtime: bool) -> String {
    if matches!(c.state, "ok" | "quiet") {
        return String::new();
    }
    let protect = match agent {
        Some(id) => format!("/admin/protect?agent={id}"),
        None => "/admin/protect".to_owned(),
    };
    let offline = c.text == "agent offline" || c.text == "agent disabled";
    match i {
        0 if offline => "/admin/agents".into(),
        0 if c.text == "no clamd endpoint answers" => "/admin/setup#clamd".into(),
        0 => protect,
        1 if agent.is_none() && realtime => "/admin/watch".into(),
        2 => "/admin/canaries".into(),
        3 if c.text == "no EICAR check scheduled" => protect,
        3 => "/admin/schedules".into(),
        4 if offline => "/admin/agents".into(),
        8 if c.state == "warn" => agent.map_or_else(
            || "/admin/firewall".into(),
            |id| format!("/admin/firewall?host={id}"),
        ),
        // Updates are installed on the host itself; nothing here fixes them.
        9 => String::new(),
        _ => format!("/admin/setup#{}", SETUP[i]),
    }
}

/// Set each cell's fix link.
fn with_fixes(cells: &mut [Cell], agent: Option<i64>, realtime: bool) {
    for (i, c) in cells.iter_mut().enumerate() {
        c.fix = fix_for(i, c, agent, realtime);
    }
}

pub struct Threat {
    /// Fragment id of the row, or empty.
    pub anchor: &'static str,
    pub name: &'static str,
    pub what: &'static str,
    pub cells: Vec<Cell>,
}

/// The Setup row for each of THREATS, in the same order (the fallback fix link).
const SETUP: [&str; 9] = [
    "schedules",
    "watch",
    "canaries",
    "schedules",
    "signatures",
    "integrity",
    "falco",
    "crowdsec",
    "host-setup",
];

pub struct Host {
    pub name: String,
    /// The host's own page.
    pub href: String,
    pub role: &'static str,
    pub online: bool,
    pub seen: String,
    pub version: String,
    pub roots: String,
    pub on: usize,
    pub of: usize,
    pub items: Vec<(&'static str, Cell)>,
    /// The latest pending-updates check, when there is one.
    pub updates: Option<UpdView>,
}

/// A host's pending updates, for its card.
pub struct UpdView {
    pub state: String,
    pub manager: String,
    pub os: String,
    /// files (read from a mounted package database) or command.
    pub source: String,
    pub host: String,
    pub checked: String,
    /// "3 days ago", or empty when not known.
    pub index: String,
    /// The age is guessed from index file times.
    pub index_guessed: bool,
    pub pending: u32,
    /// The count, or empty when the manager cannot tell.
    pub security: String,
    pub packages: Vec<crate::updates::Pkg>,
    /// Packages waiting beyond those listed.
    pub more: u32,
    pub message: String,
}

/// Packages listed on a host card.
const SHOW_PACKAGES: usize = 50;

/// `packages`: list package names and versions (operators and admins); viewers
/// get the counts only.
fn upd_view(u: &crate::db::updates::Stored, now: i64, packages: bool) -> UpdView {
    let s = &u.snapshot;
    let packages: Vec<crate::updates::Pkg> = if packages {
        s.packages.iter().take(SHOW_PACKAGES).cloned().collect()
    } else {
        Vec::new()
    };
    UpdView {
        state: s.state.clone(),
        manager: s.manager.clone(),
        os: s.os.clone(),
        source: s.source.clone(),
        host: s.host.clone(),
        checked: ago(now, u.checked_at),
        index: u.index_at().map(|t| ago(now, t)).unwrap_or_default(),
        index_guessed: s.index_guessed,
        pending: s.pending,
        security: s.security.map(|n| n.to_string()).unwrap_or_default(),
        more: s
            .pending
            .saturating_sub(u32::try_from(packages.len()).unwrap_or(u32::MAX)),
        packages,
        message: s.message.clone(),
    }
}

/// The updates cell: warn when security updates waited too long or the index is that
/// old; grey ("quiet") where updates cannot be read, so such hosts are not marked down.
pub fn updates_cell(u: Option<&crate::db::updates::Stored>, warn_days: u32, now: i64) -> Cell {
    let Some(u) = u else {
        return cell(
            "quiet",
            "not reported (UPDATES_CHECK_MINUTES=0, or an agent older than this server)",
        );
    };
    let s = &u.snapshot;
    match s.state.as_str() {
        crate::updates::OK => {}
        crate::updates::NO_INDEX => return cell("warn", "no package index yet: refresh it once"),
        crate::updates::CONTAINER => {
            return cell("quiet", "can't see the host's packages from a container");
        }
        crate::updates::UNSUPPORTED => return cell("quiet", "not supported here"),
        _ => return cell("quiet", "could not check (see the host card)"),
    }
    let warn_ms = i64::from(warn_days) * DAY;
    let sec = s.security.unwrap_or(0);
    if sec > 0
        && let Some(since) = u.security_since
        && now - since > warn_ms
    {
        return cell(
            "warn",
            format!("{sec} security update(s) waiting since {}", ago(now, since)),
        );
    }
    if let Some(at) = u.index_at()
        && !s.index_guessed
        && now - at > warn_ms
    {
        return cell("warn", format!("package index refreshed {}", ago(now, at)));
    }
    match (s.pending, s.security) {
        (0, _) => cell("ok", "up to date"),
        (n, Some(k)) => cell("ok", format!("{n} waiting, {k} for security")),
        (n, None) => cell("ok", format!("{n} waiting (security not known)")),
    }
}

#[derive(Template)]
#[template(path = "coverage.html")]
struct CoveragePage {
    nav: Nav,
    hosts: Vec<Host>,
    threats: Vec<Threat>,
}

const THREATS: [(&str, &str); 10] = [
    (
        "Malware in stored files",
        "A scanner is up and has scanned this host in the last week.",
    ),
    (
        "Malware as files arrive",
        "New files are scanned the moment they are written.",
    ),
    (
        "Ransomware and snooping",
        "Canary files are armed, so touching them alerts at once.",
    ),
    (
        "A broken or tampered scanner",
        "The EICAR check passed in the last week.",
    ),
    (
        "Outdated signatures",
        "Signatures are less than two days old.",
    ),
    (
        "Rootkits and changed system files",
        "AIDE or rkhunter ran in the last week and found nothing.",
    ),
    (
        "Suspicious behaviour at runtime",
        "Falco on this host reports to this console.",
    ),
    (
        "Brute force and scans from the network",
        "CrowdSec's LAPI answers and this host's watcher reports to it.",
    ),
    (
        "Exposed services",
        "Exposed ports are limited to the networks that need them.",
    ),
    (
        "Known holes in installed software",
        "Security updates wait no longer than UPDATES_SECURITY_WARN_DAYS.",
    ),
];

fn ago(now: i64, t: i64) -> String {
    let h = (now - t).max(0) / 3_600_000;
    if h < 1 {
        "under an hour ago".into()
    } else if h < 48 {
        format!("{h} h ago")
    } else {
        format!("{} days ago", h / 24)
    }
}

fn last(act: &[HostActivity], agent: Option<i64>, kinds: &[&str]) -> Option<i64> {
    act.iter()
        .filter(|a| a.agent_id == agent && kinds.contains(&a.kind.as_str()))
        .map(|a| a.last)
        .max()
}

fn signatures(version: Option<&str>, now: i64) -> Cell {
    let Some(v) = version else {
        return cell("off", "version unknown");
    };
    let (_, _, time) = crate::api::split_version(v);
    match time.as_deref().and_then(crate::timefmt::parse_clamd_date) {
        Some(t) if now - t <= 2 * DAY => cell("ok", format!("updated {}", ago(now, t))),
        Some(t) if now - t <= WEEK => cell("warn", format!("updated {}", ago(now, t))),
        Some(t) => cell("off", format!("updated {}", ago(now, t))),
        None => cell("off", "version unknown"),
    }
}

fn canaries(armed: usize, missing: usize) -> Cell {
    match (armed, missing) {
        (0, 0) => cell("off", "no canaries"),
        (a, 0) => cell("ok", format!("{a} armed")),
        (0, m) => cell("warn", format!("{m} missing")),
        (a, m) => cell("warn", format!("{a} armed, {m} missing")),
    }
}

/// The "scanned" cell for a last finished scan that started at `t`.
fn scan_age(t: i64, now: i64) -> Cell {
    if now - t <= SCAN_STALE_MS {
        cell("ok", format!("scanned {}", ago(now, t)))
    } else {
        cell("warn", format!("last scan {}", ago(now, t)))
    }
}

/// Add when this host's files were last all scanned, where a schedule leaves some out.
fn with_full_scan(
    mut c: Cell,
    schedules: &[crate::db::schedules::Schedule],
    agent: Option<i64>,
    now: i64,
) -> Cell {
    let mine: Vec<Option<i64>> = schedules
        .iter()
        .filter(|s| s.enabled && s.skip_unchanged && s.agent_id == agent)
        .map(|s| s.full_done_at)
        .collect();
    // The oldest counts; one that never finished is older than any.
    let Some(oldest) = mine.into_iter().min() else {
        return c;
    };
    match oldest {
        Some(t) => c.text = format!("{}; last full scan {}", c.text, ago(now, t)),
        None => c.text = format!("{}; no full scan finished yet", c.text),
    }
    if oldest.is_none_or(|t| now - t > crate::skip::FULL_EVERY_MS + crate::skip::FULL_LATE_MS)
        && c.state == "ok"
    {
        c.state = "warn";
    }
    c
}

fn control(controls: &[(Option<i64>, String, i64)], agent: Option<i64>, now: i64) -> Cell {
    match controls.iter().find(|c| c.0 == agent) {
        Some((_, v, at)) if v == crate::db::jobs::OK && now - at <= SCAN_STALE_MS => {
            cell("ok", format!("passed {}", ago(now, *at)))
        }
        Some((_, v, at)) if v == crate::db::jobs::OK => {
            cell("warn", format!("last passed {}", ago(now, *at)))
        }
        Some((_, _, at)) => cell("warn", format!("failed {}", ago(now, *at))),
        None => cell("off", "no EICAR check scheduled"),
    }
}

fn integrity(reports: &[crate::db::integrity::StoredReport], agent: Option<i64>, now: i64) -> Cell {
    let mine: Vec<_> = reports
        .iter()
        .filter(|r| r.agent_id == agent)
        .map(|r| &r.report)
        .collect();
    if mine.is_empty() {
        return cell("off", "no AIDE or rkhunter reports");
    }
    let bad: Vec<String> = mine
        .iter()
        .filter(|r| !r.ok)
        .map(|r| format!("{}: {}", r.tool, r.summary))
        .collect();
    if !bad.is_empty() {
        return cell("warn", bad.join("; "));
    }
    let newest = mine.iter().map(|r| r.ran_at).max().unwrap_or(0);
    let tools: Vec<&str> = mine.iter().map(|r| r.tool.as_str()).collect();
    if now - newest > 8 * DAY {
        cell(
            "warn",
            format!(
                "{} clean, last run {}",
                tools.join(" and "),
                ago(now, newest)
            ),
        )
    } else {
        cell(
            "ok",
            format!("{} clean, {}", tools.join(" and "), ago(now, newest)),
        )
    }
}

fn falco(
    by_host: &[(Option<i64>, i64, i64)],
    week: &[(Option<i64>, i64, i64)],
    agent: Option<i64>,
    now: i64,
    set_up: bool,
) -> Cell {
    match by_host.iter().find(|h| h.0 == agent) {
        // Falco only speaks up when something happens: silence from a known sensor is quiet, not a gap.
        None if set_up => cell("quiet", "quiet: no Falco alerts in 30 days"),
        None => cell("off", "no Falco reports from this host"),
        Some((_, _, last)) => {
            let n = week.iter().find(|h| h.0 == agent).map_or(0, |h| h.1);
            cell(
                "ok",
                format!(
                    "reporting; {n} alert(s) this week, last {}",
                    ago(now, *last)
                ),
            )
        }
    }
}

fn host(
    name: String,
    role: &'static str,
    online: bool,
    seen: String,
    version: String,
    roots: String,
    cells: Vec<Cell>,
) -> Host {
    // A quiet sensor is neither a protection seen working nor a gap.
    let counted: Vec<&Cell> = cells.iter().filter(|c| c.state != "quiet").collect();
    Host {
        name,
        href: String::new(),
        role,
        online,
        seen,
        version,
        roots,
        on: counted.iter().filter(|c| c.state == "ok").count(),
        of: counted.len(),
        items: THREATS.iter().map(|t| t.0).zip(cells).collect(),
        updates: None,
    }
}

/// Firewall: read from here, the last apply held, and every exposed port planned.
async fn firewall(st: &AppState, host: Option<i64>) -> Cell {
    let Some((snap, _)) = st.firewalls.get(host) else {
        return cell("off", "not read; needs host-setup and the firewall folder");
    };
    if let Some(a) = &snap.status
        && matches!(a.state.as_str(), "rolled_back" | "refused" | "failed")
    {
        return cell("warn", format!("last apply {}", a.state.replace('_', " ")));
    }
    let plan = st.db.firewall_plan(host).await.unwrap_or_default();
    let open = snap
        .listening
        .iter()
        .filter(|l| crate::firewall::exposed(l))
        .filter(|l| {
            !plan
                .rules
                .iter()
                .any(|r| r.port == l.port && r.proto.as_str() == l.proto)
        })
        .count();
    match open {
        0 => cell("ok", "every exposed port is planned"),
        n => cell("warn", format!("{n} exposed port(s) open to all")),
    }
}

/// CrowdSec: connected, up, and alerts from a watcher that is this host, by link or by name.
fn crowdsec(
    st: &AppState,
    host: &str,
    by_machine: &std::collections::HashMap<String, usize>,
) -> Cell {
    if !st.crowdsec.configured() {
        return cell("off", "CrowdSec not connected");
    }
    let s = st.crowdsec.status();
    if s.waiting {
        return cell("off", "CrowdSec has not approved Palisade yet");
    }
    if !s.up {
        return cell("off", "LAPI unreachable");
    }
    match by_machine.get(&host.to_lowercase()) {
        Some(n) => cell("ok", format!("{n} alert(s) this week")),
        None => cell(
            "quiet",
            format!("quiet: no alerts from a watcher named or linked to {host} this week"),
        ),
    }
}

/// What every host's cells are worked out from, read once per page.
pub(super) struct Facts {
    now: i64,
    act: Vec<HostActivity>,
    controls: Vec<(Option<i64>, String, i64)>,
    all_canaries: Vec<crate::db::canaries::Canary>,
    watches: Vec<crate::db::watch::Watch>,
    reports: Vec<crate::db::integrity::StoredReport>,
    falco30: Vec<(Option<i64>, i64, i64)>,
    falco7: Vec<(Option<i64>, i64, i64)>,
    falco_ever: Vec<(Option<i64>, i64, i64)>,
    falco_here: bool,
    realtime: bool,
    updates: Vec<crate::db::updates::Stored>,
    warn_days: u32,
    /// Package names and versions tell an attacker what is unpatched: not for viewers.
    show_packages: bool,
    cs_hosts: std::collections::HashMap<String, usize>,
    schedules: Vec<crate::db::schedules::Schedule>,
}

pub(super) async fn facts(st: &AppState, now: i64, role: Role) -> Facts {
    let act = st
        .db
        .host_activity(now - 30 * DAY)
        .await
        .unwrap_or_default();
    let controls = st
        .db
        .recent_controls(now - 30 * DAY)
        .await
        .unwrap_or_default();
    let all_canaries = st.db.list_canaries().await.unwrap_or_default();
    let watches = st.db.list_watches().await.unwrap_or_default();
    let reports = st.db.latest_integrity().await.unwrap_or_default();
    let falco30 = st
        .db
        .falco_by_host(now - 30 * DAY)
        .await
        .unwrap_or_default();
    let falco7 = st.db.falco_by_host(now - WEEK).await.unwrap_or_default();
    // Hosts Falco ever reported from, and whether this server reads a Falco log.
    let falco_ever = st.db.falco_by_host(0).await.unwrap_or_default();
    let falco_here = st.setup_fs.get().falco_readable();
    let realtime = st.cfg.watch_realtime;
    let updates = st.db.list_updates().await.unwrap_or_default();
    let warn_days = st.live().updates_security_warn_days;
    let mut cs_hosts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    let agents = st.db.list_agents().await.unwrap_or_default();
    let linked = crate::timeline::crowdsec_names(st, &agents).await;
    for a in st
        .crowdsec
        .alerts(now - WEEK, crate::crowdsec::Alert::seen_by_machine)
    {
        let host = linked.get(&a.machine).unwrap_or(&a.machine);
        *cs_hosts.entry(host.to_lowercase()).or_default() += 1;
    }
    Facts {
        schedules: st.db.list_schedules().await.unwrap_or_default(),
        now,
        act,
        controls,
        all_canaries,
        watches,
        reports,
        falco30,
        falco7,
        falco_ever,
        falco_here,
        realtime,
        updates,
        warn_days,
        show_packages: role >= Role::Operator,
        cs_hosts,
    }
}

impl Facts {
    fn upd(&self, agent: Option<i64>) -> Option<&crate::db::updates::Stored> {
        self.updates.iter().find(|u| u.agent_id == agent)
    }
}

/// This server: its own clamd endpoints, folders and canaries.
pub(super) async fn this_server(st: &Arc<AppState>, f: &Facts) -> Host {
    let now = f.now;
    let eps = endpoints::probe_all(st, st.db.list_endpoints().await.unwrap_or_default()).await;
    let up: Vec<&str> = eps
        .iter()
        .filter(|e| e.enabled)
        .filter_map(|e| match &e.status {
            Status::Up(v) => Some(v.as_str()),
            _ => None,
        })
        .collect();
    let scanned = last(
        &f.act,
        None,
        &[
            crate::scan::KIND_PATH,
            crate::scan::KIND_UPLOAD,
            crate::scan::KIND_WATCH,
        ],
    );
    let stored = match (up.is_empty(), scanned) {
        (true, _) => cell("off", "no clamd endpoint answers"),
        (false, Some(t)) => with_full_scan(scan_age(t, now), &f.schedules, None, now),
        (false, None) => cell("warn", "no scans in 30 days"),
    };
    let live_watches = f.watches.iter().filter(|w| w.enabled).count();
    let arrive = if !st.cfg.watch_realtime {
        cell("off", "WATCH_REALTIME is off")
    } else if live_watches == 0 && st.cfg.realtime_paths.is_empty() {
        cell("off", "no watched folders")
    } else {
        cell(
            "ok",
            format!(
                "{} folder(s) watched",
                live_watches.max(st.cfg.realtime_paths.len())
            ),
        )
    };
    let mut armed = 0;
    let mut missing = 0;
    let mut central_paths: Vec<String> = st
        .cfg
        .canary_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    central_paths.extend(
        f.all_canaries
            .iter()
            .filter(|c| c.agent_id.is_none())
            .map(|c| c.path.clone()),
    );
    for p in &central_paths {
        match st.canaries.armed(p) {
            Some(true) => armed += 1,
            _ => missing += 1,
        }
    }
    let mut cells = vec![
        stored,
        arrive,
        canaries(armed, missing),
        control(&f.controls, None, now),
        up.iter()
            .map(|v| signatures(Some(v), now))
            .max_by_key(|c| match c.state {
                "ok" => 2,
                "warn" => 1,
                _ => 0,
            })
            .unwrap_or_else(|| cell("off", "no clamd endpoint answers")),
    ];
    cells.push(integrity(&f.reports, None, now));
    cells.push(falco(
        &f.falco30,
        &f.falco7,
        None,
        now,
        f.falco_here || f.falco_ever.iter().any(|h| h.0.is_none()),
    ));
    cells.push(crowdsec(st, &crate::canary::hostname(), &f.cs_hosts));
    cells.push(firewall(st, None).await);
    cells.push(updates_cell(f.upd(None), f.warn_days, now));
    with_fixes(&mut cells, None, f.realtime);
    let mut h = host(
        crate::canary::hostname(),
        "this server",
        true,
        "now".into(),
        up.first()
            .map(|v| crate::api::split_version(v).0)
            .unwrap_or_default(),
        st.cfg
            .scan_roots
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", "),
        cells,
    );
    h.href = super::hosts::href(None);
    h.updates = f.upd(None).map(|u| upd_view(u, now, f.show_packages));
    h
}

/// An agent's host, from what it last reported.
pub(super) async fn agent_host(st: &AppState, f: &Facts, a: &crate::db::agents::Agent) -> Host {
    let now = f.now;
    let online = crate::agent::is_online(a, now);
    let id = Some(a.id);
    let scanned = last(
        &f.act,
        id,
        &[crate::scan::KIND_PATH, crate::scan::KIND_WATCH],
    );
    let stored = match (a.enabled, online, scanned) {
        (false, _, _) => cell("off", "agent disabled"),
        (_, false, _) => cell("off", "agent offline"),
        (_, true, Some(t)) => with_full_scan(scan_age(t, now), &f.schedules, id, now),
        (_, true, None) => cell("warn", "no scans in 30 days"),
    };
    let arrive = match last(&f.act, id, &[crate::scan::KIND_WATCH]) {
        Some(t) if now - t <= WEEK => cell("ok", format!("last file {}", ago(now, t))),
        Some(t) => cell("warn", format!("last file {}", ago(now, t))),
        None => cell("off", "no real-time results"),
    };
    let mine: Vec<_> = f.all_canaries.iter().filter(|c| c.agent_id == id).collect();
    let armed = mine.iter().filter(|c| c.armed == Some(true)).count();
    let mut cells = vec![
        stored,
        arrive,
        canaries(armed, mine.len() - armed),
        control(&f.controls, id, now),
        if online {
            signatures(a.clamd_version.as_deref(), now)
        } else {
            cell("off", "agent offline")
        },
    ];
    if a.checks_only() {
        for i in [0, 1, 3, 4] {
            cells[i] = cell("off", "host checks only");
        }
    }
    cells.push(integrity(&f.reports, id, now));
    cells.push(falco(
        &f.falco30,
        &f.falco7,
        id,
        now,
        f.falco_ever.iter().any(|h| h.0 == id),
    ));
    cells.push(crowdsec(st, &a.name, &f.cs_hosts));
    cells.push(firewall(st, id).await);
    cells.push(updates_cell(f.upd(id), f.warn_days, now));
    with_fixes(&mut cells, id, f.realtime);
    let mut h = host(
        a.name.clone(),
        "agent",
        online && a.enabled,
        a.last_seen_at
            .map_or_else(|| "never".into(), |t| ago(now, t)),
        a.version.clone().unwrap_or_default(),
        a.roots.join(", "),
        cells,
    );
    h.href = super::hosts::href(id);
    h.updates = f.upd(id).map(|u| upd_view(u, now, f.show_packages));
    h
}

async fn page(State(st): State<Arc<AppState>>, auth: Auth) -> Response {
    let (s, u) = match auth.require(Role::Viewer) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let f = facts(&st, now_ms(), u.role).await;
    let mut hosts = vec![this_server(&st, &f).await];
    for a in &st.db.list_agents().await.unwrap_or_default() {
        hosts.push(agent_host(&st, &f, a).await);
    }

    let threats = THREATS
        .iter()
        .enumerate()
        .map(|(i, (name, what))| Threat {
            anchor: if i == 9 { "updates" } else { "" },
            name,
            what,
            cells: hosts.iter().map(|h| h.items[i].1.clone()).collect(),
        })
        .collect();
    render(
        axum::http::StatusCode::OK,
        &CoveragePage {
            nav: Nav::new("coverage", &s, &u),
            hosts,
            threats,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_sensors_are_grey_and_not_counted() {
        let now = 10 * WEEK;
        let set_up = falco(&[], &[], None, now, true);
        assert_eq!(set_up.state, "quiet");
        assert_eq!(falco(&[], &[], None, now, false).state, "off");
        let reporting = falco(&[(None, 3, now - DAY)], &[(None, 1, now)], None, now, false);
        assert_eq!(reporting.state, "ok");
        let h = host(
            "nas".into(),
            "agent",
            true,
            String::new(),
            String::new(),
            String::new(),
            vec![cell("ok", "a"), set_up.clone()],
        );
        assert_eq!((h.on, h.of), (1, 1), "quiet is neither on nor a gap");
        assert!(fix_for(6, &set_up, None, true).is_empty());
    }

    #[test]
    fn a_running_weekly_scan_does_not_warn_about_the_last_one() {
        let now = 10 * WEEK;
        let late = now - WEEK - 6 * 3_600_000;
        let old = now - SCAN_STALE_MS - 1;
        let eicar = |at| control(&[(None, crate::db::jobs::OK.into(), at)], None, now).state;
        assert_eq!((scan_age(late, now).state, eicar(late)), ("ok", "ok"));
        assert_eq!((scan_age(old, now).state, eicar(old)), ("warn", "warn"));
    }

    #[test]
    fn fixes_point_at_the_host_and_the_page() {
        let off = cell("off", "no EICAR check scheduled");
        assert_eq!(fix_for(3, &off, Some(4), true), "/admin/protect?agent=4");
        assert_eq!(fix_for(3, &off, None, true), "/admin/protect");
        let failed = cell("warn", "failed 2 h ago");
        assert_eq!(fix_for(3, &failed, None, true), "/admin/schedules");
        assert_eq!(
            fix_for(0, &cell("off", "agent offline"), Some(4), true),
            "/admin/agents"
        );
        assert_eq!(
            fix_for(1, &cell("off", "no watched folders"), None, true),
            "/admin/watch"
        );
        assert_eq!(
            fix_for(7, &cell("off", "LAPI unreachable"), None, true),
            "/admin/setup#crowdsec"
        );
        assert!(fix_for(0, &cell("ok", "scanned"), None, true).is_empty());
    }

    #[test]
    fn updates_cell_warns_only_when_it_matters() {
        use crate::db::updates::Stored;
        use crate::updates::Snapshot;
        let now = 1_800_000_000_000;
        let st = |state: &str, sec: Option<u32>, since: Option<i64>, index_days: u64| Stored {
            agent_id: None,
            snapshot: Snapshot {
                state: state.into(),
                pending: 4,
                security: sec,
                index_age_secs: Some(index_days * 86_400),
                ..Default::default()
            },
            checked_at: now,
            security_since: since,
        };
        assert_eq!(updates_cell(None, 7, now).state, "quiet");
        assert_eq!(
            updates_cell(Some(&st("unsupported", None, None, 0)), 7, now).state,
            "quiet"
        );
        assert_eq!(
            updates_cell(Some(&st("container", None, None, 0)), 7, now).state,
            "quiet"
        );
        assert_eq!(
            updates_cell(Some(&st("error", None, None, 0)), 7, now).state,
            "quiet"
        );
        assert_eq!(
            updates_cell(Some(&st("no_index", None, None, 0)), 7, now).state,
            "warn"
        );
        assert_eq!(
            updates_cell(Some(&st("ok", Some(2), Some(now - DAY), 1)), 7, now).state,
            "ok"
        );
        assert_eq!(
            updates_cell(Some(&st("ok", Some(2), Some(now - 8 * DAY), 1)), 7, now).state,
            "warn"
        );
        assert_eq!(
            updates_cell(Some(&st("ok", Some(0), None, 9)), 7, now).state,
            "warn"
        );
        // An age guessed from apt's file dates is shown, not warned about.
        let mut guessed = st("ok", Some(0), None, 9);
        guessed.snapshot.index_guessed = true;
        assert_eq!(updates_cell(Some(&guessed), 7, now).state, "ok");
        assert_eq!(
            updates_cell(Some(&st("ok", None, None, 1)), 7, now).state,
            "ok"
        );
        assert!(fix_for(9, &cell("warn", "x"), None, true).is_empty());
    }
}
