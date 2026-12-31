//! Protection status (B1) and state-change health alerts (B4).
//!
//! [`evaluate`] answers "is this installation protected?" from state that is
//! already there: the clamd sampler's last word, the schedule, watch, agent
//! and job tables. It never probes anything, so the dashboard can call it on
//! every load. Each check has a level (ok, warn, fail, unknown), a reason, a
//! "since" time and the page that fixes it. The headline is never green while
//! a check fails, a check is unknown, or nothing is scheduled or watched.
//!
//! The monitor ([`spawn`]) turns the same signals into alerts through the
//! existing webhook path. A problem must last `HEALTH_ALERT_DELAY_SECS`
//! before it alerts; the recovery of an alerted problem alerts at once; the
//! same state never alerts twice, and the alerted states live in the database
//! so a restart does not alert everything again. While clamd is down, failed
//! scans on it are held back behind one "clamd down" alert.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::app::AppState;
use crate::db::agents::Agent;
use crate::db::health::RunSummary;
use crate::db::jobs::{self, Job};
use crate::db::now_ms;
use crate::db::schedules::Schedule;
use crate::metrics::Sample;
use crate::webhook::Event;

/// clamd that never answered since start counts as still starting for this long.
const STARTING_MS: i64 = 20 * 60_000;
const DAY: i64 = 86_400_000;
/// Signatures older than this need a look; past `metrics::STALE_SIGNATURE_SECS` they fail.
pub(crate) const SIGNATURES_WARN_MS: i64 = 2 * DAY;
/// A passing EICAR check older than this needs a look.
const EICAR_STALE_MS: i64 = 8 * DAY;
/// Health alerts kept in memory for the UI and tests.
const RECENT: usize = 20;
const TICK: Duration = Duration::from_secs(30);

// ---- protection status ----

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Fail,
    Unknown,
    Warn,
    Ok,
}

impl Level {
    /// Status tone class (`is-…`).
    pub fn tone(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "danger",
            Self::Unknown => "muted",
        }
    }
}

/// One protection check.
#[derive(Debug, Clone)]
pub struct Check {
    /// Stable id, e.g. `clamd:default` or `agent:3`.
    pub key: String,
    /// clamd, signatures, coverage, eicar, agent, agent_version, last_run or updates.
    pub kind: &'static str,
    /// The endpoint, folder, host or schedule it is about.
    pub subject: String,
    pub level: Level,
    /// What was found, one sentence.
    pub reason: String,
    /// Since when it is in this state, when known.
    pub since: Option<i64>,
    /// The page that fixes it (admins only), or empty.
    pub fix: String,
}

impl Check {
    fn new(
        key: impl Into<String>,
        kind: &'static str,
        subject: impl Into<String>,
        level: Level,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            key: key.into(),
            kind,
            subject: subject.into(),
            level,
            reason: reason.into(),
            since: None,
            fix: String::new(),
        }
    }

    fn fix(mut self, href: impl Into<String>) -> Self {
        self.fix = href.into();
        self
    }

    fn since(mut self, at: Option<i64>) -> Self {
        self.since = at;
        self
    }

    pub fn tone(&self) -> &'static str {
        self.level.tone()
    }

    /// "since" as shown in the UI, or empty.
    pub fn since_text(&self) -> String {
        self.since
            .map(crate::web::admin::fmt_ts)
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Headline {
    /// Nothing is scheduled or watched anywhere.
    NotProtected,
    /// Something essential fails.
    Problem,
    /// Protected, but a check needs a look or is not known yet.
    Warnings,
    Protected,
}

impl Headline {
    pub fn tone(self) -> &'static str {
        match self {
            Self::Protected => "ok",
            Self::Problem => "danger",
            Self::NotProtected | Self::Warnings => "warn",
        }
    }

    /// not-protected, problem, warnings or protected.
    pub fn key(self) -> &'static str {
        match self {
            Self::NotProtected => "not-protected",
            Self::Problem => "problem",
            Self::Warnings => "warnings",
            Self::Protected => "protected",
        }
    }
}

pub struct Report {
    pub checks: Vec<Check>,
    pub headline: Headline,
}

impl Report {
    /// Checks that are not OK, failures first.
    pub fn problems(&self) -> Vec<&Check> {
        let mut v: Vec<&Check> = self
            .checks
            .iter()
            .filter(|c| c.level != Level::Ok)
            .collect();
        v.sort_by_key(|c| c.level);
        v
    }

    pub fn protected(&self) -> bool {
        self.headline != Headline::NotProtected
    }
}

/// The headline: never "Protected" while nothing protects anything, a check fails,
/// or a check is not known.
pub fn headline(checks: &[Check], protects_anything: bool) -> Headline {
    if !protects_anything {
        Headline::NotProtected
    } else if checks.iter().any(|c| c.level == Level::Fail) {
        Headline::Problem
    } else if checks.iter().any(|c| c.level != Level::Ok) {
        Headline::Warnings
    } else {
        Headline::Protected
    }
}

/// An enabled clamd endpoint and what the sampler last saw.
#[derive(Debug, Clone)]
pub struct EndpointObs {
    pub name: String,
    pub address: String,
    pub sample: Option<Sample>,
    /// Never answered since this server started, and it started recently.
    pub starting: bool,
}

/// An agent and what the hub knows about its protocol.
#[derive(Debug, Clone)]
pub struct AgentObs {
    pub agent: Agent,
    /// Set when the agent was refused for its protocol version.
    pub version_hint: Option<String>,
    /// Why relay was last refused for this host as a whole (`RELAY_PLAINTEXT`, `RELAY_NOT_ALLOWED`).
    pub relay_refused: Option<&'static str>,
}

impl AgentObs {
    /// A relay host whose files cannot go to this server now, and why.
    fn relay_blocked(&self) -> Option<&'static str> {
        let a = &self.agent;
        if !a.relay_mode {
            None
        } else if !a.relay_allowed {
            Some(crate::scan::RELAY_NOT_ALLOWED)
        } else {
            self.relay_refused
        }
    }
}

/// Why a relay host's scans are refused, in a sentence.
fn relay_blocked_text(code: &str) -> &'static str {
    if code == crate::scan::RELAY_PLAINTEXT {
        "This host has no clamd of its own and its link to this server is not HTTPS, so its files are not sent and its scans are refused: serve HTTPS (TLS_SELF_SIGNED=true) or have the proxy report it (TRUSTED_PROXIES)."
    } else {
        "This host has no clamd of its own and relay is off for it, so its scans are refused: allow relay for it in Hosts > Agents."
    }
}

/// An app that uses this server as its clamd (shared clamd for apps).
#[derive(Debug, Clone)]
pub struct AppObs {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
}

/// Everything the checks read, gathered once.
#[derive(Debug, Clone, Default)]
pub struct Inputs {
    pub endpoints: Vec<EndpointObs>,
    /// SCAN_ROOTS as configured.
    pub roots: Vec<String>,
    pub schedules: Vec<Schedule>,
    /// Enabled watched folders on this server.
    pub watches: Vec<String>,
    pub agents: Vec<AgentObs>,
    /// EICAR results, newest first: (host, verdict, at).
    pub controls: Vec<(Option<i64>, String, i64)>,
    /// The last run of each enabled schedule that ran.
    pub runs: Vec<(String, RunSummary)>,
    /// Schedules whose monthly full scan is overdue (ids).
    pub full_late: Vec<String>,
    pub server_version: String,
    /// The endpoint relay agents' files go to (RELAY_ENDPOINT or the default), by name.
    pub relay_endpoint: Option<String>,
    /// Apps using the shared clamd listener, whether it is on, and APP_CLAMD_SILENT_DAYS.
    pub apps: Vec<AppObs>,
    pub app_listener: bool,
    pub app_silent_days: u64,
    /// The latest pending-updates check of each host.
    pub updates: Vec<crate::db::updates::Stored>,
    /// UPDATES_SECURITY_WARN_DAYS.
    pub updates_warn_days: u32,
    /// Extra signature sets, the last apply on this server's clamd, and SIGNATURES_STALE_DAYS.
    pub sigsets: Vec<crate::sigsets::SetHealth>,
    pub sigsets_apply: crate::sigsets::Status,
    pub sigsets_stale_days: u64,
}

impl Inputs {
    /// Anything scheduled or watched anywhere.
    pub fn protects_anything(&self) -> bool {
        self.schedules.iter().any(|s| s.enabled) || !self.watches.is_empty()
    }
}

/// clamd reachability as the health checks see it: the metrics sampler's last
/// word (every 30 s), and an endpoint the scan runner has paused counts as down
/// at once, even when the sampler last saw it answer.
pub async fn clamd_reachability(st: &AppState) -> Vec<Sample> {
    let mut samples = st.metrics.samples();
    let paused = st.runner.health.paused();
    if paused.is_empty() {
        return samples;
    }
    let Ok(eps) = st.db.list_endpoints().await else {
        return samples;
    };
    for ep in eps.into_iter().filter(|e| paused.contains(&e.id)) {
        match samples.iter_mut().find(|s| s.name == ep.name) {
            Some(s) => s.available = false,
            None => samples.push(Sample {
                name: ep.name,
                available: false,
                last_success_ms: None,
                signatures_ms: None,
            }),
        }
    }
    samples
}

/// The scan runner has paused endpoint `ep` (by name) because clamd stopped answering.
async fn runner_down(st: &AppState, ep: &str) -> bool {
    let paused = st.runner.health.paused();
    if paused.is_empty() {
        return false;
    }
    st.db
        .list_endpoints()
        .await
        .unwrap_or_default()
        .iter()
        .any(|e| e.name == ep && paused.contains(&e.id))
}

/// When the signatures in a clamd VERSION reply were built (unix ms).
fn built_ms(version: &str) -> Option<i64> {
    let (_, _, time) = crate::api::split_version(version);
    time.as_deref().and_then(crate::timefmt::parse_clamd_date)
}

fn signatures_stale(built_ms: i64, now: i64) -> bool {
    now - built_ms > crate::metrics::STALE_SIGNATURE_SECS * 1000
}

fn ago(now: i64, t: i64) -> String {
    let m = (now - t).max(0) / 60_000;
    if m < 60 {
        format!("{m} min")
    } else if m < 48 * 60 {
        format!("{} h", m / 60)
    } else {
        format!("{} days", m / 60 / 24)
    }
}

/// `inner` is `outer` or lies under it.
fn covers(outer: &str, inner: &str) -> bool {
    Path::new(inner.trim_end_matches('/')).starts_with(outer.trim_end_matches('/'))
}

/// Read what the checks need. Database only: nothing is probed.
pub async fn gather(st: &AppState, now: i64) -> Inputs {
    let samples = clamd_reachability(st).await;
    let started = st.health.started;
    let endpoints = st
        .db
        .list_endpoints()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.enabled)
        .map(|e| {
            let sample = samples.iter().find(|s| s.name == e.name).cloned();
            let answered = sample
                .as_ref()
                .is_some_and(|s| s.available || s.last_success_ms.is_some());
            EndpointObs {
                starting: !answered && now - started < STARTING_MS,
                name: e.name,
                address: e.address,
                sample,
            }
        })
        .collect();
    let schedules = st.db.list_schedules().await.unwrap_or_default();
    let mut runs = Vec::new();
    for s in schedules.iter().filter(|s| s.enabled) {
        if let Some(at) = s.last_run_at
            && let Ok(r) = st.db.schedule_run_summary(&s.id, at).await
        {
            runs.push((s.id.clone(), r));
        }
    }
    Inputs {
        endpoints,
        roots: st
            .cfg
            .scan_roots
            .iter()
            .map(|p| p.display().to_string())
            .filter(|p| !p.is_empty())
            .collect(),
        watches: st
            .db
            .list_watches()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|w| w.enabled)
            .map(|w| w.path)
            .collect(),
        agents: st
            .db
            .list_agents()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|a| AgentObs {
                version_hint: st.agents.version_hint(a.id),
                relay_refused: st.agents.relay.state(a.id),
                agent: a,
            })
            .collect(),
        controls: st
            .db
            .recent_controls(now - 30 * DAY)
            .await
            .unwrap_or_default(),
        runs,
        full_late: schedules
            .iter()
            .filter(|s| crate::schedule::full_scan_late(&st.live(), s, now))
            .map(|s| s.id.clone())
            .collect(),
        schedules,
        server_version: crate::VERSION.to_owned(),
        apps: st
            .db
            .list_apps()
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|a| AppObs {
                id: a.id,
                name: a.name,
                enabled: a.enabled,
                created_at: a.created_at,
                last_seen_at: a.last_seen_at,
            })
            .collect(),
        app_listener: st.cfg.app_clamd_listen.is_some(),
        app_silent_days: st.live().app_clamd_silent_days,
        updates: st.db.list_updates().await.unwrap_or_default(),
        updates_warn_days: st.live().updates_security_warn_days,
        sigsets: crate::sigsets::health_of(&st.db.list_sigsets().await.unwrap_or_default()),
        sigsets_apply: st.sigsets.status(),
        sigsets_stale_days: st.live().signatures_stale_days,
        relay_endpoint: match st.cfg.relay_endpoint.as_deref().map(str::trim) {
            Some(n) if !n.is_empty() => Some(n.to_owned()),
            _ => st
                .db
                .default_endpoint()
                .await
                .ok()
                .flatten()
                .map(|e| e.name),
        },
    }
}

/// The check of a relay agent's scanner: relay allowed, and the server clamd it uses answers.
fn relay_check(i: &Inputs, o: &AgentObs) -> Check {
    let a = &o.agent;
    let key = format!("agent_clamd:{}", a.id);
    if let Some(code) = o.relay_blocked() {
        return Check::new(key, "clamd", &a.name, Level::Fail, relay_blocked_text(code))
            .fix("/admin/agents");
    }
    let ep = i
        .relay_endpoint
        .as_deref()
        .and_then(|n| i.endpoints.iter().find(|e| e.name == n));
    let c = match ep {
        None => Check::new(
            key,
            "clamd",
            &a.name,
            Level::Fail,
            "Relays its files to this server, but the relay endpoint is missing or disabled.",
        ),
        Some(e) if e.sample.as_ref().is_some_and(|s| s.available) => Check::new(
            key,
            "clamd",
            &a.name,
            Level::Ok,
            format!(
                "No clamd on this host: its files are relayed to this server's clamd {}, which answers.",
                e.name
            ),
        ),
        Some(e) if e.starting || e.sample.is_none() => Check::new(
            key,
            "clamd",
            &a.name,
            Level::Unknown,
            format!(
                "Relays its files to this server's clamd {}, which has not answered yet.",
                e.name
            ),
        ),
        Some(e) => Check::new(
            key,
            "clamd",
            &a.name,
            Level::Fail,
            format!(
                "Relays its files to this server's clamd {}, which is not answering; this host's scans wait.",
                e.name
            ),
        ),
    };
    c.fix("/admin/agents")
}

fn clamd_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    if i.endpoints.is_empty() {
        out.push(
            Check::new(
                "clamd:-",
                "clamd",
                "",
                Level::Fail,
                "No enabled clamd endpoint, so nothing can be scanned.",
            )
            .fix("/admin/endpoints"),
        );
        return;
    }
    for e in &i.endpoints {
        let key = format!("clamd:{}", e.name);
        let c = match &e.sample {
            Some(s) if s.available => Check::new(
                key,
                "clamd",
                &e.name,
                Level::Ok,
                format!("{} answers.", e.address),
            ),
            _ if e.starting => Check::new(
                key,
                "clamd",
                &e.name,
                Level::Unknown,
                format!(
                    "{} is not answering yet; on a first start clamd loads its signatures, which takes a few minutes.",
                    e.address
                ),
            ),
            None => Check::new(
                key,
                "clamd",
                &e.name,
                Level::Unknown,
                "Not checked yet; the first check runs within 30 seconds of start.",
            ),
            Some(s) => Check::new(
                key,
                "clamd",
                &e.name,
                Level::Fail,
                match s.last_success_ms {
                    Some(t) => format!(
                        "{} stopped answering {} ago; scans cannot run.",
                        e.address,
                        ago(now, t)
                    ),
                    None => format!("{} is not answering; scans cannot run.", e.address),
                },
            )
            .since(s.last_success_ms),
        };
        out.push(c.fix("/admin/setup#clamd"));
        // Signatures, from the same answer.
        let Some(s) = e.sample.as_ref().filter(|s| s.available) else {
            continue;
        };
        out.push(signatures_check(
            format!("signatures:{}", e.name),
            &e.name,
            s.signatures_ms,
            now,
        ));
    }
}

/// Signature age: fine for two days, a look after that, failing after a week.
fn signatures_check(key: String, subject: &str, built: Option<i64>, now: i64) -> Check {
    let c = match built {
        None => Check::new(
            key,
            "signatures",
            subject,
            Level::Unknown,
            "clamd did not say how old its signatures are.",
        ),
        Some(t) if signatures_stale(t, now) => Check::new(
            key,
            "signatures",
            subject,
            Level::Fail,
            format!(
                "Signatures are {} old: freshclam is not updating them.",
                ago(now, t)
            ),
        )
        .since(Some(t + crate::metrics::STALE_SIGNATURE_SECS * 1000)),
        Some(t) if now - t > SIGNATURES_WARN_MS => Check::new(
            key,
            "signatures",
            subject,
            Level::Warn,
            format!(
                "Signatures are {} old; freshclam should update them daily.",
                ago(now, t)
            ),
        ),
        Some(t) => Check::new(
            key,
            "signatures",
            subject,
            Level::Ok,
            format!("Signatures are {} old.", ago(now, t)),
        ),
    };
    c.fix("/admin/setup#signatures")
}

fn coverage_checks(i: &Inputs, out: &mut Vec<Check>) {
    let local: Vec<&Schedule> = i
        .schedules
        .iter()
        .filter(|s| s.enabled && s.agent_id.is_none())
        .collect();
    if i.roots.is_empty() {
        if i.agents.is_empty() {
            out.push(
                Check::new(
                    "coverage:server",
                    "coverage",
                    "",
                    Level::Warn,
                    "SCAN_ROOTS is not set, so this server cannot scan folders on a schedule or watch them.",
                )
                .fix("/admin/setup#scan-roots"),
            );
        }
    } else {
        for root in &i.roots {
            let key = format!("coverage:root:{root}");
            let by_schedule = local
                .iter()
                .find(|s| s.paths.iter().any(|p| covers(p, root)));
            let by_watch = i.watches.iter().find(|w| covers(w, root));
            let partly = local
                .iter()
                .flat_map(|s| s.paths.iter())
                .chain(i.watches.iter())
                .any(|p| covers(root, p));
            let c = match (by_schedule, by_watch) {
                (Some(s), _) => Check::new(
                    key,
                    "coverage",
                    root,
                    Level::Ok,
                    format!("Scanned by the schedule {} ({}).", s.name, s.cron),
                ),
                (None, Some(_)) => Check::new(
                    key,
                    "coverage",
                    root,
                    Level::Ok,
                    "Watched: new files are scanned as they arrive.",
                ),
                (None, None) if partly => Check::new(
                    key,
                    "coverage",
                    root,
                    Level::Warn,
                    "Only part of this folder is scheduled or watched.",
                )
                .fix("/admin/protect"),
                (None, None) => Check::new(
                    key,
                    "coverage",
                    root,
                    Level::Warn,
                    "Not scheduled or watched: files here are only checked by hand.",
                )
                .fix("/admin/protect"),
            };
            out.push(c);
        }
    }
    for o in i
        .agents
        .iter()
        .filter(|o| o.agent.enabled && o.agent.last_seen_at.is_some())
    {
        let a = &o.agent;
        let key = format!("coverage:agent:{}", a.id);
        let s = i
            .schedules
            .iter()
            .find(|s| s.enabled && s.agent_id == Some(a.id));
        if a.checks_only() {
            // A schedule for it means it did have folders: a lost SCAN_ROOTS, or an agent tampered with.
            out.push(match s {
                None => Check::new(
                    key,
                    "coverage",
                    &a.name,
                    Level::Ok,
                    "Host checks only: this host has no folders to scan, as it was set up.",
                ),
                Some(s) => Check::new(
                    key,
                    "coverage",
                    &a.name,
                    Level::Warn,
                    format!(
                        "This host reports no folders to scan, but schedule {} expects them, so nothing on it is scanned. Check SCAN_ROOTS on that host, or remove the schedule.",
                        s.name
                    ),
                )
                .fix("/admin/schedules"),
            });
            continue;
        }
        if let Some(code) = o.relay_blocked() {
            out.push(
                Check::new(
                    key,
                    "coverage",
                    &a.name,
                    Level::Fail,
                    if code == crate::scan::RELAY_PLAINTEXT {
                        "No clamd on this host and its link to this server is not HTTPS, so nothing on it is scanned."
                    } else {
                        "No clamd on this host and relay is off for it, so nothing on it is scanned."
                    },
                )
                .fix("/admin/agents"),
            );
            continue;
        }
        out.push(match s {
            Some(s) => Check::new(
                key,
                "coverage",
                &a.name,
                Level::Ok,
                format!("Scanned by the schedule {} ({}).", s.name, s.cron),
            ),
            None => Check::new(
                key,
                "coverage",
                &a.name,
                Level::Warn,
                "Nothing is scheduled on this host.",
            )
            .fix(format!("/admin/protect?agent={}", a.id)),
        });
    }
}

fn eicar_check(i: &Inputs, host: Option<i64>, subject: &str, now: i64, protect: String) -> Check {
    let key = match host {
        Some(id) => format!("eicar:agent:{id}"),
        None => "eicar:server".to_owned(),
    };
    match i.controls.iter().find(|c| c.0 == host) {
        None => Check::new(
            key,
            "eicar",
            subject,
            Level::Warn,
            "No EICAR self-test has run, so nothing proves the scanner detects anything.",
        )
        .fix(protect),
        Some((_, v, at)) if v == jobs::OK && now - at <= EICAR_STALE_MS => Check::new(
            key,
            "eicar",
            subject,
            Level::Ok,
            format!("Passed {} ago.", ago(now, *at)),
        ),
        Some((_, v, at)) if v == jobs::OK => Check::new(
            key,
            "eicar",
            subject,
            Level::Warn,
            format!("Last passed {} ago.", ago(now, *at)),
        )
        .fix("/admin/schedules"),
        Some((_, _, at)) => Check::new(
            key,
            "eicar",
            subject,
            Level::Fail,
            "The last EICAR self-test failed: scan results cannot be trusted.",
        )
        .since(Some(*at))
        .fix("/admin/schedules"),
    }
}

fn agent_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    for o in i.agents.iter().filter(|o| o.agent.enabled) {
        let a = &o.agent;
        let online = crate::agent::is_online(a, now);
        let key = format!("agent:{}", a.id);
        if let Some(hint) = &o.version_hint {
            out.push(
                Check::new(
                    format!("agent_version:{}", a.id),
                    "agent_version",
                    &a.name,
                    Level::Fail,
                    format!("Refused for its protocol version. {hint}"),
                )
                .fix("/admin/agents"),
            );
        }
        let c = match a.last_seen_at {
            None => Check::new(
                key,
                "agent",
                &a.name,
                Level::Warn,
                "Never connected; the agent's log on its host says why.",
            ),
            Some(t) if !online => Check::new(
                key,
                "agent",
                &a.name,
                Level::Fail,
                format!(
                    "Offline: last seen {} ago, so this host is not scanned.",
                    ago(now, t)
                ),
            )
            .since(Some(t)),
            Some(_) => Check::new(key, "agent", &a.name, Level::Ok, "Online."),
        };
        out.push(c.fix("/admin/agents"));
        // The agent's own clamd, from its last heartbeat (it asks clamd once a minute).
        // A relay host has none: its files go to this server's clamd.
        if online && o.version_hint.is_none() && a.relay_mode {
            out.push(relay_check(i, o));
        } else if online && o.version_hint.is_none() && !a.checks_only() {
            match a.clamd_version.as_deref() {
                None => out.push(
                    Check::new(
                        format!("agent_clamd:{}", a.id),
                        "clamd",
                        &a.name,
                        Level::Fail,
                        "This host's clamd does not answer the agent, so its scans fail.",
                    )
                    .fix("/admin/agents"),
                ),
                Some(v) => {
                    out.push(
                        Check::new(
                            format!("agent_clamd:{}", a.id),
                            "clamd",
                            &a.name,
                            Level::Ok,
                            "This host's clamd answers.",
                        )
                        .fix("/admin/agents"),
                    );
                    out.push(signatures_check(
                        format!("agent_signatures:{}", a.id),
                        &a.name,
                        built_ms(v),
                        now,
                    ));
                }
            }
        }
        if online
            && o.version_hint.is_none()
            && let Some(v) = a.version.as_deref()
            && !v.is_empty()
            && v != i.server_version
        {
            out.push(
                Check::new(
                    format!("agent_version:{}", a.id),
                    "agent_version",
                    &a.name,
                    Level::Warn,
                    if crate::update::newer(v, &i.server_version) {
                        format!(
                            "Runs v{v}, newer than this server's v{}; update this server.",
                            i.server_version
                        )
                    } else {
                        format!(
                            "Runs v{v}, this server v{}; update this agent.",
                            i.server_version
                        )
                    },
                )
                .fix("/admin/agents#update-agents"),
            );
        }
        if a.last_seen_at.is_some() && !a.checks_only() {
            out.push(eicar_check(
                i,
                Some(a.id),
                &a.name,
                now,
                format!("/admin/protect?agent={}", a.id),
            ));
        }
    }
}

fn run_checks(i: &Inputs, out: &mut Vec<Check>) {
    for (id, r) in &i.runs {
        let Some(s) = i.schedules.iter().find(|s| &s.id == id) else {
            continue;
        };
        if r.total == 0 {
            continue;
        }
        let key = format!("last_run:{id}");
        let c = if r.active > 0 {
            Check::new(key, "last_run", &s.name, Level::Ok, "Running now.")
        } else if r.failed > 0 {
            Check::new(
                key,
                "last_run",
                &s.name,
                Level::Warn,
                format!(
                    "{} of {} path(s) failed in the last run.",
                    r.failed, r.total
                ),
            )
            .since(s.last_run_at)
            .fix("/admin/schedules")
        } else {
            Check::new(
                key,
                "last_run",
                &s.name,
                Level::Ok,
                "The last run finished.",
            )
        };
        out.push(c);
    }
}

/// Schedules that skip unchanged files and are late with their full scan.
fn full_scan_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    for s in i.schedules.iter().filter(|s| i.full_late.contains(&s.id)) {
        let last = s.full_done_at.map_or_else(
            || "No full scan has finished yet.".to_owned(),
            |t| format!("The last finished one began {} ago.", ago(now, t)),
        );
        out.push(
            Check::new(
                format!("full_scan:{}", s.id),
                "full_scan",
                &s.name,
                Level::Warn,
                format!(
                    "The monthly full scan is overdue. {last} Until one finishes, malware that newer signatures would find in unchanged files can stay unseen. Each run carries on with it; if none gets to the end, look at the last run or allow more time."
                ),
            )
            .since(s.full_since.or(s.full_done_at))
            .fix("/admin/schedules"),
        );
    }
}

/// Apps that use this server as their clamd: informational, never a failure.
/// An app silent for APP_CLAMD_SILENT_DAYS may have lost its settings, so it needs a look.
fn app_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    let limit = i64::try_from(i.app_silent_days)
        .unwrap_or(365)
        .saturating_mul(DAY);
    for a in i.apps.iter().filter(|a| a.enabled) {
        let key = format!("app:{}", a.id);
        let c = if !i.app_listener {
            Check::new(
                key,
                "app",
                &a.name,
                Level::Warn,
                "The listener for apps is off (APP_CLAMD_LISTEN is not set), so this app cannot send its files here.",
            )
            .fix("/admin/apps")
        } else {
            match a.last_seen_at {
                Some(t) if limit == 0 || now - t <= limit => Check::new(
                    key,
                    "app",
                    &a.name,
                    Level::Ok,
                    format!("Last request {} ago.", ago(now, t)),
                ),
                Some(t) => Check::new(
                    key,
                    "app",
                    &a.name,
                    Level::Warn,
                    format!(
                        "No request in {}: check that the app still points at this server.",
                        ago(now, t)
                    ),
                )
                .since(Some(t))
                .fix(format!("/admin/apps/{}", a.id)),
                None if limit > 0 && now - a.created_at > limit => Check::new(
                    key,
                    "app",
                    &a.name,
                    Level::Warn,
                    "Never sent a request since it was added: check its clamd host and port, and its address in Scanners > Apps.",
                )
                .since(Some(a.created_at))
                .fix(format!("/admin/apps/{}", a.id)),
                None => Check::new(
                    key,
                    "app",
                    &a.name,
                    Level::Ok,
                    "Waiting for its first request.",
                ),
            }
        };
        out.push(c);
    }
}

/// Every check, from `Inputs` alone.
pub fn compute(i: &Inputs, now: i64) -> Vec<Check> {
    let mut out = Vec::new();
    clamd_checks(i, now, &mut out);
    coverage_checks(i, &mut out);
    // This server's own self-test, when it scans folders (an agent-only setup has none to run).
    let local = !i.roots.is_empty() || i.schedules.iter().any(|s| s.agent_id.is_none());
    if !i.endpoints.is_empty() && local {
        out.push(eicar_check(i, None, "", now, "/admin/protect".to_owned()));
    }
    agent_checks(i, now, &mut out);
    run_checks(i, &mut out);
    full_scan_checks(i, now, &mut out);
    app_checks(i, now, &mut out);
    update_checks(i, now, &mut out);
    sigset_checks(i, now, &mut out);
    out
}

/// Extra signature sets, informational: a warning when a set has failed to update for
/// SIGNATURES_STALE_DAYS (its previous copy stays loaded), or when this server's clamd
/// did not take the last change. Never a failure: the official signatures still work.
fn sigset_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    let stale = i64::try_from(i.sigsets_stale_days)
        .unwrap_or(3)
        .saturating_mul(DAY);
    for s in i.sigsets.iter().filter(|s| s.enabled) {
        if let (Some(e), Some(since)) = (&s.error, s.error_since)
            && now - since >= stale
        {
            out.push(
                Check::new(
                    format!("extra_signatures:{}", s.name),
                    "extra_signatures",
                    s.name.clone(),
                    Level::Warn,
                    format!(
                        "Has not updated for {}: {e} The previous copy stays in use.",
                        ago(now, since)
                    ),
                )
                .since(Some(since))
                .fix("/admin/signatures"),
            );
        }
    }
    if let (Some(e), Some(since)) = (&i.sigsets_apply.error, i.sigsets_apply.error_since) {
        let kept = if i.sigsets_apply.rolled_back {
            " The last good set is loaded."
        } else {
            ""
        };
        out.push(
            Check::new(
                "extra_signatures:clamd",
                "extra_signatures",
                "",
                Level::Warn,
                format!("clamd did not take the latest change: {e}.{kept}"),
            )
            .since(Some(since))
            .fix("/admin/signatures"),
        );
    }
}

/// Pending OS updates, informational: a warning when security updates have waited
/// longer than UPDATES_SECURITY_WARN_DAYS or the package index is that old; never a
/// failure. Hosts where updates cannot be read, and reports older than two days
/// (an agent away is its own check), get no row.
pub fn update_check(
    u: &crate::db::updates::Stored,
    subject: &str,
    warn_days: u32,
    now: i64,
) -> Option<Check> {
    let s = &u.snapshot;
    if s.state != crate::updates::OK || now - u.checked_at > 2 * DAY {
        return None;
    }
    let key = format!(
        "updates:{}",
        u.agent_id
            .map_or_else(|| "server".to_owned(), |id| id.to_string())
    );
    let warn_ms = i64::from(warn_days) * DAY;
    let sec = s.security.unwrap_or(0);
    if sec > 0
        && let Some(since) = u.security_since
        && now - since > warn_ms
    {
        return Some(
            Check::new(
                key,
                "updates",
                subject,
                Level::Warn,
                format!(
                    "{sec} security update(s) have waited {}: install them with the host's package manager.",
                    ago(now, since)
                ),
            )
            .since(Some(since))
            .fix("/coverage#updates"),
        );
    }
    // An age guessed from index file times is shown, never warned about.
    if let Some(at) = u.index_at()
        && !s.index_guessed
        && now - at > warn_ms
    {
        return Some(
            Check::new(
                key,
                "updates",
                subject,
                Level::Warn,
                format!(
                    "The package index was last refreshed {} ago, so pending updates may be missing: refresh it (apt update, dnf makecache, ...) or install the agent with --refresh-updates.",
                    ago(now, at)
                ),
            )
            .since(Some(at))
            .fix("/coverage#updates"),
        );
    }
    let text = match (s.pending, s.security) {
        (0, _) => "Up to date.".to_owned(),
        (n, Some(0)) => format!("{n} update(s) waiting, none for security."),
        (n, Some(k)) => format!("{n} update(s) waiting, {k} for security."),
        (n, None) => format!(
            "{n} update(s) waiting; {} does not say which fix security problems.",
            s.manager
        ),
    };
    Some(Check::new(key, "updates", subject, Level::Ok, text))
}

fn update_checks(i: &Inputs, now: i64, out: &mut Vec<Check>) {
    for u in &i.updates {
        let subject = match u.agent_id {
            None => "this server".to_owned(),
            Some(id) => match i
                .agents
                .iter()
                .find(|o| o.agent.id == id && o.agent.enabled)
            {
                Some(o) => o.agent.name.clone(),
                None => continue,
            },
        };
        if let Some(c) = update_check(u, &subject, i.updates_warn_days, now) {
            out.push(c);
        }
    }
}

/// The protection status, cheap enough for every dashboard load.
pub async fn evaluate(st: &AppState) -> Report {
    let now = now_ms();
    let inputs = gather(st, now).await;
    let mut checks = compute(&inputs, now);
    st.health.stamp(&mut checks, now);
    let headline = headline(&checks, inputs.protects_anything());
    Report { checks, headline }
}

/// Anything scheduled or watched anywhere (two small queries).
pub async fn protects_anything(st: &AppState) -> bool {
    st.db
        .list_schedules()
        .await
        .unwrap_or_default()
        .iter()
        .any(|s| s.enabled)
        || st
            .db
            .list_watches()
            .await
            .unwrap_or_default()
            .iter()
            .any(|w| w.enabled)
}

// ---- alert debouncing ----

/// What the monitor knows about one alertable signal.
#[derive(Debug, Clone, Default)]
pub struct Track {
    /// Currently seen as a problem.
    pub bad: bool,
    /// When the current state was first seen.
    pub since: i64,
    /// A problem alert went out and no recovery alert since.
    pub alerted: bool,
    /// Failed-scan alerts held back while this was down.
    pub held: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    Down,
    Up,
}

/// The debouncer: pure, time comes from the caller.
#[derive(Debug, Default)]
pub struct Alerter {
    tracks: HashMap<String, Track>,
    /// The alerted states were read from the database.
    loaded: bool,
}

impl Alerter {
    /// Record one observation. A problem alerts once it has lasted `delay_ms`;
    /// the recovery of an alerted problem alerts at once; nothing alerts twice.
    pub fn observe(&mut self, key: &str, bad: bool, now: i64, delay_ms: i64) -> Option<Transition> {
        let t = self.tracks.entry(key.to_owned()).or_insert(Track {
            bad,
            since: now,
            ..Track::default()
        });
        if t.bad != bad {
            t.bad = bad;
            t.since = now;
        }
        if bad && !t.alerted && now - t.since >= delay_ms {
            t.alerted = true;
            return Some(Transition::Down);
        }
        if !bad && t.alerted {
            t.alerted = false;
            return Some(Transition::Up);
        }
        None
    }

    /// Alert a problem now, without waiting (it proved itself, e.g. scans fail).
    /// True if this is a new alert.
    pub fn force_down(&mut self, key: &str, now: i64) -> bool {
        let t = self.tracks.entry(key.to_owned()).or_insert(Track {
            bad: true,
            since: now,
            ..Track::default()
        });
        if !t.bad {
            t.bad = true;
            t.since = now;
        }
        !std::mem::replace(&mut t.alerted, true)
    }

    /// A problem alert that went out before a restart.
    pub fn restore(&mut self, key: &str, since: i64) {
        self.tracks.insert(
            key.to_owned(),
            Track {
                bad: true,
                since,
                alerted: true,
                held: 0,
            },
        );
    }

    pub fn track(&self, key: &str) -> Option<&Track> {
        self.tracks.get(key)
    }

    fn track_mut(&mut self, key: &str) -> Option<&mut Track> {
        self.tracks.get_mut(key)
    }

    pub fn is_bad(&self, key: &str) -> bool {
        self.tracks.get(key).is_some_and(|t| t.bad)
    }

    pub fn alerted(&self, key: &str) -> bool {
        self.tracks.get(key).is_some_and(|t| t.alerted)
    }

    pub fn loaded(&self) -> bool {
        self.loaded
    }
}

/// A health alert that went out.
#[derive(Debug, Clone)]
pub struct Sent {
    pub at: i64,
    pub event: &'static str,
    pub subject: String,
    pub detail: String,
}

/// Health state kept for the life of the process.
pub struct State {
    pub started: i64,
    /// First time each check was seen in its current level, for "since".
    seen: std::sync::Mutex<HashMap<String, (Level, i64)>>,
    alerter: tokio::sync::Mutex<Alerter>,
    recent: std::sync::Mutex<VecDeque<Sent>>,
    /// "Protect this server" is reading the scan roots: one look at a time, so a hung
    /// mount cannot pile up blocked threads.
    pub fs_busy: Arc<std::sync::atomic::AtomicBool>,
}

impl State {
    pub fn start() -> Self {
        Self {
            started: now_ms(),
            seen: std::sync::Mutex::default(),
            alerter: tokio::sync::Mutex::default(),
            recent: std::sync::Mutex::default(),
            fs_busy: Arc::default(),
        }
    }

    /// Fill in "since" from first sight where the data did not say.
    fn stamp(&self, checks: &mut [Check], now: i64) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        let keys: HashSet<&str> = checks.iter().map(|c| c.key.as_str()).collect();
        seen.retain(|k, _| keys.contains(k.as_str()));
        for c in checks.iter_mut() {
            let e = seen.entry(c.key.clone()).or_insert((c.level, now));
            if e.0 != c.level {
                *e = (c.level, now);
            }
            if c.since.is_none() && c.level != Level::Ok {
                c.since = Some(e.1);
            }
        }
    }

    /// The latest health alerts, newest first.
    pub fn recent(&self) -> Vec<Sent> {
        self.recent
            .lock()
            .map(|g| g.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    fn remember(&self, s: Sent) {
        if let Ok(mut g) = self.recent.lock() {
            g.push_back(s);
            while g.len() > RECENT {
                g.pop_front();
            }
        }
    }

    /// The debouncer, with the alerted states read from the database once.
    async fn alerter(&self, db: &crate::db::Db) -> tokio::sync::MutexGuard<'_, Alerter> {
        let mut g = self.alerter.lock().await;
        if !g.loaded {
            match db.list_health_alerts().await {
                Ok(rows) => {
                    for r in rows.iter().filter(|r| r.state == BAD) {
                        g.restore(&r.key, r.since);
                    }
                    g.loaded = true;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "health: could not read the alerted states; alerts wait for the database")
                }
            }
        }
        g
    }
}

const BAD: &str = "bad";

/// The webhook and log names for a check key's problem and recovery.
fn events_for(key: &str) -> (&'static str, &'static str) {
    match key.split(':').next().unwrap_or("") {
        "clamd" | "agent_clamd" => ("health.clamd_down", "health.clamd_up"),
        "signatures" | "agent_signatures" => ("health.signatures_stale", "health.signatures_fresh"),
        "agent" => ("health.agent_offline", "health.agent_online"),
        "agent_version" => ("health.agent_version_mismatch", "health.agent_version_ok"),
        "audit_chain" => ("health.audit_chain_broken", "health.audit_chain_ok"),
        _ => ("eicar.control_failed", "health.eicar_passing"),
    }
}

/// True for the problem half of a health event.
pub fn is_problem(event: &str) -> bool {
    event == "eicar.control_failed"
        || ["_down", "_stale", "_offline", "_mismatch", "_broken"]
            .iter()
            .any(|s| event.ends_with(s))
}

/// A one-line notification title for a `health.*` event.
pub fn title(e: &Event) -> String {
    title_of(e.event, &e.target)
}

/// The title of health event `event` about `s` (also `eicar.control_failed`).
pub fn title_of(event: &str, s: &str) -> String {
    match event {
        "health.clamd_down" => format!("clamd unreachable: {s}"),
        "health.clamd_up" => format!("clamd answers again: {s}"),
        "health.signatures_stale" => format!("Stale signatures on {s}"),
        "health.signatures_fresh" => format!("Signatures up to date again on {s}"),
        "health.agent_offline" => format!("Agent {s} offline"),
        "health.agent_online" => format!("Agent {s} back online"),
        "health.agent_version_mismatch" => format!("Agent {s} refused: version mismatch"),
        "health.agent_version_ok" => format!("Agent {s} connects again"),
        "health.eicar_passing" => format!("EICAR check passes again on {s}"),
        "health.audit_chain_broken" => "Audit log hash chain broken: possible tampering".to_owned(),
        "health.audit_chain_ok" => "Audit log hash chain verifies again".to_owned(),
        "eicar.control_failed" => format!("EICAR check failed on {s}"),
        other => other.to_owned(),
    }
}

fn health_event(name: &'static str, subject: &str, detail: &str) -> Event {
    Event {
        event: name,
        job_id: String::new(),
        kind: "HEALTH".into(),
        target: subject.to_owned(),
        endpoint: subject.to_owned(),
        submitted_by: None,
        verdict: String::new(),
        found_viruses: Vec::new(),
        detections: BTreeMap::new(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: Some(detail.to_owned()),
        finished_at: crate::timefmt::rfc3339(now_ms()),
    }
}

/// Log one line, send the alert and keep the change for the digest and "since your last visit".
async fn emit(
    st: &AppState,
    name: &'static str,
    key: &str,
    subject: &str,
    detail: &str,
    ev: Event,
) {
    if is_problem(name) {
        tracing::warn!(event = name, check = key, subject, detail, "health problem");
    } else {
        tracing::info!(
            event = name,
            check = key,
            subject,
            detail,
            "health recovered"
        );
    }
    st.notifier.notify(ev);
    crate::cases::health(st, name, key, subject, detail).await;
    let at = now_ms();
    st.health.remember(Sent {
        at,
        event: name,
        subject: subject.to_owned(),
        detail: detail.to_owned(),
    });
    let change = crate::db::health::HealthEvent {
        at,
        event: name.to_owned(),
        key: key.to_owned(),
        subject: subject.to_owned(),
        detail: detail.to_owned(),
    };
    if let Err(e) = st.db.record_health_event(&change).await {
        tracing::warn!(error = %e, check = key, "health: could not keep the state change");
    }
}

async fn persist(st: &AppState, key: &str, tr: Transition, since: i64) {
    let r = match tr {
        Transition::Down => st.db.set_health_alert(key, BAD, since).await,
        Transition::Up => st.db.clear_health_alert(key).await,
    };
    if let Err(e) = r {
        tracing::warn!(error = %e, check = key, "health: could not save the alerted state");
    }
}

/// One alertable signal as the monitor sees it now.
#[derive(Debug, Clone)]
pub struct Observation {
    pub key: String,
    /// None: not known now (not sampled yet, never connected); nothing changes.
    pub bad: Option<bool>,
    pub subject: String,
    /// What to say if it goes bad, and if it recovers.
    pub problem: String,
    pub recovery: String,
}

/// The observations and every key whose subject still exists.
#[derive(Debug, Default)]
pub struct Observed {
    pub items: Vec<Observation>,
    pub known: HashSet<String>,
}

/// Read the alertable signals now. None if the database did not answer.
pub async fn observe(st: &AppState, now: i64) -> Option<Observed> {
    let eps = st.db.list_endpoints().await.ok()?;
    let agents = st.db.list_agents().await.ok()?;
    let samples = clamd_reachability(st).await;
    let mut o = Observed::default();
    for e in eps.iter().filter(|e| e.enabled) {
        let (ck, sk) = (
            format!("clamd:{}", e.name),
            format!("signatures:{}", e.name),
        );
        o.known.insert(ck.clone());
        o.known.insert(sk.clone());
        o.known.insert(format!("eicar:ep:{}", e.name));
        let s = samples.iter().find(|s| s.name == e.name);
        let bad = match s {
            None => None,
            Some(s) if s.available => Some(false),
            // First start: clamd is still loading signatures.
            Some(s) if s.last_success_ms.is_none() && now - st.health.started < STARTING_MS => None,
            Some(_) => Some(true),
        };
        o.items.push(Observation {
            key: ck,
            bad,
            subject: e.name.clone(),
            problem: format!("clamd at {} is not answering.", e.address),
            recovery: format!("clamd at {} answers again.", e.address),
        });
        let built = s.filter(|s| s.available).and_then(|s| s.signatures_ms);
        o.items.push(Observation {
            key: sk,
            bad: built.map(|t| signatures_stale(t, now)),
            subject: e.name.clone(),
            problem: format!(
                "Signatures on {} are {} old: freshclam is not updating them.",
                e.name,
                built.map(|t| ago(now, t)).unwrap_or_default()
            ),
            recovery: format!("Signatures on {} are up to date again.", e.name),
        });
    }
    for a in agents.iter().filter(|a| a.enabled) {
        let (ak, vk) = (format!("agent:{}", a.id), format!("agent_version:{}", a.id));
        o.known.insert(ak.clone());
        o.known.insert(vk.clone());
        o.known.insert(format!("eicar:agent:{}", a.id));
        let online = crate::agent::is_online(a, now);
        o.items.push(Observation {
            key: ak,
            bad: a.last_seen_at.map(|_| !online),
            subject: a.name.clone(),
            problem: format!(
                "Agent {} stopped polling{}; its host is not scanned.",
                a.name,
                a.last_seen_at
                    .map(|t| format!(" (last seen {} ago)", ago(now, t)))
                    .unwrap_or_default()
            ),
            recovery: format!("Agent {} is back online.", a.name),
        });
        // The agent's own clamd and signatures, while it reports.
        let (ck, sk) = (
            format!("agent_clamd:{}", a.id),
            format!("agent_signatures:{}", a.id),
        );
        o.known.insert(ck.clone());
        o.known.insert(sk.clone());
        let reporting = online && st.agents.version_hint(a.id).is_none();
        // A relay host has no clamd: only a refused relay is its own problem (the server clamd alerts by itself).
        let relay_refused = st.agents.relay.state(a.id);
        let own_bad = if a.relay_mode {
            !a.relay_allowed || relay_refused.is_some()
        } else {
            a.clamd_version.is_none() && !a.checks_only()
        };
        o.items.push(Observation {
            key: ck,
            bad: reporting.then_some(own_bad),
            subject: a.name.clone(),
            problem: if a.relay_mode && a.relay_allowed && relay_refused == Some(crate::scan::RELAY_PLAINTEXT) {
                format!(
                    "Agent {} has no clamd and its link to this server is not HTTPS, so its scans are refused.",
                    a.name
                )
            } else if a.relay_mode {
                format!(
                    "Agent {} has no clamd and relay is off for it, so its scans are refused.",
                    a.name
                )
            } else {
                format!(
                    "clamd on agent {} does not answer, so its scans fail.",
                    a.name
                )
            },
            recovery: if a.relay_mode {
                format!("Agent {} may relay its files again.", a.name)
            } else {
                format!("clamd on agent {} answers again.", a.name)
            },
        });
        let built = a
            .clamd_version
            .as_deref()
            .filter(|_| reporting)
            .and_then(built_ms);
        o.items.push(Observation {
            key: sk,
            bad: built.map(|t| signatures_stale(t, now)),
            subject: a.name.clone(),
            problem: format!(
                "Signatures on agent {} are {} old: freshclam is not updating them.",
                a.name,
                built.map(|t| ago(now, t)).unwrap_or_default()
            ),
            recovery: format!("Signatures on agent {} are up to date again.", a.name),
        });
        let hint = st.agents.version_hint(a.id);
        o.items.push(Observation {
            key: vk,
            // The hub forgets refusals on restart: only a working poll proves the version is fine.
            bad: match (&hint, online) {
                (Some(_), _) => Some(true),
                (None, true) => Some(false),
                (None, false) => None,
            },
            subject: a.name.clone(),
            problem: format!(
                "Agent {} was refused for its protocol version. {}",
                a.name,
                hint.unwrap_or_default()
            ),
            recovery: format!("Agent {} connects again.", a.name),
        });
    }
    let audit = crate::auditlog::health_observation(st);
    o.known.insert(audit.key.clone());
    o.items.push(audit);
    Some(o)
}

/// Feed observations to the debouncer and send what changed.
pub async fn apply(st: &AppState, observed: &Observed, now: i64) {
    let mut g = st.health.alerter(&st.db).await;
    if !g.loaded {
        return;
    }
    let delay =
        i64::try_from(st.live().health_alert_delay_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
    for o in &observed.items {
        let Some(bad) = o.bad else { continue };
        let Some(tr) = g.observe(&o.key, bad, now, delay) else {
            continue;
        };
        let since = g.track(&o.key).map_or(now, |t| t.since);
        let held = match (tr, g.track_mut(&o.key)) {
            (Transition::Up, Some(t)) => std::mem::take(&mut t.held),
            _ => 0,
        };
        persist(st, &o.key, tr, since).await;
        let (down, up) = events_for(&o.key);
        let (name, mut detail) = match tr {
            Transition::Down => (down, o.problem.clone()),
            Transition::Up => (up, o.recovery.clone()),
        };
        if o.key.starts_with("clamd:") {
            match tr {
                Transition::Down => detail.push_str(&waiting(st).await),
                Transition::Up if held > 0 => detail.push_str(&format!(
                    " {held} failed-scan alert(s) were held back during the outage."
                )),
                Transition::Up => {}
            }
        }
        let ev = health_event(name, &o.subject, &detail);
        emit(st, name, &o.key, &o.subject, &detail, ev).await;
    }
    // Forget alerted states whose endpoint or agent is gone or disabled, without alerting.
    let gone: Vec<String> = g
        .tracks
        .keys()
        .filter(|k| !observed.known.contains(*k))
        .cloned()
        .collect();
    for k in gone {
        if g.tracks.remove(&k).is_some_and(|t| t.alerted) {
            let _ = st.db.clear_health_alert(&k).await;
            tracing::info!(event = "health.forgotten", check = %k, "endpoint or agent removed or disabled; its alert state is cleared");
        }
    }
}

/// " N job(s) waiting." for a clamd-down alert.
async fn waiting(st: &AppState) -> String {
    match st.db.count_active_jobs().await {
        Ok((q, _)) if q > 0 => format!(" {q} job(s) waiting."),
        _ => String::new(),
    }
}

/// One monitor pass at time `now`.
pub async fn tick_at(st: &AppState, now: i64) {
    if let Some(o) = observe(st, now).await {
        apply(st, &o, now).await;
    }
}

/// Watch the health signals every 30 s and alert on changes.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            t.tick().await;
            tick_at(&st, now_ms()).await;
        }
    });
}

/// What happened to a finished job's alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobAlert {
    Sent,
    /// Held back: clamd is down and one clamd-down alert covers it.
    Held,
}

/// A whole-job failure that a clamd outage explains.
fn outage_failure(job: &Job, e: &Event) -> bool {
    job.agent_id.is_none()
        && e.verdict == jobs::ERROR
        && e.found_viruses.is_empty()
        && e.file_errors == 0
        && !matches!(
            e.error_code.as_deref(),
            Some(crate::scan::POLICY_REJECTED | crate::scan::LIMIT_EXCEEDED)
        )
}

/// Send a finished job's alert, unless clamd on its endpoint is down: then the
/// failure is held back behind one "clamd down" alert (sent now if it was not yet).
pub async fn notify_job(st: &AppState, job: &Job, ep: &str, e: Event) -> JobAlert {
    if outage_failure(job, &e) {
        let key = format!("clamd:{ep}");
        // The runner's pause is the fresher word; the sampler may not have looked yet.
        let paused = runner_down(st, ep).await;
        let mut g = st.health.alerter(&st.db).await;
        if g.loaded && (g.is_bad(&key) || paused) {
            if let Some(t) = g.track_mut(&key) {
                t.held = t.held.saturating_add(1);
            }
            tracing::info!(event = "health.job_alert_held", job_id = %job.id, endpoint = ep, "clamd is down; this failure is covered by one clamd-down alert");
            let now = now_ms();
            if g.force_down(&key, now) {
                let since = g.track(&key).map_or(now, |t| t.since);
                persist(st, &key, Transition::Down, since).await;
                let address = st
                    .db
                    .list_endpoints()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .find(|x| x.name == ep)
                    .map_or_else(|| ep.to_owned(), |x| x.address);
                let detail = format!(
                    "clamd at {address} is not answering and scans fail.{}",
                    waiting(st).await
                );
                let ev = health_event("health.clamd_down", ep, &detail);
                emit(st, "health.clamd_down", &key, ep, &detail, ev).await;
            }
            return JobAlert::Held;
        }
    }
    st.notifier.notify(e);
    JobAlert::Sent
}

/// An EICAR result: alert the first failure for a host, stay quiet while it keeps
/// failing, and alert once when it passes again. `answered` is false when clamd
/// gave no answer; a local miss while clamd is known down is left to that alert.
pub async fn eicar_result(
    st: &AppState,
    job: &Job,
    ep: &str,
    ok: bool,
    answered: bool,
    failed: Event,
) {
    let key = match job.agent_id {
        Some(id) => format!("eicar:agent:{id}"),
        None => format!("eicar:ep:{ep}"),
    };
    let now = now_ms();
    let mut g = st.health.alerter(&st.db).await;
    if ok {
        if g.loaded
            && let Some(Transition::Up) = g.observe(&key, false, now, 0)
        {
            persist(st, &key, Transition::Up, now).await;
            let detail = format!("clamd on {ep} detects the EICAR test file again.");
            let ev = health_event("health.eicar_passing", ep, &detail);
            emit(st, "health.eicar_passing", &key, ep, &detail, ev).await;
        }
        return;
    }
    if !answered && job.agent_id.is_none() && g.is_bad(&format!("clamd:{ep}")) {
        tracing::info!(
            event = "health.eicar_held",
            endpoint = ep,
            "EICAR got no answer while clamd is down; the clamd-down alert covers it"
        );
        return;
    }
    if g.loaded && g.alerted(&key) {
        tracing::info!(event = "health.eicar_still_failing", check = %key, endpoint = ep, "EICAR still fails; already alerted");
        return;
    }
    g.force_down(&key, now);
    persist(st, &key, Transition::Down, now).await;
    let detail = failed
        .error
        .clone()
        .unwrap_or_else(|| "The EICAR test file was not detected.".into());
    emit(st, "eicar.control_failed", &key, ep, &detail, failed).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;
    const MIN: i64 = 60_000;

    fn sched(id: &str, paths: &[&str], agent: Option<i64>, enabled: bool) -> Schedule {
        Schedule {
            id: id.into(),
            name: format!("s-{id}"),
            cron: "0 2 * * *".into(),
            paths: paths.iter().map(|p| (*p).to_owned()).collect(),
            endpoint_id: None,
            agent_id: agent,
            enabled,
            eicar_check: true,
            created_at: 0,
            last_run_at: None,
            last_job_id: None,
            exclusions: Vec::new(),
            window: None,
            time_zone: None,
            skip_unchanged: false,
            skip_off: Vec::new(),
            full_since: None,
            full_done_at: None,
        }
    }

    fn agent(id: i64, seen: Option<i64>, version: &str) -> AgentObs {
        AgentObs {
            agent: Agent {
                id,
                name: format!("host{id}"),
                prefix: String::new(),
                enabled: true,
                created_at: 0,
                created_by: None,
                last_seen_at: seen,
                last_ip: None,
                version: Some(version.into()),
                clamd_version: None,
                roots: vec!["/data".into()],
                slots: 1,
                online: seen.is_some(),
                relay_mode: false,
                relay_allowed: false,
                next_pin: None,
                autoblock: Default::default(),
            },
            version_hint: None,
            relay_refused: None,
        }
    }

    fn up(name: &str, sigs_age: i64) -> EndpointObs {
        EndpointObs {
            name: name.into(),
            address: format!("tcp://{name}:3310"),
            sample: Some(Sample {
                name: name.into(),
                available: true,
                last_success_ms: Some(NOW),
                signatures_ms: Some(NOW - sigs_age),
            }),
            starting: false,
        }
    }

    /// clamd up, fresh signatures, one root scheduled nightly, EICAR passed an hour ago.
    fn healthy() -> Inputs {
        Inputs {
            endpoints: vec![up("default", 3_600_000)],
            roots: vec!["/scan".into()],
            schedules: vec![sched("a", &["/scan"], None, true)],
            controls: vec![(None, jobs::OK.into(), NOW - 3_600_000)],
            server_version: "1.0.0".into(),
            ..Inputs::default()
        }
    }

    fn level(checks: &[Check], key: &str) -> Level {
        checks
            .iter()
            .find(|c| c.key == key)
            .unwrap_or_else(|| panic!("no {key} in {checks:#?}"))
            .level
    }

    fn head(i: &Inputs) -> Headline {
        headline(&compute(i, NOW), i.protects_anything())
    }

    #[test]
    fn a_healthy_install_is_protected() {
        let i = healthy();
        let c = compute(&i, NOW);
        assert!(c.iter().all(|c| c.level == Level::Ok), "{c:#?}");
        assert_eq!(head(&i), Headline::Protected);
    }

    #[test]
    fn a_fresh_install_is_never_green() {
        // What a first start looks like: clamd still loading, nothing scheduled.
        let mut i = Inputs {
            endpoints: vec![EndpointObs {
                name: "default".into(),
                address: "tcp://clamav:3310".into(),
                sample: None,
                starting: true,
            }],
            roots: vec!["/scan".into()],
            server_version: "1.0.0".into(),
            ..Inputs::default()
        };
        assert_eq!(head(&i), Headline::NotProtected);
        // Even with every scanner fine, nothing scheduled or watched is not protected.
        i.endpoints = vec![up("default", 3_600_000)];
        i.controls = vec![(None, jobs::OK.into(), NOW)];
        assert_eq!(head(&i), Headline::NotProtected);
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "coverage:root:/scan"), Level::Warn);
        assert_eq!(
            c.iter()
                .find(|c| c.key == "coverage:root:/scan")
                .expect("root")
                .fix,
            "/admin/protect"
        );
        // A watched folder alone counts as protection.
        i.watches = vec!["/scan/downloads".into()];
        assert_ne!(head(&i), Headline::NotProtected);
        assert_ne!(
            head(&i),
            Headline::Protected,
            "the rest of /scan is uncovered"
        );
    }

    #[test]
    fn clamd_states() {
        let mut i = healthy();
        i.endpoints[0].sample = None;
        assert_eq!(level(&compute(&i, NOW), "clamd:default"), Level::Unknown);
        assert_eq!(head(&i), Headline::Warnings, "unknown is never green");
        i.endpoints[0].sample = Some(Sample {
            name: "default".into(),
            available: false,
            last_success_ms: Some(NOW - 10 * MIN),
            signatures_ms: None,
        });
        let c = compute(&i, NOW);
        let k = c.iter().find(|c| c.key == "clamd:default").expect("clamd");
        assert_eq!(k.level, Level::Fail);
        assert_eq!(k.since, Some(NOW - 10 * MIN));
        assert_eq!(k.fix, "/admin/setup#clamd");
        assert!(k.reason.contains("10 min"), "{}", k.reason);
        assert!(!c.iter().any(|c| c.key == "signatures:default"));
        assert_eq!(head(&i), Headline::Problem);
        i.endpoints[0].starting = true;
        i.endpoints[0].sample.as_mut().expect("s").last_success_ms = None;
        assert_eq!(level(&compute(&i, NOW), "clamd:default"), Level::Unknown);
        i.endpoints.clear();
        assert_eq!(level(&compute(&i, NOW), "clamd:-"), Level::Fail);
        assert_eq!(head(&i), Headline::Problem);
    }

    #[test]
    fn signature_age_thresholds() {
        let mut i = healthy();
        for (age, want) in [
            (DAY, Level::Ok),
            (3 * DAY, Level::Warn),
            (8 * DAY, Level::Fail),
        ] {
            i.endpoints = vec![up("default", age)];
            assert_eq!(
                level(&compute(&i, NOW), "signatures:default"),
                want,
                "{age}"
            );
        }
        assert_eq!(head(&i), Headline::Problem);
        i.endpoints[0].sample.as_mut().expect("s").signatures_ms = None;
        assert_eq!(
            level(&compute(&i, NOW), "signatures:default"),
            Level::Unknown
        );
    }

    #[test]
    fn coverage_per_root_and_host() {
        let mut i = healthy();
        i.roots = vec!["/scan".into(), "/media".into(), "/srv".into()];
        i.schedules = vec![sched("a", &["/scan/"], None, true)];
        i.watches = vec!["/media/tv/downloads".into()];
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "coverage:root:/scan"), Level::Ok);
        assert_eq!(level(&c, "coverage:root:/media"), Level::Warn, "partly");
        assert_eq!(level(&c, "coverage:root:/srv"), Level::Warn);
        // A paused schedule protects nothing.
        i.schedules = vec![sched("a", &["/"], None, false)];
        i.watches.clear();
        assert_eq!(head(&i), Headline::NotProtected);
        // A schedule for an agent covers that host, not this server.
        i.schedules = vec![sched("b", &["/data"], Some(7), true)];
        i.agents = vec![agent(7, Some(NOW), "1.0.0"), agent(8, Some(NOW), "1.0.0")];
        i.controls.push((Some(7), jobs::OK.into(), NOW));
        i.controls.push((Some(8), jobs::OK.into(), NOW));
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "coverage:agent:7"), Level::Ok);
        assert_eq!(level(&c, "coverage:agent:8"), Level::Warn);
        let fix = &c
            .iter()
            .find(|c| c.key == "coverage:agent:8")
            .expect("agent")
            .fix;
        assert_eq!(fix, "/admin/protect?agent=8");
        assert_eq!(level(&c, "coverage:root:/scan"), Level::Warn);
        assert!(c.iter().any(|c| c.key == "eicar:server"));
        // Agents only: this server has no self-test to run, so none is asked for.
        i.roots.clear();
        i.schedules.retain(|s| s.agent_id.is_some());
        assert!(!compute(&i, NOW).iter().any(|c| c.key == "eicar:server"));
        // No roots and no agents: say so.
        let i = Inputs {
            endpoints: vec![up("default", DAY)],
            ..Inputs::default()
        };
        assert_eq!(level(&compute(&i, NOW), "coverage:server"), Level::Warn);
    }

    #[test]
    fn eicar_states() {
        let mut i = healthy();
        i.controls.clear();
        assert_eq!(level(&compute(&i, NOW), "eicar:server"), Level::Warn);
        i.controls = vec![(None, jobs::ERROR.into(), NOW - MIN)];
        assert_eq!(level(&compute(&i, NOW), "eicar:server"), Level::Fail);
        assert_eq!(head(&i), Headline::Problem);
        i.controls = vec![(None, jobs::OK.into(), NOW - 9 * DAY)];
        assert_eq!(level(&compute(&i, NOW), "eicar:server"), Level::Warn);
        // Newest first: a pass after a failure is a pass.
        i.controls = vec![
            (None, jobs::OK.into(), NOW - MIN),
            (None, jobs::ERROR.into(), NOW - DAY),
        ];
        assert_eq!(level(&compute(&i, NOW), "eicar:server"), Level::Ok);
    }

    #[test]
    fn relay_agents_use_the_server_clamd() {
        let mut i = healthy();
        i.schedules.push(sched("b", &["/data"], Some(1), true));
        i.controls.push((Some(1), jobs::OK.into(), NOW));
        i.agents = vec![agent(1, Some(NOW - 10_000), "1.0.0")];
        i.agents[0].agent.relay_mode = true;
        i.relay_endpoint = Some("default".into());
        // No clamd version is expected from a relay host; relay off is the problem.
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent_clamd:1"), Level::Fail);
        assert_eq!(level(&c, "coverage:agent:1"), Level::Fail);
        assert!(!c.iter().any(|c| c.key == "agent_signatures:1"));
        i.agents[0].agent.relay_allowed = true;
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent_clamd:1"), Level::Ok);
        assert_eq!(level(&c, "coverage:agent:1"), Level::Ok);
        assert_eq!(head(&i), Headline::Protected);
        // The server's clamd down means the relay host's scans wait too.
        i.endpoints[0].sample.as_mut().expect("sample").available = false;
        assert_eq!(level(&compute(&i, NOW), "agent_clamd:1"), Level::Fail);
        i.relay_endpoint = Some("gone".into());
        assert_eq!(level(&compute(&i, NOW), "agent_clamd:1"), Level::Fail);
        // Allowed, but the server refuses relay over plain HTTP: never "Protected".
        i.relay_endpoint = Some("default".into());
        i.endpoints[0].sample.as_mut().expect("sample").available = true;
        i.agents[0].relay_refused = Some(crate::scan::RELAY_PLAINTEXT);
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent_clamd:1"), Level::Fail);
        assert_eq!(level(&c, "coverage:agent:1"), Level::Fail);
        assert!(
            c.iter()
                .any(|c| c.key == "agent_clamd:1" && c.reason.contains("HTTPS"))
        );
        assert_ne!(head(&i), Headline::Protected);
    }

    #[test]
    fn a_host_for_checks_only_lacks_no_scanner() {
        let mut i = healthy();
        i.agents = vec![agent(1, Some(NOW - 10_000), "1.0.0")];
        i.agents[0].agent.roots.clear();
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent:1"), Level::Ok);
        assert_eq!(level(&c, "coverage:agent:1"), Level::Ok);
        for k in ["agent_clamd:1", "agent_signatures:1", "eicar:agent:1"] {
            assert!(!c.iter().any(|c| c.key == k), "{k}");
        }
        assert_eq!(head(&i), Headline::Protected);
        // A schedule still expects its folders, so they went missing.
        i.schedules
            .push(sched("nightly", &["/data"], Some(1), true));
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "coverage:agent:1"), Level::Warn);
        let d = c.iter().find(|c| c.key == "coverage:agent:1").expect("it");
        assert!(
            d.reason.contains("schedule s-nightly expects them"),
            "{d:?}"
        );
        assert_ne!(head(&i), Headline::Protected);
        if let Some(s) = i.schedules.last_mut() {
            s.enabled = false;
        }
        assert_eq!(
            level(&compute(&i, NOW), "coverage:agent:1"),
            Level::Ok,
            "paused"
        );
        // Offline is still a problem.
        i.agents = vec![agent(1, Some(NOW - DAY), "1.0.0")];
        i.agents[0].agent.roots.clear();
        assert_eq!(level(&compute(&i, NOW), "agent:1"), Level::Fail);
    }

    #[test]
    fn agent_states() {
        let mut i = healthy();
        i.schedules.push(sched("b", &["/data"], Some(1), true));
        i.controls.push((Some(1), jobs::OK.into(), NOW));
        i.agents = vec![agent(1, Some(NOW - 10_000), "1.0.0")];
        // An online agent whose clamd does not answer it fails.
        assert_eq!(level(&compute(&i, NOW), "agent_clamd:1"), Level::Fail);
        assert_eq!(head(&i), Headline::Problem);
        i.agents[0].agent.clamd_version =
            Some("ClamAV 1.4.0/27000/Sat Nov  1 09:00:00 2026".into());
        let built = built_ms("ClamAV 1.4.0/27000/Sat Nov  1 09:00:00 2026").expect("date");
        let c = compute(&i, built + DAY);
        assert_eq!(level(&c, "agent_clamd:1"), Level::Ok);
        assert_eq!(level(&c, "agent_signatures:1"), Level::Ok);
        assert_eq!(
            level(&compute(&i, built + 8 * DAY), "agent_signatures:1"),
            Level::Fail
        );
        i.agents[0].agent.clamd_version = Some(format!(
            "ClamAV 1.4.0/27000/{}",
            jiff::Timestamp::from_millisecond(NOW - DAY)
                .expect("ts")
                .strftime("%a %b %e %H:%M:%S %Y")
        ));
        assert_eq!(head(&i), Headline::Protected);
        i.agents[0].agent.version = Some("0.9.0".into());
        assert_eq!(level(&compute(&i, NOW), "agent_version:1"), Level::Warn);
        assert_eq!(head(&i), Headline::Warnings);
        i.agents[0].version_hint = Some("Agent v0.1 is too old for this server.".into());
        assert_eq!(level(&compute(&i, NOW), "agent_version:1"), Level::Fail);
        i.agents[0] = agent(1, Some(NOW - 10 * MIN), "1.0.0");
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent:1"), Level::Fail);
        assert_eq!(head(&i), Headline::Problem);
        i.agents[0] = agent(1, None, "1.0.0");
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "agent:1"), Level::Warn);
        assert!(!c.iter().any(|c| c.key == "eicar:agent:1"));
        // Disabled agents are not checked.
        i.agents[0].agent.enabled = false;
        assert!(!compute(&i, NOW).iter().any(|c| c.key == "agent:1"));
    }

    #[test]
    fn last_run_states() {
        let mut i = healthy();
        i.schedules[0].last_run_at = Some(NOW - DAY);
        let run = |total, failed, active| {
            vec![(
                "a".to_owned(),
                RunSummary {
                    total,
                    failed,
                    active,
                },
            )]
        };
        i.runs = run(2, 0, 0);
        assert_eq!(level(&compute(&i, NOW), "last_run:a"), Level::Ok);
        i.runs = run(2, 1, 0);
        assert_eq!(level(&compute(&i, NOW), "last_run:a"), Level::Warn);
        assert_eq!(head(&i), Headline::Warnings);
        i.runs = run(2, 1, 1);
        assert_eq!(level(&compute(&i, NOW), "last_run:a"), Level::Ok);
    }

    #[test]
    fn problems_come_failures_first() {
        let mut i = healthy();
        i.controls.clear();
        i.endpoints = vec![up("default", 8 * DAY)];
        let r = Report {
            headline: head(&i),
            checks: compute(&i, NOW),
        };
        let p = r.problems();
        assert_eq!(p[0].level, Level::Fail);
        assert!(p.iter().all(|c| c.level != Level::Ok));
    }

    #[test]
    fn debounce_waits_then_alerts_once_and_recovers_at_once() {
        let mut a = Alerter::default();
        let d = 5 * MIN;
        assert_eq!(a.observe("clamd:x", false, NOW, d), None);
        assert_eq!(a.observe("clamd:x", true, NOW + MIN, d), None);
        assert_eq!(a.observe("clamd:x", true, NOW + 5 * MIN, d), None);
        assert_eq!(
            a.observe("clamd:x", true, NOW + 6 * MIN, d),
            Some(Transition::Down)
        );
        // Never the same state twice.
        assert_eq!(a.observe("clamd:x", true, NOW + 60 * MIN, d), None);
        // Recovery after an alerted problem: at once.
        assert_eq!(
            a.observe("clamd:x", false, NOW + 61 * MIN, d),
            Some(Transition::Up)
        );
        assert_eq!(a.observe("clamd:x", false, NOW + 62 * MIN, d), None);
        // A blip shorter than the delay alerts nothing, also not its recovery.
        assert_eq!(a.observe("clamd:x", true, NOW + 70 * MIN, d), None);
        assert_eq!(a.observe("clamd:x", false, NOW + 72 * MIN, d), None);
        assert_eq!(a.observe("clamd:x", true, NOW + 73 * MIN, d), None);
        assert_eq!(
            a.observe("clamd:x", true, NOW + 77 * MIN, d),
            None,
            "clock restarted"
        );
        assert_eq!(
            a.observe("clamd:x", true, NOW + 78 * MIN, d),
            Some(Transition::Down)
        );
        // Zero delay alerts on first sight.
        assert_eq!(a.observe("new", true, NOW, 0), Some(Transition::Down));
    }

    #[test]
    fn restored_states_do_not_alert_again() {
        let mut a = Alerter::default();
        a.restore("agent:1", NOW - DAY);
        assert_eq!(a.observe("agent:1", true, NOW, 0), None);
        assert_eq!(
            a.observe("agent:1", false, NOW + 1, 0),
            Some(Transition::Up)
        );
        assert!(a.force_down("clamd:y", NOW));
        assert!(!a.force_down("clamd:y", NOW + 1), "already alerted");
        assert_eq!(a.observe("clamd:y", true, NOW + 2, 5 * MIN), None);
    }

    #[test]
    fn silent_apps_need_a_look_but_never_fail() {
        let mut i = healthy();
        i.app_listener = true;
        i.app_silent_days = 7;
        let app = |id: i64, seen: Option<i64>, created: i64| AppObs {
            id,
            name: format!("app{id}"),
            enabled: true,
            created_at: created,
            last_seen_at: seen,
        };
        i.apps = vec![
            app(1, Some(NOW - DAY), NOW - 30 * DAY),
            app(2, Some(NOW - 8 * DAY), NOW - 30 * DAY),
            app(3, None, NOW - DAY),
            app(4, None, NOW - 9 * DAY),
        ];
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "app:1"), Level::Ok);
        assert_eq!(level(&c, "app:2"), Level::Warn);
        assert_eq!(level(&c, "app:3"), Level::Ok, "a new app gets time");
        assert_eq!(level(&c, "app:4"), Level::Warn);
        assert_eq!(
            head(&i),
            Headline::Warnings,
            "a silent app is not a problem"
        );
        i.app_silent_days = 0;
        assert!(compute(&i, NOW).iter().all(|c| c.level == Level::Ok));
        i.app_listener = false;
        assert_eq!(level(&compute(&i, NOW), "app:1"), Level::Warn);
        i.apps[0].enabled = false;
        assert!(!compute(&i, NOW).iter().any(|c| c.key == "app:1"));
    }

    #[test]
    fn health_event_names() {
        assert!(is_problem("health.clamd_down"));
        assert!(is_problem("eicar.control_failed"));
        assert!(!is_problem("health.clamd_up"));
        assert!(!is_problem("health.eicar_passing"));
        assert_eq!(events_for("signatures:a").0, "health.signatures_stale");
        assert_eq!(events_for("agent_clamd:3").0, "health.clamd_down");
        assert_eq!(
            events_for("agent_signatures:3").1,
            "health.signatures_fresh"
        );
        assert_eq!(events_for("eicar:agent:1").1, "health.eicar_passing");
        assert_eq!(
            events_for("audit_chain"),
            ("health.audit_chain_broken", "health.audit_chain_ok")
        );
        assert!(is_problem("health.audit_chain_broken"));
        assert!(!is_problem("health.audit_chain_ok"));
        let e = health_event("health.agent_offline", "nas", "x");
        assert_eq!(title(&e), "Agent nas offline");
        assert!(e.is_alert());
    }

    fn upd(
        state: &str,
        pending: u32,
        security: Option<u32>,
        since: Option<i64>,
        index_days: Option<u64>,
    ) -> crate::db::updates::Stored {
        crate::db::updates::Stored {
            agent_id: Some(1),
            snapshot: crate::updates::Snapshot {
                state: state.into(),
                manager: "apt".into(),
                pending,
                security,
                index_age_secs: index_days.map(|d| d * 86_400),
                ..Default::default()
            },
            checked_at: NOW - MIN,
            security_since: since,
        }
    }

    #[test]
    fn pending_updates_are_informational() {
        let c = update_check(
            &upd("ok", 3, Some(1), Some(NOW - 2 * DAY), Some(1)),
            "nas",
            7,
            NOW,
        )
        .expect("row");
        assert_eq!((c.kind, c.level), ("updates", Level::Ok));
        assert!(c.reason.contains("1 for security"), "{c:?}");
        // Security updates waiting longer than the setting: a warning, never a failure.
        let c = update_check(
            &upd("ok", 3, Some(1), Some(NOW - 8 * DAY), Some(1)),
            "nas",
            7,
            NOW,
        )
        .expect("row");
        assert_eq!(c.level, Level::Warn);
        assert_eq!(c.fix, "/coverage#updates");
        // An old index hides updates: warn about that.
        let c = update_check(&upd("ok", 0, Some(0), None, Some(30)), "nas", 7, NOW).expect("row");
        assert_eq!(c.level, Level::Warn);
        assert!(c.reason.contains("package index"), "{c:?}");
        // The same age guessed from apt's file dates: shown, never a warning.
        let mut guessed = upd("ok", 0, Some(0), None, Some(30));
        guessed.snapshot.index_guessed = true;
        let c = update_check(&guessed, "nas", 7, NOW).expect("row");
        assert_eq!(c.level, Level::Ok, "{c:?}");
        // A manager that cannot tell security updates apart stays OK.
        let c = update_check(&upd("ok", 5, None, None, Some(1)), "nas", 7, NOW).expect("row");
        assert_eq!(c.level, Level::Ok);
        // Hosts that cannot be read, and old reports, get no row at all.
        for s in ["unsupported", "container", "error", "no_index"] {
            assert!(update_check(&upd(s, 0, None, None, None), "nas", 7, NOW).is_none());
        }
        let mut old = upd("ok", 3, Some(3), Some(NOW - 30 * DAY), Some(1));
        old.checked_at = NOW - 3 * DAY;
        assert!(update_check(&old, "nas", 7, NOW).is_none());
    }

    #[test]
    fn update_rows_follow_enabled_agents_and_keep_the_headline_off_problem() {
        let mut i = healthy();
        i.updates_warn_days = 7;
        i.updates = vec![upd("ok", 3, Some(2), Some(NOW - 9 * DAY), Some(1))];
        // Agent 1 unknown: no row.
        assert!(compute(&i, NOW).iter().all(|c| c.kind != "updates"));
        i.agents = vec![agent(1, Some(NOW - MIN), "1.0.0")];
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "updates:1"), Level::Warn);
        // Never a failure: the rows only ever add warnings.
        assert!(
            c.iter()
                .filter(|c| c.kind == "updates")
                .all(|c| c.level != Level::Fail)
        );
        let mut server = upd("ok", 0, Some(0), None, Some(1));
        server.agent_id = None;
        i.updates = vec![server];
        let c = compute(&i, NOW);
        assert_eq!(level(&c, "updates:server"), Level::Ok);
        let row = c.iter().find(|c| c.key == "updates:server").expect("row");
        assert_eq!(row.subject, "this server");
    }
    #[test]
    fn extra_signature_sets_warn_only_after_the_stale_days() {
        use crate::sigsets::{SetHealth, Status};
        let set = |name: &str, enabled: bool, since: Option<i64>| SetHealth {
            name: name.into(),
            enabled,
            error: since.map(|_| "HTTP 503.".to_owned()),
            error_since: since,
        };
        let mut i = healthy();
        i.sigsets_stale_days = 3;
        i.sigsets = vec![
            set("fresh-failure", true, Some(NOW - 2 * DAY)),
            set("stale", true, Some(NOW - 4 * DAY)),
            set("off-and-stale", false, Some(NOW - 9 * DAY)),
            set("fine", true, None),
        ];
        let c = compute(&i, NOW);
        let rows: Vec<&Check> = c.iter().filter(|c| c.kind == "extra_signatures").collect();
        assert_eq!(rows.len(), 1, "{rows:#?}");
        assert_eq!(rows[0].key, "extra_signatures:stale");
        assert_eq!(rows[0].level, Level::Warn);
        assert_eq!(rows[0].fix, "/admin/signatures");
        // A warning, never a failure: the official signatures still protect.
        assert_eq!(head(&i), Headline::Warnings);

        // clamd refusing the latest change is its own row, and says the old set is back.
        i.sigsets.clear();
        i.sigsets_apply = Status {
            error: Some("clamd did not load the marker in time".into()),
            error_since: Some(NOW - MIN),
            rolled_back: true,
            ..Status::default()
        };
        let c = compute(&i, NOW);
        let r = c
            .iter()
            .find(|c| c.key == "extra_signatures:clamd")
            .expect("apply row");
        assert_eq!(r.level, Level::Warn);
        assert!(r.reason.contains("last good set"), "{r:#?}");
        i.sigsets_apply = Status::default();
        assert_eq!(head(&i), Headline::Protected);
    }
}
