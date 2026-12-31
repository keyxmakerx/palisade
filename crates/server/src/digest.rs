//! Weekly digest (roadmap D): one summary a week through the alert
//! destinations that send service health.
//!
//! The digest covers the 7 days before it is sent: scans and files, detections
//! by host, hosts that are offline or outdated, clamd signature age per
//! endpoint and agent, protection checks that fail or need a look, failed jobs
//! by reason, schedules that did not run when expected, and health changes.
//! It never holds file paths, file contents, URLs or tokens.
//!
//! Sending is at most once per scheduled time. The slot is claimed in the
//! database before anything is sent (a conditional UPDATE, so instances that
//! share the database send it once), and a restart that finds a slot missed
//! during downtime sends one catch-up digest, never one per missed week. A
//! changed schedule starts from its next time instead of sending at once.

use std::sync::Arc;
use std::time::Duration;

use jiff::tz::TimeZone;
use serde::Serialize;

use crate::app::AppState;
use crate::config::Config;
use crate::cron::Cron;
use crate::db::digest::DigestRow;
use crate::db::now_ms;
use crate::webhook::Summary;

pub const EVENT: &str = "digest.weekly";
const DAY: i64 = 86_400_000;
const WEEK: i64 = 7 * DAY;
const TICK: Duration = Duration::from_secs(60);
/// The first look waits for the clamd sampler, so a catch-up digest at start
/// does not report scanners as "not checked yet".
const FIRST_TICK: Duration = Duration::from_secs(90);
/// A scheduled scan counts as missed once it is this late.
const MISSED_GRACE_MS: i64 = 60 * 60_000;
/// Health changes are kept this long.
pub const HEALTH_EVENT_DAYS: i64 = 90;
/// Most lines per list in the text.
const LINES: usize = 8;

/// Weekdays as the UI lists them: (cron number, English name).
pub const DAYS: [(u8, &str); 7] = [
    (1, "Monday"),
    (2, "Tuesday"),
    (3, "Wednesday"),
    (4, "Thursday"),
    (5, "Friday"),
    (6, "Saturday"),
    (0, "Sunday"),
];

/// DIGEST_DAY: `mon` … `sun`, the full English name, or 0-7 (0 and 7 are Sunday).
pub fn parse_day(s: &str) -> Result<u8, String> {
    let v = s.trim().to_ascii_lowercase();
    if let Ok(n) = v.parse::<u8>() {
        return if n <= 7 {
            Ok(n % 7)
        } else {
            Err("use mon, tue, wed, thu, fri, sat or sun".into())
        };
    }
    DAYS.iter()
        .find(|(_, name)| {
            let name = name.to_ascii_lowercase();
            v.len() >= 3 && name.starts_with(&v)
        })
        .map(|(n, _)| *n)
        .ok_or_else(|| "use mon, tue, wed, thu, fri, sat or sun".into())
}

/// The English name of cron weekday `d`.
pub fn day_name(d: u8) -> &'static str {
    DAYS.iter()
        .find(|(n, _)| *n == d % 7)
        .map_or("Monday", |(_, name)| name)
}

/// Which settings the environment pins (they win over the stored ones).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Locks {
    pub enabled: bool,
    pub day: bool,
    pub hour: bool,
    pub zone: bool,
}

/// The settings in force: environment first, then the stored row, then defaults.
#[derive(Debug, Clone)]
pub struct Settings {
    pub enabled: bool,
    /// 0 = Sunday … 6 = Saturday.
    pub day: u8,
    pub hour: u8,
    pub zone_name: String,
    pub zone: TimeZone,
    pub locks: Locks,
}

pub fn effective(cfg: &Config, row: &DigestRow) -> Settings {
    let named = |n: Option<&str>| {
        n.map(str::trim)
            .filter(|n| !n.is_empty())
            .and_then(|n| crate::cron::zone(n).ok().map(|z| (n.to_owned(), z)))
    };
    let (zone_name, zone) = named(cfg.digest_tz.as_deref())
        .or_else(|| named(row.time_zone.as_deref()))
        .unwrap_or_else(|| crate::schedule::default_zone(cfg));
    Settings {
        enabled: cfg.digest_enabled.unwrap_or(row.enabled),
        day: cfg.digest_day.unwrap_or(row.day) % 7,
        hour: cfg.digest_hour.unwrap_or(row.hour).min(23),
        zone_name,
        zone,
        locks: Locks {
            enabled: cfg.digest_enabled.is_some(),
            day: cfg.digest_day.is_some(),
            hour: cfg.digest_hour.is_some(),
            zone: cfg.digest_tz.is_some(),
        },
    }
}

impl Settings {
    fn cron(&self) -> Option<Cron> {
        format!("0 {} * * {}", self.hour, self.day).parse().ok()
    }

    /// Names the schedule; None while the digest is off.
    pub fn key(&self) -> Option<String> {
        self.enabled
            .then(|| format!("{} {} {}", self.day, self.hour, self.zone_name))
    }

    /// The latest scheduled time at or before `now`.
    pub fn latest_slot(&self, now: i64) -> Option<i64> {
        latest_at_or_before(&self.cron()?, &self.zone, now)
    }

    /// The next scheduled time after `now`.
    pub fn next_slot(&self, now: i64) -> Option<i64> {
        self.cron()?.next_after_in(now, &self.zone)
    }
}

/// The latest time of `cron` (at most weekly) in `tz` at or before `now`.
fn latest_at_or_before(cron: &Cron, tz: &TimeZone, now: i64) -> Option<i64> {
    let mut t = now - WEEK - DAY;
    let mut last = None;
    for _ in 0..16 {
        match cron.next_after_in(t, tz) {
            Some(n) if n <= now => {
                last = Some(n);
                t = n;
            }
            _ => break,
        }
    }
    last
}

/// `ms` as local wall time in `tz`, e.g. `2026-12-14 08:00`.
pub fn local(ms: i64, tz: &TimeZone) -> String {
    jiff::Timestamp::from_millisecond(ms).map_or_else(
        |_| crate::timefmt::display(ms),
        |t| {
            let d = tz.to_datetime(t);
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                d.year(),
                d.month(),
                d.day(),
                d.hour(),
                d.minute()
            )
        },
    )
}

// ---- content ----

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Count {
    pub name: String,
    pub count: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Scans {
    pub total: i64,
    pub with_detections: i64,
    pub failed: i64,
    pub files_scanned: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Detections {
    pub total: i64,
    /// This server's endpoints and each agent, most first; app detections are
    /// counted in `by_app` only.
    pub by_host: Vec<Count>,
    /// Per app on the shared clamd listener, most first; left out while empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub by_app: Vec<Count>,
    pub top_signatures: Vec<Count>,
}

/// An agent that is offline, never connected, refused or outdated.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostLine {
    pub name: String,
    /// offline, never_connected, refused or outdated.
    pub state: &'static str,
    pub detail: String,
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureAge {
    /// The endpoint name, or `agent: name`.
    pub host: String,
    pub built_at: Option<String>,
    pub age_hours: Option<i64>,
    /// ok, warn, fail or unknown, as the protection checks judge it.
    pub level: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckLine {
    pub kind: &'static str,
    pub subject: String,
    /// fail or warn.
    pub level: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedJobs {
    pub total: i64,
    pub by_reason: Vec<Count>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Missed {
    pub schedule: String,
    pub expected_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub at: String,
    pub event: String,
    pub title: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthChanges {
    pub problems: i64,
    pub recoveries: i64,
    /// Newest first, at most 10.
    pub latest: Vec<Change>,
}

/// The audit chain head when the digest was built.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditChain {
    pub seq: i64,
    pub hash: String,
    /// ok or broken (verified just now or at the last daily check), or unknown.
    pub status: &'static str,
    pub first_broken: Option<i64>,
}

/// Verify the chain (or take the last result while one runs) and give its head.
async fn audit_chain(st: &AppState) -> Option<AuditChain> {
    let v = match crate::auditlog::verify_now(st).await {
        Some(Ok(v)) => Some(v),
        _ => st.audit.last(),
    };
    if let Some(v) = v.filter(|v| !v.head_hash.is_empty()) {
        return Some(AuditChain {
            seq: v.head_seq,
            hash: v.head_hash,
            status: if v.ok { "ok" } else { "broken" },
            first_broken: v.first_broken,
        });
    }
    let (seq, hash) = st.db.audit_chain_head().await.ok().flatten()?;
    Some(AuditChain {
        seq,
        hash,
        status: "unknown",
        first_broken: None,
    })
}

/// One digest. Serialized as is for JSON destinations.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Digest {
    pub event: &'static str,
    /// schedule or manual.
    pub trigger: &'static str,
    pub period_start: String,
    pub period_end: String,
    pub time_zone: String,
    /// The protection headline: protected, warnings, problem or not-protected.
    pub status: &'static str,
    pub scans: Scans,
    pub detections: Detections,
    pub hosts: Vec<HostLine>,
    pub signatures: Vec<SignatureAge>,
    /// Protection checks that fail or need a look now.
    pub checks: Vec<CheckLine>,
    pub failed_jobs: FailedJobs,
    /// Enabled schedules whose last expected run in the period did not start.
    pub missed_schedules: Vec<Missed>,
    pub health_changes: HealthChanges,
    /// The audit log's hash-chain head, so the message is an off-box anchor of its history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_chain: Option<AuditChain>,
    /// The same digest as plain text.
    pub text: String,
    #[serde(skip)]
    zone: Option<TimeZone>,
    #[serde(skip)]
    start_ms: i64,
    #[serde(skip)]
    end_ms: i64,
}

fn level_key(l: crate::health::Level) -> &'static str {
    match l {
        crate::health::Level::Ok => "ok",
        crate::health::Level::Warn => "warn",
        crate::health::Level::Fail => "fail",
        crate::health::Level::Unknown => "unknown",
    }
}

fn sig_level(built: Option<i64>, now: i64) -> &'static str {
    match built {
        None => "unknown",
        Some(t) if now - t > crate::metrics::STALE_SIGNATURE_SECS * 1000 => "fail",
        Some(t) if now - t > crate::health::SIGNATURES_WARN_MS => "warn",
        Some(_) => "ok",
    }
}

fn built_ms(version: &str) -> Option<i64> {
    let (_, _, time) = crate::api::split_version(version);
    time.as_deref().and_then(crate::timefmt::parse_clamd_date)
}

/// The latest time `s` should have started in (`from`, `until`], if any.
fn expected_run(
    cfg: &Config,
    s: &crate::db::schedules::Schedule,
    from: i64,
    until: i64,
) -> Option<i64> {
    let cron: Cron = s.cron.parse().ok()?;
    let (_, tz) = crate::schedule::zone_of(cfg, s);
    let mut t = from.max(s.created_at);
    let mut last = None;
    // Bounded: a minute-by-minute cron over a week is 10,080 steps.
    for _ in 0..20_000 {
        match cron.next_after_in(t, &tz) {
            Some(n) if n <= until => {
                if crate::schedule::in_window(s.window, &tz, n) {
                    last = Some(n);
                }
                t = n;
            }
            _ => break,
        }
    }
    last
}

/// Gather the digest for the 7 days up to `end` (now, in practice).
pub async fn build(st: &AppState, settings: &Settings, end: i64, trigger: &'static str) -> Digest {
    let start = end - WEEK;
    let db = &st.db;
    let counts = db.job_counts_since(start).await.unwrap_or_default();
    let names = crate::web::scan::endpoint_names(st).await;
    let f = crate::db::stats::DetectionFilter {
        since: Some(start),
        until: Some(end),
        ..Default::default()
    };
    let by_host = db
        .digest_detection_hosts(start, end)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(e, a, n)| Count {
            name: names.label(e, a),
            count: n,
        })
        .collect();
    let top_signatures = db
        .detection_signatures(&f, 5)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| Count { name, count })
        .collect();
    let report = crate::health::evaluate(st).await;
    let checks = report
        .problems()
        .into_iter()
        .filter(|c| {
            matches!(
                c.level,
                crate::health::Level::Fail | crate::health::Level::Warn
            )
        })
        .map(|c| CheckLine {
            kind: c.kind,
            subject: c.subject.clone(),
            level: level_key(c.level),
            reason: c.reason.clone(),
        })
        .collect();
    let agents = db.list_agents().await.unwrap_or_default();
    let mut hosts = Vec::new();
    let mut signatures = Vec::new();
    let samples = crate::health::clamd_reachability(st).await;
    for e in db
        .list_endpoints()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|e| e.enabled)
    {
        let built = samples
            .iter()
            .find(|s| s.name == e.name)
            .and_then(|s| s.signatures_ms);
        signatures.push(SignatureAge {
            host: e.name,
            built_at: built.map(crate::timefmt::rfc3339),
            age_hours: built.map(|t| (end - t).max(0) / 3_600_000),
            level: sig_level(built, end),
        });
    }
    for a in agents.iter().filter(|a| a.enabled) {
        let hint = st.agents.version_hint(a.id);
        let online = crate::agent::is_online(a, end);
        let line = |state, detail: String| HostLine {
            name: a.name.clone(),
            state,
            detail,
            last_seen: a.last_seen_at.map(crate::timefmt::rfc3339),
        };
        match (a.last_seen_at, online, &hint, a.version.as_deref()) {
            (None, _, _, _) => hosts.push(line("never_connected", "Never connected.".into())),
            (Some(t), false, _, _) => hosts.push(line(
                "offline",
                format!("Offline since {}.", crate::timefmt::display(t)),
            )),
            (_, _, Some(h), _) => hosts.push(line("refused", h.clone())),
            (_, _, None, Some(v)) if !v.is_empty() && v != crate::VERSION => hosts.push(line(
                "outdated",
                format!("Runs v{v}, this server v{}.", crate::VERSION),
            )),
            _ => {}
        }
        if !a.relay_mode
            && let Some(v) = a.clamd_version.as_deref()
        {
            let built = built_ms(v);
            signatures.push(SignatureAge {
                host: format!("agent: {}", a.name),
                built_at: built.map(crate::timefmt::rfc3339),
                age_hours: built.map(|t| (end - t).max(0) / 3_600_000),
                level: sig_level(built, end),
            });
        }
    }
    let missed = db
        .list_schedules()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|s| s.enabled)
        .filter_map(|s| {
            let exp = expected_run(&st.live(), s, start, end - MISSED_GRACE_MS)?;
            (s.last_run_at.is_none_or(|t| t < exp)).then(|| Missed {
                schedule: s.name.clone(),
                expected_at: crate::timefmt::rfc3339(exp),
            })
        })
        .collect();
    let events = db.health_events_since(start, 500).await.unwrap_or_default();
    let problems = events
        .iter()
        .filter(|e| crate::health::is_problem(&e.event))
        .count();
    let health_changes = HealthChanges {
        problems: i64::try_from(problems).unwrap_or(0),
        recoveries: i64::try_from(events.len() - problems).unwrap_or(0),
        latest: events
            .iter()
            .take(10)
            .map(|e| Change {
                at: crate::timefmt::rfc3339(e.at),
                event: e.event.clone(),
                title: crate::health::title_of(&e.event, &e.subject),
            })
            .collect(),
    };
    let mut d = Digest {
        event: EVENT,
        trigger,
        period_start: crate::timefmt::rfc3339(start),
        period_end: crate::timefmt::rfc3339(end),
        time_zone: settings.zone_name.clone(),
        status: report.headline.key(),
        scans: Scans {
            total: counts.0,
            with_detections: counts.1,
            failed: counts.2,
            files_scanned: db.files_scanned_since(start).await.unwrap_or(0),
        },
        detections: Detections {
            total: db.count_detections(&f).await.unwrap_or(0),
            by_host,
            by_app: db
                .digest_detection_apps(start, end)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|(name, count)| Count { name, count })
                .collect(),
            top_signatures,
        },
        hosts,
        signatures,
        checks,
        failed_jobs: FailedJobs {
            total: counts.2,
            by_reason: db
                .failed_job_reasons(start, 5)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|(name, count)| Count { name, count })
                .collect(),
        },
        missed_schedules: missed,
        health_changes,
        audit_chain: audit_chain(st).await,
        text: String::new(),
        zone: Some(settings.zone.clone()),
        start_ms: start,
        end_ms: end,
    };
    d.text = text(&d);
    d
}

/// No bidirectional overrides, no backticks (they would end code spans), no line breaks.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if crate::webhook::is_bidi_control(c) {
                '\u{FFFD}'
            } else if c == '`' {
                '\''
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn status_label(status: &str) -> &'static str {
    match status {
        "protected" => "Protected",
        "warnings" => "Protected with warnings",
        "problem" => "Problem",
        _ => "Not protected yet",
    }
}

fn check_label(kind: &str) -> &'static str {
    match kind {
        "clamd" => "Scanner",
        "signatures" => "Signatures",
        "coverage" => "Scheduled or watched",
        "eicar" => "EICAR self-test",
        "agent" => "Agent",
        "agent_version" => "Agent version",
        "app" => "App",
        "updates" => "Pending updates",
        "extra_signatures" => "Extra signatures",
        "full_scan" => "Monthly full scan",
        _ => "Last scheduled run",
    }
}

fn age(hours: i64) -> String {
    if hours < 48 {
        format!("{hours} h")
    } else {
        format!("{} days", hours / 24)
    }
}

fn counts(v: &[Count]) -> String {
    v.iter()
        .take(LINES)
        .map(|c| format!("`{}` {}", clean(&c.name), c.count))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The chat text: a bold first line, then one line per fact.
pub fn text(d: &Digest) -> String {
    let tz = d.zone.clone().unwrap_or(TimeZone::UTC);
    let when = |ms: i64| local(ms, &tz);
    let at = |s: &str| crate::timefmt::parse_rfc3339(s).map_or_else(|| s.to_owned(), when);
    let mut l = Vec::new();
    l.push(format!(
        "**Palisade weekly digest{}**: {}",
        if d.trigger == "manual" {
            " (sent by hand)"
        } else {
            ""
        },
        status_label(d.status)
    ));
    l.push(format!(
        "{} to {} ({})",
        when(d.start_ms),
        when(d.end_ms),
        clean(&d.time_zone)
    ));
    let s = &d.scans;
    l.push(format!(
        "Scans: {} ({} with detections, {} failed), {} files scanned",
        s.total, s.with_detections, s.failed, s.files_scanned
    ));
    l.push(format!("Detections: {}", d.detections.total));
    if !d.detections.by_host.is_empty() {
        l.push(format!("- by host: {}", counts(&d.detections.by_host)));
    }
    if !d.detections.by_app.is_empty() {
        l.push(format!("- by app: {}", counts(&d.detections.by_app)));
    }
    if !d.detections.top_signatures.is_empty() {
        l.push(format!(
            "- top signatures: {}",
            counts(&d.detections.top_signatures)
        ));
    }
    if !d.hosts.is_empty() {
        l.push("Hosts that need a look:".into());
        for h in d.hosts.iter().take(LINES) {
            l.push(format!("- `{}`: {}", clean(&h.name), clean(&h.detail)));
        }
    }
    if !d.signatures.is_empty() {
        l.push("Signature age:".into());
        for s in d.signatures.iter().take(LINES) {
            let a = s.age_hours.map_or_else(|| "unknown".to_owned(), age);
            let note = match s.level {
                "fail" => " (stale: check freshclam)",
                "warn" => " (should update daily)",
                _ => "",
            };
            l.push(format!("- `{}`: {a}{note}", clean(&s.host)));
        }
    }
    // Agents and signatures have their own lines above.
    let other: Vec<&CheckLine> = d
        .checks
        .iter()
        .filter(|c| !matches!(c.kind, "agent" | "agent_version" | "signatures"))
        .collect();
    for (level, head) in [
        ("fail", "Failing checks:"),
        ("warn", "Checks that need a look:"),
    ] {
        let v: Vec<&&CheckLine> = other.iter().filter(|c| c.level == level).collect();
        if v.is_empty() {
            continue;
        }
        l.push(head.into());
        for c in v.iter().take(LINES) {
            let subject = if c.subject.is_empty() {
                String::new()
            } else {
                format!(" `{}`", clean(&c.subject))
            };
            l.push(format!(
                "- {}{subject}: {}",
                check_label(c.kind),
                clean(&c.reason)
            ));
        }
    }
    if d.failed_jobs.total > 0 {
        let why = d
            .failed_jobs
            .by_reason
            .iter()
            .map(|c| format!("{} {}", clean(&c.name), c.count))
            .collect::<Vec<_>>()
            .join(", ");
        l.push(format!("Failed jobs: {} ({why})", d.failed_jobs.total));
    }
    if !d.missed_schedules.is_empty() {
        l.push("Did not run as expected:".into());
        for m in d.missed_schedules.iter().take(LINES) {
            l.push(format!(
                "- `{}`: expected {}",
                clean(&m.schedule),
                at(&m.expected_at)
            ));
        }
    }
    let h = &d.health_changes;
    if h.problems + h.recoveries > 0 {
        l.push(format!(
            "Health changes: {} problem(s), {} recover(ies)",
            h.problems, h.recoveries
        ));
        for c in h.latest.iter().take(5) {
            l.push(format!("- {} {}", at(&c.at), clean(&c.title)));
        }
    }
    if let Some(a) = &d.audit_chain {
        let state = match (a.status, a.first_broken) {
            ("ok", _) => "verified".to_owned(),
            ("broken", Some(id)) => format!("BROKEN at row {id}"),
            ("broken", None) => "BROKEN".to_owned(),
            _ => "not verified yet".to_owned(),
        };
        l.push(format!(
            "Audit log: {state}; chain head {} `{}`",
            a.seq,
            clean(&a.hash)
        ));
    }
    l.join("\n")
}

/// The digest as a message for the alert destinations.
pub fn summary(d: &Digest) -> Summary {
    let severity = match d.status {
        "problem" => 4,
        _ if d.detections.total > 0 || d.status != "protected" => 3,
        _ => 2,
    };
    Summary {
        event: EVENT,
        title: format!("Palisade weekly digest: {}", status_label(d.status)),
        text: d.text.clone(),
        json: serde_json::to_value(d).unwrap_or_default(),
        severity,
    }
}

// ---- sending ----

/// What one send did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Outcome {
    pub dests: usize,
    pub delivered: usize,
    /// "host (kind): reason" per failed destination; never a URL or token.
    pub errors: Vec<String>,
}

impl Outcome {
    /// One line for the UI, the log and the stored result.
    pub fn describe(&self) -> String {
        if self.dests == 0 {
            return "No destination sends service health, so nothing was sent.".into();
        }
        let mut s = format!(
            "Delivered to {} of {} destination(s).",
            self.delivered, self.dests
        );
        if !self.errors.is_empty() {
            s.push_str(" Failed: ");
            s.push_str(&self.errors.join("; "));
        }
        s
    }
}

/// Send `d` to every destination that sends service health.
pub async fn deliver(st: &AppState, d: &Digest, attempts: u32, limit: Option<Duration>) -> Outcome {
    let s = summary(d);
    let dests = st.notifier.summary_dests();
    let mut out = Outcome {
        dests: dests.len(),
        ..Outcome::default()
    };
    for dest in &dests {
        let send = dest.target.deliver_summary(&s, attempts);
        let r = match limit {
            Some(t) => tokio::time::timeout(t, send)
                .await
                .unwrap_or_else(|_| Err(format!("no answer within {} s", t.as_secs()))),
            None => send.await,
        };
        st.notifier.record_summary(dest, &s, &r);
        match r {
            Ok(_) => out.delivered += 1,
            Err(m) => out.errors.push(format!(
                "{} ({}): {m}",
                dest.target.host(),
                dest.target.format().label()
            )),
        }
    }
    out
}

/// "Send a digest now": built and sent at once; the schedule is not touched.
pub async fn send_now(st: &AppState) -> Outcome {
    let row = st.db.digest_settings().await.unwrap_or_default();
    let settings = effective(&st.live(), &row);
    let d = build(st, &settings, now_ms(), "manual").await;
    let out = deliver(st, &d, 1, Some(crate::webhook::TEST_TIMEOUT)).await;
    tracing::info!(
        event = "digest.sent",
        trigger = "manual",
        destinations = out.dests,
        delivered = out.delivered,
        "digest sent by hand"
    );
    out
}

/// What one scheduler look did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tick {
    /// The digest is off.
    Off,
    /// The schedule changed (or was turned on): it starts from its next time.
    Rebased,
    /// Nothing is due.
    Waiting,
    /// Another instance claimed this slot first.
    Taken,
    /// This instance claimed the slot and sent the digest.
    Sent(Outcome),
}

/// One look at `now`: send the digest if a scheduled time has passed that was
/// not claimed yet.
pub async fn tick_at(st: &AppState, now: i64) -> Result<Tick, crate::db::DbError> {
    let row = st.db.digest_settings().await?;
    let s = effective(&st.live(), &row);
    let Some(key) = s.key() else {
        if row.schedule_key.is_some() {
            st.db.rebase_digest(None, None).await?;
        }
        return Ok(Tick::Off);
    };
    let latest = s.latest_slot(now);
    if row.schedule_key.as_deref() != Some(key.as_str()) {
        if st.db.rebase_digest(Some(&key), latest).await? {
            tracing::info!(event = "digest.scheduled", day = day_name(s.day), hour = s.hour, zone = %s.zone_name, next = %s.next_slot(now).map(|t| local(t, &s.zone)).unwrap_or_default(), "weekly digest schedule set");
        }
        return Ok(Tick::Rebased);
    }
    let Some(slot) = latest else {
        return Ok(Tick::Waiting);
    };
    if row.last_slot.is_some_and(|l| l >= slot) {
        return Ok(Tick::Waiting);
    }
    if !st.db.claim_digest(&key, slot).await? {
        return Ok(Tick::Taken);
    }
    if now - slot > 5 * 60_000 {
        tracing::info!(event = "digest.catch_up", missed = %local(slot, &s.zone), "sending the weekly digest missed while the server was down (one only)");
    }
    let d = build(st, &s, now, "schedule").await;
    let out = deliver(st, &d, 3, None).await;
    let result = out.describe();
    if out.errors.is_empty() {
        tracing::info!(
            event = "digest.sent",
            trigger = "schedule",
            destinations = out.dests,
            delivered = out.delivered,
            "weekly digest sent"
        );
    } else {
        tracing::warn!(event = "digest.failed", trigger = "schedule", destinations = out.dests, delivered = out.delivered, reason = %result, "weekly digest not delivered everywhere");
    }
    st.db.set_digest_result(now, &result).await?;
    Ok(Tick::Sent(out))
}

/// Look every minute; keep health changes for [`HEALTH_EVENT_DAYS`].
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        tokio::time::sleep(FIRST_TICK).await;
        let mut t = tokio::time::interval(TICK);
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut n: u64 = 0;
        loop {
            t.tick().await;
            if let Err(e) = tick_at(&st, now_ms()).await {
                tracing::warn!(error = %e, "digest: look failed; trying again in a minute");
            }
            if n.is_multiple_of(60) {
                let _ = st
                    .db
                    .prune_health_events(now_ms() - HEALTH_EVENT_DAYS * DAY)
                    .await;
            }
            n = n.wrapping_add(1);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> i64 {
        crate::timefmt::parse_rfc3339(s).expect("time")
    }

    fn settings(day: u8, hour: u8, zone: &str) -> Settings {
        Settings {
            enabled: true,
            day,
            hour,
            zone_name: zone.into(),
            zone: crate::cron::zone(zone).expect("zone"),
            locks: Locks::default(),
        }
    }

    #[test]
    fn days_parse() {
        assert_eq!(parse_day("mon"), Ok(1));
        assert_eq!(parse_day("Sunday"), Ok(0));
        assert_eq!(parse_day("7"), Ok(0));
        assert_eq!(parse_day("SAT"), Ok(6));
        assert!(parse_day("mo").is_err());
        assert!(parse_day("8").is_err());
        assert!(parse_day("funday").is_err());
        assert_eq!(day_name(3), "Wednesday");
    }

    #[test]
    fn slots_follow_wall_time_across_dst() {
        // Europe/Berlin: summer time starts 2026-03-29 and ends 2026-10-25 (both Sundays).
        let s = settings(1, 8, "Europe/Berlin");
        // Monday 2026-03-23 08:00 CET = 07:00Z; Monday 2026-03-30 08:00 CEST = 06:00Z.
        assert_eq!(
            s.next_slot(at("2026-03-23T08:00:00Z")),
            Some(at("2026-03-30T06:00:00Z"))
        );
        assert_eq!(
            s.latest_slot(at("2026-03-30T05:59:00Z")),
            Some(at("2026-03-23T07:00:00Z"))
        );
        assert_eq!(
            s.latest_slot(at("2026-03-30T06:00:00Z")),
            Some(at("2026-03-30T06:00:00Z"))
        );
        // Back to CET in autumn: Monday 2026-10-26 08:00 = 07:00Z.
        assert_eq!(
            s.next_slot(at("2026-10-20T00:00:00Z")),
            Some(at("2026-10-26T07:00:00Z"))
        );
        // A slot inside the skipped hour moves forward, inside the repeated hour takes the first.
        let s = settings(0, 2, "Europe/Berlin");
        assert_eq!(
            s.next_slot(at("2026-03-28T12:00:00Z")),
            Some(at("2026-03-29T01:00:00Z")),
            "02:00 does not exist that day; 03:00 CEST is 01:00Z"
        );
        assert_eq!(
            s.next_slot(at("2026-10-24T12:00:00Z")),
            Some(at("2026-10-25T00:00:00Z")),
            "02:00 happens twice; the first is 02:00 CEST = 00:00Z"
        );
        // Each instant is one slot only: a week of looks finds exactly one new slot.
        let mut seen = std::collections::BTreeSet::new();
        let mut t = at("2026-10-19T00:00:00Z");
        while t < at("2026-11-02T00:00:00Z") {
            if let Some(x) = s.latest_slot(t) {
                seen.insert(x);
            }
            t += 60_000 * 7;
        }
        assert_eq!(seen.len(), 3, "{seen:?}");
    }

    #[test]
    fn slots_in_other_zones() {
        // New York: Friday 17:00 local; DST ends 2026-11-01.
        let s = settings(5, 17, "America/New_York");
        assert_eq!(
            s.next_slot(at("2026-10-26T00:00:00Z")),
            Some(at("2026-10-30T21:00:00Z"))
        );
        assert_eq!(
            s.next_slot(at("2026-10-31T00:00:00Z")),
            Some(at("2026-11-06T22:00:00Z"))
        );
        // UTC+13 crosses the date line: Monday 08:00 in Auckland is Sunday 19:00Z.
        let s = settings(1, 8, "Pacific/Auckland");
        assert_eq!(
            s.next_slot(at("2026-12-12T00:00:00Z")),
            Some(at("2026-12-13T19:00:00Z"))
        );
        // The key changes with any part of the schedule, and is None while off.
        let a = settings(1, 8, "UTC");
        let mut b = a.clone();
        b.hour = 9;
        assert_ne!(a.key(), b.key());
        b.enabled = false;
        assert_eq!(b.key(), None);
    }

    #[test]
    fn effective_settings_prefer_the_environment() {
        use clap::Parser;
        let cfg = crate::config::Cli::parse_from([
            "palisade",
            "--digest-hour",
            "6",
            "--digest-tz",
            "Asia/Tokyo",
        ])
        .config;
        let row = DigestRow {
            enabled: true,
            day: 3,
            hour: 20,
            time_zone: Some("Europe/Paris".into()),
            ..DigestRow::default()
        };
        let s = effective(&cfg, &row);
        assert!(s.enabled && !s.locks.enabled);
        assert_eq!((s.day, s.hour), (3, 6));
        assert_eq!(s.zone_name, "Asia/Tokyo");
        assert!(s.locks.hour && s.locks.zone && !s.locks.day);
    }

    fn sample() -> Digest {
        Digest {
            event: EVENT,
            trigger: "schedule",
            period_start: String::new(),
            period_end: String::new(),
            time_zone: "UTC".into(),
            status: "problem",
            scans: Scans {
                total: 9,
                with_detections: 1,
                failed: 2,
                files_scanned: 120,
            },
            detections: Detections {
                total: 1,
                by_host: vec![Count {
                    name: "agent: n`as\u{202E}".into(),
                    count: 1,
                }],
                by_app: Vec::new(),
                top_signatures: vec![Count {
                    name: "Win.Test.EICAR_HDB-1".into(),
                    count: 1,
                }],
            },
            hosts: Vec::new(),
            signatures: Vec::new(),
            checks: Vec::new(),
            failed_jobs: FailedJobs::default(),
            missed_schedules: Vec::new(),
            health_changes: HealthChanges::default(),
            audit_chain: None,
            text: String::new(),
            zone: None,
            start_ms: 0,
            end_ms: WEEK,
        }
    }

    #[test]
    fn text_is_clean_and_json_has_no_app_key_while_empty() {
        let mut d = sample();
        d.text = text(&d);
        assert!(d.text.starts_with("**Palisade weekly digest**: Problem\n"));
        assert!(d.text.contains("`agent: n'as\u{FFFD}` 1"), "{}", d.text);
        let s = summary(&d);
        assert_eq!(s.severity, 4);
        assert_eq!(s.json["event"], EVENT);
        assert_eq!(s.json["detections"]["byHost"][0]["count"], 1);
        assert!(s.json["detections"].get("byApp").is_none());
        assert_eq!(s.json["scans"]["filesScanned"], 120);
    }

    #[test]
    fn app_and_update_checks_have_their_own_labels() {
        let mut d = sample();
        d.checks = vec![
            CheckLine {
                kind: "app",
                subject: "billing".into(),
                level: "fail",
                reason: "Refused.".into(),
            },
            CheckLine {
                kind: "updates",
                subject: "this server".into(),
                level: "warn",
                reason: "Old index.".into(),
            },
        ];
        let t = text(&d);
        assert!(t.contains("- App `billing`: Refused."), "{t}");
        assert!(
            t.contains("- Pending updates `this server`: Old index."),
            "{t}"
        );
        assert!(!t.contains("Last scheduled run"), "{t}");
    }

    #[test]
    fn the_audit_chain_head_is_in_text_and_json() {
        let mut d = sample();
        d.text = text(&d);
        assert!(!d.text.contains("Audit log"));
        assert!(summary(&d).json.get("auditChain").is_none());
        d.audit_chain = Some(AuditChain {
            seq: 42,
            hash: "ab".repeat(32),
            status: "broken",
            first_broken: Some(7),
        });
        d.text = text(&d);
        assert!(
            d.text.ends_with(&format!(
                "Audit log: BROKEN at row 7; chain head 42 `{}`",
                "ab".repeat(32)
            )),
            "{}",
            d.text
        );
        let j = summary(&d).json;
        assert_eq!(j["auditChain"]["seq"], 42);
        assert_eq!(j["auditChain"]["status"], "broken");
        assert_eq!(j["auditChain"]["firstBroken"], 7);
    }
}
