//! Cases: alarms on one host that belong together, stored under an id that stays the same
//! through a restart, a renamed host and activity that goes on for days.
//!
//! Every sensor hands its events to [`record`] as they arrive, with the host it signed in as;
//! the times a host claims are kept but decide nothing. A case never silences an alert: each
//! sensor's own alert goes out as before, and a new kind of sensor on a case alerts once more.
//! Only a person closes a case.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::app::AppState;
use crate::db::audit::AuditEntry;
use crate::db::cases::{Case, CaseEvent, Closing, NewEvent};
use crate::db::{DbError, now_ms};
use crate::webhook::Event;

pub const CLAMAV: &str = "ClamAV";
pub const CANARY: &str = "Canary";
pub const HONEYTOKEN: &str = "Honeytoken";
pub const INTEGRITY: &str = "Integrity";
pub const FALCO: &str = "Falco";
/// The scanner itself failing. It joins cases, but doesn't count as a sensor that agrees.
pub const HEALTH: &str = "Health";

const HOUR: i64 = 3_600_000;
const DAY: i64 = 24 * HOUR;
/// Two sensors agree when their events arrive within this long.
const AGREE_MS: i64 = crate::timeline::WINDOW_MS;
/// After this long without an event that would open one, a case takes nothing new.
const QUIET_MS: i64 = DAY;
/// Nor does it past this age, so steady noise can't keep a forgotten case taking everything in.
const MAX_AGE_MS: i64 = 7 * DAY;
/// New cases per host in 24 hours. Alerts still go out past it.
pub const PER_DAY: i64 = 10;
/// Different events kept per sensor in one case, so a noisy sensor can't push out the others.
/// Only events at least as severe count against a new one, so weak ones can't push out its
/// own worst either.
pub const PER_SENSOR: i64 = 50;
/// The audit action for a host at [`PER_DAY`].
pub const LIMIT_ACTION: &str = "CASE_LIMIT";

/// What someone may say a case was.
pub const OUTCOMES: [&str; 4] = ["real", "expected", "false_alarm", "unclear"];
pub const NOTE_MAX: usize = 500;

/// How a file reached the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Found on the host itself.
    Host,
    /// Someone uploaded it to be scanned.
    Upload,
    /// An app passed it on to be scanned.
    App,
}

/// What a sensor saw, in separate fields, so a reader can be given some and not others.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Fact {
    Malware {
        signature: String,
        path: String,
        sha256: Option<String>,
        job_id: String,
        /// Only `Host` says the file was on the host.
        origin: Origin,
    },
    Canary {
        path: String,
        what: String,
        /// The program and user, when auditd names them.
        who: Option<String>,
    },
    Honeytoken {
        label: String,
        token: String,
        ip: String,
    },
    /// `tool` and `ran_at` find the stored report with its findings.
    Integrity {
        tool: String,
        ran_at: i64,
        summary: String,
    },
    Falco {
        rule: String,
        priority: String,
        container: Option<String>,
        output: String,
    },
    Health {
        event: String,
        subject: String,
        detail: String,
    },
}

impl Fact {
    /// (title, detail, page) for people signed in here.
    pub fn shown(&self) -> (String, String, String) {
        match self {
            Self::Malware {
                signature,
                path,
                job_id,
                origin,
                ..
            } => (
                signature.clone(),
                match origin {
                    Origin::Host => path.clone(),
                    Origin::Upload => {
                        format!("{path} (uploaded to be scanned, not found on the host)")
                    }
                    Origin::App => format!("{path} (passed on by an app, not found on the host)"),
                },
                format!("/jobs/{job_id}"),
            ),
            Self::Canary { path, what, who } => (
                "canary touched".into(),
                match who {
                    Some(w) => format!("{path} {what} by {w}"),
                    None => format!("{path} {what}"),
                },
                "/admin/canaries".into(),
            ),
            Self::Honeytoken { label, token, ip } => (
                "honeytoken used".into(),
                format!("{label} ({token}) from {ip}"),
                "/admin/decoys".into(),
            ),
            Self::Integrity { tool, summary, .. } => (
                format!("{tool} found changes"),
                summary.clone(),
                "/integrity".into(),
            ),
            Self::Falco {
                rule,
                priority,
                container,
                output,
            } => (
                rule.clone(),
                match container {
                    Some(c) => format!("{priority}, container {c}: {output}"),
                    None => format!("{priority}: {output}"),
                },
                "/integrity".into(),
            ),
            Self::Health {
                event,
                subject,
                detail,
            } => (
                crate::health::title_of(event, subject),
                detail.clone(),
                "/dashboard".into(),
            ),
        }
    }
}

/// One event from a sensor.
pub struct Alarm {
    pub sensor: &'static str,
    /// 1 to 5, from a fixed table here, never from the event's text.
    pub severity: i64,
    /// Whether it opens a case by itself.
    pub opens: bool,
    /// A sensor that reports the same finding on every run until someone deals with it:
    /// a repeat goes to the open case that has it and starts nothing.
    pub standing: bool,
    pub happened_at: i64,
    /// Events on one host with the same sensor and key are repeats.
    pub key: String,
    pub fact: Fact,
}

impl Alarm {
    fn fingerprint(&self) -> String {
        format!(
            "{:x}",
            Sha256::digest(format!("{}\n{}", self.sensor, self.key))
        )
    }
}

fn trap(sensor: &str) -> bool {
    sensor == CANARY || sensor == HONEYTOKEN
}

/// Different sensors that count as agreeing.
fn agreeing(sensors: &[String]) -> usize {
    sensors.iter().filter(|s| *s != HEALTH).count()
}

impl Case {
    fn takes(&self, now: i64) -> bool {
        self.closed_at.is_none()
            && now - self.active_at <= QUIET_MS
            && now - self.opened_at <= MAX_AGE_MS
    }

    /// Add a sensor and a severity. True when either is new to the case.
    fn raise(&mut self, sensor: &str, severity: i64) -> (bool, bool) {
        let new = !self.sensors.iter().any(|s| s == sensor);
        if new {
            self.sensors.push(sensor.to_owned());
            self.sensors.sort_unstable();
        }
        let agree = agreeing(&self.sensors) >= 2;
        self.strong |= trap(sensor) || agree;
        let was = self.severity;
        self.severity = was.max(if agree { 5 } else { severity });
        (new, self.severity > was)
    }
}

/// What a recorded event did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recorded {
    /// It brought a new kind of sensor or a higher severity to a case, or opened one:
    /// a sensor that throttles its own alerts must let this one through.
    pub news: bool,
}

/// Put an event into its case, open one, or keep it for an hour in case a second sensor
/// agrees. `agent` `None` is this server. A database error is logged and stops nothing else.
pub async fn record(st: &AppState, agent: Option<i64>, host: &str, a: Alarm) -> Recorded {
    record_at(st, agent, host, a, now_ms()).await
}

/// [`record`] for an event that arrived at `now`.
pub async fn record_at(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    a: Alarm,
    now: i64,
) -> Recorded {
    let done = {
        // One at a time: two events at once must not open two cases.
        let _one = st.cases.lock().await;
        place(st, agent, host, &a, now).await
    };
    match done {
        Ok((news, told)) => {
            if let Some(t) = told {
                tell(st, host, t, now).await;
            }
            Recorded { news }
        }
        Err(e) => {
            tracing::warn!(event = "case.store_failed", host = %host, sensor = a.sensor, error = %e, "could not add this event to a case; its alert is not affected");
            Recorded::default()
        }
    }
}

/// An alert that several sensors saw something.
struct Told {
    /// The case, or `None` for a host at its daily limit.
    case: Option<String>,
    sensors: Vec<String>,
    events: Vec<CaseEvent>,
}

async fn place(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    a: &Alarm,
    now: i64,
) -> Result<(bool, Option<Told>), DbError> {
    let host_id = st.db.host_id(agent, host).await?;
    let fingerprint = a.fingerprint();
    if a.standing
        && let Some(id) = st.db.event_in_open_case(&host_id, &fingerprint).await?
    {
        st.db.repeat_event(&id, now).await?;
        return Ok((false, None));
    }
    let new = NewEvent {
        host_id: &host_id,
        sensor: a.sensor,
        severity: a.severity,
        fingerprint: &fingerprint,
        happened_at: a.happened_at,
        received_at: now,
        fact: &a.fact,
    };
    let last = st.db.last_case(&host_id).await?;
    if let Some(mut c) = last.clone().filter(|c| c.takes(now)) {
        let (sensor, severity) = c.raise(a.sensor, a.severity);
        c.last_at = now;
        if a.opens || sensor || severity {
            c.active_at = now;
        }
        let repeat = st
            .db
            .event_like(&host_id, Some(&c.id), &fingerprint)
            .await?;
        let full = repeat.is_none()
            && st
                .db
                .count_case_events(&host_id, Some(&c.id), a.sensor, a.severity)
                .await?
                >= PER_SENSOR;
        c.incomplete |= full;
        st.db
            .extend_case(
                &c,
                (!full).then_some(&new),
                repeat.as_deref(),
                sensor || severity || repeat.is_none(),
            )
            .await?;
        // The scanner's own fault alert says enough; anything else new to the case is news.
        let told = if sensor && a.sensor != HEALTH {
            Some(Told {
                events: st.db.case_events(&c.id).await?,
                case: Some(c.id),
                sensors: c.sensors,
            })
        } else {
            None
        };
        return Ok((sensor || severity, told));
    }

    st.db.drop_loose_events(&host_id, now - AGREE_MS).await?;
    let loose = st.db.loose_events(&host_id).await?;
    let repeat = st.db.event_like(&host_id, None, &fingerprint).await?;
    let first_of_sensor = !loose.iter().any(|e| e.sensor == a.sensor);
    let mut c = Case {
        id: uuid::Uuid::new_v4().to_string(),
        host_id: host_id.clone(),
        previous_id: last.map(|c| c.id),
        severity: 0,
        strong: false,
        sensors: Vec::new(),
        opened_at: now,
        first_at: loose.first().map_or(now, |e| e.received_at),
        last_at: now,
        active_at: now,
        incomplete: false,
        changed: 0,
        closed_at: None,
        closed_by: None,
        outcome: None,
        evidence_enough: None,
        note: None,
    };
    for e in &loose {
        c.raise(&e.sensor, e.severity);
    }
    c.raise(a.sensor, a.severity);
    let agree = agreeing(&c.sensors) >= 2;
    let full = st.db.cases_opened_since(&host_id, now - DAY).await? >= PER_DAY;
    if (a.opens || agree) && !full {
        st.db.open_case(&c, &new, repeat.as_deref()).await?;
        tracing::warn!(event = "case.opened", case = %c.id, host = %host, sensors = %c.sensors.join("+"), severity = c.severity, "case opened");
        let told = if agree {
            Some(Told {
                events: st.db.case_events(&c.id).await?,
                case: Some(c.id),
                sensors: c.sensors,
            })
        } else {
            None
        };
        return Ok((true, told));
    }
    // Too weak for a case so far, or the host is at its limit.
    match repeat {
        Some(id) => st.db.repeat_event(&id, now).await?,
        None => {
            let n = st
                .db
                .count_case_events(&host_id, None, a.sensor, a.severity)
                .await?;
            if n < PER_SENSOR {
                st.db.add_loose_event(&new).await?;
            }
        }
    }
    if a.opens || agree {
        limit_reached(st, host, &host_id, now).await;
    }
    // At the limit too, a second sensor alerts: once, when it joins in.
    let told = if agree && first_of_sensor {
        Some(Told {
            case: None,
            sensors: c.sensors,
            events: st.db.loose_events(&host_id).await?,
        })
    } else {
        None
    };
    Ok((first_of_sensor && a.opens, told))
}

/// Say once a day that a host's alarms no longer open cases.
async fn limit_reached(st: &AppState, host: &str, host_id: &str, now: i64) {
    let said = st
        .db
        .audit_by_action(LIMIT_ACTION, now - DAY)
        .await
        .unwrap_or_default();
    if said.iter().any(|(_, d)| d.starts_with(host_id)) {
        return;
    }
    tracing::warn!(event = "case.limit", host = %host, limit = PER_DAY, "this host opened its daily number of cases; its alerts still go out");
    st.db
        .audit(AuditEntry {
            action: LIMIT_ACTION,
            outcome: "ALERT",
            details: Some(format!("{host_id} {host}: {PER_DAY} cases in 24 hours")),
            transport: Some("CASES"),
            ..Default::default()
        })
        .await;
}

fn summary(events: &[CaseEvent]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for e in events {
        let title = e.fact.as_ref().map(|f| f.shown().0).unwrap_or_default();
        let p = format!("{}: {title}", e.sensor);
        if !parts.contains(&p) {
            parts.push(p);
        }
    }
    let n = parts.len();
    let mut s = parts.into_iter().take(5).collect::<Vec<_>>().join("; ");
    if n > 5 {
        s.push_str(&format!("; and {} more", n - 5));
    }
    s
}

async fn tell(st: &AppState, host: &str, t: Told, now: i64) {
    let (sensors, id) = (t.sensors.join("+"), t.case.as_deref().unwrap_or("-"));
    incident(
        st,
        host,
        id,
        &sensors,
        summary(&t.events),
        t.events.len(),
        now,
    )
    .await;
}

/// Log, audit and notify that several sensors saw something on one host.
pub(crate) async fn incident(
    st: &AppState,
    host: &str,
    id: &str,
    sensors: &str,
    summary: String,
    events: usize,
    at: i64,
) {
    tracing::error!(event = "incident.correlated", host = %host, case = %id, sensors = %sensors, events, summary = %summary, "several sensors saw something on one host");
    st.db
        .audit(AuditEntry {
            action: "INCIDENT",
            outcome: "ALERT",
            details: Some(format!("{host}|{id} {sensors}")),
            transport: Some("TIMELINE"),
            ..Default::default()
        })
        .await;
    st.notifier.notify(Event {
        event: "incident.correlated",
        job_id: String::new(),
        kind: sensors.to_ascii_uppercase(),
        target: summary,
        endpoint: host.to_owned(),
        submitted_by: None,
        verdict: "ALERT".into(),
        found_viruses: Vec::new(),
        detections: Default::default(),
        files_scanned: 0,
        file_errors: 0,
        error_code: None,
        error: None,
        finished_at: crate::timefmt::rfc3339(at),
    });
}

/// Close a case or correct a closed one. False when there is no such case.
pub async fn close(st: &AppState, id: &str, c: &Closing<'_>) -> Result<bool, DbError> {
    let _one = st.cases.lock().await;
    st.db.close_case(id, c).await
}

/// Give this server and every agent an id, so each has one before its first alarm.
pub async fn name_hosts(st: &AppState) -> Result<(), DbError> {
    st.db.host_id(None, &crate::canary::hostname()).await?;
    for a in st.db.list_agents().await? {
        st.db.host_id(Some(a.id), &a.name).await?;
    }
    Ok(())
}

/// The detections of a finished scan. `at` is when its agent says it ended.
pub async fn malware(st: &AppState, job: &crate::db::jobs::Job, host: &str, at: Option<i64>) {
    if job.kind == crate::quarantine::KIND {
        return; // looks again at a file that was reported before
    }
    let mut rows = match st.db.detections_for_job(&job.id).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "could not read this scan's detections for its case");
            return;
        }
    };
    let name = if job.agent_id.is_some() {
        host.to_owned()
    } else {
        crate::canary::hostname()
    };
    // Someone's upload, or a file passed on by an app, was never on this host.
    let origin = match job.kind.as_str() {
        crate::scan::KIND_UPLOAD => Origin::Upload,
        crate::appscan::KIND => Origin::App,
        _ => Origin::Host,
    };
    let here = origin == Origin::Host;
    let ignored = st.notifier.ignored();
    let quiet = |sig: &str| {
        let sig = sig.to_lowercase();
        ignored.iter().any(|p| sig.starts_with(p.as_str()))
    };
    // What nobody dealt with first: a case keeps only so many.
    rows.sort_by_key(|d| (d.triage.is_some() || quiet(&d.signature), d.id));
    let most = usize::try_from(PER_SENSOR).unwrap_or(usize::MAX) + 1;
    for d in rows.into_iter().take(most) {
        let quiet = quiet(&d.signature);
        let sha = d.sha256.as_deref().unwrap_or_default();
        record(
            st,
            job.agent_id,
            &name,
            Alarm {
                sensor: CLAMAV,
                severity: if quiet { 2 } else { 4 },
                opens: here && !quiet && d.triage.is_none(),
                standing: here,
                happened_at: at.unwrap_or(d.found_at),
                key: format!("{origin:?}\n{}\n{}\n{sha}", d.signature, d.path),
                fact: Fact::Malware {
                    signature: d.signature,
                    path: d
                        .path
                        .split(crate::watch::RAW_MARK)
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                    sha256: d.sha256,
                    job_id: d.job_id,
                    origin,
                },
            },
        )
        .await;
    }
}

/// A touched canary. `what` is "opened" or "opened by /usr/bin/cat (uid 0, pid 7)"; `at` is
/// when its agent says it happened.
pub async fn canary(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    path: &str,
    what: &str,
    at: Option<i64>,
) {
    let (did, who) = match what.split_once(" by ") {
        Some((d, w)) => (d, Some(w.to_owned())),
        None => (what, None),
    };
    // The process id differs each time; the same program again is a repeat.
    let same = who.as_deref().and_then(|w| w.split(", pid ").next());
    record(
        st,
        agent,
        host,
        Alarm {
            sensor: CANARY,
            severity: 5,
            opens: true,
            standing: false,
            happened_at: at.unwrap_or_else(now_ms),
            key: format!("{path}\n{did}\n{}", same.unwrap_or_default()),
            fact: Fact::Canary {
                path: path.to_owned(),
                what: did.to_owned(),
                who,
            },
        },
    )
    .await;
}

pub async fn honeytoken(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    label: &str,
    token: &str,
    ip: &str,
) -> Recorded {
    record(
        st,
        agent,
        host,
        Alarm {
            sensor: HONEYTOKEN,
            severity: 5,
            opens: true,
            standing: false,
            happened_at: now_ms(),
            key: format!("{label}\n{ip}"),
            fact: Fact::Honeytoken {
                label: label.to_owned(),
                token: token.to_owned(),
                ip: ip.to_owned(),
            },
        },
    )
    .await
}

/// A host check that found something. `alerted` is false for changes that are only listed.
pub async fn integrity(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    r: &crate::integrity::Report,
    alerted: bool,
) {
    record(
        st,
        agent,
        host,
        Alarm {
            sensor: INTEGRITY,
            severity: if alerted { 4 } else { 3 },
            opens: alerted,
            standing: true,
            happened_at: r.ran_at,
            key: format!("{}\n{}\n{}", r.tool, r.summary, r.findings.join("\n")),
            fact: Fact::Integrity {
                tool: r.tool.clone(),
                ran_at: r.ran_at,
                summary: r.summary.clone(),
            },
        },
    )
    .await;
}

pub async fn falco(
    st: &AppState,
    agent: Option<i64>,
    host: &str,
    a: &crate::falco::Alert,
) -> Recorded {
    use crate::falco::rank;
    let r = rank(&a.priority);
    let severity = if r >= rank("critical") {
        5
    } else if r >= rank("error") {
        4
    } else if r >= rank("warning") {
        3
    } else {
        2
    };
    let container = a.container.as_deref().unwrap_or_default();
    record(
        st,
        agent,
        host,
        Alarm {
            sensor: FALCO,
            severity,
            opens: severity == 5,
            standing: false,
            happened_at: a.at,
            key: format!("{}\n{}\n{container}", a.rule, a.priority),
            fact: Fact::Falco {
                rule: a.rule.clone(),
                priority: a.priority.clone(),
                container: a.container.clone(),
                output: a.output.clone(),
            },
        },
    )
    .await
}

/// A scanner that stopped answering, has old signatures or missed its self-test. Called once
/// the fault has outlasted the alert delay. Other health changes are left out.
pub async fn health(st: &AppState, event: &str, key: &str, subject: &str, detail: &str) {
    if ![
        "health.clamd_down",
        "health.signatures_stale",
        "eicar.control_failed",
    ]
    .contains(&event)
    {
        return;
    }
    let agent = ["agent_clamd:", "agent_signatures:", "eicar:agent:"]
        .iter()
        .find_map(|p| key.strip_prefix(p))
        .and_then(|id| id.parse::<i64>().ok());
    let host = if agent.is_some() {
        subject.to_owned()
    } else {
        crate::canary::hostname()
    };
    record(
        st,
        agent,
        &host,
        Alarm {
            sensor: HEALTH,
            severity: 4,
            opens: true,
            standing: false,
            happened_at: now_ms(),
            key: format!("{event}\n{key}"),
            fact: Fact::Health {
                event: event.to_owned(),
                subject: subject.to_owned(),
                detail: detail.to_owned(),
            },
        },
    )
    .await;
}
