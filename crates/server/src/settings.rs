//! Settings an admin may change from the UI. Precedence: env or flag, then
//! the UI store, then the default. A saved value applies at once: code reads
//! these fields from `AppState::live`, never from `AppState::cfg` (a test checks).
//! Secrets and security boundaries (listen address, scan roots, clamd allowlist,
//! trusted proxies, TLS, database, what agents allow) stay deployment-only.

use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser};
use tokio::time::Instant;

use crate::app::AppState;
use crate::config::{Cli, Config, WebhookEvents};
use crate::db::settings::Setting;

#[derive(Debug, Clone, Copy)]
pub enum Kind {
    Bool,
    Number {
        min: i64,
        max: i64,
    },
    Select(&'static [&'static str]),
    /// Comma-separated CIDRs.
    Cidrs,
    /// Comma-separated plain words (letters, digits, `.`, `-`, `_`).
    List,
    /// An IANA time zone name.
    Zone,
}

pub struct Field {
    pub env: &'static str,
    pub section: &'static str,
    pub label: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub current: fn(&Config) -> String,
}

pub const FIELDS: &[Field] = &[
    Field {
        env: "SCAN_CONCURRENCY",
        section: "Scanning",
        label: "Path scans at once",
        help: "Path and watched-folder jobs that run in parallel. After lowering it, running scans finish first.",
        kind: Kind::Number { min: 1, max: 64 },
        current: |c| c.scan_concurrency.to_string(),
    },
    Field {
        env: "UPLOAD_MAX_FILES",
        section: "Scanning",
        label: "Files per upload",
        help: "Files accepted in one upload request.",
        kind: Kind::Number { min: 1, max: 100 },
        current: |c| c.upload_max_files.to_string(),
    },
    Field {
        env: "CLAMD_MAX_STREAM_MB",
        section: "Scanning",
        label: "Upload size limit (MB)",
        help: "Largest file sent to clamd. Keep at or below its StreamMaxLength; bigger files are reported as not scanned.",
        kind: Kind::Number { min: 1, max: 4096 },
        current: |c| c.clamd_max_stream_mb.to_string(),
    },
    Field {
        env: "JOB_RETENTION_DAYS",
        section: "History",
        label: "Keep finished jobs (days)",
        help: "0 keeps them forever.",
        kind: Kind::Number { min: 0, max: 36500 },
        current: |c| c.job_retention_days.to_string(),
    },
    Field {
        env: "AUDIT_RETENTION_DAYS",
        section: "History",
        label: "Keep audit events (days)",
        help: "0 keeps them forever.",
        kind: Kind::Number { min: 0, max: 36500 },
        current: |c| c.audit_retention_days.to_string(),
    },
    Field {
        env: "DETECTION_RETENTION_DAYS",
        section: "History",
        label: "Keep jobs that found malware (days)",
        help: "At least this long, even past the job limit. 0 keeps them forever.",
        kind: Kind::Number { min: 0, max: 36500 },
        current: |c| c.detection_retention_days.to_string(),
    },
    Field {
        env: "WATCH_POLL_SECS",
        section: "Scanning",
        label: "Watched folder interval (s)",
        help: "Seconds between looks at watched folders.",
        kind: Kind::Number {
            min: 10,
            max: 86400,
        },
        current: |c| c.watch_poll_secs.to_string(),
    },
    Field {
        env: "CLAMD_SCAN_TIMEOUT_MINUTES",
        section: "Scanning",
        label: "Longest wait for one scan (minutes)",
        help: "A clamd that hangs holds a scan slot this long.",
        kind: Kind::Number { min: 1, max: 10080 },
        current: |c| c.clamd_scan_timeout_minutes.to_string(),
    },
    Field {
        env: "CLAMD_RETRY_MAX_MINUTES",
        section: "Scanning",
        label: "Wait for an unreachable clamd (minutes)",
        help: "Queued scans fail after waiting this long. 0 fails them at once.",
        kind: Kind::Number { min: 0, max: 10080 },
        current: |c| c.clamd_retry_max_minutes.to_string(),
    },
    Field {
        env: "SCHEDULE_TZ",
        section: "Scanning",
        label: "Time zone",
        help: "For schedules and the weekly digest when they have none of their own, e.g. Europe/Berlin. Empty uses TZ, then UTC.",
        kind: Kind::Zone,
        current: |c| c.schedule_tz.clone().unwrap_or_default(),
    },
    Field {
        env: "SIGNATURES_UPDATE_HOURS",
        section: "Scanning",
        label: "Download extra signatures every (hours)",
        help: "For extra signature sets that come from a URL.",
        kind: Kind::Number { min: 1, max: 168 },
        current: |c| c.signatures_update_hours.to_string(),
    },
    Field {
        env: "WEBHOOK_EVENTS",
        section: "Notifications",
        label: "Webhook sends",
        help: "alerts: detections, failures, unscannable files, failed EICAR checks. all: every scan.",
        kind: Kind::Select(&["alerts", "all"]),
        current: |c| match c.webhook_events {
            WebhookEvents::Alerts => "alerts".into(),
            WebhookEvents::All => "all".into(),
        },
    },
    Field {
        env: "WEBHOOK_IGNORE_SIGNATURES",
        section: "Notifications",
        label: "Signatures that never notify",
        help: "Comma-separated signature prefixes, e.g. PUA.,Heuristics.Encrypted. Still logged and listed.",
        kind: Kind::List,
        current: |c| c.webhook_ignore_signatures.join(","),
    },
    Field {
        env: "WEBHOOK_ALLOWED_CIDRS",
        section: "Notifications",
        label: "Webhook private networks",
        help: "Comma-separated CIDRs the webhook may reach, e.g. 100.82.0.0/16.",
        kind: Kind::Cidrs,
        current: |c| c.webhook_allowed_cidrs.join(","),
    },
    Field {
        env: "WEBHOOK_ALLOW_PRIVATE",
        section: "Notifications",
        label: "Webhook may reach any private address",
        help: "Prefer a CIDR list instead. Cloud metadata stays blocked.",
        kind: Kind::Bool,
        current: |c| c.webhook_allow_private.to_string(),
    },
    Field {
        env: "HEALTH_ALERT_DELAY_SECS",
        section: "Notifications",
        label: "Wait before a health alert (s)",
        help: "A problem alerts once it has lasted this long; its recovery alerts at once.",
        kind: Kind::Number { min: 0, max: 86400 },
        current: |c| c.health_alert_delay_secs.to_string(),
    },
    Field {
        env: "FALCO_MIN_PRIORITY",
        section: "Notifications",
        label: "Lowest Falco priority kept",
        help: "For Falco on this server. Each agent host sets its own.",
        kind: Kind::Select(&crate::falco::PRIORITIES),
        current: |c| crate::falco::PRIORITIES[crate::falco::rank(&c.falco_min_priority)].to_owned(),
    },
    Field {
        env: "SESSION_IDLE_MINUTES",
        section: "Sessions",
        label: "Idle sign-out (minutes)",
        help: "Sessions end after this long without a request.",
        kind: Kind::Number { min: 5, max: 1440 },
        current: |c| c.session_idle_minutes.to_string(),
    },
    Field {
        env: "SESSION_MAX_HOURS",
        section: "Sessions",
        label: "Longest session (hours)",
        help: "Sessions end after this long regardless of use. A shorter limit also ends older sessions; a longer one counts from the next sign-in.",
        kind: Kind::Number { min: 1, max: 720 },
        current: |c| c.session_max_hours.to_string(),
    },
    Field {
        env: "SSO_SESSION_MINUTES",
        section: "Sessions",
        label: "SSO and LDAP sessions (minutes)",
        help: "Sign in again after this long, so role changes at the provider apply.",
        kind: Kind::Number { min: 5, max: 43200 },
        current: |c| c.sso_session_minutes.to_string(),
    },
    Field {
        env: "SSO_TOKEN_IDLE_DAYS",
        section: "Sessions",
        label: "API tokens of SSO and LDAP users (days)",
        help: "Their tokens stop working this long after their last sign-in.",
        kind: Kind::Number { min: 1, max: 365 },
        current: |c| c.sso_token_idle_days.to_string(),
    },
    Field {
        env: "REQUIRE_ADMIN_2FA",
        section: "Sessions",
        label: "Require two-factor sign-in for admins",
        help: "Admins with a local password must add an authenticator app or passkey first. SSO and LDAP admins use their provider's.",
        kind: Kind::Bool,
        current: |c| c.require_admin_2fa.to_string(),
    },
    Field {
        env: "COOKIE_SECURE",
        section: "Sessions",
        label: "Secure cookies",
        help: "Only send cookies over HTTPS. Always on when TLS is on.",
        kind: Kind::Bool,
        current: |c| c.cookie_secure.to_string(),
    },
    Field {
        env: "CASES_SHOW_COMMANDS",
        section: "Cases over the API",
        label: "Give out command lines",
        help: "For services that read cases with an incidents:read token, such as an AI. A tool's own text, like Falco's, may hold all three kinds, so it is only given out when all three are on. File paths in that text are then whole, not shortened.",
        kind: Kind::Bool,
        current: |c| c.cases_show_commands.to_string(),
    },
    Field {
        env: "CASES_SHOW_USERS",
        section: "Cases over the API",
        label: "Give out user names",
        help: "For the same services. A canary's reader is given out when command lines are on too.",
        kind: Kind::Bool,
        current: |c| c.cases_show_users.to_string(),
    },
    Field {
        env: "CASES_SHOW_ADDRESSES",
        section: "Cases over the API",
        label: "Give out source addresses",
        help: "For the same services: where a stolen honeytoken was used from.",
        kind: Kind::Bool,
        current: |c| c.cases_show_addresses.to_string(),
    },
    Field {
        env: "REQUEST_TIMEOUT_SECS",
        section: "System",
        label: "Request timeout (s)",
        help: "Per-request limit for pages and API calls (not uploads).",
        kind: Kind::Number { min: 5, max: 3600 },
        current: |c| c.request_timeout_secs.to_string(),
    },
    Field {
        env: "LOG_LEVEL",
        section: "System",
        label: "Log detail",
        help: "info,palisade=debug adds Palisade's own debug lines, for tracking down a problem.",
        kind: Kind::Select(&["info", "info,palisade=debug"]),
        current: |c| c.log_level.clone(),
    },
    Field {
        env: "UPDATE_CHECK",
        section: "System",
        label: "Look for new Palisade releases",
        help: "Asks GitHub once a day and tells admins.",
        kind: Kind::Bool,
        current: |c| c.update_check.to_string(),
    },
    Field {
        env: HIDE_VIRUSTOTAL_LINKS,
        section: "Detections",
        label: "Hide VirusTotal links",
        help: "Detections show a file's SHA-256 with a link to look it up on VirusTotal (nothing is uploaded). Yes hides the link.",
        kind: Kind::Bool,
        current: |c| c.hide_virustotal_links.to_string(),
    },
    Field {
        env: "QUARANTINE_AUTO",
        section: "Detections",
        label: "Quarantine new detections automatically",
        help: "Moves each newly found file into quarantine, here and on agents that allow it. Needs QUARANTINE_DIR; QUARANTINE_NEVER folders are never touched.",
        kind: Kind::Bool,
        current: |c| c.quarantine_auto.to_string(),
    },
    Field {
        env: "MIRROR_CHECK",
        section: "Protection status",
        label: "Compare key programs with the distribution",
        help: "Checks hosts' key programs against Debian's and Ubuntu's own packages, on demand and after AIDE or rkhunter alerts.",
        kind: Kind::Bool,
        current: |c| c.mirror_check.to_string(),
    },
    Field {
        env: "UPDATES_CHECK_MINUTES",
        section: "Protection status",
        label: "Look for pending updates every (minutes)",
        help: "For this server's own packages. 0 turns it off.",
        kind: Kind::Number { min: 0, max: 10080 },
        current: |c| c.updates_check_minutes.to_string(),
    },
    Field {
        env: "UPDATES_SECURITY_WARN_DAYS",
        section: "Protection status",
        label: "Warn when security updates wait (days)",
        help: "Also when a package index has not been refreshed for this long.",
        kind: Kind::Number { min: 1, max: 365 },
        current: |c| c.updates_security_warn_days.to_string(),
    },
    Field {
        env: "SIGNATURES_STALE_DAYS",
        section: "Protection status",
        label: "Warn when extra signatures are old (days)",
        help: "Days a set may fail to update.",
        kind: Kind::Number { min: 1, max: 90 },
        current: |c| c.signatures_stale_days.to_string(),
    },
    Field {
        env: "APP_CLAMD_SILENT_DAYS",
        section: "Protection status",
        label: "Warn when an app goes silent (days)",
        help: "Days without a scan request from an app that uses the shared clamd. 0 never warns.",
        kind: Kind::Number { min: 0, max: 365 },
        current: |c| c.app_clamd_silent_days.to_string(),
    },
    Field {
        env: ADVANCED_FEATURES,
        section: "Advanced",
        label: "Advanced features",
        help: "Firewall changes (plan, apply, remove) and CrowdSec ban editing. Off: those pages are read-only.",
        kind: Kind::Bool,
        current: |c| c.advanced_features.to_string(),
    },
];

pub const ADVANCED_FEATURES: &str = "ADVANCED_FEATURES";
pub const HIDE_VIRUSTOTAL_LINKS: &str = "HIDE_VIRUSTOTAL_LINKS";

pub fn field(env: &str) -> Option<&'static Field> {
    FIELDS.iter().find(|f| f.env == env)
}

fn flag(env: &str) -> String {
    format!("--{}", env.to_ascii_lowercase().replace('_', "-"))
}

/// The env value or flag that pins this field, if any.
pub fn locked(f: &Field) -> Option<String> {
    // nosemgrep: rust.lang.security.args, rust.lang.security.args.args -- only labels a field and rebuilds argv[0]; no security decision
    pinned(f, std::env::args(), |k| std::env::var(k).ok())
}

fn pinned(
    f: &Field,
    mut args: impl Iterator<Item = String>,
    env: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    let fl = flag(f.env);
    if args.any(|a| a == fl || a.starts_with(&format!("{fl}="))) {
        return Some("command line".into());
    }
    env(f.env).filter(|v| !v.trim().is_empty())
}

/// Trim and check a submitted value; None means "use the default".
pub fn normalize(f: &Field, raw: &str) -> Result<Option<String>, String> {
    let v = raw.trim();
    if v.is_empty() {
        return Ok(None);
    }
    match f.kind {
        Kind::Bool => match v {
            "true" | "false" => Ok(Some(v.into())),
            _ => Err(format!("{}: pick yes or no.", f.label)),
        },
        Kind::Number { min, max } => match v.parse::<i64>() {
            Ok(n) if (min..=max).contains(&n) => Ok(Some(n.to_string())),
            _ => Err(format!(
                "{}: enter a whole number from {min} to {max}.",
                f.label
            )),
        },
        Kind::Select(opts) => opts
            .iter()
            .find(|o| **o == v)
            .map(|o| Some((*o).to_owned()))
            .ok_or_else(|| format!("{}: pick one of {}.", f.label, opts.join(", "))),
        Kind::Zone => crate::cron::zone(v)
            .map(|_| Some(v.to_owned()))
            .map_err(|e| format!("{}: {e}. Use a name such as Europe/Berlin.", f.label)),
        Kind::List => {
            let parts: Vec<&str> = v
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if parts.len() > 64 {
                return Err(format!("{}: at most 64 entries.", f.label));
            }
            if let Some(bad) = parts.iter().find(|p| {
                p.len() > 128
                    || !p
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            }) {
                return Err(format!(
                    "{}: {bad:?} may only hold letters, digits, '.', '-' and '_'.",
                    f.label
                ));
            }
            Ok((!parts.is_empty()).then(|| parts.join(",")))
        }
        Kind::Cidrs => {
            let parts: Vec<&str> = v
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if parts.len() > 64 {
                return Err(format!("{}: at most 64 entries.", f.label));
            }
            for p in &parts {
                crate::webhook::parse_cidr(p).map_err(|e| format!("{}: {e}", f.label))?;
            }
            Ok((!parts.is_empty()).then(|| parts.join(",")))
        }
    }
}

/// Whether a yes/no option takes its value (`--mirror-check=false`) or is a bare flag that only turns on.
fn takes_value(env: &str) -> bool {
    Cli::command().get_arguments().any(|a| {
        a.get_env().is_some_and(|e| e == env) && matches!(a.get_action(), clap::ArgAction::Set)
    })
}

/// Flags for stored values that env does not pin.
fn args(stored: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (name, value) in stored {
        let Some(f) = field(name) else { continue };
        if locked(f).is_some() {
            continue;
        }
        match f.kind {
            Kind::Bool if takes_value(f.env) => out.push(format!("{}={value}", flag(f.env))),
            // A bare flag only turns on; off is the default anyway.
            Kind::Bool => {
                if value == "true" {
                    out.push(flag(f.env));
                }
            }
            _ => {
                out.push(flag(f.env));
                out.push(value.clone());
            }
        }
    }
    out
}

/// Check that a set of stored values still yields a valid configuration.
pub fn check(stored: &[(String, String)]) -> Result<Config, String> {
    // nosemgrep: rust.lang.security.args, rust.lang.security.args.args -- only labels a field and rebuilds argv[0]; no security decision
    let mut argv: Vec<String> = std::env::args().take(1).collect();
    if argv.is_empty() {
        argv.push("palisade".into());
    }
    argv.extend(args(stored));
    let cli = Cli::try_parse_from(argv).map_err(|e| e.kind().to_string())?;
    Ok(cli.config)
}

/// Copy one field from a parsed config.
fn copy(env: &str, dst: &mut Config, src: &Config) {
    match env {
        "SCAN_CONCURRENCY" => dst.scan_concurrency = src.scan_concurrency,
        "UPLOAD_MAX_FILES" => dst.upload_max_files = src.upload_max_files,
        "CLAMD_MAX_STREAM_MB" => dst.clamd_max_stream_mb = src.clamd_max_stream_mb,
        "JOB_RETENTION_DAYS" => dst.job_retention_days = src.job_retention_days,
        "AUDIT_RETENTION_DAYS" => dst.audit_retention_days = src.audit_retention_days,
        "DETECTION_RETENTION_DAYS" => {
            dst.detection_retention_days = src.detection_retention_days;
        }
        "WATCH_POLL_SECS" => dst.watch_poll_secs = src.watch_poll_secs,
        "WEBHOOK_EVENTS" => dst.webhook_events = src.webhook_events,
        "WEBHOOK_IGNORE_SIGNATURES" => dst
            .webhook_ignore_signatures
            .clone_from(&src.webhook_ignore_signatures),
        "WEBHOOK_ALLOWED_CIDRS" => dst
            .webhook_allowed_cidrs
            .clone_from(&src.webhook_allowed_cidrs),
        "WEBHOOK_ALLOW_PRIVATE" => dst.webhook_allow_private = src.webhook_allow_private,
        "SESSION_IDLE_MINUTES" => dst.session_idle_minutes = src.session_idle_minutes,
        "SESSION_MAX_HOURS" => dst.session_max_hours = src.session_max_hours,
        "COOKIE_SECURE" => dst.cookie_secure = src.cookie_secure,
        "SSO_SESSION_MINUTES" => dst.sso_session_minutes = src.sso_session_minutes,
        "REQUIRE_ADMIN_2FA" => dst.require_admin_2fa = src.require_admin_2fa,
        "REQUEST_TIMEOUT_SECS" => dst.request_timeout_secs = src.request_timeout_secs,
        "CLAMD_SCAN_TIMEOUT_MINUTES" => {
            dst.clamd_scan_timeout_minutes = src.clamd_scan_timeout_minutes;
        }
        "CLAMD_RETRY_MAX_MINUTES" => dst.clamd_retry_max_minutes = src.clamd_retry_max_minutes,
        "SCHEDULE_TZ" => dst.schedule_tz.clone_from(&src.schedule_tz),
        "SIGNATURES_UPDATE_HOURS" => dst.signatures_update_hours = src.signatures_update_hours,
        "HEALTH_ALERT_DELAY_SECS" => dst.health_alert_delay_secs = src.health_alert_delay_secs,
        "FALCO_MIN_PRIORITY" => dst.falco_min_priority.clone_from(&src.falco_min_priority),
        "SSO_TOKEN_IDLE_DAYS" => dst.sso_token_idle_days = src.sso_token_idle_days,
        "CASES_SHOW_COMMANDS" => dst.cases_show_commands = src.cases_show_commands,
        "CASES_SHOW_USERS" => dst.cases_show_users = src.cases_show_users,
        "CASES_SHOW_ADDRESSES" => dst.cases_show_addresses = src.cases_show_addresses,
        "LOG_LEVEL" => dst.log_level.clone_from(&src.log_level),
        "UPDATE_CHECK" => dst.update_check = src.update_check,
        "QUARANTINE_AUTO" => dst.quarantine_auto = src.quarantine_auto,
        "MIRROR_CHECK" => dst.mirror_check = src.mirror_check,
        "UPDATES_CHECK_MINUTES" => dst.updates_check_minutes = src.updates_check_minutes,
        "UPDATES_SECURITY_WARN_DAYS" => {
            dst.updates_security_warn_days = src.updates_security_warn_days;
        }
        "SIGNATURES_STALE_DAYS" => dst.signatures_stale_days = src.signatures_stale_days,
        "APP_CLAMD_SILENT_DAYS" => dst.app_clamd_silent_days = src.app_clamd_silent_days,
        ADVANCED_FEATURES => dst.advanced_features = src.advanced_features,
        HIDE_VIRUSTOTAL_LINKS => dst.hide_virustotal_links = src.hide_virustotal_links,
        _ => {}
    }
}

/// Put stored settings on top of the environment's configuration. A row that is
/// not valid (edited by hand, or from another version) is skipped, not the rest.
pub fn overlay(mut cfg: Config, stored: &[Setting]) -> Config {
    let mut pairs: Vec<(String, String)> = Vec::new();
    for s in stored {
        let Some(f) = field(&s.name).filter(|f| locked(f).is_none()) else {
            continue;
        };
        match normalize(f, &s.value) {
            Ok(Some(v)) => pairs.push((s.name.clone(), v)),
            Ok(None) => {}
            Err(e) => {
                tracing::error!(event = "settings.invalid", setting = f.env, error = %e, "saved setting ignored");
            }
        }
    }
    if pairs.is_empty() {
        return cfg;
    }
    match check(&pairs) {
        Ok(src) => {
            for (name, _) in &pairs {
                copy(name, &mut cfg, &src);
            }
        }
        // Never refuse to start over a stored value; fall back to env and defaults.
        Err(e) => {
            tracing::error!(event = "settings.invalid", error = %e, "saved settings ignored");
        }
    }
    cfg
}

/// How long until a change made on another server with the same database shows up here.
const LOOK_EVERY: Duration = Duration::from_secs(30);

/// Read the stored settings and put them in force. Returns false when they could
/// not be read; the running values then stay, and [`spawn`] tries again.
pub async fn reload(st: &AppState) -> bool {
    let mut seen = st.settings_seen.lock().await;
    let rows = match st.db.list_settings().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(event = "settings.reload_failed", error = %e, "cannot read the saved settings; keeping the current ones");
            return false;
        }
    };
    let rev = crate::db::settings::revision(&rows);
    if *seen == rev {
        return true;
    }
    let old = st.live();
    st.set_live(overlay(st.cfg.clone(), &rows));
    *seen = rev;
    let new = st.live();
    let changed: Vec<&str> = FIELDS
        .iter()
        .filter(|f| (f.current)(&old) != (f.current)(&new))
        .map(|f| f.env)
        .collect();
    if !changed.is_empty() {
        tracing::info!(event = "settings.applied", settings = %changed.join(","), "saved settings in force");
    }
    true
}

/// Look for settings saved elsewhere: another server on this database, or a read that failed.
pub fn spawn(st: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(LOOK_EVERY).await;
            reload(&st).await;
        }
    });
}

/// Sleep until `every` has passed since `from`. A settings change re-reads
/// `every`, so a shorter interval counts at once; None waits until there is one.
pub async fn sleep_since(
    st: &AppState,
    from: Instant,
    every: impl Fn(&Config) -> Option<Duration>,
) {
    // Subscribed before the first read, so no change is missed.
    let mut changes = st.live_changes();
    loop {
        let wait = every(&st.live());
        let due = async {
            match wait {
                Some(d) => tokio::time::sleep_until(from + d).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = due => return,
            r = changes.changed() => if r.is_err() { return },
        }
    }
}

/// Why going from `old` to `new` lowers protection or deletes data, if it does.
/// Such a change needs a fresh "Confirm it's you".
pub fn weakens(env: &str, old: &Config, new: &Config) -> Option<&'static str> {
    /// Days where 0 means forever.
    fn shorter(old: u64, new: u64) -> bool {
        new != 0 && (old == 0 || new < old)
    }
    /// Days where 0 means never.
    fn longer(old: u64, new: u64) -> bool {
        old != 0 && (new == 0 || new > old)
    }
    fn adds(old: &[String], new: &[String]) -> bool {
        new.iter().any(|n| !old.contains(n))
    }
    const HISTORY: &str = "Older history is deleted for good, starting within 10 minutes.";
    const LATER: &str = "Protection status warns later.";
    const STAY: &str = "Sign-ins and tokens stay valid for longer.";
    const GIVEN: &str =
        "Services with an incidents:read token get to see them, also in older cases.";
    let (yes, why) = match env {
        "JOB_RETENTION_DAYS" => (
            shorter(old.job_retention_days, new.job_retention_days),
            HISTORY,
        ),
        "AUDIT_RETENTION_DAYS" => (
            shorter(old.audit_retention_days, new.audit_retention_days),
            HISTORY,
        ),
        "DETECTION_RETENTION_DAYS" => (
            shorter(old.detection_retention_days, new.detection_retention_days),
            HISTORY,
        ),
        "CLAMD_MAX_STREAM_MB" => (
            new.clamd_max_stream_mb < old.clamd_max_stream_mb,
            "Files above the new limit are no longer scanned.",
        ),
        "WEBHOOK_IGNORE_SIGNATURES" => (
            adds(
                &old.webhook_ignore_signatures,
                &new.webhook_ignore_signatures,
            ),
            "Detections with these signatures stop alerting.",
        ),
        "WEBHOOK_ALLOWED_CIDRS" => (
            adds(&old.webhook_allowed_cidrs, &new.webhook_allowed_cidrs),
            "Alerts may be sent to more private addresses.",
        ),
        "WEBHOOK_ALLOW_PRIVATE" => (
            new.webhook_allow_private && !old.webhook_allow_private,
            "Alerts may be sent to any private address.",
        ),
        "HEALTH_ALERT_DELAY_SECS" => (
            new.health_alert_delay_secs > old.health_alert_delay_secs,
            "Problems alert later.",
        ),
        "UPDATES_CHECK_MINUTES" => (
            new.updates_check_minutes == 0 && old.updates_check_minutes != 0,
            "Pending security updates on this server are no longer noticed.",
        ),
        "UPDATES_SECURITY_WARN_DAYS" => (
            new.updates_security_warn_days > old.updates_security_warn_days,
            LATER,
        ),
        "SIGNATURES_STALE_DAYS" => (new.signatures_stale_days > old.signatures_stale_days, LATER),
        "APP_CLAMD_SILENT_DAYS" => (
            longer(old.app_clamd_silent_days, new.app_clamd_silent_days),
            "An app that stops scanning is noticed later, or never.",
        ),
        "SIGNATURES_UPDATE_HOURS" => (
            new.signatures_update_hours > old.signatures_update_hours,
            "New extra signatures arrive later.",
        ),
        "WATCH_POLL_SECS" => (
            new.watch_poll_secs > old.watch_poll_secs,
            "New files in watched folders are scanned later.",
        ),
        "FALCO_MIN_PRIORITY" => (
            crate::falco::rank(&new.falco_min_priority)
                > crate::falco::rank(&old.falco_min_priority),
            "Lower Falco alerts are no longer kept.",
        ),
        "SESSION_IDLE_MINUTES" => (new.session_idle_minutes > old.session_idle_minutes, STAY),
        "SESSION_MAX_HOURS" => (new.session_max_hours > old.session_max_hours, STAY),
        "SSO_SESSION_MINUTES" => (new.sso_session_minutes > old.sso_session_minutes, STAY),
        "SSO_TOKEN_IDLE_DAYS" => (new.sso_token_idle_days > old.sso_token_idle_days, STAY),
        "REQUIRE_ADMIN_2FA" => (
            old.require_admin_2fa && !new.require_admin_2fa,
            "Admins may sign in with a password alone.",
        ),
        "COOKIE_SECURE" => (
            old.cookie_secure && !new.cookie_secure,
            "Sign-in cookies may travel over plain HTTP.",
        ),
        "CASES_SHOW_COMMANDS" => (new.cases_show_commands && !old.cases_show_commands, GIVEN),
        "CASES_SHOW_USERS" => (new.cases_show_users && !old.cases_show_users, GIVEN),
        "CASES_SHOW_ADDRESSES" => (new.cases_show_addresses && !old.cases_show_addresses, GIVEN),
        "MIRROR_CHECK" => (
            old.mirror_check && !new.mirror_check,
            "Replaced system programs are no longer caught this way.",
        ),
        "QUARANTINE_AUTO" if new.quarantine_auto => (
            !old.quarantine_auto,
            "New detections are moved without asking, false alarms included.",
        ),
        "QUARANTINE_AUTO" => (
            old.quarantine_auto,
            "New detections stay where they are until someone acts.",
        ),
        ADVANCED_FEATURES => (
            new.advanced_features && !old.advanced_features,
            "Firewall rules and CrowdSec bans can be changed from the UI.",
        ),
        _ => (false, ""),
    };
    yes.then_some(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_checked() {
        let f = field("SCAN_CONCURRENCY").expect("field");
        assert_eq!(normalize(f, " 4 "), Ok(Some("4".into())));
        assert!(normalize(f, "0").is_err());
        assert!(normalize(f, "x").is_err());
        assert_eq!(normalize(f, ""), Ok(None));
        let f = field("WEBHOOK_ALLOWED_CIDRS").expect("field");
        assert_eq!(
            normalize(f, "100.82.0.0/16, ,10.0.0.1"),
            Ok(Some("100.82.0.0/16,10.0.0.1".into()))
        );
        assert!(normalize(f, "100.82.0.0/40").is_err());
        let f = field("WEBHOOK_EVENTS").expect("field");
        assert!(normalize(f, "some").is_err());
    }

    #[test]
    fn every_field_is_copied() {
        let base = check(&[]).expect("defaults");
        let mut stored = Vec::new();
        for f in FIELDS {
            let v = match f.kind {
                Kind::Bool => ((f.current)(&base) == "false").to_string(),
                Kind::Zone => "Europe/Berlin".to_owned(),
                Kind::Number { max, .. } => max.to_string(),
                Kind::Select(o) => o[o.len() - 1].to_owned(),
                Kind::Cidrs => "10.9.0.0/16".to_owned(),
                Kind::List => "PUA.".to_owned(),
            };
            stored.push(Setting {
                name: f.env.into(),
                value: v,
                updated_at: 0,
                updated_by: None,
            });
        }
        let after = overlay(base.clone(), &stored);
        for f in FIELDS {
            assert_ne!(
                (f.current)(&base),
                (f.current)(&after),
                "{} not applied",
                f.env
            );
        }
    }

    #[test]
    fn env_and_flags_pin_a_field() {
        let f = field("SCAN_CONCURRENCY").expect("field");
        let args = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let none = |_: &str| None;
        assert_eq!(pinned(f, args(&["palisade"]).into_iter(), none), None);
        assert_eq!(
            pinned(f, args(&["palisade"]).into_iter(), |k| {
                (k == "SCAN_CONCURRENCY").then(|| "3".to_owned())
            }),
            Some("3".into())
        );
        // An empty variable (compose's `VAR:`) does not pin anything.
        assert_eq!(
            pinned(f, args(&["palisade"]).into_iter(), |_| Some(" ".into())),
            None
        );
        for a in ["--scan-concurrency", "--scan-concurrency=3"] {
            assert!(pinned(f, args(&["palisade", a]).into_iter(), none).is_some());
        }
    }

    #[test]
    fn one_bad_row_does_not_drop_the_rest() {
        let row = |n: &str, v: &str| Setting {
            name: n.into(),
            value: v.into(),
            updated_at: 0,
            updated_by: None,
        };
        let c = overlay(
            check(&[]).expect("defaults"),
            &[
                row("SCAN_CONCURRENCY", "0"),
                row("REQUIRE_ADMIN_2FA", "true"),
                row("SCHEDULE_TZ", "Mars/Base"),
                row("SOMETHING_NEWER", "1"),
            ],
        );
        assert_eq!(c.scan_concurrency, 2);
        assert!(c.require_admin_2fa);
        assert_eq!(c.schedule_tz, None);
    }

    #[test]
    fn weakening_changes_are_named() {
        let base = check(&[]).expect("defaults");
        let with = |f: fn(&mut Config)| {
            let mut c = base.clone();
            f(&mut c);
            c
        };
        let weak = |env: &str, new: &Config| weakens(env, &base, new).is_some();
        let back = |env: &str, new: &Config| weakens(env, new, &base).is_some();
        let c = with(|c| c.audit_retention_days = 1);
        assert!(weak("AUDIT_RETENTION_DAYS", &c) && !back("AUDIT_RETENTION_DAYS", &c));
        // 0 keeps history forever: setting it is safe, leaving it is not.
        let c = with(|c| c.audit_retention_days = 0);
        assert!(!weak("AUDIT_RETENTION_DAYS", &c) && back("AUDIT_RETENTION_DAYS", &c));
        let c = with(|c| c.require_admin_2fa = true);
        assert!(!weak("REQUIRE_ADMIN_2FA", &c) && back("REQUIRE_ADMIN_2FA", &c));
        let c = with(|c| c.advanced_features = true);
        assert!(weak("ADVANCED_FEATURES", &c) && !back("ADVANCED_FEATURES", &c));
        let c = with(|c| c.webhook_ignore_signatures = vec!["PUA.".into()]);
        assert!(weak("WEBHOOK_IGNORE_SIGNATURES", &c) && !back("WEBHOOK_IGNORE_SIGNATURES", &c));
        let c = with(|c| c.falco_min_priority = "critical".into());
        assert!(weak("FALCO_MIN_PRIORITY", &c) && !back("FALCO_MIN_PRIORITY", &c));
        // Quieter or slower checks could hide a problem from the health alerts.
        let c = with(|c| {
            c.updates_security_warn_days += 1;
            c.signatures_stale_days += 1;
            c.app_clamd_silent_days += 1;
            c.signatures_update_hours += 1;
            c.watch_poll_secs += 1;
        });
        for env in [
            "UPDATES_SECURITY_WARN_DAYS",
            "SIGNATURES_STALE_DAYS",
            "APP_CLAMD_SILENT_DAYS",
            "SIGNATURES_UPDATE_HOURS",
            "WATCH_POLL_SECS",
        ] {
            assert!(weak(env, &c) && !back(env, &c), "{env}");
        }
        // 0 switches these two off.
        let c = with(|c| {
            c.updates_check_minutes = 0;
            c.app_clamd_silent_days = 0;
        });
        for env in ["UPDATES_CHECK_MINUTES", "APP_CLAMD_SILENT_DAYS"] {
            assert!(weak(env, &c) && !back(env, &c), "{env}");
        }
        let c = with(|c| c.updates_check_minutes += 60);
        assert!(!weak("UPDATES_CHECK_MINUTES", &c));
        // Turning automatic quarantine on moves files; turning it off leaves malware in place.
        let c = with(|c| c.quarantine_auto = true);
        assert!(weak("QUARANTINE_AUTO", &c) && back("QUARANTINE_AUTO", &c));
        let c = with(|c| c.scan_concurrency = 9);
        assert!(!weak("SCAN_CONCURRENCY", &c));
    }

    /// Reading one of these from the start-up configuration would bring the restart back.
    #[test]
    fn live_settings_are_never_read_from_the_startup_config() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for e in std::fs::read_dir(dir).expect("dir").flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push(p);
                }
            }
        }
        let names: Vec<String> = FIELDS
            .iter()
            .map(|f| f.env.to_ascii_lowercase())
            .chain(
                [
                    "clamd_scan_timeout",
                    "clamd_retry_max",
                    "request_timeout",
                    "session_idle_ms",
                    "session_max_ms",
                    "external_session_ms",
                ]
                .map(str::to_owned),
            )
            .collect();
        let re = regex::Regex::new(&format!(
            r"\b(?:st|state|self)\s*\.cfg\s*\.({})\b",
            names.join("|")
        ))
        .expect("regex");
        let mut files = Vec::new();
        walk(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut files,
        );
        assert!(files.len() > 50);
        for p in files {
            let text = std::fs::read_to_string(&p).expect("read");
            if let Some(m) = re.captures(&text) {
                panic!("{}: read {} from st.live()", p.display(), &m[1]);
            }
        }
    }

    #[test]
    fn stored_values_become_config() {
        let c = check(&[
            ("SCAN_CONCURRENCY".into(), "7".into()),
            ("WEBHOOK_EVENTS".into(), "all".into()),
            ("WEBHOOK_ALLOW_PRIVATE".into(), "true".into()),
            (
                "WEBHOOK_ALLOWED_CIDRS".into(),
                "10.0.0.0/8,100.82.0.0/16".into(),
            ),
        ])
        .expect("valid");
        assert_eq!(c.scan_concurrency, 7);
        assert_eq!(c.webhook_events, WebhookEvents::All);
        assert!(c.webhook_allow_private);
        assert_eq!(c.webhook_allowed_cidrs.len(), 2);
        for f in FIELDS {
            assert!((f.current)(&c).len() < 1000, "{}", f.env);
        }
    }
}
