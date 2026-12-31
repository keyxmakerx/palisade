//! Runtime configuration from flags and environment variables.

use std::net::SocketAddr;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub config: Config,
}

// Parsed once at start, so the size of the largest variant does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Subcommand)]
pub enum Command {
    /// Run the web server (default).
    Serve,
    /// Probe /healthz on the local listener; for container HEALTHCHECK.
    Healthcheck,
    /// Give `admin` a new one-time password in DATA_DIR/bootstrap-admin-password.
    ResetAdmin,
    /// Run as a remote agent: take scan jobs from AGENT_SERVER_URL and scan with the local clamd.
    Agent(AgentArgs),
    /// Install the host-check and firewall units on the host mounted at --root; run once as root.
    HostSetup(HostSetup),
    /// Check the audit log's hash chain in the database (DATABASE_URL or DATA_DIR).
    Audit(AuditArgs),
    /// Sign a job approval with an offline Ed25519 key, on the approver's own machine.
    SignJob(SignJobArgs),
    /// Copy the SQLite database, secret.key and TLS files to a new private folder; safe while running.
    Backup(BackupArgs),
    /// Put a `palisade backup` folder back in place, with Palisade stopped; checks only, unless --yes.
    Restore(RestoreArgs),
}

#[derive(Debug, Clone, Args)]
pub struct BackupArgs {
    /// New folder to write (default: DATA_DIR/backups/palisade-<UTC time>).
    #[arg(long)]
    pub out: Option<std::path::PathBuf>,
    /// Leave secret.key and the TLS files out; a restore then needs the current secret.key.
    #[arg(long)]
    pub without_keys: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RestoreArgs {
    /// The folder `palisade backup` wrote.
    pub from: std::path::PathBuf,
    /// Replace the current files (they are renamed aside, never deleted).
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub action: AuditAction,
}

#[derive(Debug, Clone, Copy, Subcommand)]
pub enum AuditAction {
    /// Verify the hash chain read-only; prints OK and the head, or the first broken row (exit 1).
    Verify,
    /// After a reported break: start verification again after the newest row (audited).
    Reanchor,
}

#[derive(Debug, Clone, Args)]
pub struct SignJobArgs {
    /// The private key file (PKCS#8 PEM, mode 0600).
    #[arg(long)]
    pub key: std::path::PathBuf,
    /// Make a new key in --key and print its line for AGENT_TRUSTED_KEYS_FILE.
    #[arg(long)]
    pub new_key: bool,
    /// Print the key's line for AGENT_TRUSTED_KEYS_FILE.
    #[arg(long)]
    pub public: bool,
    /// Sign without asking (the payload is still shown).
    #[arg(long)]
    pub yes: bool,
    /// The payload from the approvals page (default: read from stdin).
    pub payload: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    pub action: Option<AgentAction>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AgentAction {
    /// Trade an enrollment code (Hosts > Agents) for this agent's token; prints nothing secret.
    Enroll(EnrollArgs),
    /// Set this agent up as a service on a host without Docker (systemd, OpenRC or any supervisor).
    Install(InstallArgs),
}

#[derive(Debug, Clone, Args)]
pub struct EnrollArgs {
    /// The server, as this host reaches it (default: AGENT_SERVER_URL).
    #[arg(long)]
    pub server: Option<url::Url>,
    /// File holding the enrollment code, or - for stdin (default: AGENT_ENROLL_CODE_FILE).
    #[arg(long)]
    pub code_file: Option<std::path::PathBuf>,
    /// Name to ask for; a name set on the code wins (default: AGENT_NAME, else the host name).
    #[arg(long)]
    pub name: Option<String>,
    /// Where to write the token, mode 0600 (default: AGENT_TOKEN_FILE, else DATA_DIR/agent_token).
    #[arg(long)]
    pub token_file: Option<std::path::PathBuf>,
    /// Where to keep the server certificate fingerprint from the code (default: AGENT_SERVER_FINGERPRINT_FILE, else next to the token).
    #[arg(long)]
    pub fingerprint_file: Option<std::path::PathBuf>,
    /// Replace the token of the agent this host already has.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum InitSystem {
    Auto,
    Systemd,
    Openrc,
    None,
}

#[derive(Debug, Clone, Args)]
pub struct InstallArgs {
    /// Service manager to write for; auto picks systemd or OpenRC from the running host.
    #[arg(long, value_enum, default_value = "auto")]
    pub init: InitSystem,
    /// Write under this folder instead of / (for packaging and tests).
    #[arg(long, default_value = "/")]
    pub prefix: std::path::PathBuf,
    /// The server, as this host reaches it (https://).
    #[arg(long)]
    pub server: url::Url,
    /// Folders this agent may scan, comma-separated; clamd must see the same paths.
    #[arg(long, value_delimiter = ',', required = true)]
    pub roots: Vec<std::path::PathBuf>,
    /// This host's clamd (default: the usual socket for the distribution).
    #[arg(long)]
    pub clamd: Option<clamd::Endpoint>,
    /// What this host lets the server ask for (AGENT_ALLOW).
    #[arg(long, default_value = "scan,canaries,checks")]
    pub allow: String,
    /// The palisade binary the service runs (default: this one).
    #[arg(long)]
    pub bin: Option<std::path::PathBuf>,
    /// Enroll first with the code in this file (- for stdin), writing /etc/palisade-agent/agent_token.
    #[arg(long)]
    pub code_file: Option<std::path::PathBuf>,
    /// Name to ask for when enrolling.
    #[arg(long)]
    pub name: Option<String>,
    /// Replace files that differ from what would be written, and the token when enrolling.
    #[arg(long)]
    pub force: bool,
    /// No clamd on this host: send files over HTTPS to the server's clamd (AGENT_RELAY=true).
    #[arg(long)]
    pub relay: bool,
    /// With --relay: do not let the service read every file (CAP_DAC_READ_SEARCH); files it cannot read are reported as not scanned.
    #[arg(long, requires = "relay")]
    pub no_read_all: bool,
    /// Also refresh the package index daily as root (systemd timer or OpenRC cron script), so pending-update checks stay current.
    #[arg(long)]
    pub refresh_updates: bool,
    /// Run risky jobs only with an approval signed by a key in this file (approvers' public keys).
    #[arg(long, value_name = "TRUSTED_KEYS_FILE")]
    pub require_signed_jobs: Option<std::path::PathBuf>,
    /// With --require-signed-jobs: the address users open Palisade at; needed when it lists passkeys.
    #[arg(long, requires = "require_signed_jobs")]
    pub approval_origin: Option<String>,
    /// With --require-signed-jobs: the AGENT_ALLOW actions that need an approval (default: timers,baseline,firewall,quarantine).
    #[arg(long, requires = "require_signed_jobs")]
    pub signed: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct HostSetup {
    /// Where the host's / is mounted.
    #[arg(long, default_value = "/host")]
    pub root: std::path::PathBuf,
    /// The uid Palisade's containers run as.
    #[arg(long, default_value_t = 10001)]
    pub uid: u32,
    /// Take the units, scripts and polkit rule away again.
    #[arg(long)]
    pub remove: bool,
    /// Also remove the firewall rules the pre-rename clamv units wrote (kept by default).
    #[arg(long)]
    pub remove_legacy_firewall: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    Plain,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WebhookEvents {
    /// Detections, failed scans, unscannable files and failed EICAR checks.
    Alerts,
    /// Every finished scan.
    All,
}

#[derive(Debug, Clone, Args)]
pub struct Config {
    /// Listen address.
    #[arg(
        long,
        env = "LISTEN_ADDR",
        default_value = "0.0.0.0:8080",
        global = true
    )]
    pub listen: SocketAddr,

    /// Log filter, e.g. `info` or `info,palisade=debug`.
    #[arg(long, env = "LOG_LEVEL", default_value = "info", global = true)]
    pub log_level: String,

    /// Log line format.
    #[arg(
        long,
        env = "LOG_FORMAT",
        value_enum,
        default_value = "plain",
        global = true
    )]
    pub log_format: LogFormat,

    /// Writable state directory (database, keys).
    #[arg(long, env = "DATA_DIR", default_value = "./data", global = true)]
    pub data_dir: std::path::PathBuf,

    /// Key that encrypts stored secrets (2FA seeds, alert URLs); made in DATA_DIR/secret.key only for a fresh database.
    #[arg(long, env = "SECRET_KEY_FILE", global = true)]
    pub secret_key_file: Option<std::path::PathBuf>,

    /// Lost secret key: make a new one and delete every sealed value. Remove after one start.
    #[arg(long, env = "SEALED_KEY_RESET", default_value_t = false, global = true)]
    pub sealed_key_reset: bool,

    /// You made your own backup: run the database upgrade up to this migration number without Palisade's.
    #[arg(
        long,
        env = "MIGRATE_WITHOUT_BACKUP",
        value_name = "NUMBER",
        global = true
    )]
    pub migrate_without_backup: Option<i64>,

    /// A second port for agents, e.g. 0.0.0.0:8444. It serves only /agent/ and /install/, with the same certificate.
    #[arg(long, env = "AGENT_LISTEN", global = true)]
    pub agent_listen: Option<SocketAddr>,

    /// Refuse agents on the main port, once every agent uses AGENT_LISTEN.
    #[arg(long, env = "AGENT_PORT_ONLY", default_value_t = false, action = clap::ArgAction::Set, global = true)]
    pub agent_port_only: bool,

    /// Address users open, e.g. https://clamav.example.com; passkeys are bound to its host name.
    #[arg(long, env = "PUBLIC_URL", global = true)]
    pub public_url: Option<url::Url>,

    /// Address agents use to reach this server, when it differs from PUBLIC_URL (e.g. a VPN address).
    #[arg(long, env = "AGENT_PUBLIC_URL", global = true)]
    pub agent_public_url: Option<url::Url>,

    /// Database URL: sqlite://, postgres://, mysql:// or mariadb://. Defaults to SQLite in DATA_DIR.
    #[arg(long, env = "DATABASE_URL", hide_env_values = true, global = true)]
    pub database_url: Option<String>,

    /// File holding the database URL (Docker secret). Wins over DATABASE_URL.
    #[arg(long, env = "DATABASE_URL_FILE", global = true)]
    pub database_url_file: Option<std::path::PathBuf>,

    /// Maximum database connections.
    #[arg(
        long,
        env = "DATABASE_MAX_CONNECTIONS",
        default_value_t = 10,
        global = true
    )]
    pub database_max_connections: u32,

    /// clamd endpoint created as the default on first start: tcp://host:port or unix:///path.
    #[arg(
        long,
        env = "CLAMD_ENDPOINT",
        default_value = "tcp://clamav:3310",
        global = true
    )]
    pub clamd_endpoint: clamd::Endpoint,

    /// Comma-separated hosts (or unix socket paths) admins may add as endpoints (S10). Empty allows only CLAMD_ENDPOINT's host.
    #[arg(
        long,
        env = "CLAMD_HOST_ALLOWLIST",
        value_delimiter = ',',
        global = true
    )]
    pub clamd_host_allowlist: Vec<String>,

    /// Largest stream sent to clamd, in MiB; keep at or below clamd's StreamMaxLength.
    #[arg(
        long,
        env = "CLAMD_MAX_STREAM_MB",
        default_value_t = 1024,
        global = true
    )]
    pub clamd_max_stream_mb: u64,

    /// clamd's MaxFileSize or MaxScanSize, whichever is smaller, in MiB. Only for scheduled scans
    /// that skip unchanged files, when CLAMD_CONF_FILE isn't set: larger files are scanned every time.
    #[arg(long, env = "CLAMD_MAX_FILE_MB", global = true)]
    pub clamd_max_file_mb: Option<u64>,

    /// Longest wait for clamd's verdict on one scan, in minutes; a hung clamd holds a scan slot this long.
    #[arg(
        long,
        env = "CLAMD_SCAN_TIMEOUT_MINUTES",
        default_value_t = 1440,
        value_parser = clap::value_parser!(u64).range(1..=10080),
        global = true
    )]
    pub clamd_scan_timeout_minutes: u64,

    /// How long a queued scan waits for an unreachable clamd before it fails, in minutes.
    #[arg(
        long,
        env = "CLAMD_RETRY_MAX_MINUTES",
        default_value_t = 360,
        value_parser = clap::value_parser!(u64).range(0..=10080),
        global = true
    )]
    pub clamd_retry_max_minutes: u64,

    /// Comma-separated directories path scans may target. Empty disables path scans.
    #[arg(long, env = "SCAN_ROOTS", value_delimiter = ',', global = true)]
    pub scan_roots: Vec<std::path::PathBuf>,

    /// Path scans that run at once.
    #[arg(long, env = "SCAN_CONCURRENCY", default_value_t = 2, global = true)]
    pub scan_concurrency: usize,

    /// Seconds between looks at watched folders.
    #[arg(long, env = "WATCH_POLL_SECS", default_value_t = 60, global = true)]
    pub watch_poll_secs: u64,

    /// Scan files in watched folders (server) or REALTIME_PATHS (agent) as soon as they are written (Linux inotify).
    #[arg(
        long,
        env = "WATCH_REALTIME",
        default_value_t = true,
        action = clap::ArgAction::Set,
        global = true
    )]
    pub watch_realtime: bool,

    /// Agent mode: comma-separated folders inside SCAN_ROOTS scanned as soon as files are written.
    #[arg(long, env = "REALTIME_PATHS", value_delimiter = ',', global = true)]
    pub realtime_paths: Vec<std::path::PathBuf>,

    /// Comma-separated decoy files; any access raises an alert. Keep them outside scanned folders.
    #[arg(long, env = "CANARY_FILES", value_delimiter = ',', global = true)]
    pub canary_files: Vec<std::path::PathBuf>,

    /// Agent mode: folders where the server may have this agent write decoy files; elsewhere canaries are only watched.
    #[arg(long, env = "CANARY_DIRS", value_delimiter = ',', global = true)]
    pub canary_dirs: Vec<std::path::PathBuf>,

    /// Up to 5 comma-separated alert URLs; Discord is detected, prefix ntfy+, gotify+ or slack+ for those.
    #[arg(long, env = "WEBHOOK_URL", hide_env_values = true, global = true)]
    pub webhook_url: Option<String>,

    /// Push-monitor URL called while healthy (Healthchecks.io, Uptime Kuma push); holds a secret, never logged.
    #[arg(long, env = "HEARTBEAT_URL", hide_env_values = true, global = true)]
    pub heartbeat_url: Option<String>,

    /// File holding HEARTBEAT_URL (Docker secret). Wins over HEARTBEAT_URL.
    #[arg(long, env = "HEARTBEAT_URL_FILE", global = true)]
    pub heartbeat_url_file: Option<std::path::PathBuf>,

    /// Minutes between heartbeats (1-1440); set the monitor's period to match, with some grace.
    #[arg(
        long,
        env = "HEARTBEAT_INTERVAL_MINUTES",
        default_value_t = 5,
        global = true
    )]
    pub heartbeat_interval_minutes: u32,

    /// File holding the webhook URL (Docker secret). Wins over WEBHOOK_URL.
    #[arg(long, env = "WEBHOOK_URL_FILE", global = true)]
    pub webhook_url_file: Option<std::path::PathBuf>,

    /// Which finished scans call the webhook.
    #[arg(long, env = "WEBHOOK_EVENTS", value_enum, default_value_t = WebhookEvents::Alerts, global = true)]
    pub webhook_events: WebhookEvents,

    /// Seconds a health problem (clamd down, stale signatures, agent offline) must last before it alerts; recoveries alert at once.
    #[arg(
        long,
        env = "HEALTH_ALERT_DELAY_SECS",
        default_value_t = 300,
        global = true
    )]
    pub health_alert_delay_secs: u64,

    /// Send the weekly digest to destinations that get service health; wins over Settings > Integrations.
    #[arg(long, env = "DIGEST_ENABLED", global = true)]
    pub digest_enabled: Option<bool>,

    /// Weekday of the weekly digest (mon … sun); wins over Settings > Integrations.
    #[arg(long, env = "DIGEST_DAY", value_parser = crate::digest::parse_day, global = true)]
    pub digest_day: Option<u8>,

    /// Hour of the weekly digest (0-23, local to DIGEST_TZ); wins over Settings > Integrations.
    #[arg(long, env = "DIGEST_HOUR", value_parser = clap::value_parser!(u8).range(0..=23), global = true)]
    pub digest_hour: Option<u8>,

    /// Time zone of the weekly digest (IANA name); default SCHEDULE_TZ, then TZ, then UTC.
    #[arg(long, env = "DIGEST_TZ", global = true)]
    pub digest_tz: Option<String>,
    /// Minutes between read-only checks for pending OS updates on this host (server or agent); 0 turns the check off.
    #[arg(
        long,
        env = "UPDATES_CHECK_MINUTES",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(0..=10080),
        global = true
    )]
    pub updates_check_minutes: u64,

    /// Days security updates may wait (or a package index may go unrefreshed) before Protection status warns.
    #[arg(
        long,
        env = "UPDATES_SECURITY_WARN_DAYS",
        default_value_t = 7,
        value_parser = clap::value_parser!(u32).range(1..=365),
        global = true
    )]
    pub updates_security_warn_days: u32,

    /// Hide the "Look up on VirusTotal" link next to file hashes (the hash itself stays).
    #[arg(
        long,
        env = "HIDE_VIRUSTOTAL_LINKS",
        default_value_t = false,
        global = true
    )]
    pub hide_virustotal_links: bool,

    /// AIDE --check output on this host (mounted read-only); new runs are read every 5 minutes.
    #[arg(
        long,
        env = "AIDE_LOG",
        default_value = "/var/log/aide/aide.log",
        global = true
    )]
    pub aide_log: std::path::PathBuf,

    /// rkhunter log on this host (mounted read-only).
    #[arg(
        long,
        env = "RKHUNTER_LOG",
        default_value = "/var/log/rkhunter.log",
        global = true
    )]
    pub rkhunter_log: std::path::PathBuf,

    /// Palisade's own package check on this host (`host-setup` installs it; mount /var/log/palisade read-only).
    #[arg(
        long,
        env = "PACKAGES_LOG",
        default_value = "/var/log/palisade/packages.log",
        global = true
    )]
    pub packages_log: std::path::PathBuf,

    /// Palisade's own drift check on this host (accounts, keys, listeners, units, containers).
    #[arg(
        long,
        env = "DRIFT_REPORT",
        default_value = "/var/log/palisade/drift.txt",
        global = true
    )]
    pub drift_report: std::path::PathBuf,

    /// Palisade's mirror facts on this host (key programs' packages and MD5s).
    #[arg(
        long,
        env = "MIRROR_FACTS",
        default_value = "/var/log/palisade/mirror.txt",
        global = true
    )]
    pub mirror_facts: std::path::PathBuf,

    /// Which changes AIDE found that package updates explain, as this host's AIDE unit wrote it.
    #[arg(
        long,
        env = "AIDE_UPDATES",
        default_value = "/var/log/palisade/aide-updates.txt",
        global = true
    )]
    pub aide_updates: std::path::PathBuf,

    /// Compare hosts' key programs with Debian's and Ubuntu's own packages, fetched over HTTPS (on demand and after AIDE or rkhunter alerts).
    #[arg(long, env = "MIRROR_CHECK", default_value_t = true, action = clap::ArgAction::Set, global = true)]
    pub mirror_check: bool,

    /// Falco JSON alerts on this host (json_output with file_output, mounted read-only).
    #[arg(
        long,
        env = "FALCO_EVENTS",
        default_value = "/var/log/falco/events.json",
        global = true
    )]
    pub falco_events: std::path::PathBuf,

    /// Default time zone for schedules (IANA name, e.g. Europe/Berlin); falls back to TZ, then UTC.
    #[arg(long, env = "SCHEDULE_TZ", global = true)]
    pub schedule_tz: Option<String>,

    /// Folder infected files are moved into; quarantine is off while it is unset. Needs writable scan roots.
    #[arg(long, env = "QUARANTINE_DIR", global = true)]
    pub quarantine_dir: Option<std::path::PathBuf>,

    /// Comma-separated folders quarantine never moves files out of, whatever the verdict; detections there can only be reported.
    #[arg(long, env = "QUARANTINE_NEVER", value_delimiter = ',', global = true)]
    pub quarantine_never: Vec<std::path::PathBuf>,

    /// Largest file quarantine moves, in MB; a bigger one is reported and left in place.
    #[arg(
        long,
        env = "QUARANTINE_MAX_FILE_MB",
        default_value_t = 1024,
        global = true
    )]
    pub quarantine_max_file_mb: u64,

    /// MB that must stay free where QUARANTINE_DIR is after a move, so quarantine cannot fill the disk.
    #[arg(
        long,
        env = "QUARANTINE_MIN_FREE_MB",
        default_value_t = 1024,
        global = true
    )]
    pub quarantine_min_free_mb: u64,

    /// Quarantine every new detection on its own, on this server and on agents that allow it.
    #[arg(long, env = "QUARANTINE_AUTO", default_value_t = false, global = true)]
    pub quarantine_auto: bool,

    /// Lowest Falco priority kept: debug, informational, notice, warning, error, critical.
    #[arg(
        long,
        env = "FALCO_MIN_PRIORITY",
        default_value = "warning",
        global = true
    )]
    pub falco_min_priority: String,

    /// CrowdSec Local API, e.g. http://crowdsec:8080; turns on the CrowdSec pages.
    #[arg(long, env = "CROWDSEC_LAPI_URL", global = true)]
    pub crowdsec_lapi_url: Option<String>,

    /// Watcher name added with `cscli machines add`.
    #[arg(
        long,
        env = "CROWDSEC_MACHINE_ID",
        default_value = "palisade",
        global = true
    )]
    pub crowdsec_machine_id: String,

    /// That watcher's password.
    #[arg(long, env = "CROWDSEC_PASSWORD", hide_env_values = true, global = true)]
    pub crowdsec_password: Option<String>,

    /// File holding the watcher password (Docker secret). Wins over CROWDSEC_PASSWORD.
    #[arg(long, env = "CROWDSEC_PASSWORD_FILE", global = true)]
    pub crowdsec_password_file: Option<std::path::PathBuf>,

    /// Extra CA bundle for an https LAPI.
    #[arg(long, env = "CROWDSEC_CA_FILE", global = true)]
    pub crowdsec_ca_file: Option<std::path::PathBuf>,

    /// Also show the community blocklist (CAPI); large.
    #[arg(long, env = "CROWDSEC_INCLUDE_CAPI", default_value_t = false, action = clap::ArgAction::Set, global = true)]
    pub crowdsec_include_capi: bool,

    /// Show CrowdSec without the ban and unban buttons; on until an operator opts in.
    #[arg(long, env = "CROWDSEC_READ_ONLY", default_value_t = true, action = clap::ArgAction::Set, global = true)]
    pub crowdsec_read_only: bool,

    /// Hours of CrowdSec alerts kept in memory (1 to 720).
    #[arg(
        long,
        env = "CROWDSEC_LOOKBACK_HOURS",
        default_value_t = 168,
        global = true
    )]
    pub crowdsec_lookback_hours: u32,

    /// Check GitHub once a day for a newer release and show it to admins.
    #[arg(long, env = "UPDATE_CHECK", default_value_t = true, action = clap::ArgAction::Set, global = true)]
    pub update_check: bool,

    /// Comma-separated signature prefixes that never notify on their own, e.g. PUA.
    #[arg(
        long,
        env = "WEBHOOK_IGNORE_SIGNATURES",
        value_delimiter = ',',
        global = true
    )]
    pub webhook_ignore_signatures: Vec<String>,

    /// Comma-separated CIDRs the webhook may reach even though they are private.
    #[arg(
        long,
        env = "WEBHOOK_ALLOWED_CIDRS",
        value_delimiter = ',',
        global = true
    )]
    pub webhook_allowed_cidrs: Vec<String>,

    /// Reverse proxies (CIDRs) whose X-Forwarded-For and X-Forwarded-Proto are believed. Empty: none.
    #[arg(long, env = "TRUSTED_PROXIES", value_delimiter = ',', global = true)]
    pub trusted_proxies: Vec<String>,

    /// Let the webhook reach any private, loopback or CGNAT address.
    #[arg(
        long,
        env = "WEBHOOK_ALLOW_PRIVATE",
        default_value_t = false,
        global = true
    )]
    pub webhook_allow_private: bool,

    /// Bearer token Prometheus sends to /metrics. Without it /metrics is off.
    #[arg(long, env = "METRICS_TOKEN", hide_env_values = true, global = true)]
    pub metrics_token: Option<String>,

    /// File holding the metrics token (Docker secret). Wins over METRICS_TOKEN.
    #[arg(long, env = "METRICS_TOKEN_FILE", global = true)]
    pub metrics_token_file: Option<std::path::PathBuf>,

    /// OpenID Connect issuer URL (https). With a client id and secret, enables SSO.
    #[arg(long, env = "OIDC_ISSUER", global = true)]
    pub oidc_issuer: Option<String>,

    /// OIDC client id.
    #[arg(long, env = "OIDC_CLIENT_ID", global = true)]
    pub oidc_client_id: Option<String>,

    /// OIDC client secret.
    #[arg(
        long,
        env = "OIDC_CLIENT_SECRET",
        hide_env_values = true,
        global = true
    )]
    pub oidc_client_secret: Option<String>,

    /// File holding the OIDC client secret (Docker secret). Wins over OIDC_CLIENT_SECRET.
    #[arg(long, env = "OIDC_CLIENT_SECRET_FILE", global = true)]
    pub oidc_client_secret_file: Option<std::path::PathBuf>,

    /// Callback URL registered at the provider, ending in /login/oauth2/code/clamav.
    #[arg(long, env = "OIDC_REDIRECT_URI", global = true)]
    pub oidc_redirect_uri: Option<String>,

    /// Scopes to request.
    #[arg(
        long,
        env = "OIDC_SCOPES",
        default_value = "openid profile email",
        global = true
    )]
    pub oidc_scopes: String,

    /// Claim holding group names; dots walk into objects (e.g. realm_access.roles).
    #[arg(
        long,
        env = "OIDC_GROUPS_CLAIM",
        default_value = "groups",
        global = true
    )]
    pub oidc_groups_claim: String,

    /// Comma-separated groups that get the admin role.
    #[arg(long, env = "OIDC_ADMIN_GROUPS", value_delimiter = ',', global = true)]
    pub oidc_admin_groups: Vec<String>,

    /// Comma-separated groups that get the operator role.
    #[arg(
        long,
        env = "OIDC_OPERATOR_GROUPS",
        value_delimiter = ',',
        global = true
    )]
    pub oidc_operator_groups: Vec<String>,

    /// Comma-separated groups that get the viewer role.
    #[arg(long, env = "OIDC_VIEWER_GROUPS", value_delimiter = ',', global = true)]
    pub oidc_viewer_groups: Vec<String>,

    /// Text on the SSO button.
    #[arg(
        long,
        env = "OIDC_BUTTON_LABEL",
        default_value = "Sign in with SSO",
        global = true
    )]
    pub oidc_button_label: String,

    /// Extra PEM CA bundle for a provider with a private certificate.
    #[arg(long, env = "OIDC_CA_FILE", global = true)]
    pub oidc_ca_file: Option<std::path::PathBuf>,

    /// Also sign out at the provider when an SSO user signs out.
    #[arg(
        long,
        env = "OIDC_PROVIDER_LOGOUT",
        default_value_t = false,
        global = true
    )]
    pub oidc_provider_logout: bool,

    /// Directory URL, ldaps://host:636 (or ldap:// with LDAP_STARTTLS). Enables directory sign-in.
    #[arg(long, env = "LDAP_URL", global = true)]
    pub ldap_url: Option<String>,

    /// Upgrade an ldap:// connection with StartTLS. Plain LDAP is never used.
    #[arg(long, env = "LDAP_STARTTLS", default_value_t = false, global = true)]
    pub ldap_starttls: bool,

    /// Service account DN used to find users.
    #[arg(long, env = "LDAP_BIND_DN", global = true)]
    pub ldap_bind_dn: Option<String>,

    /// Service account password.
    #[arg(
        long,
        env = "LDAP_BIND_PASSWORD",
        hide_env_values = true,
        global = true
    )]
    pub ldap_bind_password: Option<String>,

    /// File holding the service account password (Docker secret). Wins over LDAP_BIND_PASSWORD.
    #[arg(long, env = "LDAP_BIND_PASSWORD_FILE", global = true)]
    pub ldap_bind_password_file: Option<std::path::PathBuf>,

    /// Search base for users.
    #[arg(long, env = "LDAP_USER_BASE", global = true)]
    pub ldap_user_base: Option<String>,

    /// User filter; {username} is replaced with the escaped login name.
    #[arg(
        long,
        env = "LDAP_USER_FILTER",
        default_value = "(&(objectClass=person)(uid={username}))",
        global = true
    )]
    pub ldap_user_filter: String,

    /// Attribute on the user entry that lists groups.
    #[arg(
        long,
        env = "LDAP_GROUP_ATTRIBUTE",
        default_value = "memberOf",
        global = true
    )]
    pub ldap_group_attribute: String,

    /// Comma-separated group names or DNs that get the admin role.
    #[arg(long, env = "LDAP_ADMIN_GROUPS", value_delimiter = ',', global = true)]
    pub ldap_admin_groups: Vec<String>,

    /// Comma-separated group names or DNs that get the operator role.
    #[arg(
        long,
        env = "LDAP_OPERATOR_GROUPS",
        value_delimiter = ',',
        global = true
    )]
    pub ldap_operator_groups: Vec<String>,

    /// Comma-separated group names or DNs that get the viewer role.
    #[arg(long, env = "LDAP_VIEWER_GROUPS", value_delimiter = ',', global = true)]
    pub ldap_viewer_groups: Vec<String>,

    /// Extra PEM CA bundle for the directory's certificate.
    #[arg(long, env = "LDAP_CA_FILE", global = true)]
    pub ldap_ca_file: Option<std::path::PathBuf>,

    /// Files accepted in one upload request.
    #[arg(long, env = "UPLOAD_MAX_FILES", default_value_t = 10, global = true)]
    pub upload_max_files: usize,

    /// Finished jobs older than this are deleted. 0 keeps them forever.
    #[arg(long, env = "JOB_RETENTION_DAYS", default_value_t = 90, global = true)]
    pub job_retention_days: u64,

    /// Audit events older than this are deleted. 0 keeps them forever.
    #[arg(
        long,
        env = "AUDIT_RETENTION_DAYS",
        default_value_t = 365,
        global = true
    )]
    pub audit_retention_days: u64,

    /// Jobs that found malware are kept at least this long. 0 keeps them forever.
    #[arg(
        long,
        env = "DETECTION_RETENTION_DAYS",
        default_value_t = 365,
        global = true
    )]
    pub detection_retention_days: u64,

    /// PEM certificate chain for HTTPS. With TLS_KEY_FILE, serves HTTPS instead of HTTP.
    #[arg(long, env = "TLS_CERT_FILE", global = true, requires = "tls_key_file")]
    pub tls_cert_file: Option<std::path::PathBuf>,

    /// PEM private key for TLS_CERT_FILE.
    #[arg(long, env = "TLS_KEY_FILE", global = true, requires = "tls_cert_file")]
    pub tls_key_file: Option<std::path::PathBuf>,

    /// Serve HTTPS with a self-signed certificate kept in DATA_DIR/tls (for clamctl over a private network).
    #[arg(
        long,
        env = "TLS_SELF_SIGNED",
        default_value_t = false,
        global = true,
        conflicts_with = "tls_cert_file"
    )]
    pub tls_self_signed: bool,

    /// Comma-separated host names and IPs the self-signed certificate is valid for.
    #[arg(
        long,
        env = "TLS_SELF_SIGNED_NAMES",
        value_delimiter = ',',
        default_value = "localhost",
        global = true
    )]
    pub tls_self_signed_names: Vec<String>,

    /// Loopback port for the plain-HTTP health probe when TLS is on.
    #[arg(long, env = "HEALTH_PORT", default_value_t = 8081, global = true)]
    pub health_port: u16,

    /// Mark the session cookie Secure (always on with TLS). Leave false only when served over plain HTTP on a private network.
    #[arg(long, env = "COOKIE_SECURE", default_value_t = false, global = true)]
    pub cookie_secure: bool,

    /// Sign out after this many idle minutes.
    #[arg(
        long,
        env = "SESSION_IDLE_MINUTES",
        default_value_t = 30,
        global = true
    )]
    pub session_idle_minutes: u32,

    /// Absolute session lifetime in hours.
    #[arg(long, env = "SESSION_MAX_HOURS", default_value_t = 12, global = true)]
    pub session_max_hours: u32,

    /// Sessions from SSO or LDAP end after this many minutes, so group changes at the provider apply.
    #[arg(long, env = "SSO_SESSION_MINUTES", default_value_t = 60, global = true)]
    pub sso_session_minutes: u32,

    /// API tokens made by an SSO or LDAP user stop working this many days after that user's last sign-in.
    #[arg(
        long,
        env = "SSO_TOKEN_IDLE_DAYS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u32).range(1..=365),
        global = true
    )]
    pub sso_token_idle_days: u32,

    /// Admins with a local password must set up an authenticator app or passkey before using the app.
    #[arg(
        long,
        env = "REQUIRE_ADMIN_2FA",
        default_value_t = false,
        global = true
    )]
    pub require_admin_2fa: bool,

    /// Show and allow firewall writes and CrowdSec ban editing (off: those pages are read-only).
    #[arg(
        long,
        env = "ADVANCED_FEATURES",
        default_value_t = false,
        global = true
    )]
    pub advanced_features: bool,

    /// Give command lines to services that read cases over the API (scope incidents:read).
    #[arg(
        long,
        env = "CASES_SHOW_COMMANDS",
        default_value_t = false,
        global = true
    )]
    pub cases_show_commands: bool,

    /// Give user names to services that read cases over the API.
    #[arg(long, env = "CASES_SHOW_USERS", default_value_t = false, global = true)]
    pub cases_show_users: bool,

    /// Give source addresses to services that read cases over the API.
    #[arg(
        long,
        env = "CASES_SHOW_ADDRESSES",
        default_value_t = false,
        global = true
    )]
    pub cases_show_addresses: bool,

    /// Refuse HTTP Basic API sign-in over plain HTTP (the Java app always did).
    #[arg(
        long,
        env = "API_BASIC_HTTPS_ONLY",
        default_value_t = false,
        global = true
    )]
    pub api_basic_https_only: bool,

    /// Extra host names accepted when PUBLIC_URL is set; any other Host header is refused (DNS rebinding).
    #[arg(long, env = "ALLOWED_HOSTS", value_delimiter = ',', global = true)]
    pub allowed_hosts: Vec<String>,

    /// First admin password (min 12 chars). Without it a random one is written to DATA_DIR/bootstrap-admin-password.
    #[arg(
        long,
        env = "BOOTSTRAP_ADMIN_PASSWORD",
        hide_env_values = true,
        global = true
    )]
    pub bootstrap_admin_password: Option<String>,

    /// File holding the first admin password (Docker secret). Wins over BOOTSTRAP_ADMIN_PASSWORD.
    #[arg(long, env = "BOOTSTRAP_ADMIN_PASSWORD_FILE", global = true)]
    pub bootstrap_admin_password_file: Option<std::path::PathBuf>,

    /// Per-request timeout for UI and API calls, in seconds.
    #[arg(
        long,
        env = "REQUEST_TIMEOUT_SECS",
        default_value_t = 60,
        global = true
    )]
    pub request_timeout_secs: u64,

    /// Mounted clamd.conf, shown read-only; its ExcludePath rules also apply to watched folders.
    #[arg(long, env = "CLAMD_CONF_FILE", global = true)]
    pub clamd_conf_file: Option<std::path::PathBuf>,

    /// Mounted freshclam.conf, shown read-only.
    #[arg(long, env = "FRESHCLAM_CONF_FILE", global = true)]
    pub freshclam_conf_file: Option<std::path::PathBuf>,

    /// Agent mode: the server to take jobs from, e.g. https://100.82.0.5:8080.
    #[arg(long, env = "AGENT_SERVER_URL", global = true)]
    pub agent_server_url: Option<url::Url>,

    /// Agent mode: the agent token shown when the agent was added.
    #[arg(long, env = "AGENT_TOKEN", hide_env_values = true, global = true)]
    pub agent_token: Option<String>,

    /// File holding the agent token (Docker secret). Wins over AGENT_TOKEN.
    #[arg(long, env = "AGENT_TOKEN_FILE", global = true)]
    pub agent_token_file: Option<std::path::PathBuf>,

    /// Agent mode: what the server may have this host do (scan, canaries, checks, timers, baseline, firewall, quarantine or all).
    #[arg(
        long,
        env = "AGENT_ALLOW",
        value_delimiter = ',',
        default_value = "scan,canaries,checks",
        global = true
    )]
    pub agent_allow: Vec<String>,

    /// Agent mode: ports a firewall plan may never restrict, besides the SSH port read from sshd_config.
    #[arg(
        long,
        env = "AGENT_FIREWALL_PROTECT",
        value_parser = parse_ports,
        default_value = "",
        global = true
    )]
    pub agent_firewall_protect: Ports,

    /// Agent mode: a file with the same list as AGENT_ALLOW; wins over it.
    #[arg(long, env = "AGENT_ALLOW_FILE", global = true)]
    pub agent_allow_file: Option<std::path::PathBuf>,

    /// Agent mode: automatic blocks from the server's response engine this host applies: off, local (its own decoys' trips) or fleet.
    #[arg(
        long,
        env = "AUTOBLOCK",
        value_parser = crate::agent::autoblock::parse_mode,
        default_value = "off",
        global = true
    )]
    pub autoblock: crate::agent::autoblock::Autoblock,

    /// Agent mode: addresses and ranges this host never blocks automatically, whatever the server says.
    #[arg(
        long,
        env = "AUTOBLOCK_PROTECT",
        value_parser = crate::agent::autoblock::parse_protect,
        default_value = "",
        global = true
    )]
    pub autoblock_protect: crate::agent::autoblock::Protect,

    /// Agent mode: extra PEM CA bundle for the server's certificate.
    #[arg(long, env = "AGENT_CA_FILE", global = true)]
    pub agent_ca_file: Option<std::path::PathBuf>,

    /// Agent mode: pin the server certificate by SHA-256 (as logged at server start); no CA needed.
    #[arg(long, env = "AGENT_SERVER_FINGERPRINT", global = true)]
    pub agent_server_fingerprint: Option<String>,

    /// Agent mode: accept a plain http:// AGENT_SERVER_URL (token and results unencrypted). Off: HTTPS only.
    #[arg(
        long,
        env = "AGENT_ALLOW_PLAINTEXT",
        default_value_t = false,
        action = clap::ArgAction::Set,
        global = true
    )]
    pub agent_allow_plaintext: bool,

    /// Agent mode: folder that keeps unsent results across agent restarts; without it they are held in memory.
    #[arg(long, env = "AGENT_QUEUE_DIR", global = true)]
    pub agent_queue_dir: Option<std::path::PathBuf>,

    /// Agent mode: file with the server certificate SHA-256 to pin; wins over AGENT_SERVER_FINGERPRINT. Enrollment writes it.
    #[arg(long, env = "AGENT_SERVER_FINGERPRINT_FILE", global = true)]
    pub agent_server_fingerprint_file: Option<std::path::PathBuf>,

    /// Agent mode: file with an enrollment code; used on first start when there is no token yet.
    #[arg(long, env = "AGENT_ENROLL_CODE_FILE", global = true)]
    pub agent_enroll_code_file: Option<std::path::PathBuf>,

    /// Agent mode: name to ask for when enrolling (default: the host name).
    #[arg(long, env = "AGENT_NAME", global = true)]
    pub agent_name: Option<String>,

    /// Agent mode: no clamd on this host; send file contents over the HTTPS link to the server's clamd.
    #[arg(
        long,
        env = "AGENT_RELAY",
        default_value_t = false,
        action = clap::ArgAction::Set,
        global = true
    )]
    pub agent_relay: bool,

    /// Agent mode: file of approvers' public keys; with it, risky jobs run only with an approval they signed.
    #[arg(long, env = "AGENT_TRUSTED_KEYS_FILE", global = true)]
    pub agent_trusted_keys_file: Option<std::path::PathBuf>,

    /// Agent mode: which AGENT_ALLOW actions need a signed approval (default: timers,baseline,firewall,quarantine).
    #[arg(
        long,
        env = "AGENT_REQUIRE_SIGNED",
        value_delimiter = ',',
        global = true
    )]
    pub agent_require_signed: Vec<String>,

    /// Agent mode: the address users open Palisade at; passkey approvals must come from it.
    #[arg(long, env = "AGENT_APPROVAL_ORIGIN", global = true)]
    pub agent_approval_origin: Option<url::Url>,

    /// Relay mode: largest file an agent may send, in MiB; larger files are reported as not scanned.
    #[arg(
        long,
        env = "RELAY_MAX_FILE_MB",
        default_value_t = 100,
        value_parser = clap::value_parser!(u64).range(1..=4096),
        global = true
    )]
    pub relay_max_file_mb: u64,

    /// Relay mode: files relayed at once from all agents together.
    #[arg(
        long,
        env = "RELAY_CONCURRENCY",
        default_value_t = 4,
        value_parser = clap::value_parser!(u32).range(1..=64),
        global = true
    )]
    pub relay_concurrency: u32,

    /// Relay mode: files relayed at once from one agent.
    #[arg(
        long,
        env = "RELAY_AGENT_CONCURRENCY",
        default_value_t = 2,
        value_parser = clap::value_parser!(u32).range(1..=16),
        global = true
    )]
    pub relay_agent_concurrency: u32,

    /// Relay mode: most MiB per second one agent may send; 0 is no limit.
    #[arg(long, env = "RELAY_AGENT_RATE_MB", default_value_t = 20, global = true)]
    pub relay_agent_rate_mb: u64,

    /// Relay mode: slowest average upload, in KiB/s, before a relayed file is dropped.
    #[arg(
        long,
        env = "RELAY_MIN_KBPS",
        default_value_t = 64,
        value_parser = clap::value_parser!(u64).range(1..=1_048_576),
        global = true
    )]
    pub relay_min_kbps: u64,

    /// Relay mode: name of the clamd endpoint relayed files go to (default: the default endpoint).
    #[arg(long, env = "RELAY_ENDPOINT", global = true)]
    pub relay_endpoint: Option<String>,

    /// Shared clamd for apps: address for the clamd-protocol listener (off when unset). Keep it on a private network.
    #[arg(long, env = "APP_CLAMD_LISTEN", global = true)]
    pub app_clamd_listen: Option<SocketAddr>,

    /// Shared clamd for apps: connections open at once from all apps together.
    #[arg(
        long,
        env = "APP_CLAMD_MAX_CONNECTIONS",
        default_value_t = 32,
        value_parser = clap::value_parser!(u32).range(1..=1024),
        global = true
    )]
    pub app_clamd_max_connections: u32,

    /// Shared clamd for apps: name of the clamd endpoint app files go to (default: the default endpoint).
    #[arg(long, env = "APP_CLAMD_ENDPOINT", global = true)]
    pub app_clamd_endpoint: Option<String>,

    /// Shared clamd for apps: days without a request before an app shows as silent; 0 never warns.
    #[arg(
        long,
        env = "APP_CLAMD_SILENT_DAYS",
        default_value_t = 7,
        value_parser = clap::value_parser!(u64).range(0..=365),
        global = true
    )]
    pub app_clamd_silent_days: u64,

    /// Forward audit events to syslog (RFC 5424): udp://host:514, tcp://host:514 or tls://host:6514.
    #[arg(long, env = "AUDIT_SYSLOG_URL", global = true)]
    pub audit_syslog_url: Option<String>,

    /// PEM CA certificate(s) for a tls:// syslog URL; when set, only these are trusted.
    #[arg(long, env = "AUDIT_SYSLOG_CA_FILE", global = true)]
    pub audit_syslog_ca_file: Option<std::path::PathBuf>,

    /// Forward audit events as OTLP/HTTP JSON logs, e.g. https://collector:4318/v1/logs.
    #[arg(long, env = "AUDIT_OTLP_URL", hide_env_values = true, global = true)]
    pub audit_otlp_url: Option<String>,

    /// File holding a bearer token sent to AUDIT_OTLP_URL.
    #[arg(long, env = "AUDIT_OTLP_TOKEN_FILE", global = true)]
    pub audit_otlp_token_file: Option<std::path::PathBuf>,
    /// Extra signatures: clamd's database folder as this server sees it (a shared volume); off when unset.
    #[arg(long, env = "SIGNATURES_DIR", global = true)]
    pub signatures_dir: Option<std::path::PathBuf>,

    /// Extra signatures: name of the clamd endpoint that reads SIGNATURES_DIR (default: the default endpoint).
    #[arg(long, env = "SIGNATURES_ENDPOINT", global = true)]
    pub signatures_endpoint: Option<String>,

    /// Extra signatures: largest signature file, in MiB, downloaded or uploaded.
    #[arg(
        long,
        env = "SIGNATURES_MAX_MB",
        default_value_t = 32,
        value_parser = clap::value_parser!(u64).range(1..=256),
        global = true
    )]
    pub signatures_max_mb: u64,

    /// Extra signatures: hours between downloads of each set that comes from a URL.
    #[arg(
        long,
        env = "SIGNATURES_UPDATE_HOURS",
        default_value_t = 24,
        value_parser = clap::value_parser!(u64).range(1..=168),
        global = true
    )]
    pub signatures_update_hours: u64,

    /// Extra signatures: days a set may fail to update before Protection status shows it.
    #[arg(
        long,
        env = "SIGNATURES_STALE_DAYS",
        default_value_t = 3,
        value_parser = clap::value_parser!(u64).range(1..=90),
        global = true
    )]
    pub signatures_stale_days: u64,

    /// Extra signatures: seconds clamd may take to load new signatures before the previous ones are put back.
    #[arg(
        long,
        env = "SIGNATURES_RELOAD_SECS",
        default_value_t = 300,
        value_parser = clap::value_parser!(u64).range(10..=3600),
        global = true
    )]
    pub signatures_reload_secs: u64,

    /// Agent mode: this host's clamd database folder; set it to install the extra signatures enabled on the server here too.
    #[arg(long, env = "AGENT_SIGNATURES_DIR", global = true)]
    pub agent_signatures_dir: Option<std::path::PathBuf>,

    /// Agent mode: longest random wait (seconds) before fetching new extra signatures; for tests.
    #[arg(
        long,
        hide = true,
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(0..=600),
        global = true
    )]
    pub agent_signatures_jitter_secs: u64,
}

/// A comma-separated list of TCP/UDP ports; empty is an empty list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ports(pub Vec<u16>);

/// Parse `22, 2222`; a word or 0 is an error, so a typo fails the start instead of protecting nothing.
pub fn parse_ports(s: &str) -> Result<Ports, String> {
    let mut v = Vec::new();
    for p in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match p.parse::<u16>() {
            Ok(n) if n > 0 => v.push(n),
            _ => return Err(format!("{p:?} is not a port (1 to 65535)")),
        }
    }
    Ok(Ports(v))
}

/// The default SQLite file in DATA_DIR, and its name before the rename to Palisade.
const DB_FILE: &str = "palisade.db";
const LEGACY_DB_FILE: &str = "clamv-webui.db";

/// Written before the sidecars move and removed after the main file has, so a
/// restart can tell an interrupted adoption from leftovers of an older palisade.db.
const ADOPT_MARKER: &str = "palisade.db-adopting";

/// Rename `clamv-webui.db` (and its -wal and -shm files) to `palisade.db` in `dir`
/// when only the old database exists. The sidecars move first and the main file
/// last, each with an atomic rename, so an interrupted start retries cleanly: the
/// old main file, the one that decides, stays until everything else has moved.
///
/// A `palisade.db-wal` or `-shm` with no `palisade.db` and no adoption under way
/// belongs to some other, deleted database: SQLite would replay it into the old
/// one. Such files are renamed aside (`<name>.stale-<ms>`) first and returned.
/// Returns None when nothing was adopted.
pub fn adopt_legacy_db(dir: &std::path::Path) -> std::io::Result<Option<Vec<std::path::PathBuf>>> {
    let new = dir.join(DB_FILE);
    let old = dir.join(LEGACY_DB_FILE);
    let marker = dir.join(ADOPT_MARKER);
    if new.symlink_metadata().is_ok() {
        if marker.symlink_metadata().is_ok() {
            // The main file moved last; only the marker was left.
            std::fs::remove_file(&marker)?;
        }
        return Ok(None);
    }
    if !old.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Ok(None);
    }
    let sync_dir = || std::fs::File::open(dir).and_then(|d| d.sync_all());
    let mut set_aside = Vec::new();
    if marker.symlink_metadata().is_err() {
        let stamp = crate::db::now_ms();
        for ext in ["-wal", "-shm"] {
            let stale = dir.join(format!("{DB_FILE}{ext}"));
            if stale.symlink_metadata().is_ok() {
                let to = dir.join(format!("{DB_FILE}{ext}.stale-{stamp}"));
                std::fs::rename(&stale, &to)?;
                set_aside.push(to);
            }
        }
        std::fs::File::create(&marker)?.sync_all()?;
        sync_dir()?;
    }
    for ext in ["-wal", "-shm"] {
        let from = dir.join(format!("{LEGACY_DB_FILE}{ext}"));
        if from.symlink_metadata().is_ok() {
            std::fs::rename(&from, dir.join(format!("{DB_FILE}{ext}")))?;
        }
    }
    std::fs::rename(&old, &new)?;
    sync_dir()?;
    std::fs::remove_file(&marker)?;
    Ok(Some(set_aside))
}

impl Config {
    /// Resolve the database URL without ever logging it.
    pub fn database_url(&self) -> anyhow::Result<String> {
        if let Some(path) = &self.database_url_file {
            let raw = read_setting_file("DATABASE_URL_FILE", path)?;
            return Ok(raw.trim().to_owned());
        }
        if let Some(url) = &self.database_url {
            return Ok(url.clone());
        }
        Ok(format!(
            "sqlite://{}",
            self.data_dir.join(DB_FILE).display()
        ))
    }

    /// Upgrades from before the rename: with the default database, adopt
    /// DATA_DIR/clamv-webui.db as palisade.db when only the old file is there.
    /// Returns what it set aside when it did. Never touches an existing palisade.db.
    pub fn adopt_legacy_database(&self) -> std::io::Result<Option<Vec<std::path::PathBuf>>> {
        if self.database_url.is_some() || self.database_url_file.is_some() {
            return Ok(None);
        }
        adopt_legacy_db(&self.data_dir)
    }

    /// The clamd scan timeout as a duration.
    pub fn clamd_scan_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.clamd_scan_timeout_minutes.saturating_mul(60))
    }

    /// How long scans wait for an unreachable clamd before failing.
    pub fn clamd_retry_max(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.clamd_retry_max_minutes.saturating_mul(60))
    }

    /// `CLAMD_MAX_FILE_MB` in bytes.
    pub fn clamd_max_file(&self) -> Option<u64> {
        self.clamd_max_file_mb
            .filter(|n| *n > 0)
            .map(|n| n.saturating_mul(1024 * 1024))
    }

    /// The scrape token, if one is configured and non-empty.
    pub fn agent_token(&self) -> Option<String> {
        let raw = match &self.agent_token_file {
            Some(p) => std::fs::read_to_string(p).ok()?,
            None => self.agent_token.clone()?,
        };
        let t = raw.trim();
        (!t.is_empty()).then(|| t.to_owned())
    }

    pub fn metrics_token(&self) -> Option<String> {
        let raw = match &self.metrics_token_file {
            Some(p) => std::fs::read_to_string(p).ok()?,
            None => self.metrics_token.clone()?,
        };
        let t = raw.trim();
        (!t.is_empty()).then(|| t.to_owned())
    }

    /// The first admin password from BOOTSTRAP_ADMIN_PASSWORD_FILE or BOOTSTRAP_ADMIN_PASSWORD.
    /// An empty file counts as unset, so a random one is generated.
    pub fn bootstrap_admin_password(&self) -> anyhow::Result<Option<String>> {
        let raw = match &self.bootstrap_admin_password_file {
            Some(p) => read_setting_file("BOOTSTRAP_ADMIN_PASSWORD_FILE", p)?,
            None => match &self.bootstrap_admin_password {
                Some(p) => p.clone(),
                None => return Ok(None),
            },
        };
        let t = raw.trim();
        Ok((!t.is_empty()).then(|| t.to_owned()))
    }

    /// SCAN_ROOTS entries that will not work, each with how to fix it. Missing roots are not
    /// fatal: path scans inside them fail until the folder is mounted.
    /// A relative QUARANTINE_NEVER entry would protect nothing, so it stops the start.
    pub fn check_quarantine_never(&self) -> anyhow::Result<()> {
        if let Some(p) = self
            .quarantine_never
            .iter()
            .find(|p| !p.as_os_str().is_empty() && !p.is_absolute())
        {
            anyhow::bail!(
                "QUARANTINE_NEVER entry {} is not an absolute path; write it as it appears inside the container, e.g. /scan/photos",
                p.display()
            );
        }
        Ok(())
    }

    pub fn scan_root_problems(&self) -> Vec<String> {
        self.scan_roots
            .iter()
            .filter(|r| !r.as_os_str().is_empty())
            .filter_map(|r| {
                let fix = match std::fs::read_dir(r) {
                    Ok(_) => return None,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        "mount a folder there (e.g. ./scan:/scan:ro) or remove it from SCAN_ROOTS"
                            .to_owned()
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => format!(
                        "let uid {} read it, e.g. on the host: chmod o+rx <folder>",
                        run_as()
                    ),
                    Err(_) => "it must be a folder; fix SCAN_ROOTS".to_owned(),
                };
                Some(format!(
                    "SCAN_ROOTS entry {} cannot be read; {fix}",
                    r.display()
                ))
            })
            .collect()
    }

    pub fn session_idle_ms(&self) -> i64 {
        i64::from(self.session_idle_minutes.max(1)) * 60_000
    }

    pub fn session_max_ms(&self) -> i64 {
        i64::from(self.session_max_hours.max(1)) * 3_600_000
    }

    /// Lifetime of a session from SSO or LDAP: the shorter of the two limits.
    pub fn external_session_ms(&self) -> i64 {
        (i64::from(self.sso_session_minutes.max(5)) * 60_000).min(self.session_max_ms())
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_self_signed || self.tls_cert_file.is_some()
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }
}

/// Read a `*_FILE` setting; the error says how to fix the usual causes.
pub fn read_setting_file(var: &str, path: &std::path::Path) -> anyhow::Result<String> {
    std::fs::read_to_string(path).map_err(|e| {
        let fix = match e.kind() {
            std::io::ErrorKind::NotFound => {
                "mount the file into the container at that path, or correct the path".to_owned()
            }
            std::io::ErrorKind::PermissionDenied => format!(
                "on the host run: sudo chown {} <file> (keep it chmod 600)",
                run_as()
            ),
            _ => "it must be a readable file".to_owned(),
        };
        anyhow::anyhow!("cannot read {var} {} ({e}); {fix}", path.display())
    })
}

/// `uid:gid` this process runs as, for chown hints.
pub fn run_as() -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata("/proc/self") {
            return format!("{}:{}", m.uid(), m.gid());
        }
    }
    "10001:10001".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(args: &[&str]) -> Config {
        let mut all = vec!["palisade"];
        all.extend_from_slice(args);
        Cli::try_parse_from(all).expect("parse").config
    }

    fn temp(name: &str) -> std::path::PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        std::env::temp_dir().join(format!("palisade-cfg-{name}-{}", crate::db::new_id()))
    }

    #[test]
    fn protected_ports_parse_strictly() {
        assert_eq!(cfg(&[]).agent_firewall_protect, Ports::default());
        assert_eq!(
            cfg(&["--agent-firewall-protect", " 8443, 2222 ,"]).agent_firewall_protect,
            Ports(vec![8443, 2222])
        );
        assert!(Cli::try_parse_from(["palisade", "--agent-firewall-protect", "ssh"]).is_err());
        assert!(Cli::try_parse_from(["palisade", "--agent-firewall-protect", "0"]).is_err());
    }

    #[test]
    fn the_pre_rename_database_is_adopted_once() {
        let d = temp("adopt");
        std::fs::create_dir_all(&d).expect("dir");
        let c = cfg(&["--data-dir", d.to_str().expect("utf8")]);
        assert!(c.adopt_legacy_database().expect("nothing there").is_none());
        std::fs::write(d.join("clamv-webui.db"), b"old").expect("db");
        std::fs::write(d.join("clamv-webui.db-wal"), b"wal").expect("wal");
        assert_eq!(c.adopt_legacy_database().expect("adopt"), Some(vec![]));
        assert_eq!(std::fs::read(d.join("palisade.db")).expect("db"), b"old");
        assert_eq!(
            std::fs::read(d.join("palisade.db-wal")).expect("wal"),
            b"wal"
        );
        assert!(!d.join("clamv-webui.db").exists() && !d.join("palisade.db-shm").exists());
        assert!(!d.join("palisade.db-adopting").exists());
        // An existing palisade.db always wins; the old file is left alone.
        std::fs::write(d.join("clamv-webui.db"), b"stale").expect("db");
        assert!(c.adopt_legacy_database().expect("kept").is_none());
        assert_eq!(std::fs::read(d.join("palisade.db")).expect("db"), b"old");
        assert!(d.join("clamv-webui.db").exists());
        // A configured DATABASE_URL is never second-guessed.
        std::fs::remove_file(d.join("palisade.db")).expect("rm");
        let other = cfg(&[
            "--data-dir",
            d.to_str().expect("utf8"),
            "--database-url",
            "sqlite::memory:",
        ]);
        assert!(
            other
                .adopt_legacy_database()
                .expect("explicit url")
                .is_none()
        );
        assert!(d.join("clamv-webui.db").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn stale_sidecars_never_meet_the_adopted_database() {
        let d = temp("adopt-stale");
        std::fs::create_dir_all(&d).expect("dir");
        // A deleted palisade.db left its WAL behind; the old database has none.
        std::fs::write(d.join("clamv-webui.db"), b"old").expect("db");
        std::fs::write(d.join("palisade.db-wal"), b"stale wal").expect("wal");
        std::fs::write(d.join("palisade.db-shm"), b"stale shm").expect("shm");
        let aside = adopt_legacy_db(&d).expect("adopt").expect("adopted");
        assert_eq!(aside.len(), 2, "{aside:?}");
        assert_eq!(std::fs::read(d.join("palisade.db")).expect("db"), b"old");
        assert!(!d.join("palisade.db-wal").exists() && !d.join("palisade.db-shm").exists());
        for p in &aside {
            assert!(p.to_string_lossy().contains(".stale-"), "{p:?}");
            assert!(std::fs::read(p).expect("kept").starts_with(b"stale"));
        }
        let _ = std::fs::remove_dir_all(&d);

        // An adoption cut short after its sidecars moved keeps them on the next start.
        let d = temp("adopt-resume");
        std::fs::create_dir_all(&d).expect("dir");
        std::fs::write(d.join("clamv-webui.db"), b"old").expect("db");
        std::fs::write(d.join("palisade.db-wal"), b"moved wal").expect("wal");
        std::fs::write(d.join("palisade.db-adopting"), b"").expect("marker");
        assert_eq!(adopt_legacy_db(&d).expect("adopt"), Some(vec![]));
        assert_eq!(
            std::fs::read(d.join("palisade.db-wal")).expect("wal"),
            b"moved wal"
        );
        assert!(!d.join("palisade.db-adopting").exists());
        // A marker left after the main file moved is cleared.
        std::fs::write(d.join("palisade.db-adopting"), b"").expect("marker");
        assert!(adopt_legacy_db(&d).expect("done").is_none());
        assert!(!d.join("palisade.db-adopting").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bare_minimum_defaults_need_no_settings() {
        let c = cfg(&[]);
        assert_eq!(c.clamd_endpoint.to_string(), "tcp://clamav:3310");
        assert!(c.clamd_host_allowlist.is_empty());
        assert_eq!(c.clamd_max_stream_mb, 1024);
        assert!(!c.tls_enabled(), "HTTPS stays opt-in");
        assert!(!c.agent_allow_plaintext, "plaintext agents stay refused");
        assert!(c.bootstrap_admin_password().expect("pw").is_none());
    }

    #[test]
    fn bootstrap_password_file_wins_and_is_trimmed() {
        let f = temp("bootstrap");
        std::fs::write(&f, "  from-the-file-123\n").expect("write");
        let p = f.to_str().expect("utf8");
        let c = cfg(&[
            "--bootstrap-admin-password",
            "from-the-flag-123",
            "--bootstrap-admin-password-file",
            p,
        ]);
        assert_eq!(
            c.bootstrap_admin_password().expect("pw").as_deref(),
            Some("from-the-file-123")
        );
        std::fs::write(&f, "\n").expect("write");
        assert!(
            c.bootstrap_admin_password().expect("pw").is_none(),
            "empty file"
        );
        std::fs::remove_file(&f).expect("rm");
        let e = c
            .bootstrap_admin_password()
            .expect_err("missing")
            .to_string();
        assert!(e.contains("BOOTSTRAP_ADMIN_PASSWORD_FILE"), "{e}");
        assert!(e.contains("mount the file"), "{e}");
        let c = cfg(&["--bootstrap-admin-password", "from-the-flag-123"]);
        assert_eq!(
            c.bootstrap_admin_password().expect("pw").as_deref(),
            Some("from-the-flag-123")
        );
    }

    #[test]
    fn unreadable_secret_files_say_how_to_fix() {
        let e = read_setting_file("METRICS_TOKEN_FILE", std::path::Path::new("/nonexistent/x"))
            .expect_err("missing")
            .to_string();
        assert!(
            e.starts_with("cannot read METRICS_TOKEN_FILE /nonexistent/x"),
            "{e}"
        );
        assert!(e.contains("mount the file"), "{e}");
        let e = cfg(&["--database-url-file", "/nonexistent/db"])
            .database_url()
            .expect_err("missing")
            .to_string();
        assert!(e.contains("DATABASE_URL_FILE"), "{e}");
    }

    #[test]
    fn missing_scan_roots_are_reported_not_fatal() {
        let ok = temp("root");
        std::fs::create_dir_all(&ok).expect("mkdir");
        let file = temp("file");
        std::fs::write(&file, b"").expect("write");
        let roots = format!(
            "{},/nonexistent/palisade-scan,{}",
            ok.display(),
            file.display()
        );
        let problems = cfg(&["--scan-roots", &roots]).scan_root_problems();
        assert_eq!(problems.len(), 2, "{problems:?}");
        assert!(problems[0].contains("/nonexistent/palisade-scan"));
        assert!(problems[0].contains("mount a folder there"));
        assert!(problems[1].contains("must be a folder"));
        assert!(cfg(&[]).scan_root_problems().is_empty());
        let _ = std::fs::remove_dir_all(&ok);
        let _ = std::fs::remove_file(&file);
    }
}
