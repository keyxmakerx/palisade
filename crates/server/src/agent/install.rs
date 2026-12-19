//! `palisade agent enroll` and `palisade agent install`: set an agent up without Docker.
//!
//! `install` only writes files (under `--prefix`, `/` by default): the settings in
//! /etc/palisade-agent/agent.env, and a systemd unit, an OpenRC script or, for any
//! other supervisor, the exact command to run. It never starts services itself.
//! Files that already hold something else are left alone unless `--force` is given.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use crate::config::{AgentAction, Config, EnrollArgs, InitSystem, InstallArgs};

use super::client::{
    EnrollFiles, EnrollPlan, enroll_to_files, host_id, host_name, host_secret, read_code,
};

/// Settings folder on the host.
pub const ETC: &str = "/etc/palisade-agent";
/// State folder (queue of unsent results).
pub const STATE: &str = "/var/lib/palisade-agent";
/// The service and user name.
pub const SERVICE: &str = "palisade-agent";
/// systemd's name for the CPU this binary runs on. Not `native`, which is systemd's own: on a
/// 32-bit OS with a 64-bit kernel (Raspberry Pi OS) that would block every call this binary makes.
pub const SYSTEMD_ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else if cfg!(target_arch = "x86_64") {
    "x86-64"
} else if cfg!(target_arch = "arm") {
    "arm"
} else {
    "native"
};
/// Loopback port for the agent's health check, out of the way of common services.
const HEALTH_ADDR: &str = "127.0.0.1:18080";

pub async fn main(cfg: Config, action: AgentAction) -> ExitCode {
    let r = match action {
        AgentAction::Enroll(a) => enroll_cmd(&cfg, &a).await,
        AgentAction::Install(a) => install_cmd(&a).await,
    };
    match r {
        Ok(lines) => {
            for l in lines {
                println!("{l}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

/// What `enroll` tells the operator; never the token or the code.
fn enrolled_lines(
    got: &super::client::Enrolled,
    files: &EnrollFiles,
    code_file: &Path,
) -> Vec<String> {
    let mut out = vec![
        format!("Enrolled as {} (agent {}).", got.name, got.agent_id),
        format!("Token written to {} (mode 0600).", files.token.display()),
    ];
    if got.fingerprint.is_some() {
        out.push(format!(
            "Server certificate fingerprint saved to {}; point AGENT_SERVER_FINGERPRINT_FILE at it.",
            files.fingerprint.display()
        ));
    }
    if let Some(a) = &got.allow {
        out.push(format!(
            "The server suggests AGENT_ALLOW={a}; this host decides."
        ));
    }
    if code_file.as_os_str() != "-" {
        out.push(format!(
            "The code file {} is no longer needed; delete it.",
            code_file.display()
        ));
    }
    out
}

async fn enroll_cmd(cfg: &Config, a: &EnrollArgs) -> anyhow::Result<Vec<String>> {
    let Some(server) = a.server.clone().or_else(|| cfg.agent_server_url.clone()) else {
        anyhow::bail!("give --server https://SERVER:8080 (the address from Hosts > Agents)");
    };
    let Some(code_file) = a
        .code_file
        .clone()
        .or_else(|| cfg.agent_enroll_code_file.clone())
    else {
        anyhow::bail!(
            "give --code-file FILE with the enrollment code, or --code-file - to read it from stdin"
        );
    };
    let token = a
        .token_file
        .clone()
        .or_else(|| cfg.agent_token_file.clone())
        .unwrap_or_else(|| cfg.data_dir.join("agent_token"));
    let files = EnrollFiles {
        fingerprint: a
            .fingerprint_file
            .clone()
            .or_else(|| cfg.agent_server_fingerprint_file.clone())
            .unwrap_or_else(|| token.with_file_name("server_fingerprint")),
        token,
        fingerprint_mode: 0o644,
    };
    if !a.force && file_has_text(&files.token) {
        anyhow::bail!(
            "{} already holds a token: this host is enrolled. Use --force to enroll again and replace it",
            files.token.display()
        );
    }
    let plan = EnrollPlan {
        server,
        code: read_code(&code_file)?,
        name: a
            .name
            .clone()
            .or_else(|| cfg.agent_name.clone())
            .or_else(host_name),
        host_id: host_id(&parent(&files.token), Path::new("/etc/machine-id"))?,
        host_secret: Some(host_secret(&parent(&files.token))?),
        force: a.force,
        pin: None,
        ca_file: cfg.agent_ca_file.clone(),
        allow_plaintext: cfg.agent_allow_plaintext,
    };
    let got = enroll_to_files(&plan, &files, false).await?;
    Ok(enrolled_lines(&got, &files, &code_file))
}

fn file_has_text(p: &Path) -> bool {
    std::fs::read_to_string(p).is_ok_and(|s| !s.trim().is_empty())
}

fn parent(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// `path` (absolute, as on the host) placed under `prefix`.
pub fn under(prefix: &Path, path: &str) -> PathBuf {
    prefix.join(path.trim_start_matches('/'))
}

/// systemd when it runs the host, else OpenRC when present, else none.
pub fn detect_init(prefix: &Path) -> InitSystem {
    if under(prefix, "/run/systemd/system").is_dir() {
        InitSystem::Systemd
    } else if under(prefix, "/run/openrc").is_dir() || under(prefix, "/sbin/openrc-run").exists() {
        InitSystem::Openrc
    } else {
        InitSystem::None
    }
}

/// The distribution family from /etc/os-release: debian, fedora, alpine, arch, or other.
pub fn distro(prefix: &Path) -> &'static str {
    let text = std::fs::read_to_string(under(prefix, "/etc/os-release")).unwrap_or_default();
    let mut ids = String::new();
    for l in text.lines() {
        if let Some(v) = l.strip_prefix("ID=").or_else(|| l.strip_prefix("ID_LIKE=")) {
            ids.push(' ');
            ids.push_str(&v.trim_matches('"').to_ascii_lowercase());
        }
    }
    let has = |w: &str| ids.split_whitespace().any(|i| i == w);
    if has("debian") || has("ubuntu") {
        "debian"
    } else if has("fedora") || has("rhel") || has("centos") {
        "fedora"
    } else if has("alpine") {
        "alpine"
    } else if has("arch") {
        "arch"
    } else {
        "other"
    }
}

/// Where the distribution's clamd package listens by default.
pub fn default_clamd(distro: &str) -> &'static str {
    match distro {
        "debian" | "arch" => "unix:///run/clamav/clamd.ctl",
        "fedora" => "unix:///run/clamd.scan/clamd.sock",
        "alpine" => "unix:///run/clamav/clamd.sock",
        _ => "tcp://127.0.0.1:3310",
    }
}

/// Values go into a file that both systemd and a POSIX shell read: no quotes, spaces or `$`.
fn plain(what: &str, v: &str) -> anyhow::Result<String> {
    if v.is_empty()
        || v.len() > 1024
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-:,[]~@+=".contains(c))
    {
        anyhow::bail!(
            "{what} {v:?} has characters this installer does not write; use letters, digits and / . _ - : , only"
        );
    }
    Ok(v.to_owned())
}

/// True for a folder the systemd unit replaces with the service's own private copy
/// (PrivateTmp, PrivateDevices), where the agent would see nothing of the host.
pub fn private_under_systemd(root: &str) -> bool {
    ["/tmp", "/var/tmp", "/dev"]
        .iter()
        .any(|d| Path::new(root).starts_with(d))
}

/// Everything the files are made from, checked.
pub struct Plan {
    pub init: InitSystem,
    pub distro: &'static str,
    pub server: String,
    pub roots: Vec<String>,
    pub clamd: String,
    pub allow: String,
    pub bin: String,
    /// No clamd here: files go to the server's clamd (AGENT_RELAY).
    pub relay: bool,
    /// Relay with read access to every file (CAP_DAC_READ_SEARCH): the agent reads files itself.
    pub read_all: bool,
    /// The host's systemd version (`systemctl --version`); None when unknown, which
    /// gets the unit that works on every version.
    pub systemd_version: Option<u32>,
    /// With --refresh-updates: the fixed command that refreshes the package index.
    pub refresh: Option<String>,
    /// With --require-signed-jobs: jobs that run only with a signed approval.
    pub signing: Option<SigningPlan>,
}

/// What --require-signed-jobs writes: the trusted keys and the settings that use them.
#[derive(Debug, Clone)]
pub struct SigningPlan {
    /// The trusted keys file as given (public keys only), checked.
    pub keys: String,
    pub origin: Option<String>,
    pub kinds: Option<String>,
}

impl SigningPlan {
    fn new(a: &InstallArgs) -> anyhow::Result<Option<Self>> {
        let Some(file) = &a.require_signed_jobs else {
            return Ok(None);
        };
        let keys = std::fs::read_to_string(file)
            .map_err(|e| anyhow::anyhow!("--require-signed-jobs {}: {e}", file.display()))?;
        let parsed = super::approval::parse_trusted(&keys)
            .map_err(|e| anyhow::anyhow!("--require-signed-jobs {}: {e}", file.display()))?;
        let passkeys = parsed
            .iter()
            .any(|k| matches!(k, super::approval::TrustedKey::Passkey { .. }));
        let url = a
            .approval_origin
            .as_deref()
            .map(url::Url::parse)
            .transpose()
            .map_err(|_| {
                anyhow::anyhow!(
                    "--approval-origin must be an address like https://palisade.example.com"
                )
            })?;
        let origin = match &url {
            Some(u) => {
                let (o, _) = super::approval::origin_parts(u).map_err(|e| anyhow::anyhow!(e))?;
                Some(plain("--approval-origin", &o)?)
            }
            None => None,
        };
        // The agent checks all this again when it starts; failing here writes nothing.
        let kinds = match &a.signed {
            Some(k) => {
                let set = super::policy::parse(std::slice::from_ref(k))
                    .map_err(|e| anyhow::anyhow!("--signed: {e}"))?;
                if set.is_empty() {
                    anyhow::bail!("--signed names no action");
                }
                Some(plain("--signed", k.trim())?)
            }
            None => None,
        };
        super::approval::Signing::new(
            std::collections::BTreeSet::new(),
            parsed,
            url.as_ref(),
            "",
            None,
        )
        .map_err(|e| {
            anyhow::anyhow!(
                "--require-signed-jobs: {}",
                if passkeys && origin.is_none() {
                    "the file lists a passkey: add --approval-origin with the address users open Palisade at".to_owned()
                } else {
                    e
                }
            )
        })?;
        Ok(Some(Self {
            keys,
            origin,
            kinds,
        }))
    }
}

/// The daily index refresh (--refresh-updates): systemd units, or an OpenRC cron script.
pub const REFRESH: &str = "palisade-refresh-updates";

/// The command that refreshes `m`'s package index and nothing else, run as root.
/// pacman is refused: `pacman -Sy` without upgrading leaves a partial upgrade behind.
pub fn refresh_command(m: crate::updates::Manager, bin: &str) -> anyhow::Result<String> {
    use crate::updates::Manager;
    let args = match m {
        Manager::Apt => "-q -q update",
        Manager::Dnf | Manager::Yum => "-q makecache",
        Manager::Zypper => "--non-interactive --quiet refresh",
        Manager::Apk => "-q update",
        Manager::Xbps => "-S",
        Manager::Pacman => anyhow::bail!(
            "--refresh-updates: refreshing pacman's index alone (pacman -Sy) invites partial upgrades, so Palisade will not; run checkupdates (pacman-contrib) or full upgrades yourself"
        ),
    };
    Ok(format!("{bin} {args}"))
}

/// The folder of [`crate::updates::REFRESH_STAMP`].
fn stamp_dir() -> &'static str {
    crate::updates::REFRESH_STAMP
        .rsplit_once('/')
        .map_or("/", |(d, _)| d)
}

/// systemd's `OOMPolicy=` arrived in 243.
pub const OOM_POLICY_SINCE: u32 = 243;

/// systemd's credentials (`LoadCredential=`, `%d`) arrived in 247.
pub const CREDENTIALS_SINCE: u32 = 247;

/// The version from the first line of `systemctl --version` ("systemd 245 (245.4-4ubuntu3)").
pub fn parse_systemd_version(out: &str) -> Option<u32> {
    let mut w = out.lines().next()?.split_whitespace();
    (w.next()? == "systemd").then_some(())?;
    w.next()?.parse().ok()
}

/// Ask the running host's systemd for its version; only when installing into `/`.
fn detect_systemd_version(prefix: &Path) -> Option<u32> {
    if prefix != Path::new("/") {
        return None;
    }
    let out = std::process::Command::new("systemctl")
        .arg("--version")
        .output()
        .ok()?;
    parse_systemd_version(&String::from_utf8_lossy(&out.stdout))
}

/// Why `bin` is no place for a binary root's service manager runs, if it is not.
/// `meta` is the file's (owner uid, mode) and its folder's mode, when known.
pub fn bin_problem(bin: &str, meta: Option<(u32, u32, u32)>) -> Option<String> {
    const UNSAFE: [&str; 6] = [
        "/tmp/",
        "/var/tmp/",
        "/dev/shm/",
        "/home/",
        "/root/",
        "/run/user/",
    ];
    if let Some(d) = UNSAFE.iter().find(|d| bin.starts_with(**d)) {
        return Some(format!(
            "--bin {bin} is under {d}, where other users or cleanup jobs can change it; copy the binary to /usr/local/bin (root-owned, mode 0755) and use --bin /usr/local/bin/palisade"
        ));
    }
    let (uid, mode, dir_mode) = meta?;
    if uid != 0 {
        return Some(format!(
            "--bin {bin} is not owned by root, so its owner could change what the service runs; sudo install -o root -g root -m 0755 it to /usr/local/bin/palisade"
        ));
    }
    if mode & 0o022 != 0 {
        return Some(format!(
            "--bin {bin} can be written by its group or by anyone; sudo chmod 0755 it, or install it to /usr/local/bin"
        ));
    }
    if dir_mode & 0o002 != 0 {
        return Some(format!(
            "--bin {bin} is in a folder anyone can write to; install it to /usr/local/bin"
        ));
    }
    None
}

/// The binary's owner and mode, and its folder's mode, on this host.
fn bin_meta(p: &Path) -> anyhow::Result<(u32, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(p).map_err(|e| anyhow::anyhow!("--bin {}: {e}", p.display()))?;
    let d =
        std::fs::metadata(parent(p)).map_err(|e| anyhow::anyhow!("--bin {}: {e}", p.display()))?;
    Ok((m.uid(), m.mode(), d.mode()))
}

impl Plan {
    pub fn new(a: &InstallArgs) -> anyhow::Result<Self> {
        let init = match a.init {
            InitSystem::Auto => detect_init(&a.prefix),
            i => i,
        };
        let distro = distro(&a.prefix);
        let s = &a.server;
        if !matches!(s.scheme(), "http" | "https")
            || s.host().is_none()
            || !s.username().is_empty()
            || s.password().is_some()
            || s.query().is_some()
        {
            anyhow::bail!("--server must be an https:// address like https://192.168.1.10:8080");
        }
        if s.scheme() == "http" {
            anyhow::bail!(
                "--server is plain http://: the token would travel unencrypted. Turn on HTTPS on the server (TLS_SELF_SIGNED=true); on a private VPN set AGENT_ALLOW_PLAINTEXT=true in agent.env yourself"
            );
        }
        let server = plain("--server", s.as_str().trim_end_matches('/'))?;
        let mut roots = Vec::new();
        for r in &a.roots {
            let t = r.to_string_lossy();
            let t = t.trim_end_matches('/');
            if !r.is_absolute() || t.is_empty() || t.split('/').any(|p| p == "..") {
                anyhow::bail!("--roots entries must be absolute folders, like /srv/media");
            }
            roots.push(plain("--roots entry", t)?);
        }
        if roots.is_empty() {
            anyhow::bail!("give --roots with the folders this agent may scan");
        }
        if init == InitSystem::Systemd
            && let Some(r) = roots.iter().find(|r| private_under_systemd(r))
        {
            anyhow::bail!(
                "--roots {r}: the systemd unit gives the agent its own private /tmp, /var/tmp and /dev, so it would see an empty folder there and scan nothing. Scan it with --init none under another supervisor, or with the Docker agent"
            );
        }
        let clamd = match &a.clamd {
            Some(e) => e.to_string(),
            None => default_clamd(distro).to_owned(),
        };
        let clamd = plain("--clamd", &clamd)?;
        super::policy::parse(std::slice::from_ref(&a.allow))
            .map_err(|e| anyhow::anyhow!("--allow: {e}"))?;
        let allow = plain("--allow", a.allow.trim())?;
        let bin = match &a.bin {
            Some(b) => b.clone(),
            None => {
                // nosemgrep: rust.lang.security.current-exe, rust.lang.security.current-exe.current-exe -- the binary must be absolute and root-owned; links are resolved below
                std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/palisade"))
            }
        };
        if !bin.is_absolute() {
            anyhow::bail!("--bin must be an absolute path");
        }
        let bin = plain("--bin", &bin.to_string_lossy())?;
        // The service manager runs it as root's choice: only a root-owned, root-only file.
        let meta = if a.prefix == Path::new("/") {
            Some(bin_meta(Path::new(&bin))?)
        } else {
            None
        };
        if let Some(why) = bin_problem(&bin, meta) {
            anyhow::bail!(why);
        }
        // A link is judged by where it leads, too.
        if meta.is_some()
            && let Ok(real) = std::fs::canonicalize(&bin)
            && let Some(why) = bin_problem(&real.to_string_lossy(), Some(bin_meta(&real)?))
        {
            anyhow::bail!(why);
        }
        let refresh = if a.refresh_updates {
            if !matches!(init, InitSystem::Systemd | InitSystem::Openrc) {
                anyhow::bail!(
                    "--refresh-updates needs systemd or OpenRC; elsewhere run the package manager's index refresh daily yourself"
                );
            }
            let Some((m, bin)) = crate::updates::detect(&a.prefix) else {
                anyhow::bail!("--refresh-updates: no supported package manager found on this host");
            };
            let rel = bin.strip_prefix(&a.prefix).unwrap_or(&bin);
            let bin = plain(
                "--refresh-updates",
                &Path::new("/").join(rel).to_string_lossy(),
            )?;
            Some(refresh_command(m, &bin)?)
        } else {
            None
        };
        let signing = SigningPlan::new(a)?;
        Ok(Self {
            signing,
            refresh,
            init,
            distro,
            server,
            roots,
            clamd,
            allow,
            bin,
            relay: a.relay,
            read_all: a.relay && !a.no_read_all,
            systemd_version: match init {
                InitSystem::Systemd => detect_systemd_version(&a.prefix),
                _ => None,
            },
        })
    }

    /// Where the service reads its token: the systemd unit sets it itself,
    /// OpenRC copies it to /run for the service user, anything else reads it in place.
    fn token_path(&self) -> String {
        match self.init {
            InitSystem::Systemd => String::new(),
            InitSystem::Openrc => format!("/run/{SERVICE}/agent_token"),
            InitSystem::None | InitSystem::Auto => format!("{ETC}/agent_token"),
        }
    }

    /// /etc/palisade-agent/agent.env: settings only; the token stays in its own file.
    pub fn env_file(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(
            s,
            "# Palisade agent settings, read by the service; the token is in {ETC}/agent_token, never here."
        );
        let _ = writeln!(s, "AGENT_SERVER_URL={}", self.server);
        let _ = writeln!(s, "AGENT_SERVER_FINGERPRINT_FILE={ETC}/server_fingerprint");
        let token = self.token_path();
        if !token.is_empty() {
            let _ = writeln!(s, "AGENT_TOKEN_FILE={token}");
        }
        let _ = writeln!(s, "SCAN_ROOTS={}", self.roots.join(","));
        if self.relay {
            let _ = writeln!(
                s,
                "# No clamd here: files go over HTTPS to the server's clamd once an admin allows relay."
            );
            let _ = writeln!(s, "AGENT_RELAY=true");
        } else {
            let _ = writeln!(
                s,
                "# clamd must be able to read the same folders by the same paths."
            );
            let _ = writeln!(s, "CLAMD_ENDPOINT={}", self.clamd);
        }
        let _ = writeln!(s, "AGENT_ALLOW={}", self.allow);
        if let Some(g) = &self.signing {
            let _ = writeln!(
                s,
                "# Risky jobs run only with an approval signed by a key in this file."
            );
            let _ = writeln!(s, "AGENT_TRUSTED_KEYS_FILE={ETC}/trusted_keys");
            if let Some(k) = &g.kinds {
                let _ = writeln!(s, "AGENT_REQUIRE_SIGNED={k}");
            }
            if let Some(o) = &g.origin {
                let _ = writeln!(s, "AGENT_APPROVAL_ORIGIN={o}");
            }
        }
        let _ = writeln!(s, "DATA_DIR={STATE}");
        let _ = writeln!(s, "AGENT_QUEUE_DIR={STATE}/queue");
        let _ = writeln!(s, "LISTEN_ADDR={HEALTH_ADDR}");
        s
    }

    /// A hardened systemd unit: its own throwaway user, read-only system, the token as a
    /// credential. systemd before 247 has no credentials: there a root-run ExecStartPre
    /// copies the token into the service's own runtime folder, owned by its user.
    pub fn systemd_unit(&self) -> String {
        let token = if self.systemd_version.is_some_and(|v| v >= CREDENTIALS_SINCE) {
            format!(
                "Environment=AGENT_TOKEN_FILE=%d/agent_token\nLoadCredential=agent_token:{ETC}/agent_token\n"
            )
        } else {
            format!(
                "# systemd before 247 has no credentials: root copies the token to the service's own /run folder.\n\
                 Environment=AGENT_TOKEN_FILE=/run/{SERVICE}/agent_token\n\
                 RuntimeDirectory={SERVICE}\n\
                 RuntimeDirectoryMode=0700\n\
                 ExecStartPre=+/bin/sh -c 'umask 077 && cp {ETC}/agent_token /run/{SERVICE}/agent_token && chown --reference=/run/{SERVICE} /run/{SERVICE}/agent_token'\n"
            )
        };
        let read_only: Vec<String> = self.roots.iter().map(|r| format!("-{r}")).collect();
        let groups = if self.distro == "fedora" && self.clamd.starts_with("unix:///run/clamd.scan/")
        {
            "# clamd's socket on Fedora/RHEL belongs to this group.\nSupplementaryGroups=virusgroup\n"
        } else {
            ""
        };
        // A relay agent reads the files itself (a clamd host has clamd read them): read-only
        // access to every file, never write, or files only root can read go unscanned.
        let caps = if self.read_all {
            "# Relay: the agent reads files itself; this lets it read (never write) every file. Install with --no-read-all to drop it.\n\
             CapabilityBoundingSet=CAP_DAC_READ_SEARCH\n\
             AmbientCapabilities=CAP_DAC_READ_SEARCH\n"
        } else {
            "CapabilityBoundingSet=\nAmbientCapabilities=\n"
        };
        // A package manager the agent runs for the updates check is the first one the
        // kernel kills at MemoryMax; the agent keeps running (OOMPolicy= since 243).
        let oom = if self.systemd_version.is_some_and(|v| v < OOM_POLICY_SINCE) {
            ""
        } else {
            "OOMPolicy=continue\n"
        };
        format!(
            "# Palisade agent: scans this host's folders with the local clamd and reports to the server.
[Unit]
Description=Palisade agent
Documentation=https://github.com/keyxmakerx/palisade/blob/main/docs/AGENTS.md
Wants=network-online.target
After=network-online.target clamav-daemon.service clamd@scan.service clamd.service

[Service]
Type=simple
ExecStart={bin} agent
EnvironmentFile={ETC}/agent.env
{token}DynamicUser=yes
{groups}StateDirectory={SERVICE}
StateDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=10
MemoryMax=512M
{oom}NoNewPrivileges=yes
{caps}ProtectSystem=strict
ProtectHome=read-only
ReadOnlyPaths={read_only}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
SystemCallArchitectures={SYSTEMD_ARCH}
SystemCallFilter=@system-service
SystemCallFilter=~@privileged

[Install]
WantedBy=multi-user.target
",
            bin = self.bin,
            read_only = read_only.join(" "),
        )
    }

    /// An OpenRC script: supervised, its own user, the token copied to /run for that user.
    pub fn openrc_script(&self) -> String {
        let caps = if self.read_all {
            "# Relay: read (never write) every file; needs OpenRC 0.45 or later.\ncapabilities=\"^cap_dac_read_search\"\n"
        } else {
            ""
        };
        format!(
            "#!/sbin/openrc-run
# Palisade agent: scans this host's folders with the local clamd and reports to the server.
description=\"Palisade agent\"
supervisor=supervise-daemon
command={bin}
command_args=agent
command_user={SERVICE}:{SERVICE}
{caps}respawn_delay=10
output_logger=\"logger -t {SERVICE} -p daemon.info\"
error_logger=\"logger -t {SERVICE} -p daemon.err\"

if [ -r {ETC}/agent.env ]; then
	set -a
	. {ETC}/agent.env
	set +a
fi

depend() {{
	need net
	after clamd
}}

start_pre() {{
	checkpath --directory --owner {SERVICE}:{SERVICE} --mode 0700 {STATE} /run/{SERVICE}
	install -m 0600 -o {SERVICE} -g {SERVICE} {ETC}/agent_token /run/{SERVICE}/agent_token
}}
",
            bin = self.bin,
        )
    }

    /// The oneshot service that refreshes the package index as root: no shell, its
    /// system and home read-only, idle priority. It changes no installed package.
    pub fn refresh_service(&self, cmd: &str) -> String {
        format!(
            "# Palisade: refresh the package index only (never upgrades), so pending-update checks stay current.
[Unit]
Description=Palisade: refresh the package index
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart={cmd}
# After a successful refresh only: the agent reads this stamp's time as the index age.
ExecStartPost=/bin/mkdir -p {stamp_dir}
ExecStartPost=/bin/touch {stamp}
TimeoutStartSec=30min
Nice=19
IOSchedulingClass=idle
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictRealtime=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
",
            stamp = crate::updates::REFRESH_STAMP,
            stamp_dir = stamp_dir(),
        )
    }

    /// The daily timer for [`Self::refresh_service`].
    pub fn refresh_timer(&self) -> String {
        "# Palisade: daily package index refresh (--refresh-updates); disable it to stop.
[Unit]
Description=Palisade: refresh the package index daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
"
        .to_owned()
    }

    /// The OpenRC cron script: Alpine's crond runs /etc/periodic/daily, others /etc/cron.daily.
    pub fn refresh_cron_path(&self) -> String {
        if self.distro == "alpine" {
            format!("/etc/periodic/daily/{REFRESH}")
        } else {
            format!("/etc/cron.daily/{REFRESH}")
        }
    }

    pub fn refresh_script(&self, cmd: &str) -> String {
        format!(
            "#!/bin/sh
# Palisade: refresh the package index only (never upgrades), so pending-update checks stay current.
umask 022
nice -n 19 {cmd} >/dev/null || exit $?
# After a successful refresh only: the agent reads this stamp's time as the index age.
mkdir -p {stamp_dir} && touch {stamp}
",
            stamp = crate::updates::REFRESH_STAMP,
            stamp_dir = stamp_dir(),
        )
    }

    /// For runit, s6, supervisord or a plain shell: the exact command.
    pub fn run_command(&self) -> String {
        format!(
            "sh -c 'set -a; . {ETC}/agent.env; set +a; exec {} agent'",
            self.bin
        )
    }

    /// The files to write: (path on the host, contents, mode).
    pub fn files(&self) -> Vec<(String, String, u32)> {
        let mut f = vec![(format!("{ETC}/agent.env"), self.env_file(), 0o600)];
        if let Some(g) = &self.signing {
            // Public keys only; root-owned so the agent's own user cannot change them.
            f.push((format!("{ETC}/trusted_keys"), g.keys.clone(), 0o644));
        }
        match self.init {
            InitSystem::Systemd => f.push((
                format!("/etc/systemd/system/{SERVICE}.service"),
                self.systemd_unit(),
                0o644,
            )),
            InitSystem::Openrc => f.push((
                format!("/etc/init.d/{SERVICE}"),
                self.openrc_script(),
                0o755,
            )),
            InitSystem::None | InitSystem::Auto => {}
        }
        if let Some(cmd) = &self.refresh {
            match self.init {
                InitSystem::Systemd => {
                    f.push((
                        format!("/etc/systemd/system/{REFRESH}.service"),
                        self.refresh_service(cmd),
                        0o644,
                    ));
                    f.push((
                        format!("/etc/systemd/system/{REFRESH}.timer"),
                        self.refresh_timer(),
                        0o644,
                    ));
                }
                InitSystem::Openrc => {
                    f.push((self.refresh_cron_path(), self.refresh_script(cmd), 0o755));
                }
                InitSystem::None | InitSystem::Auto => {}
            }
        }
        f
    }
}

/// What happened to each file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    Created,
    Unchanged,
    Replaced,
}

/// Write the plan's files under `prefix`. Nothing is written if any file holds
/// something else and `force` is not set; with `force` the old file is kept as `.bak`.
pub fn write_files(
    plan: &Plan,
    prefix: &Path,
    force: bool,
) -> anyhow::Result<Vec<(String, Written)>> {
    check_files(plan, prefix, force)?;
    let files = plan.files();
    let etc = under(prefix, ETC);
    std::fs::create_dir_all(&etc)?;
    set_mode(&etc, 0o755)?;
    let mut out = Vec::new();
    for (path, body, mode) in files {
        let p = under(prefix, &path);
        let state = match std::fs::read(&p) {
            Ok(old) if old == body.as_bytes() => Written::Unchanged,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Written::Created,
            // Unreadable or different: only with --force (checked above), keeping a copy.
            _ => {
                let mut bak = p.clone().into_os_string();
                bak.push(".bak");
                std::fs::copy(&p, &bak).map_err(|e| {
                    anyhow::anyhow!("cannot keep a copy of {path} before replacing it: {e}")
                })?;
                Written::Replaced
            }
        };
        if state != Written::Unchanged {
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d)?;
            }
            super::client::write_atomic(&p, body.as_bytes(), mode)?;
        }
        set_mode(&p, mode)?;
        out.push((path, state));
    }
    Ok(out)
}

/// The dry run of `write_files`: fails, writing nothing, when a file holds something
/// else (or cannot be read) and `force` is not set. Run before enrolling, so a
/// conflict does not spend a use of the code.
pub fn check_files(plan: &Plan, prefix: &Path, force: bool) -> anyhow::Result<()> {
    let mut changed = Vec::new();
    let mut unreadable = Vec::new();
    for (path, body, _) in plan.files() {
        match std::fs::read(under(prefix, &path)) {
            Ok(old) if old == body.as_bytes() => {}
            Ok(_) => changed.push(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => unreadable.push(format!("{path} ({e})")),
        }
    }
    if !unreadable.is_empty() {
        anyhow::bail!(
            "{} cannot be read; nothing was written. Check them by hand before installing over them",
            unreadable.join(", ")
        );
    }
    if !changed.is_empty() && !force {
        anyhow::bail!(
            "{} already exist with other contents; nothing was written. Compare them, then rerun with --force to replace them (the old ones are kept as .bak)",
            changed.join(", ")
        );
    }
    Ok(())
}

fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (p, mode);
        Ok(())
    }
}

/// True if /etc/passwd under `prefix` has the service user.
fn has_user(prefix: &Path) -> bool {
    std::fs::read_to_string(under(prefix, "/etc/passwd"))
        .is_ok_and(|t| t.lines().any(|l| l.split(':').next() == Some(SERVICE)))
}

/// The commands that finish the job, for the operator to run.
pub fn next_steps(plan: &Plan, prefix: &Path, enrolled: bool) -> Vec<String> {
    let mut out = Vec::new();
    if !enrolled {
        out.push(format!(
            "Enroll first (code from Hosts > Agents, saved in a file): sudo {} agent enroll --server {} --code-file ./enroll-code --token-file {ETC}/agent_token --fingerprint-file {ETC}/server_fingerprint",
            plan.bin, plan.server
        ));
    }
    match plan.init {
        InitSystem::Systemd => {
            out.push(format!(
                "Start it: sudo systemctl daemon-reload && sudo systemctl enable --now {SERVICE}"
            ));
            out.push(format!("Logs: journalctl -u {SERVICE} -f"));
        }
        InitSystem::Openrc => {
            if !has_user(prefix) {
                out.push(if plan.distro == "alpine" {
                    format!(
                        "Add its user: sudo addgroup -S {SERVICE} && sudo adduser -S -D -H -h {STATE} -s /sbin/nologin -G {SERVICE} {SERVICE}"
                    )
                } else {
                    format!(
                        "Add its user: sudo useradd --system --home-dir {STATE} --shell /usr/sbin/nologin {SERVICE}"
                    )
                });
            }
            out.push(format!(
                "Start it: sudo rc-update add {SERVICE} default && sudo rc-service {SERVICE} start"
            ));
        }
        InitSystem::None | InitSystem::Auto => {
            out.push(format!(
                "Make its state folder: sudo mkdir -p {STATE} && sudo chown {SERVICE} {STATE} {ETC}/agent.env {ETC}/agent_token"
            ));
            out.push(format!(
                "Run this under your supervisor (runit, s6, supervisord) as the user {SERVICE}: {}",
                plan.run_command()
            ));
        }
    }
    if plan.refresh.is_some() {
        out.push(match plan.init {
            InitSystem::Systemd => format!(
                "Refresh the package index daily: sudo systemctl enable --now {REFRESH}.timer"
            ),
            _ => format!(
                "{} refreshes the package index daily once crond runs (Alpine: sudo rc-update add crond && sudo rc-service crond start).",
                plan.refresh_cron_path()
            ),
        });
    }
    if plan.relay {
        out.push(
            "Relay mode: allow relay for this agent in Hosts > Agents on the server; until then its scans are refused.".to_owned(),
        );
        if !plan.read_all || plan.init == InitSystem::None {
            out.push(format!(
                "The user {SERVICE} must be able to read {}; files it cannot read are reported as not scanned.",
                plan.roots.join(", ")
            ));
        }
    } else {
        out.push(format!(
            "clamd's own user (often clamav) must be able to read {} by the same paths.",
            plan.roots.join(", ")
        ));
    }
    out
}

async fn install_cmd(a: &InstallArgs) -> anyhow::Result<Vec<String>> {
    let plan = Plan::new(a)?;
    // Before enrolling: a file conflict must not spend a use of the code.
    check_files(&plan, &a.prefix, a.force)?;
    let mut lines = Vec::new();
    let token = under(&a.prefix, &format!("{ETC}/agent_token"));
    let mut enrolled = file_has_text(&token);
    if let Some(code_file) = &a.code_file {
        if enrolled && !a.force {
            lines.push(format!(
                "{} already holds a token; not enrolling again (use --force to replace it).",
                token.display()
            ));
        } else {
            let files = EnrollFiles {
                token: token.clone(),
                fingerprint: under(&a.prefix, &format!("{ETC}/server_fingerprint")),
                fingerprint_mode: 0o644,
            };
            let plan_e = EnrollPlan {
                server: a.server.clone(),
                code: read_code(code_file)?,
                name: a.name.clone().or_else(host_name),
                host_id: host_id(&under(&a.prefix, ETC), &under(&a.prefix, "/etc/machine-id"))?,
                host_secret: Some(host_secret(&under(&a.prefix, ETC))?),
                force: a.force,
                pin: None,
                ca_file: None,
                allow_plaintext: false,
            };
            let got = enroll_to_files(&plan_e, &files, false).await?;
            lines.extend(enrolled_lines(&got, &files, code_file));
            enrolled = true;
        }
    }
    let init = match plan.init {
        InitSystem::Systemd => "systemd",
        InitSystem::Openrc => "OpenRC",
        InitSystem::None | InitSystem::Auto => "no service manager",
    };
    lines.push(format!("Writing for {init} ({} family).", plan.distro));
    for (path, state) in write_files(&plan, &a.prefix, a.force)? {
        let what = match state {
            Written::Created => "written",
            Written::Unchanged => "unchanged",
            Written::Replaced => "replaced (old copy in .bak)",
        };
        lines.push(format!("{path}: {what}"));
    }
    lines.extend(next_steps(&plan, &a.prefix, enrolled));
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn temp_root() -> PathBuf {
        // nosemgrep: rust.lang.security.temp-dir, rust.lang.security.temp-dir.temp-dir -- test-only scratch folder with a random name
        let d = std::env::temp_dir().join(format!("palisade-install-{}", crate::db::new_id()));
        std::fs::create_dir_all(&d).expect("mkdir");
        d
    }

    fn args(root: &Path, extra: &[&str]) -> InstallArgs {
        let prefix = root.to_string_lossy().into_owned();
        let mut a = vec![
            "palisade",
            "agent",
            "install",
            "--prefix",
            prefix.as_str(),
            "--server",
            "https://nas.lan:8080",
            "--roots",
            "/srv/media,/data",
            "--bin",
            "/usr/local/bin/palisade",
        ];
        a.extend_from_slice(extra);
        match crate::config::Cli::parse_from(a).command {
            Some(crate::config::Command::Agent(crate::config::AgentArgs {
                action: Some(AgentAction::Install(i)),
            })) => i,
            _ => panic!("not an install command"),
        }
    }

    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).expect("meta").permissions().mode() & 0o777
    }

    #[test]
    fn signed_jobs_are_set_up_on_the_host() {
        use crate::auth::webauthn::testkit::SoftKey;
        let root = temp_root();
        let keys = root.join("approvers");
        let sk = SoftKey::new();
        let passkey = format!(
            "passkey {} {} ann/desk",
            crate::auth::webauthn::b64u(&sk.cred_id),
            sk.public_key()
        );
        std::fs::write(&keys, format!("# approvers\n{passkey}\n")).expect("w");
        let k = keys.to_str().expect("utf8");
        let plan = Plan::new(&args(
            &root,
            &[
                "--init",
                "none",
                "--require-signed-jobs",
                k,
                "--approval-origin",
                "https://palisade.example.com",
                "--signed",
                "firewall,quarantine",
            ],
        ))
        .expect("plan");
        let env = plan.env_file();
        assert!(env.contains("\nAGENT_TRUSTED_KEYS_FILE=/etc/palisade-agent/trusted_keys\n"));
        assert!(env.contains("\nAGENT_REQUIRE_SIGNED=firewall,quarantine\n"));
        assert!(env.contains("\nAGENT_APPROVAL_ORIGIN=https://palisade.example.com\n"));
        let files = plan.files();
        let (_, body, mode) = files
            .iter()
            .find(|(p, _, _)| p == "/etc/palisade-agent/trusted_keys")
            .expect("keys file");
        assert!(body.contains(&passkey) && *mode == 0o644);
        // A passkey needs the origin; a broken file or action is refused before anything is written.
        let e = Plan::new(&args(
            &root,
            &["--init", "none", "--require-signed-jobs", k],
        ))
        .err()
        .expect("refused")
        .to_string();
        assert!(e.contains("--approval-origin"), "{e}");
        std::fs::write(&keys, "ed25519 AAAA\n").expect("w");
        assert!(
            Plan::new(&args(
                &root,
                &["--init", "none", "--require-signed-jobs", k]
            ))
            .is_err()
        );
        assert!(
            Plan::new(&args(&root, &["--init", "none"]))
                .expect("plan")
                .files()
                .iter()
                .all(|(p, _, _)| !p.ends_with("trusted_keys")),
            "off unless asked for"
        );
    }

    #[test]
    fn relay_hosts_get_no_clamd_setting() {
        let root = temp_root();
        let plan = Plan::new(&args(&root, &["--init", "none", "--relay"])).expect("plan");
        let env = plan.env_file();
        assert!(env.contains("AGENT_RELAY=true\n"));
        assert!(!env.contains("CLAMD_ENDPOINT"));
        assert!(
            env.lines().all(|l| l.starts_with('#') || !l.contains(' ')),
            "shell and systemd read it alike"
        );
        let env = Plan::new(&args(&root, &["--init", "none"]))
            .expect("plan")
            .env_file();
        assert!(!env.contains("AGENT_RELAY") && env.contains("CLAMD_ENDPOINT="));
    }

    #[test]
    fn relay_units_can_read_files_and_never_see_a_private_tmp() {
        let root = temp_root();
        let unit = |extra: &[&str]| {
            let mut a = vec!["--init", "systemd"];
            a.extend_from_slice(extra);
            Plan::new(&args(&root, &a)).expect("plan").systemd_unit()
        };
        let relay = unit(&["--relay"]);
        assert!(relay.contains("\nCapabilityBoundingSet=CAP_DAC_READ_SEARCH\n"));
        assert!(relay.contains("\nAmbientCapabilities=CAP_DAC_READ_SEARCH\n"));
        assert!(
            relay.contains("\nNoNewPrivileges=yes\n") && relay.contains("\nProtectSystem=strict\n")
        );
        for u in [unit(&[]), unit(&["--relay", "--no-read-all"])] {
            assert!(
                u.contains("\nCapabilityBoundingSet=\n") && u.contains("\nAmbientCapabilities=\n")
            );
            assert!(!u.contains("CAP_DAC"));
        }
        let rc = Plan::new(&args(&root, &["--init", "openrc", "--relay"]))
            .expect("plan")
            .openrc_script();
        assert!(rc.contains("capabilities=\"^cap_dac_read_search\""));
        // The unit's /tmp, /var/tmp and /dev are its own: such a root would look empty.
        for r in ["/tmp", "/var/tmp/x", "/dev/shm"] {
            let mut a = args(&root, &["--init", "systemd", "--relay"]);
            a.roots = vec![r.into()];
            let e = Plan::new(&a).err().expect("refused").to_string();
            assert!(e.contains("private"), "{e}");
            a.init = InitSystem::Openrc;
            assert!(
                Plan::new(&a).is_ok(),
                "{r} is fine without the unit's sandbox"
            );
        }
        assert!(!private_under_systemd("/tmpfiles") && !private_under_systemd("/srv/tmp"));
    }

    #[test]
    fn systemd_install_writes_a_hardened_unit() {
        let root = temp_root();
        std::fs::create_dir_all(root.join("run/systemd/system")).expect("mkdir");
        std::fs::create_dir_all(root.join("etc")).expect("mkdir");
        std::fs::write(root.join("etc/os-release"), "ID=ubuntu\nID_LIKE=debian\n").expect("w");
        let mut plan = Plan::new(&args(&root, &[])).expect("plan");
        assert_eq!(
            plan.init,
            InitSystem::Systemd,
            "detected from /run/systemd/system"
        );
        assert_eq!(plan.systemd_version, None, "not asked outside /");
        plan.systemd_version = Some(255);
        let out = write_files(&plan, &root, false).expect("write");
        assert!(out.iter().all(|(_, s)| *s == Written::Created));
        let env = std::fs::read_to_string(root.join("etc/palisade-agent/agent.env")).expect("env");
        assert_eq!(mode(&root.join("etc/palisade-agent/agent.env")), 0o600);
        assert!(env.contains("AGENT_SERVER_URL=https://nas.lan:8080\n"));
        assert!(env.contains("SCAN_ROOTS=/srv/media,/data\n"));
        assert!(env.contains("CLAMD_ENDPOINT=unix:///run/clamav/clamd.ctl\n"));
        assert!(
            env.contains("AGENT_SERVER_FINGERPRINT_FILE=/etc/palisade-agent/server_fingerprint\n")
        );
        assert!(
            !env.contains("AGENT_TOKEN_FILE"),
            "systemd passes it as a credential"
        );
        assert!(!env.contains("pal_agent_") && !env.contains("pal_enroll_"));
        assert!(
            env.lines().all(|l| l.starts_with('#') || !l.contains(' ')),
            "shell and systemd read it alike"
        );
        let unit = std::fs::read_to_string(root.join("etc/systemd/system/palisade-agent.service"))
            .expect("unit");
        for want in [
            "ExecStart=/usr/local/bin/palisade agent\n",
            "EnvironmentFile=/etc/palisade-agent/agent.env\n",
            "LoadCredential=agent_token:/etc/palisade-agent/agent_token\n",
            "Environment=AGENT_TOKEN_FILE=%d/agent_token\n",
            "DynamicUser=yes\n",
            "NoNewPrivileges=yes\n",
            "ProtectSystem=strict\n",
            "ReadOnlyPaths=-/srv/media -/data\n",
            "CapabilityBoundingSet=\n",
            "WantedBy=multi-user.target\n",
        ] {
            assert!(unit.contains(want), "missing {want:?}");
        }
        assert!(!unit.contains("SupplementaryGroups"));
        // The binary's own system call ABI, which is not systemd's on a 32-bit OS with a 64-bit kernel.
        let arch = format!("SystemCallArchitectures={SYSTEMD_ARCH}\n");
        assert!(unit.contains(&arch), "{unit}");
        #[cfg(target_arch = "x86_64")]
        assert_eq!(SYSTEMD_ARCH, "x86-64");
        #[cfg(target_arch = "aarch64")]
        assert_eq!(SYSTEMD_ARCH, "arm64");
        // A second run changes nothing.
        let again = write_files(&plan, &root, false).expect("again");
        assert!(again.iter().all(|(_, s)| *s == Written::Unchanged));
        // An edited file is not overwritten without --force, and nothing else is written.
        std::fs::write(root.join("etc/palisade-agent/agent.env"), "edited\n").expect("w");
        let e = write_files(&plan, &root, false).expect_err("changed");
        assert!(e.to_string().contains("--force"), "{e}");
        assert_eq!(
            std::fs::read_to_string(root.join("etc/palisade-agent/agent.env")).expect("r"),
            "edited\n"
        );
        let forced = write_files(&plan, &root, true).expect("force");
        assert!(forced.iter().any(|(_, s)| *s == Written::Replaced));
        assert_eq!(
            std::fs::read_to_string(root.join("etc/palisade-agent/agent.env.bak")).expect("bak"),
            "edited\n"
        );
        assert_eq!(mode(&root.join("etc/palisade-agent/agent.env")), 0o600);
        let steps = next_steps(&plan, &root, false).join("\n");
        assert!(steps.contains("systemctl enable --now palisade-agent"));
        assert!(
            steps.contains("--code-file ./enroll-code"),
            "the code goes in a file"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn old_systemd_gets_a_unit_without_credentials() {
        assert_eq!(
            parse_systemd_version("systemd 245 (245.4-4ubuntu3.22)\n+PAM +AUDIT"),
            Some(245)
        );
        assert_eq!(parse_systemd_version("systemd 239 (239-78.el8)"), Some(239));
        assert_eq!(parse_systemd_version("systemd 256.7\n"), None);
        assert_eq!(parse_systemd_version("systemd 257 (257.4-1)"), Some(257));
        assert_eq!(parse_systemd_version("bash: systemctl: not found"), None);
        let root = temp_root();
        let mut plan = Plan::new(&args(&root, &["--init", "systemd"])).expect("plan");
        for v in [Some(239), Some(245), Some(246), None] {
            plan.systemd_version = v;
            let unit = plan.systemd_unit();
            assert!(
                !unit.contains("LoadCredential") && !unit.contains("%d"),
                "{v:?}: {unit}"
            );
            for want in [
                "Environment=AGENT_TOKEN_FILE=/run/palisade-agent/agent_token\n",
                "RuntimeDirectory=palisade-agent\n",
                "RuntimeDirectoryMode=0700\n",
                "ExecStartPre=+/bin/sh -c 'umask 077 && cp /etc/palisade-agent/agent_token /run/palisade-agent/agent_token && chown --reference=/run/palisade-agent /run/palisade-agent/agent_token'\n",
                "DynamicUser=yes\n",
            ] {
                assert!(unit.contains(want), "{v:?}: missing {want:?}");
            }
        }
        plan.systemd_version = Some(247);
        let unit = plan.systemd_unit();
        assert!(unit.contains("LoadCredential=agent_token:/etc/palisade-agent/agent_token\n"));
        // A package manager killed at MemoryMax must not stop the agent; older systemd
        // would only warn about the key, so it is left out there.
        assert!(
            unit.contains("\nMemoryMax=512M\nOOMPolicy=continue\n"),
            "{unit}"
        );
        plan.systemd_version = None;
        assert!(plan.systemd_unit().contains("\nOOMPolicy=continue\n"));
        plan.systemd_version = Some(239);
        assert!(!plan.systemd_unit().contains("OOMPolicy"));
        assert!(!unit.contains("ExecStartPre") && !unit.contains("RuntimeDirectory"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_binary_must_be_root_owned_and_out_of_user_folders() {
        for bad in [
            "/tmp/palisade",
            "/var/tmp/x/palisade",
            "/dev/shm/palisade",
            "/home/bob/palisade",
            "/root/palisade",
        ] {
            let why = bin_problem(bad, Some((0, 0o100755, 0o40755))).expect(bad);
            assert!(why.contains("/usr/local/bin"), "{why}");
        }
        let ok = "/usr/local/bin/palisade";
        assert_eq!(bin_problem(ok, Some((0, 0o100755, 0o40755))), None);
        assert_eq!(bin_problem(ok, None), None, "not checked outside /");
        assert!(
            bin_problem(ok, Some((1000, 0o100755, 0o40755))).is_some_and(|w| w.contains("root"))
        );
        assert!(bin_problem(ok, Some((0, 0o100775, 0o40755))).is_some());
        assert!(bin_problem(ok, Some((0, 0o100757, 0o40755))).is_some());
        assert!(bin_problem(ok, Some((0, 0o100755, 0o41777))).is_some());
        // Through the command line too, before anything is written.
        let root = temp_root();
        let mut a = args(&root, &[]);
        a.bin = Some(PathBuf::from("/tmp/palisade"));
        assert!(Plan::new(&a).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_or_binary_files_are_conflicts() {
        let root = temp_root();
        let plan = Plan::new(&args(&root, &["--init", "none"])).expect("plan");
        let env = root.join("etc/palisade-agent/agent.env");
        std::fs::create_dir_all(env.parent().expect("p")).expect("mkdir");
        std::fs::write(&env, [0xff, 0xfe, 0x00, b'\n']).expect("w");
        let e = write_files(&plan, &root, false).expect_err("not UTF-8 is still someone's file");
        assert!(e.to_string().contains("--force"), "{e}");
        assert_eq!(std::fs::read(&env).expect("r"), [0xff, 0xfe, 0x00, b'\n']);
        // A folder where the file should be cannot be read: refused even with --force.
        std::fs::remove_file(&env).expect("rm");
        std::fs::create_dir(&env).expect("dir");
        let e = check_files(&plan, &root, true).expect_err("unreadable");
        assert!(e.to_string().contains("cannot be read"), "{e}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn openrc_install_copies_the_token_for_its_user() {
        let root = temp_root();
        std::fs::create_dir_all(root.join("run/openrc")).expect("mkdir");
        std::fs::create_dir_all(root.join("etc")).expect("mkdir");
        std::fs::write(root.join("etc/os-release"), "ID=alpine\n").expect("w");
        let plan = Plan::new(&args(&root, &["--allow", "scan"])).expect("plan");
        assert_eq!(plan.init, InitSystem::Openrc);
        write_files(&plan, &root, false).expect("write");
        let script = root.join("etc/init.d/palisade-agent");
        assert_eq!(mode(&script), 0o755);
        let s = std::fs::read_to_string(&script).expect("script");
        assert!(s.starts_with("#!/sbin/openrc-run\n"));
        for want in [
            "supervisor=supervise-daemon\n",
            "command=/usr/local/bin/palisade\n",
            "command_args=agent\n",
            "command_user=palisade-agent:palisade-agent\n",
            ". /etc/palisade-agent/agent.env\n",
            "install -m 0600 -o palisade-agent -g palisade-agent /etc/palisade-agent/agent_token /run/palisade-agent/agent_token\n",
        ] {
            assert!(s.contains(want), "missing {want:?}");
        }
        let env = std::fs::read_to_string(root.join("etc/palisade-agent/agent.env")).expect("env");
        assert!(env.contains("AGENT_TOKEN_FILE=/run/palisade-agent/agent_token\n"));
        assert!(env.contains("CLAMD_ENDPOINT=unix:///run/clamav/clamd.sock\n"));
        assert!(env.contains("AGENT_ALLOW=scan\n"));
        let steps = next_steps(&plan, &root, true).join("\n");
        assert!(steps.contains("adduser -S -D -H"), "{steps}");
        assert!(steps.contains("rc-update add palisade-agent default"));
        assert!(!steps.contains("agent enroll"), "already enrolled");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn no_init_prints_the_command() {
        let root = temp_root();
        let plan = Plan::new(&args(
            &root,
            &["--init", "auto", "--clamd", "tcp://10.0.0.2:3310"],
        ))
        .expect("plan");
        assert_eq!(plan.init, InitSystem::None, "a container has neither");
        let out = write_files(&plan, &root, false).expect("write");
        assert_eq!(out.len(), 1, "only agent.env");
        let env = std::fs::read_to_string(root.join("etc/palisade-agent/agent.env")).expect("env");
        assert!(env.contains("AGENT_TOKEN_FILE=/etc/palisade-agent/agent_token\n"));
        assert!(env.contains("CLAMD_ENDPOINT=tcp://10.0.0.2:3310\n"));
        assert_eq!(
            plan.run_command(),
            "sh -c 'set -a; . /etc/palisade-agent/agent.env; set +a; exec /usr/local/bin/palisade agent'"
        );
        assert!(
            next_steps(&plan, &root, true)
                .join("\n")
                .contains(&plan.run_command())
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn explicit_init_and_fedora_socket_group() {
        let root = temp_root();
        std::fs::create_dir_all(root.join("etc")).expect("mkdir");
        std::fs::write(
            root.join("etc/os-release"),
            "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n",
        )
        .expect("w");
        let plan = Plan::new(&args(&root, &["--init", "systemd"])).expect("plan");
        assert_eq!(plan.distro, "fedora");
        assert_eq!(plan.clamd, "unix:///run/clamd.scan/clamd.sock");
        assert!(
            plan.systemd_unit()
                .contains("SupplementaryGroups=virusgroup\n")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unsafe_values_are_refused() {
        let root = temp_root();
        let mut a = args(&root, &[]);
        a.roots = vec![PathBuf::from("/srv/my media")];
        assert!(Plan::new(&a).is_err(), "spaces would break the env file");
        let mut a = args(&root, &[]);
        a.roots = vec![PathBuf::from("relative")];
        assert!(Plan::new(&a).is_err());
        let mut a = args(&root, &[]);
        a.server = "http://nas.lan:8080".parse().expect("url");
        assert!(Plan::new(&a).is_err(), "plain HTTP is refused");
        let mut a = args(&root, &[]);
        a.allow = "scan,everything".into();
        assert!(Plan::new(&a).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn refresh_updates_is_opt_in_and_only_refreshes_the_index() {
        let root = temp_root();
        let touch = |p: &str| {
            let p = root.join(p);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, "").expect("write");
        };
        // Off by default: no extra files.
        let plan = Plan::new(&args(&root, &["--init", "systemd"])).expect("plan");
        assert!(plan.refresh.is_none());
        assert!(plan.files().iter().all(|f| !f.0.contains(REFRESH)));
        // Asked for, but no package manager here: refused, nothing guessed.
        let e = Plan::new(&args(&root, &["--init", "systemd", "--refresh-updates"]))
            .err()
            .expect("refused")
            .to_string();
        assert!(e.contains("no supported package manager"), "{e}");
        touch("var/lib/dpkg/status");
        touch("usr/bin/apt-get");
        let plan =
            Plan::new(&args(&root, &["--init", "systemd", "--refresh-updates"])).expect("plan");
        assert_eq!(
            plan.refresh.as_deref(),
            Some("/usr/bin/apt-get -q -q update")
        );
        let files = plan.files();
        let svc = &files
            .iter()
            .find(|f| f.0 == format!("/etc/systemd/system/{REFRESH}.service"))
            .expect("service")
            .1;
        assert!(svc.contains("\nExecStart=/usr/bin/apt-get -q -q update\n"));
        assert!(svc.contains("\nType=oneshot\n") && svc.contains("\nProtectHome=yes\n"));
        // ExecStartPost runs only once ExecStart succeeded.
        assert!(svc.contains(
            "\nExecStartPost=/bin/mkdir -p /var/lib/palisade\nExecStartPost=/bin/touch /var/lib/palisade/updates-refreshed\n"
        ));
        assert!(
            files
                .iter()
                .any(|f| f.0 == format!("/etc/systemd/system/{REFRESH}.timer"))
        );
        let steps = next_steps(&plan, &root, true);
        assert!(
            steps
                .iter()
                .any(|s| s.contains(&format!("{REFRESH}.timer")))
        );
        // OpenRC on Alpine: a daily periodic script, no shell expansion of anything given.
        let a = Plan::new(&args(&root, &["--init", "openrc", "--refresh-updates"])).expect("plan");
        let (path, body, mode) = a.files().pop().expect("script");
        assert!(path.ends_with(REFRESH) && mode == 0o755);
        let run = body
            .find("nice -n 19 /usr/bin/apt-get -q -q update >/dev/null || exit $?\n")
            .expect("refresh, stopping on failure");
        let stamp = body
            .find("touch /var/lib/palisade/updates-refreshed")
            .expect("stamp");
        assert!(run < stamp, "the stamp follows a successful refresh only");
        // Without a service manager there is nothing to schedule it with.
        assert!(Plan::new(&args(&root, &["--init", "none", "--refresh-updates"])).is_err());
        // pacman: refreshing alone is unsafe, so it is refused.
        let e = refresh_command(crate::updates::Manager::Pacman, "/usr/bin/pacman")
            .expect_err("refused")
            .to_string();
        assert!(e.contains("partial"), "{e}");
        assert_eq!(
            refresh_command(crate::updates::Manager::Dnf, "/usr/bin/dnf").expect("dnf"),
            "/usr/bin/dnf -q makecache"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
