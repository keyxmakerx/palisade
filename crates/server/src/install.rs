//! One-script host setup: the admin ticks what a host should run, and this builds a
//! bash script that installs it and enrolls the host as an agent.
//!
//! Every value that reaches the script is checked against a narrow character set here,
//! so nothing a form sends can break out of its quotes. The script writes the agent
//! token to a file and never prints it.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::auth::token::{hash_secret, random_secret};

/// Where the script keeps the agent's compose file, token and queue.
pub const DIR: &str = "/opt/palisade-agent";
/// How long a one-time install link works.
pub const TTL_MS: i64 = 30 * 60 * 1000;
/// Install links held at once; the oldest goes first.
const MAX_PENDING: usize = 20;
const MAX_PATHS: usize = 10;

/// clamd for the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Clamd {
    /// A `clamav/clamav` container next to the agent.
    Bundled,
    /// A clamd the host already runs, as `tcp://host:port`.
    External(String),
}

/// What one host gets. Build it with [`Plan::from_form`].
#[derive(Debug, Clone)]
pub struct Plan {
    pub name: String,
    pub server: String,
    pub fingerprint: Option<String>,
    pub install_docker: bool,
    pub clamd: Clamd,
    pub scan_roots: Vec<String>,
    pub realtime: Vec<String>,
    pub canary_dirs: Vec<String>,
    pub queue: bool,
    pub quarantine: bool,
    pub aide: bool,
    pub rkhunter: bool,
    pub baseline: bool,
    pub firewall: bool,
    pub auditd: bool,
    pub falco: bool,
    pub crowdsec: bool,
}

/// The form as posted; checkboxes are present or absent.
#[derive(Debug, Default, Clone, serde::Deserialize)]
pub struct Form {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub server: String,
    pub pin: Option<String>,
    pub docker: Option<String>,
    pub clamav: Option<String>,
    #[serde(default)]
    pub clamd_endpoint: String,
    #[serde(default)]
    pub scan_roots: String,
    #[serde(default)]
    pub realtime: String,
    #[serde(default)]
    pub canary_dirs: String,
    pub queue: Option<String>,
    pub quarantine: Option<String>,
    pub aide: Option<String>,
    pub rkhunter: Option<String>,
    pub baseline: Option<String>,
    pub firewall: Option<String>,
    pub auditd: Option<String>,
    pub falco: Option<String>,
    pub crowdsec: Option<String>,
    pub replace: Option<String>,
}

impl Form {
    /// The ticks a fresh page starts with.
    pub fn defaults(server: String) -> Self {
        let on = || Some("1".to_owned());
        Self {
            server,
            pin: on(),
            docker: on(),
            clamav: on(),
            scan_roots: "/data".into(),
            queue: on(),
            ..Self::default()
        }
    }
}

impl Plan {
    /// Check the form. `fingerprint` is this server's certificate, if it serves TLS itself.
    pub fn from_form(f: &Form, fingerprint: Option<String>) -> Result<Self, String> {
        let name = f.name.trim().to_owned();
        if !valid_name(&name) {
            return Err("Names are 1 to 64 letters, digits, dots, dashes or underscores.".into());
        }
        let server = server_url(&f.server)?;
        let fingerprint = if f.pin.is_some() {
            match fingerprint {
                Some(fp) if valid_fingerprint(&fp) => Some(fp),
                _ => return Err("This server has no certificate of its own to pin; untick the pin when a reverse proxy serves HTTPS.".into()),
            }
        } else {
            None
        };
        if server.starts_with("http://") && fingerprint.is_some() {
            return Err("A pinned certificate needs an https:// address.".into());
        }
        let clamd = if f.clamav.is_some() {
            Clamd::Bundled
        } else {
            Clamd::External(endpoint(&f.clamd_endpoint)?)
        };
        let scan_roots = paths(&f.scan_roots, "Scan folders")?;
        if scan_roots.is_empty() {
            return Err("Give at least one folder to scan.".into());
        }
        let realtime = paths(&f.realtime, "Real-time folders")?;
        if let Some(p) = realtime.iter().find(|p| !inside_any(p, &scan_roots)) {
            return Err(format!("{p} is not inside a scan folder."));
        }
        let canary_dirs = paths(&f.canary_dirs, "Canary folders")?;
        if let Some(p) = canary_dirs
            .iter()
            .find(|p| inside_any(p, &scan_roots) || scan_roots.iter().any(|r| inside(r, p)))
        {
            return Err(format!(
                "Canary folder {p} overlaps a scan folder; a scan would trip its decoys."
            ));
        }
        let aide = f.aide.is_some();
        Ok(Self {
            name,
            server,
            fingerprint,
            install_docker: f.docker.is_some(),
            clamd,
            scan_roots,
            realtime,
            canary_dirs,
            queue: f.queue.is_some(),
            quarantine: f.quarantine.is_some(),
            aide,
            rkhunter: f.rkhunter.is_some(),
            baseline: aide && f.baseline.is_some(),
            firewall: f.firewall.is_some(),
            auditd: f.auditd.is_some(),
            falco: f.falco.is_some(),
            crowdsec: f.crowdsec.is_some(),
        })
    }

    /// Whether the host needs Palisade's units (`host-setup`).
    pub fn managed(&self) -> bool {
        self.aide || self.rkhunter || self.firewall
    }

    /// What this host lets the server ask for.
    pub fn allow(&self) -> String {
        let mut v = vec!["scan", "canaries", "checks"];
        if self.aide || self.rkhunter {
            v.push("timers");
        }
        if self.baseline {
            v.push("baseline");
        }
        if self.firewall {
            v.push("firewall");
        }
        if self.quarantine {
            v.push("quarantine");
        }
        v.join(",")
    }

    /// The agent's compose file.
    pub fn compose(&self) -> String {
        let mut y = String::new();
        let mut l = |s: &str| {
            y.push_str(s);
            y.push('\n');
        };
        l(&format!(
            "# Palisade agent {}; written by the Palisade installer, which rewrites it on a re-run.",
            self.name
        ));
        l("services:");
        l("  palisade-agent:");
        l("    image: ghcr.io/keyxmakerx/palisade:latest");
        l("    container_name: palisade-agent");
        l("    command: agent");
        l("    restart: unless-stopped");
        l("    mem_limit: 256m  # caps memory if scans spike");
        if self.clamd == Clamd::Bundled {
            l("    depends_on:");
            l("      - clamav");
        }
        l("    environment:");
        l(&format!(
            "      AGENT_SERVER_URL: \"{}\"  # the server as this host reaches it",
            self.server
        ));
        l("      AGENT_TOKEN_FILE: /run/secrets/agent_token  # written by the installer, mode 600");
        if let Some(fp) = &self.fingerprint {
            l(&format!(
                "      AGENT_SERVER_FINGERPRINT: \"{fp}\"  # trusts exactly this server certificate"
            ));
        }
        if self.server.starts_with("http://") {
            l(
                "      AGENT_ALLOW_PLAINTEXT: \"true\"  # token and results unencrypted; only on a private VPN or mesh",
            );
        }
        let endpoint = match &self.clamd {
            Clamd::Bundled => "tcp://clamav:3310".to_owned(),
            Clamd::External(e) => e.clone(),
        };
        l(&format!(
            "      CLAMD_ENDPOINT: \"{endpoint}\"  # clamd must see the scan folders at the same paths"
        ));
        l(&format!(
            "      SCAN_ROOTS: \"{}\"  # folders this agent may scan",
            self.scan_roots.join(",")
        ));
        if !self.realtime.is_empty() {
            l(&format!(
                "      REALTIME_PATHS: \"{}\"  # scanned as soon as files are written",
                self.realtime.join(",")
            ));
        }
        if !self.canary_dirs.is_empty() {
            l(&format!(
                "      CANARY_DIRS: \"{}\"  # where the server may write decoys",
                self.canary_dirs.join(",")
            ));
        }
        l(&format!(
            "      AGENT_ALLOW: \"{}\"  # what this host lets the server ask for",
            self.allow()
        ));
        if self.queue {
            l("      AGENT_QUEUE_DIR: /queue  # keeps unsent results across restarts");
        }
        if self.quarantine {
            l("      QUARANTINE_DIR: /quarantine  # detections an admin moves aside");
        }
        if self.clamd == Clamd::Bundled {
            l("      CLAMD_MAX_STREAM_MB: \"1024\"  # matches the bundled clamd's limits");
        }
        l("      LOG_FORMAT: json  # one JSON object per line");
        l("    secrets:");
        l("      - agent_token");
        l("    read_only: true");
        l("    cap_drop:");
        l("      - ALL");
        l("    security_opt:");
        l("      - no-new-privileges:true");
        l("    volumes:");
        let mode = if self.quarantine { "rw" } else { "ro" };
        for p in &self.scan_roots {
            l(&format!("      - \"{p}:{p}:{mode}\""));
        }
        for p in &self.canary_dirs {
            l(&format!(
                "      - \"{p}:{p}\"  # read-write so decoys can be placed"
            ));
        }
        if self.queue {
            l("      - ./queue:/queue");
        }
        if self.quarantine {
            l("      - ./quarantine:/quarantine");
        }
        if self.aide {
            l("      - /var/log/aide:/var/log/aide:ro  # AIDE reports");
        }
        if self.rkhunter {
            l("      - /var/log/rkhunter.log:/var/log/rkhunter.log:ro  # rkhunter report");
        }
        if self.auditd {
            l("      - /var/log/audit:/var/log/audit:ro  # names who touched a canary");
        }
        if self.falco {
            l("      - /var/log/falco:/var/log/falco:ro  # Falco JSON alerts");
        }
        if self.managed() {
            l(
                "      - /run/dbus/system_bus_socket:/run/dbus/system_bus_socket:ro  # starts Palisade's host units",
            );
        }
        if self.aide || self.rkhunter {
            l(
                "      - /var/lib/palisade/timers:/var/lib/palisade/timers  # AIDE/rkhunter timer times",
            );
        }
        if self.firewall {
            l(
                "      - /var/lib/palisade/firewall:/var/lib/palisade/firewall  # firewall snapshots and plans",
            );
        }
        if self.clamd == Clamd::Bundled {
            l("");
            l("  clamav:");
            l(
                "    image: clamav/clamav:latest  # first start downloads signatures, which takes minutes",
            );
            l("    container_name: palisade-clamav");
            l("    restart: unless-stopped");
            l("    environment:");
            l("      CLAMD_CONF_StreamMaxLength: 1024M  # matches CLAMD_MAX_STREAM_MB");
            l("      CLAMD_CONF_MaxScanSize: 1024M  # keep at or above StreamMaxLength");
            l("      CLAMD_CONF_MaxFileSize: 1024M  # keep at or above StreamMaxLength");
            l("    volumes:");
            l("      - clamav-db:/var/lib/clamav  # signatures survive restarts");
            for p in &self.scan_roots {
                l(&format!("      - \"{p}:{p}:ro\""));
            }
        }
        l("");
        l("secrets:");
        l("  agent_token:");
        l("    file: ./agent_token  # owned by 10001, mode 600");
        if self.clamd == Clamd::Bundled {
            l("");
            l("volumes:");
            l("  clamav-db:");
        }
        y
    }

    /// The whole script. `token` is `None` for the preview shown on the page.
    pub fn script(&self, token: Option<&str>) -> String {
        let token_line = match token {
            Some(t) => {
                // Only ever a token this server made; refuse anything that could escape its quotes.
                assert!(valid_token(t), "agent token has an unexpected shape");
                format!("TOKEN='{t}'")
            }
            None => "TOKEN='<the token is put here when you generate the script>'".to_owned(),
        };
        let mut s = String::with_capacity(16 * 1024);
        s.push_str(HEAD);
        s.push_str(&format!(
            "# Agent {name} for {server}. The token in this file is a secret: delete the file after use.\n\
             SELF=${{BASH_SOURCE[0]:-}}\n\
             main() {{\n\
             set -euo pipefail\n\
             umask 077\n\
             AGENT={name}\n\
             DIR={dir}\n\
             {token_line}\n",
            name = sq(&self.name),
            server = self.server,
            dir = sq(DIR),
        ));
        s.push_str(PRELUDE);
        s.push_str(FINISH);
        let mut step = |title: &str, body: &str| {
            s.push_str(&format!("step {}\n{body}", sq(title)));
        };
        if self.install_docker {
            step("Docker", DOCKER_INSTALL);
        } else {
            step("Docker", DOCKER_CHECK);
        }
        if self.aide {
            step("AIDE (file integrity)", AIDE);
        }
        if self.rkhunter {
            step("rkhunter (rootkit checks)", RKHUNTER);
        }
        if self.firewall {
            step("nftables (firewall)", NFTABLES);
        }
        if self.auditd {
            step("auditd (who touched a canary)", AUDITD);
        }
        if self.falco {
            step("Falco (runtime alerts)", FALCO);
        }
        if self.crowdsec {
            step("CrowdSec and its firewall bouncer", CROWDSEC);
        }
        if self.managed() {
            step("Palisade host units", HOST_SETUP);
        }
        let mut dirs = String::new();
        for p in self.scan_roots.iter().chain(&self.canary_dirs) {
            dirs.push_str(&format!("mkdir_if_missing {}\n", sq(p)));
        }
        if self.queue {
            dirs.push_str("install -d -m 0700 -o 10001 -g 10001 \"$DIR/queue\"\n");
        }
        if self.quarantine {
            dirs.push_str("install -d -m 0700 -o 10001 -g 10001 \"$DIR/quarantine\"\n");
        }
        for p in &self.canary_dirs {
            dirs.push_str(&format!(
                "chown 10001 {p} || warn \"could not hand {p} to uid 10001; decoys can only be watched there\"\n",
                p = sq(p)
            ));
        }
        step(
            "Agent files",
            &format!(
                "install -d -m 0750 \"$DIR\"\n{dirs}\
                 printf '%s\\n' \"$TOKEN\" > \"$DIR/agent_token\"\n\
                 chown 10001:10001 \"$DIR/agent_token\"\n\
                 chmod 0600 \"$DIR/agent_token\"\n\
                 unset TOKEN\n\
                 cat > \"$DIR/docker-compose.yml\" <<'PALISADE_COMPOSE'\n{}PALISADE_COMPOSE\n\
                 ok \"wrote $DIR/docker-compose.yml and the token file\"\n",
                self.compose()
            ),
        );
        step("Start the agent", START);
        s.push_str("finish\n");
        if self.crowdsec {
            s.push_str("note \"CrowdSec protects this host on its own; Palisade's CrowdSec pages read the one LAPI set in CROWDSEC_LAPI_URL.\"\n");
        }
        if self.auditd && !self.canary_dirs.is_empty() {
            s.push_str("note \"Add canaries for this host on the Canaries page; it shows the auditd rule for each.\"\n");
        }
        s.push_str("}\nmain \"$@\" </dev/null\n");
        s
    }
}

/// Wraps a checked value in single quotes for bash.
fn sq(v: &str) -> String {
    format!("'{}'", v.replace('\'', r"'\''"))
}

pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

fn valid_token(t: &str) -> bool {
    t.starts_with(crate::db::agents::SECRET_PREFIX)
        && t.len() <= 128
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
}

fn valid_fingerprint(fp: &str) -> bool {
    fp.len() == 95
        && fp
            .split(':')
            .all(|b| b.len() == 2 && b.chars().all(|c| c.is_ascii_hexdigit()))
}

fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
}

/// `scheme://host[:port]`, nothing else.
pub fn server_url(raw: &str) -> Result<String, String> {
    let bad = || Err("The server address must look like https://host:8080.".to_owned());
    let Ok(u) = url::Url::parse(raw.trim()) else {
        return bad();
    };
    if !matches!(u.scheme(), "https" | "http")
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || !matches!(u.path(), "" | "/")
    {
        return bad();
    }
    let Some(host) = u.host_str() else {
        return bad();
    };
    if !host_ok(host) {
        return bad();
    }
    Ok(match u.port() {
        Some(p) => format!("{}://{host}:{p}", u.scheme()),
        None => format!("{}://{host}", u.scheme()),
    })
}

/// `tcp://host:port` for a clamd the host already runs.
fn endpoint(raw: &str) -> Result<String, String> {
    let bad = || {
        Err(
            "Give the clamd address as tcp://host:3310, or tick Run ClamAV on this host."
                .to_owned(),
        )
    };
    let Some(rest) = raw.trim().strip_prefix("tcp://") else {
        return bad();
    };
    let Some((host, port)) = rest.rsplit_once(':') else {
        return bad();
    };
    if !host_ok(host) || !port.parse::<u16>().is_ok_and(|p| p > 0) {
        return bad();
    }
    Ok(format!("tcp://{host}:{port}"))
}

/// Folders the container mounts at these same paths, so they may not shadow its own.
const RESERVED: [&str; 9] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/app",
    "/queue",
    "/quarantine",
    "/var/log",
    "/var/lib/palisade",
];

/// Absolute folders, one per line or comma-separated.
fn paths(raw: &str, what: &str) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = Vec::new();
    for p in raw
        .split([',', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let p = p.trim_end_matches('/');
        if !p.starts_with('/')
            || p.len() > 200
            || p.split('/').any(|c| c == ".." || c == ".")
            || p.contains("//")
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-+@".contains(c))
        {
            return Err(format!(
                "{what}: {p:?} must be an absolute path of letters, digits and / . _ - + @."
            ));
        }
        if p.is_empty() || RESERVED.iter().any(|r| inside(p, r) || inside(r, p)) {
            return Err(format!(
                "{what}: {} can't be mounted into the agent.",
                if p.is_empty() { "/" } else { p }
            ));
        }
        if !v.iter().any(|x| x == p) {
            v.push(p.to_owned());
        }
    }
    if v.len() > MAX_PATHS {
        return Err(format!("{what}: at most {MAX_PATHS}."));
    }
    Ok(v)
}

/// `p` is `root` or below it.
fn inside(p: &str, root: &str) -> bool {
    p == root || p.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}

fn inside_any(p: &str, roots: &[String]) -> bool {
    roots.iter().any(|r| inside(p, r))
}

/// One generated script waiting to be fetched once.
struct Entry {
    agent: String,
    script: String,
    expires: i64,
}

/// Install links in memory only: a restart drops them, and each works once.
#[derive(Default)]
pub struct Pending(Mutex<HashMap<String, Entry>>);

impl Pending {
    /// Keep `script` and return the code for its one-time link.
    pub fn add(&self, agent: &str, script: String, now: i64) -> String {
        let code = random_secret();
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| e.expires > now);
        while m.len() >= MAX_PENDING {
            let Some(oldest) = m
                .iter()
                .min_by_key(|(_, e)| e.expires)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            m.remove(&oldest);
        }
        m.insert(
            hash_secret(&code),
            Entry {
                agent: agent.to_owned(),
                script,
                expires: now + TTL_MS,
            },
        );
        code
    }

    /// The script for `code` and its agent's name, removed so it works only once.
    pub fn take(&self, code: &str, now: i64) -> Option<(String, String)> {
        if code.is_empty() || code.len() > 64 {
            return None;
        }
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let e = m.remove(&hash_secret(code))?;
        (e.expires > now).then_some((e.agent, e.script))
    }
}

const HEAD: &str = r#"#!/usr/bin/env bash
# Palisade host installer: sets up what was ticked in Admin > Agents > Set up a host, then starts the agent.
# Safe to run again; it rewrites the agent's files and leaves other settings alone.
"#;

const PRELUDE: &str = r#"step() { printf '\n==> %s\n' "$1"; }
ok() { printf '    ok: %s\n' "$1"; }
warn() { printf '    warning: %s\n' "$1" >&2; WARNINGS=$((WARNINGS + 1)); }
note() { printf 'Note: %s\n' "$1"; }
die() { printf 'error: %s\n' "$1" >&2; exit 1; }
WARNINGS=0
[ "$(id -u)" -eq 0 ] || die "run this as root, e.g. with sudo"
[ "$(uname -s)" = Linux ] || die "this installer is for Linux hosts"
command -v curl >/dev/null || die "curl is missing; install it and run this again"
[ "$(uname -m)" = x86_64 ] || die "the Palisade image is built for x86_64 only; this host is $(uname -m)"
if command -v apt-get >/dev/null; then PM=apt
elif command -v dnf >/dev/null; then PM=dnf
elif command -v yum >/dev/null; then PM=yum
else PM=none
fi
APT_FRESH=0
pkg() {
  case "$PM" in
    apt)
      if [ "$APT_FRESH" -eq 0 ]; then apt-get update -qq; APT_FRESH=1; fi
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "$@" ;;
    dnf|yum) "$PM" install -y -q "$@" ;;
    *) return 1 ;;
  esac
}
mkdir_if_missing() { [ -d "$1" ] || { install -d -m 0755 "$1"; ok "created $1"; }; }
"#;

const DOCKER_CHECK: &str = r#"command -v docker >/dev/null || die "Docker is missing; tick Install Docker or install it first"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
ok "$(docker --version)"
"#;

const DOCKER_INSTALL: &str = r#"if command -v docker >/dev/null; then
  ok "already installed: $(docker --version)"
else
  curl -fsSL https://get.docker.com -o /tmp/palisade-get-docker.sh
  sh /tmp/palisade-get-docker.sh >/dev/null
  rm -f /tmp/palisade-get-docker.sh
  systemctl enable --now docker >/dev/null 2>&1 || true
  ok "installed $(docker --version)"
fi
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
"#;

const AIDE: &str = r#"if command -v aide >/dev/null; then ok "already installed"
else pkg aide || die "could not install aide"; ok "installed"
fi
install -d -m 0755 /var/log/aide
if ls /var/lib/aide/aide.db* >/dev/null 2>&1; then
  ok "baseline already exists"
else
  echo "    building the first baseline; this can take several minutes"
  if command -v aideinit >/dev/null; then aideinit -y -f >/dev/null 2>&1 || warn "aideinit failed; run it by hand"
  else
    aide --init >/dev/null 2>&1 || true
    for f in /var/lib/aide/aide.db.new*; do if [ -e "$f" ]; then mv "$f" "${f/.new/}"; fi; done
  fi
  if ls /var/lib/aide/aide.db* >/dev/null 2>&1; then ok "baseline built"
  else warn "no AIDE baseline; checks will fail until one exists"
  fi
fi
"#;

const RKHUNTER: &str = r#"if command -v rkhunter >/dev/null; then ok "already installed"
elif pkg rkhunter; then ok "installed"
else warn "could not install rkhunter (on RHEL it needs EPEL); skipping"
fi
if command -v rkhunter >/dev/null; then
  rkhunter --propupd --nocolors >/dev/null 2>&1 || warn "rkhunter --propupd failed"
  touch /var/log/rkhunter.log && chmod 0644 /var/log/rkhunter.log
  ok "file properties recorded"
fi
"#;

const NFTABLES: &str = r#"if command -v nft >/dev/null; then ok "already installed"
else pkg nftables || die "could not install nftables"; ok "installed"
fi
"#;

const AUDITD: &str = r#"if command -v auditctl >/dev/null; then ok "already installed"
else
  case "$PM" in apt) pkg auditd ;; *) pkg audit ;; esac || die "could not install auditd"
  ok "installed"
fi
conf=/etc/audit/auditd.conf
if [ -f "$conf" ]; then
  if grep -qE '^\s*log_group\s*=' "$conf"; then sed -i -E 's/^\s*log_group\s*=.*/log_group = 10001/' "$conf"
  else echo 'log_group = 10001' >> "$conf"
  fi
fi
systemctl enable auditd >/dev/null 2>&1 || true
service auditd restart >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1 || warn "restart auditd by hand"
install -d /var/log/audit
chgrp 10001 /var/log/audit /var/log/audit/audit.log 2>/dev/null || true
chmod 0750 /var/log/audit
ok "the agent's group (10001) can read the audit log"
"#;

const FALCO: &str = r#"if command -v falco >/dev/null; then ok "already installed"
else
  case "$PM" in
    apt)
      pkg gnupg ca-certificates
      curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
      echo "deb [signed-by=/usr/share/keyrings/falco-archive-keyring.gpg] https://download.falco.org/packages/deb stable main" > /etc/apt/sources.list.d/falcosecurity.list
      APT_FRESH=0
      FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf pkg falco ;;
    dnf|yum)
      rpm --import https://falco.org/repo/falcosecurity-packages.asc
      curl -fsSL -o /etc/yum.repos.d/falcosecurity.repo https://falco.org/repo/falcosecurity-rpm.repo
      FALCO_FRONTEND=noninteractive FALCO_DRIVER_CHOICE=modern_ebpf pkg falco ;;
    *) false ;;
  esac || die "could not install Falco"
  ok "installed"
fi
install -d -m 0755 /etc/falco/config.d /var/log/falco
cat > /etc/falco/config.d/palisade.yaml <<'PALISADE_FALCO'
# Palisade reads JSON alerts from this file.
json_output: true
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
PALISADE_FALCO
systemctl enable falco-modern-bpf.service >/dev/null 2>&1 || true
systemctl restart falco-modern-bpf.service >/dev/null 2>&1 || warn "Falco did not start; see journalctl -u falco-modern-bpf"
ok "alerts go to /var/log/falco/events.json"
"#;

const CROWDSEC: &str = r#"if command -v cscli >/dev/null; then ok "already installed"
else
  [ "$PM" != none ] || die "no apt, dnf or yum to install CrowdSec with"
  curl -fsSL https://install.crowdsec.net -o /tmp/palisade-crowdsec-repo.sh
  sh /tmp/palisade-crowdsec-repo.sh >/dev/null
  rm -f /tmp/palisade-crowdsec-repo.sh
  APT_FRESH=0
  pkg crowdsec || die "could not install CrowdSec"
  ok "installed"
fi
if systemctl list-unit-files 'crowdsec-firewall-bouncer*' 2>/dev/null | grep -q bouncer; then ok "bouncer already installed"
elif command -v nft >/dev/null && pkg crowdsec-firewall-bouncer-nftables; then ok "nftables bouncer installed"
elif pkg crowdsec-firewall-bouncer-iptables; then ok "iptables bouncer installed"
else warn "could not install a firewall bouncer"
fi
"#;

const HOST_SETUP: &str = r#"if docker run --rm --user 0 -v /:/host ghcr.io/keyxmakerx/palisade:latest host-setup; then ok "units installed"
else warn "host-setup failed; Palisade still reads the reports, but cannot run checks or the firewall from the UI"
fi
"#;

const START: &str = r#"cd "$DIR"
docker compose pull -q
SINCE=$(date +%s)
docker compose up -d --remove-orphans
echo "    waiting up to 2 minutes for the agent to reach the server"
CONNECTED=0
for _ in $(seq 1 24); do
  if docker logs --since "$SINCE" palisade-agent 2>&1 | grep -q 'agent.connected'; then CONNECTED=1; break; fi
  sleep 5
done
if [ "$CONNECTED" -eq 1 ]; then ok "connected"
else warn "not connected yet; see: docker logs palisade-agent"
fi
"#;
/// Closing lines, shared by every script.
const FINISH: &str = r#"finish() {
  printf '\n'
  if [ "$WARNINGS" -eq 0 ]; then echo "Done. $AGENT shows under Admin > Agents."
  else echo "Done with $WARNINGS warning(s) above. $AGENT shows under Admin > Agents."
  fi
  if [ -n "$SELF" ] && [ -f "$SELF" ]; then echo "Delete this script now: $SELF holds the agent token."; fi
}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    fn form() -> Form {
        Form {
            name: "nas-2".into(),
            ..Form::defaults("https://100.82.0.5:8080".into())
        }
    }

    fn fp() -> Option<String> {
        Some(vec!["AB"; 32].join(":"))
    }

    #[test]
    fn defaults_build_a_bundled_agent() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        assert_eq!(p.clamd, Clamd::Bundled);
        assert_eq!(p.allow(), "scan,canaries,checks");
        let c = p.compose();
        assert!(c.contains("AGENT_SERVER_FINGERPRINT: \"AB:AB"));
        assert!(c.contains("clamav/clamav:latest") && c.contains("\"/data:/data:ro\""));
        assert!(!c.contains("system_bus_socket"));
    }

    #[test]
    fn script_holds_the_token_but_never_echoes_it() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        let t = "pal_agent_abcDEF123-_x";
        let s = p.script(Some(t));
        assert_eq!(
            s.matches(t).count(),
            1,
            "token appears once, in the assignment"
        );
        assert!(s.contains(&format!("TOKEN='{t}'")));
        for l in s.lines() {
            let l = l.trim_start();
            if l.starts_with("echo") || l.starts_with("printf") || l.starts_with("ok ") {
                assert!(
                    !l.contains("TOKEN") || l.contains("> \"$DIR/agent_token\""),
                    "{l}"
                );
            }
        }
        assert!(s.contains("unset TOKEN"));
        let preview = p.script(None);
        assert!(!preview.contains("pal_agent_"));
    }

    #[test]
    #[should_panic(expected = "unexpected shape")]
    fn odd_tokens_are_refused() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        let _ = p.script(Some("pal_agent_x';rm -rf /;'"));
    }

    #[test]
    fn unsafe_input_is_refused() {
        for (field, v) in [
            ("server", "https://x:8080/$(id)"),
            ("server", "https://user@x"),
            ("server", "ftp://x"),
            ("roots", "/data;rm -rf /"),
            ("roots", "/data/../etc"),
            ("roots", "relative"),
            ("roots", "/"),
            ("roots", "/proc/self"),
            ("roots", "/var"),
            ("roots", "/data with space"),
            ("roots", "/x'y"),
            ("endpoint", "tcp://h:99999"),
            ("endpoint", "tcp://h$(x):3310"),
            ("name", "a b"),
        ] {
            let mut f = form();
            match field {
                "server" => f.server = v.into(),
                "roots" => f.scan_roots = v.into(),
                "endpoint" => {
                    f.clamav = None;
                    f.clamd_endpoint = v.into();
                }
                _ => f.name = v.into(),
            }
            assert!(Plan::from_form(&f, fp()).is_err(), "{field}={v}");
        }
    }

    #[test]
    fn folders_must_fit_together() {
        let mut f = form();
        f.realtime = "/srv".into();
        assert!(Plan::from_form(&f, fp()).is_err());
        f.realtime = "/data/inbox".into();
        f.canary_dirs = "/data/secret".into();
        assert!(
            Plan::from_form(&f, fp()).is_err(),
            "canary inside a scan root"
        );
        f.canary_dirs = "/srv/bait".into();
        let p = Plan::from_form(&f, fp()).expect("plan");
        assert_eq!(p.realtime, ["/data/inbox"]);
    }

    #[test]
    fn pin_needs_a_certificate_and_https() {
        assert!(Plan::from_form(&form(), None).is_err());
        let mut f = form();
        f.server = "http://10.0.0.1:8080".into();
        assert!(Plan::from_form(&f, fp()).is_err());
        f.pin = None;
        let p = Plan::from_form(&f, None).expect("plan");
        assert!(p.compose().contains("AGENT_ALLOW_PLAINTEXT"));
    }

    #[test]
    fn everything_ticked() {
        let mut f = form();
        let on = || Some("1".to_owned());
        (
            f.aide,
            f.rkhunter,
            f.baseline,
            f.firewall,
            f.auditd,
            f.falco,
            f.crowdsec,
            f.quarantine,
        ) = (on(), on(), on(), on(), on(), on(), on(), on());
        f.clamav = None;
        f.clamd_endpoint = "tcp://10.0.0.2:3310".into();
        let p = Plan::from_form(&f, fp()).expect("plan");
        assert_eq!(
            p.allow(),
            "scan,canaries,checks,timers,baseline,firewall,quarantine"
        );
        let c = p.compose();
        assert!(c.contains("\"/data:/data:rw\"") && c.contains("/var/lib/palisade/firewall"));
        assert!(!c.contains("clamav/clamav"));
        let s = p.script(None);
        for want in [
            "host-setup",
            "falco-modern-bpf",
            "install.crowdsec.net",
            "aideinit",
            "log_group = 10001",
        ] {
            assert!(s.contains(want), "{want}");
        }
    }

    #[test]
    fn links_work_once_and_expire() {
        let p = Pending::default();
        let code = p.add("nas", "#!/bin/sh".into(), 1000);
        assert!(p.take("nope", 1000).is_none());
        assert_eq!(p.take(&code, 2000).expect("first").0, "nas");
        assert!(p.take(&code, 2000).is_none(), "second use");
        let code = p.add("nas", "x".into(), 1000);
        assert!(p.take(&code, 1000 + TTL_MS).is_none(), "expired");
    }
}
