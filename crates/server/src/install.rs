//! One-script host setup: the admin ticks what a host should run, and this builds a
//! bash script that installs it and enrolls the host as an agent.
//!
//! Every value that reaches the script is checked against a narrow character set here,
//! so nothing a form sends can break out of its quotes. The script writes the agent
//! token to a file and never prints it.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::auth::token::{hash_secret, random_secret};

pub mod server;

/// Where the script keeps the agent's compose file and state (token, host id, queue).
pub const DIR: &str = "/opt/palisade-agent";
/// How long a one-time install link works.
pub const TTL_MS: i64 = 30 * 60 * 1000;
/// How long the script's enrollment code works: the link window plus a slow install
/// (packages, an AIDE baseline, image pulls, clamd's first signature download).
pub const CODE_TTL_MIN: i64 = 4 * 60;
/// Install links held at once; the oldest goes first.
const MAX_PENDING: usize = 20;
const MAX_PATHS: usize = 10;

/// What scans the host's files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scanner {
    /// A `clamav/clamav` container next to the agent.
    Own,
    /// A clamd that already runs, as `tcp://host:port`.
    Existing(String),
    /// This server's clamd: the agent sends the files over HTTPS (relay mode).
    Server,
    /// Nothing: the host only gets its checks, canaries and firewall page.
    None,
}

impl Scanner {
    /// Its name in the form and the script.
    pub fn name(&self) -> &'static str {
        match self {
            Scanner::Own => "own",
            Scanner::Existing(_) => "existing",
            Scanner::Server => "server",
            Scanner::None => "none",
        }
    }
}

/// What one host gets. Build it with [`Plan::from_form`].
#[derive(Debug, Clone)]
pub struct Plan {
    pub name: String,
    pub server: String,
    pub fingerprint: Option<String>,
    pub install_docker: bool,
    pub scanner: Scanner,
    pub scan_roots: Vec<String>,
    pub realtime: Vec<String>,
    pub canary_dirs: Vec<String>,
    pub queue: bool,
    pub quarantine: bool,
    pub aide: bool,
    /// Folders AIDE leaves out besides the ones the script finds on the host.
    pub aide_exclude: Vec<String>,
    /// Build a new AIDE baseline even where there is one.
    pub aide_rebuild: bool,
    pub rkhunter: bool,
    pub baseline: bool,
    /// Turn on the daily timers of Palisade's host units.
    pub timers: bool,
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
    /// `own`, `existing`, `server` or `none`.
    #[serde(default)]
    pub scanner: String,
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
    #[serde(default)]
    pub aide_exclude: String,
    pub aide_rebuild: Option<String>,
    pub rkhunter: Option<String>,
    pub baseline: Option<String>,
    pub timers: Option<String>,
    pub firewall: Option<String>,
    pub auditd: Option<String>,
    pub falco: Option<String>,
    pub crowdsec: Option<String>,
    pub update: Option<String>,
}

impl Form {
    /// The ticks a fresh page starts with.
    pub fn defaults(server: String) -> Self {
        let on = || Some("1".to_owned());
        Self {
            server,
            pin: on(),
            docker: on(),
            scanner: "own".into(),
            scan_roots: "/data".into(),
            queue: on(),
            timers: on(),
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
        let scanner = match f.scanner.as_str() {
            "own" => Scanner::Own,
            "existing" => Scanner::Existing(endpoint(&f.clamd_endpoint)?),
            "server" if server.starts_with("http://") => {
                return Err(
                    "Files only go to this server's scanner over an https:// address.".into(),
                );
            }
            "server" => Scanner::Server,
            "none" => Scanner::None,
            _ => return Err("Pick what scans this host's files.".into()),
        };
        // Without a scanner the folders of a half-filled form mean nothing.
        let (scan_roots, realtime) = if scanner == Scanner::None {
            if f.quarantine.is_some() {
                return Err(
                    "Quarantine needs a scanner; host checks only find nothing to move.".into(),
                );
            }
            (Vec::new(), Vec::new())
        } else {
            (
                paths(&f.scan_roots, "Scan folders")?,
                paths(&f.realtime, "Real-time folders")?,
            )
        };
        if scan_roots.is_empty() && scanner != Scanner::None {
            return Err("Give at least one folder to scan.".into());
        }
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
        let aide_exclude = if aide {
            excludes(&f.aide_exclude)?
        } else {
            Vec::new()
        };
        Ok(Self {
            name,
            server,
            fingerprint,
            install_docker: f.docker.is_some(),
            scanner,
            scan_roots,
            realtime,
            canary_dirs,
            queue: f.queue.is_some(),
            quarantine: f.quarantine.is_some(),
            aide,
            aide_exclude,
            aide_rebuild: aide && f.aide_rebuild.is_some(),
            rkhunter: f.rkhunter.is_some(),
            baseline: aide && f.baseline.is_some(),
            timers: f.timers.is_some(),
            firewall: f.firewall.is_some(),
            auditd: f.auditd.is_some(),
            falco: f.falco.is_some(),
            crowdsec: f.crowdsec.is_some(),
        })
    }

    /// What the script installs, for the audit log.
    pub fn components(&self) -> String {
        let mut v = vec![
            match self.scanner {
                Scanner::Own => "clamav",
                Scanner::Existing(_) => "external clamd",
                Scanner::Server => "this server's scanner",
                Scanner::None => "no scanner",
            }
            .to_owned(),
        ];
        for (on, n) in [
            (self.install_docker, "docker"),
            (self.aide, "aide"),
            (self.rkhunter, "rkhunter"),
            (self.firewall, "nftables"),
            (self.auditd, "auditd"),
            (self.falco, "falco"),
            (self.crowdsec, "crowdsec"),
            (self.quarantine, "quarantine"),
            (self.managed() && self.timers, "daily checks"),
        ] {
            if on {
                v.push(n.to_owned());
            }
        }
        v.join(",")
    }

    /// Whether the ticks install host packages (apt, dnf or yum).
    pub fn needs_packages(&self) -> bool {
        self.aide || self.rkhunter || self.firewall || self.auditd || self.falco || self.crowdsec
    }

    /// Whether the host needs Palisade's units (`host-setup`).
    pub fn managed(&self) -> bool {
        self.aide || self.rkhunter || self.firewall
    }

    /// What this host lets the server ask for.
    pub fn allow(&self) -> String {
        let mut v = vec!["canaries", "checks"];
        if self.scanner != Scanner::None {
            v.insert(0, "scan");
        }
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
        if self.scanner == Scanner::Own {
            l("    depends_on:");
            l("      clamav:");
            l("        condition: service_healthy  # waits for clamd's signatures");
        }
        l("    environment:");
        l(&format!(
            "      AGENT_SERVER_URL: \"{}\"  # the server as this host reaches it",
            self.server
        ));
        l(
            "      AGENT_ENROLL_CODE_FILE: /app/data/enroll-code  # used once on first start, then deleted",
        );
        l("      AGENT_TOKEN_FILE: /app/data/agent_token  # written by the enrollment, mode 600");
        if self.fingerprint.is_some() {
            l(
                "      AGENT_SERVER_FINGERPRINT_FILE: /app/data/server_fingerprint  # pin from the code, kept here",
            );
        }
        if self.server.starts_with("http://") {
            l(
                "      AGENT_ALLOW_PLAINTEXT: \"true\"  # token and results unencrypted; only on a private VPN or mesh",
            );
        }
        let endpoint = match &self.scanner {
            Scanner::Own => Some("tcp://clamav:3310"),
            Scanner::Existing(e) => Some(e.as_str()),
            Scanner::Server => {
                l(
                    "      AGENT_RELAY: \"true\"  # no clamd here: files go to the server's, once an admin allows it",
                );
                None
            }
            Scanner::None => None,
        };
        if let Some(e) = endpoint {
            l(&format!(
                "      CLAMD_ENDPOINT: \"{e}\"  # clamd must see the scan folders at the same paths"
            ));
        }
        if !self.scan_roots.is_empty() {
            l(&format!(
                "      SCAN_ROOTS: \"{}\"  # folders this agent may scan",
                self.scan_roots.join(",")
            ));
        }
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
            l("      AGENT_QUEUE_DIR: /app/data/queue  # keeps unsent results across restarts");
        }
        if self.quarantine {
            l("      QUARANTINE_DIR: /quarantine  # detections an admin moves aside");
        }
        if self.scanner == Scanner::Own {
            l("      CLAMD_MAX_STREAM_MB: \"1024\"  # matches the bundled clamd's limits");
            l(
                "      CLAMD_MAX_FILE_MB: \"1024\"  # the bundled clamd's MaxFileSize and MaxScanSize",
            );
        }
        l("      LOG_FORMAT: json  # one JSON object per line");
        l("    read_only: true");
        l("    cap_drop:");
        l("      - ALL");
        l("    security_opt:");
        l("      - no-new-privileges:true");
        if self.managed() {
            l(&format!("      {}", crate::hostchecks::APPARMOR_OPT));
        }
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
        l("      - ./state:/app/data  # token, host id and queue; owned by 10001");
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
        if self.managed() {
            l(
                "      - /var/log/palisade:/var/log/palisade:ro  # reports of Palisade's AIDE, rkhunter, package and drift checks",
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
            l(
                "      - /etc/ssh/sshd_config:/etc/ssh/sshd_config:ro  # the agent keeps this host's SSH port open",
            );
            l("      - /etc/ssh/sshd_config.d:/etc/ssh/sshd_config.d:ro  # Port lines in drop-ins");
        }
        if self.scanner == Scanner::Own {
            l("");
            l("  clamav:");
            l(
                "    image: clamav/clamav:latest  # first start downloads signatures, which takes minutes",
            );
            l("    container_name: palisade-clamav");
            l("    restart: unless-stopped");
            l("    healthcheck:");
            l(
                "      test: [\"CMD\", \"clamdcheck.sh\"]  # answers once clamd has loaded its signatures",
            );
            l("      interval: 60s");
            l("      timeout: 10s");
            l("      retries: 3");
            l("      start_period: 10m");
            l("    environment:");
            l("      CLAMD_CONF_StreamMaxLength: 1024M  # matches CLAMD_MAX_STREAM_MB");
            l("      CLAMD_CONF_MaxScanSize: 1024M  # keep at or above StreamMaxLength");
            l("      CLAMD_CONF_MaxFileSize: 1024M  # keep at or above StreamMaxLength");
            l(
                "      CLAMD_CONF_ConcurrentDatabaseReload: \"no\"  # half the memory; scans wait seconds while signatures reload",
            );
            l("    volumes:");
            l("      - clamav-db:/var/lib/clamav  # signatures survive restarts");
            for p in &self.scan_roots {
                l(&format!("      - \"{p}:{p}:ro\""));
            }
        }
        if self.scanner == Scanner::Own {
            l("");
            l("volumes:");
            l("  clamav-db:");
        }
        y
    }

    /// The ticks and folders as bash variables, for the plan and the steps.
    fn settings(&self) -> String {
        let list = |v: &[String]| v.iter().map(|p| sq(p)).collect::<Vec<_>>().join(" ");
        let mut s = format!(
            "SCANNER={}\nSCAN_ROOTS=({})\nCANARY_DIRS=({})\nAIDE_EXTRA=({})\n",
            self.scanner.name(),
            list(&self.scan_roots),
            list(&self.canary_dirs),
            list(&self.aide_exclude),
        );
        for (name, on) in [
            ("WITH_DOCKER", self.install_docker),
            ("WITH_AIDE", self.aide),
            ("AIDE_REBUILD", self.aide_rebuild),
            ("WITH_RKHUNTER", self.rkhunter),
            ("WITH_FIREWALL", self.firewall),
            ("WITH_AUDITD", self.auditd),
            ("WITH_FALCO", self.falco),
            ("WITH_CROWDSEC", self.crowdsec),
            ("WITH_TIMERS", self.managed() && self.timers),
            ("MANAGED", self.managed()),
        ] {
            s.push_str(&format!("{name}={}\n", u8::from(on)));
        }
        s.push_str(&format!(
            "UNCONFINED={}\n",
            sq(crate::hostchecks::APPARMOR_UNCONFINED)
        ));
        s.push_str(&vital());
        s
    }

    /// The whole script.
    pub fn script(&self, cred: &Cred) -> String {
        let cred_line = match cred {
            Cred::Code(c) => {
                // Only ever a code this server made; refuse anything that could escape its quotes.
                assert!(valid_code(c), "enrollment code has an unexpected shape");
                format!("CODE='{c}'")
            }
            Cred::Preview => {
                "CODE='<a one-use enrollment code is put here when you create the script>'"
                    .to_owned()
            }
            Cred::Keep => "CODE=''  # updates an enrolled host; it keeps its own token".to_owned(),
        };
        let mut s = String::with_capacity(16 * 1024);
        s.push_str(HEAD);
        s.push_str(&format!(
            "# Agent {name} for {server}. The enrollment code in this file is a secret: delete the file after use.\n\
             SELF=${{BASH_SOURCE[0]:-}}\n\
             if [ -n \"$SELF\" ]; then SELF=$(readlink -f -- \"$SELF\" 2>/dev/null || true); fi\n\
             main() {{\n\
             set -euo pipefail\n\
             umask 022\n\
             NEEDS_PACKAGES={needs}\n\
             AGENT={name}\n\
             DIR={dir}\n\
             {cred_line}\n",
            name = sq(&self.name),
            server = self.server,
            dir = sq(DIR),
            needs = u8::from(self.needs_packages()),
        ));
        s.push_str(&self.settings());
        s.push_str(PRELUDE);
        s.push_str(FINISH);
        match cred {
            Cred::Keep => s.push_str(KEEP_CHECK),
            Cred::Code(_) | Cred::Preview => s.push_str(CODE_CHECK),
        }
        s.push_str(PLAN);
        s.push_str(AGENT_PLAN);
        s.push_str("options \"$@\"\naide_plan\nshow_plan\nconfirm\n");
        s.push_str(STEPS);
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
            step(
                "Palisade host units",
                &format!("{LATEST_IMAGE}{HOST_SETUP}"),
            );
        }
        let mut dirs = String::new();
        for p in self.scan_roots.iter().chain(&self.canary_dirs) {
            dirs.push_str(&format!("mkdir_if_missing {}\n", sq(p)));
        }
        dirs.push_str("install -d -m 0700 -o 10001 -g 10001 \"$DIR/state\"\n");
        if self.quarantine {
            dirs.push_str("install -d -m 0700 -o 10001 -g 10001 \"$DIR/quarantine\"\n");
        }
        for p in &self.canary_dirs {
            dirs.push_str(&format!(
                "if {{ command -v setfacl >/dev/null || pkg acl >/dev/null 2>&1; }} && setfacl -m u:10001:rwx {p}; then record acl {p}; ok \"uid 10001 may place decoys in {p}\"; else warn \"no ACLs on {p}; decoys there can only be watched\"; fi\n",
                p = sq(p)
            ));
        }
        step(
            "Agent files",
            &format!(
                "install -d -m 0750 \"$DIR\"\n{dirs}\
                 {WRITE_CODE}\
                 cat > \"$TMP/compose.yml\" <<'PALISADE_COMPOSE'\n{}PALISADE_COMPOSE\n\
                 apparmor_line \"$TMP/compose.yml\"\n\
                 put 644 \"$DIR/docker-compose.yml\" <\"$TMP/compose.yml\"\n\
                 put 700 \"$DIR/uninstall.sh\" <<'PALISADE_UNINSTALL'\n{UNINSTALL}PALISADE_UNINSTALL\n\
                 ok \"wrote $DIR/docker-compose.yml and $DIR/uninstall.sh\"\n",
                self.compose()
            ),
        );
        step("Start the agent", START);
        if self.managed() {
            step("Daily checks and AIDE's baseline", CHECKS);
        }
        s.push_str("finish\n");
        if self.scanner == Scanner::Server {
            s.push_str("note \"Nothing is scanned until you click Allow relay for $AGENT under Hosts > Agents: the server then sees the contents of the files it scans. The agent is not root, so files only root can read are reported as not scanned.\"\n");
        }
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

/// What the script hands the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cred {
    /// A one-use enrollment code; the agent swaps it for its own token on first start.
    Code(String),
    /// The page's preview: a placeholder, nothing usable.
    Preview,
    /// Updating a host that is already enrolled: no new credential at all.
    Keep,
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

/// `pal_enroll_` and 43 base64url characters, then optionally `.` and 64 lowercase hex digits.
pub fn valid_code(c: &str) -> bool {
    let (secret, fp) = match c.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (c, None),
    };
    secret
        .strip_prefix(crate::db::enrollments::CODE_PREFIX)
        .is_some_and(|r| {
            r.len() == 43
                && r.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
        })
        && fp.is_none_or(|f| {
            f.len() == 64
                && f.chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        })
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
    let bad =
        || Err("Give the clamd address as tcp://host:3310, or pick another scanner.".to_owned());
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

/// Folders that would shadow the container's own, break it, or hand it the Docker socket.
const RESERVED: [&str; 20] = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/var/run",
    "/tmp",
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/app",
    "/quarantine",
    "/var/log",
    "/var/lib/palisade",
    "/var/lib/docker",
    "/var/lib/clamav",
    "/opt/palisade-agent",
];

/// Folders AIDE is there to watch, so it never leaves them out. `aide-lib` holds the same list.
pub const VITAL: [&str; 18] = [
    "/etc",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/root",
    "/var",
    "/var/lib",
    "/etc/palisade",
];

fn vital() -> String {
    format!("VITAL=({})\n", VITAL.join(" "))
}

/// Folders AIDE leaves out, one per line or comma-separated.
fn excludes(raw: &str) -> Result<Vec<String>, String> {
    let v = plain_paths(raw, "Folders AIDE leaves out")?;
    if let Some(p) = v.iter().find(|p| VITAL.contains(&p.as_str())) {
        return Err(format!(
            "AIDE is there to watch {p}, so it can't be left out."
        ));
    }
    Ok(v)
}

/// Absolute folders to mount into the agent, one per line or comma-separated.
fn paths(raw: &str, what: &str) -> Result<Vec<String>, String> {
    let v = plain_paths(raw, what)?;
    if let Some(p) = v
        .iter()
        .find(|p| RESERVED.iter().any(|r| inside(p, r) || inside(r, p)))
    {
        return Err(format!("{what}: {p} can't be mounted into the agent."));
    }
    Ok(v)
}

/// Absolute folders of plain characters, never `/` itself.
fn plain_paths(raw: &str, what: &str) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = Vec::new();
    for p in raw
        .split([',', '\n'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        let p = p.trim_end_matches('/');
        if p.is_empty() {
            return Err(format!("{what}: / itself is not possible."));
        }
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
# Palisade host installer: sets up what was ticked in Hosts > Agents > Set up a host, then starts the agent.
# It says what it will do and asks first; --plan stops there, --yes doesn't ask.
# Safe to run again; it rewrites the agent's files and leaves other settings alone. /opt/palisade-agent/uninstall.sh takes it all away.
"#;

/// What it will do: the list for AIDE, the packages and the question.
const PLAN: &str = include_str!("install/plan.sh");
/// The agent's part of the plan, with the memory check.
const AGENT_PLAN: &str = include_str!("install/agent-plan.sh");
/// Helpers of the steps that change the host.
const STEPS: &str = include_str!("install/steps.sh");
/// Timers and AIDE's baseline.
const CHECKS: &str = include_str!("install/checks.sh");
/// Kept on the host as `uninstall.sh`; it holds no secret.
const UNINSTALL: &str = include_str!("install/uninstall.sh");

const PRELUDE: &str = r#"step() { printf '\n==> %s\n' "$1"; }
ok() { printf '    ok: %s\n' "$1"; }
warn() { printf '    warning: %s\n' "$1" >&2; WARNINGS=$((WARNINGS + 1)); }
note() { printf 'Note: %s\n' "$1"; }
die() { printf 'error: %s\n' "$1" >&2; exit 1; }
WARNINGS=0
[ "$(id -u)" -eq 0 ] || die "run this as root, e.g. with sudo"
[ "$(uname -s)" = Linux ] || die "this installer is for Linux hosts"
case "$(uname -m)" in x86_64|aarch64) ;; *) die "Palisade's images are for x86_64 and aarch64; on $(uname -m) use the static binary and 'palisade agent install'" ;; esac
command -v curl >/dev/null || die "curl is missing; install it and run this again"
if command -v apt-get >/dev/null; then PM=apt
elif command -v dnf >/dev/null; then PM=dnf
elif command -v yum >/dev/null; then PM=yum
else PM=none
fi
if [ "$NEEDS_PACKAGES" -eq 1 ] && [ "$PM" = none ]; then
  die "the ticked extras need apt, dnf or yum; untick them or install them by hand. Nothing was changed"
fi
case "$(getent passwd 10001 | cut -d: -f1)" in
  ""|palisade|clamv) ;;  # clamv: hosts set up before the rename
  *) die "uid 10001 belongs to $(getent passwd 10001 | cut -d: -f1) on this host, and Palisade runs as 10001. Nothing was changed" ;;
esac
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
"#;

/// Without a code, the host must already hold its agent state.
const KEEP_CHECK: &str = r#"[ -s "$DIR/state/agent_token" ] || die "$AGENT has no agent state in $DIR/state on this host. Use Re-enroll code on its row in Hosts > Agents, or remove it there and set the host up again. Nothing was changed"
"#;

/// A new enrollment would be ignored by an agent that still holds an old token.
const CODE_CHECK: &str = r#"[ ! -e "$DIR/state/agent_token" ] || die "this host already has agent state in $DIR/state. To change what it runs, make the script with Update this agent ticked; to enroll it afresh, remove $DIR/state first. Nothing was changed"
"#;

/// Puts the code where the agent reads it once; a host that already enrolled keeps its token.
/// The state folder belongs to the agent, so nothing is written through a link it placed there.
const WRITE_CODE: &str = r#"if [ -z "$CODE" ]; then ok "keeping the enrolled agent's token"
else
  (umask 077; printf '%s\n' "$CODE" > "$TMP/enroll-code")
  rm -f -- "$DIR/state/enroll-code"
  install -m 0600 -o 10001 -g 10001 "$TMP/enroll-code" "$DIR/state/enroll-code"
  rm -f -- "$TMP/enroll-code"
  ok "wrote the one-use enrollment code; the agent deletes it once enrolled"
fi
unset CODE
"#;

const DOCKER_CHECK: &str = r#"command -v docker >/dev/null || die "Docker is missing; tick Install Docker or install it first"
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
ok "$(docker --version)"
"#;

const DOCKER_INSTALL: &str = r#"if command -v docker >/dev/null; then
  ok "already installed: $(docker --version)"
else
  curl -fsSL https://get.docker.com -o "$TMP/get-docker.sh"
  sh "$TMP/get-docker.sh" >/dev/null || die "Docker's installer does not support this distribution; install Docker by hand and run this again"
  systemctl enable --now docker >/dev/null 2>&1 || true
  ok "installed $(docker --version)"
fi
docker compose version >/dev/null 2>&1 || die "the docker compose plugin is missing"
"#;

const AIDE: &str = r#"if command -v aide >/dev/null && { [ -f /etc/aide/aide.conf ] || [ -f /etc/aide.conf ]; }; then ok "already installed"
else
  # On Debian and Ubuntu the config and aideinit are in aide-common, which aide only recommends.
  case "$PM" in apt) pkg aide aide-common ;; *) pkg aide ;; esac || die "could not install aide"
  ok "installed"
fi
[ -d /var/log/aide ] || install -d -m 0755 /var/log/aide
"#;

const RKHUNTER: &str = r#"if command -v rkhunter >/dev/null; then ok "already installed"
elif pkg rkhunter; then ok "installed"
else warn "could not install rkhunter (on RHEL it needs EPEL); its report stays empty"
fi
touch /var/log/rkhunter.log && chmod 0644 /var/log/rkhunter.log
if command -v rkhunter >/dev/null; then
  if ls /var/lib/rkhunter/db/rkhunter.dat >/dev/null 2>&1; then ok "file properties already recorded; accept changes from the Integrity page"
  else rkhunter --propupd --nocolors >/dev/null 2>&1 || warn "rkhunter --propupd failed"; ok "file properties recorded"
  fi
  # unhide finds processes hidden from ps; rkhunter runs it once it is installed and the test is on.
  if command -v unhide >/dev/null || command -v unhide-linux >/dev/null || pkg unhide; then
    loc=/etc/rkhunter.conf.local
    if ! grep -qs '^# Palisade: hidden-process check on' "$loc"; then
      printf '%s\n' '# Palisade: hidden-process check on (unhide); the default exclusions of other tests kept.' \
        'DISABLE_TESTS=suspscan deleted_files packet_cap_apps apps' >>"$loc"
      record rkhunter hidden_procs
    fi
    ok "unhide installed; rkhunter now looks for hidden processes"
  else warn "could not install unhide; rkhunter skips its hidden-process check"
  fi
  # Package hooks that rebuild rkhunter's properties would look like tampering; Palisade accepts them instead.
  if [ -f /etc/default/rkhunter ] && grep -qE '^APT_AUTOGEN="?(true|yes)' /etc/default/rkhunter; then
    sed -i 's/^APT_AUTOGEN=.*/APT_AUTOGEN="false"/' /etc/default/rkhunter && record rkhunter autogen && ok "APT_AUTOGEN off: accept new properties from Host checks"
  fi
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
systemctl enable auditd >/dev/null 2>&1 || true
systemctl start auditd >/dev/null 2>&1 || service auditd start >/dev/null 2>&1 || warn "start auditd by hand"
# Up to 0.3.0 this script opened the folder to every user.
if [ -d /var/log/audit ]; then chmod o= /var/log/audit; else install -d -m 0750 /var/log/audit; fi
audit_group
if acl_read /var/log/audit; then ok "uid 10001 (Palisade) may read the audit log"
else warn "no setfacl, so Palisade cannot read the audit log; canary alerts will not name who touched a file"
fi
"#;

const FALCO: &str = r#"if command -v falco >/dev/null; then ok "already installed"
else
  case "$PM" in
    apt)
      pkg gnupg ca-certificates
      curl -fsSL https://falco.org/repo/falcosecurity-packages.asc | gpg --dearmor --yes -o /usr/share/keyrings/falco-archive-keyring.gpg
      chmod 0644 /usr/share/keyrings/falco-archive-keyring.gpg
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
put 644 /etc/falco/config.d/palisade.yaml <<'PALISADE_FALCO'
# Palisade reads JSON alerts from this file; warning and above only.
json_output: true
priority: warning
file_output:
  enabled: true
  keep_alive: false
  filename: /var/log/falco/events.json
PALISADE_FALCO
put 644 /etc/logrotate.d/palisade-falco <<'PALISADE_ROTATE'
# Keeps Falco's alert file from filling the disk.
/var/log/falco/events.json {
  daily
  rotate 7
  maxsize 100M
  missingok
  notifempty
  compress
  copytruncate
}
PALISADE_ROTATE
systemctl enable falco-modern-bpf.service >/dev/null 2>&1 || true
systemctl restart falco-modern-bpf.service >/dev/null 2>&1 || warn "Falco did not start; see journalctl -u falco-modern-bpf"
ok "alerts go to /var/log/falco/events.json"
"#;

const CROWDSEC: &str = r#"if command -v cscli >/dev/null; then ok "already installed"
else
  curl -fsSL https://install.crowdsec.net -o "$TMP/crowdsec-repo.sh"
  sh "$TMP/crowdsec-repo.sh" >/dev/null
  APT_FRESH=0
  pkg crowdsec || die "could not install CrowdSec"
  ok "installed"
fi
if systemctl list-unit-files 'crowdsec-firewall-bouncer*' 2>/dev/null | grep 'bouncer' >/dev/null; then ok "bouncer already installed"
elif command -v nft >/dev/null && pkg crowdsec-firewall-bouncer-nftables; then ok "nftables bouncer installed"
elif pkg crowdsec-firewall-bouncer-iptables; then ok "iptables bouncer installed"
else warn "could not install a firewall bouncer"
fi
"#;

/// `host-setup` must match the agent's version.
const LATEST_IMAGE: &str = r#"IMAGE=ghcr.io/keyxmakerx/palisade:latest
docker pull -q "$IMAGE" >/dev/null 2>&1 || true
"#;

const HOST_SETUP: &str = r#"UNITS=0
if docker run --rm --user 0 --security-opt apparmor=unconfined -v /:/host "$IMAGE" host-setup; then UNITS=1; ok "units installed"
else warn "host-setup failed; Palisade still reads the reports, but cannot run checks or the firewall from the UI"
fi
"#;

const START: &str = r#"cd "$DIR"
docker compose pull -q || warn "could not fetch newer images; using the ones on this host"
SINCE=$(date +%s)
docker compose up -d --remove-orphans
echo "    waiting up to 2 minutes for the agent to reach the server"
CONNECTED=0
for _ in $(seq 1 24); do
  # grep without -q reads to the end, so pipefail never sees docker logs cut off.
  if docker logs --since "$SINCE" palisade-agent 2>&1 | grep 'agent.connected' >/dev/null; then CONNECTED=1; break; fi
  sleep 5
done
if [ "$CONNECTED" -eq 1 ]; then ok "connected"
else warn "not connected yet; see: docker logs palisade-agent"
fi
"#;

/// Closing lines, shared by every script.
const FINISH: &str = r#"finish() {
  printf '\n'
  if [ "$WARNINGS" -eq 0 ]; then echo "Done. $AGENT shows under Hosts > Agents."
  else echo "Done with $WARNINGS warning(s) above. $AGENT shows under Hosts > Agents."
  fi
  echo "To take it off this host again: sudo $DIR/uninstall.sh"
  if [ -n "$SELF" ] && [ -f "$SELF" ]; then echo "Delete this script now: $SELF held a one-use enrollment code."; fi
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

    fn code() -> String {
        format!("pal_enroll_{}.{}", "A".repeat(43), "ab".repeat(32))
    }

    #[test]
    fn defaults_build_a_bundled_agent() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        assert_eq!(p.scanner, Scanner::Own);
        assert_eq!(p.allow(), "scan,canaries,checks");
        let c = p.compose();
        assert!(c.contains("AGENT_SERVER_FINGERPRINT_FILE: /app/data/server_fingerprint"));
        assert!(c.contains("AGENT_ENROLL_CODE_FILE: /app/data/enroll-code"));
        assert!(c.contains("- ./state:/app/data"));
        assert!(c.contains("clamav/clamav:latest") && c.contains("\"/data:/data:ro\""));
        assert!(c.contains("condition: service_healthy"));
        assert!(!c.contains("system_bus_socket") && !c.contains("secrets:"));
        assert!(!c.contains("apparmor"), "only with the system bus");
    }

    #[test]
    fn script_holds_the_code_but_never_echoes_it() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        let c = code();
        let s = p.script(&Cred::Code(c.clone()));
        assert_eq!(
            s.matches(&c).count(),
            1,
            "code appears once, in the assignment"
        );
        assert!(s.contains(&format!("CODE='{c}'")));
        for l in s.lines() {
            let l = l.trim_start();
            if l.starts_with("echo") || l.starts_with("printf") || l.starts_with("ok ") {
                assert!(
                    !l.contains("$CODE") || l.contains("> \"$DIR/state/enroll-code\""),
                    "{l}"
                );
            }
        }
        assert!(s.contains("unset CODE") && !s.contains("pal_agent_"));
        assert!(!p.script(&Cred::Preview).contains("pal_enroll_"));
        let keep = p.script(&Cred::Keep);
        assert!(!keep.contains("pal_enroll_") && keep.contains("has no agent state"));
    }

    #[test]
    #[should_panic(expected = "unexpected shape")]
    fn odd_codes_are_refused() {
        let p = Plan::from_form(&form(), fp()).expect("plan");
        let _ = p.script(&Cred::Code("pal_enroll_x';rm -rf /;'".into()));
    }

    #[test]
    fn code_shapes() {
        assert!(valid_code(&code()));
        assert!(valid_code(&format!(
            "pal_enroll_{}",
            "a-_9".repeat(10) + "abc"
        )));
        assert!(!valid_code(&format!("pal_enroll_{}", "A".repeat(42))));
        assert!(!valid_code(&format!(
            "pal_enroll_{}.{}",
            "A".repeat(43),
            "AB".repeat(32)
        )));
        assert!(!valid_code(&format!("pal_agent_{}", "A".repeat(43))));
        assert!(!valid_code(&format!("pal_enroll_{}'", "A".repeat(42))));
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
            ("roots", "/var/run/docker"),
            ("roots", "/etc"),
            ("roots", "/tmp/x"),
            ("roots", "/opt"),
            ("endpoint", "tcp://h:99999"),
            ("endpoint", "tcp://h$(x):3310"),
            ("name", "a b"),
            ("exclude", "/"),
            ("exclude", "/etc"),
            ("exclude", "/usr/"),
            ("exclude", "/srv/$(id)"),
            ("exclude", "srv"),
            ("scanner", ""),
            ("scanner", "sever"),
        ] {
            let mut f = form();
            match field {
                "server" => f.server = v.into(),
                "scanner" => f.scanner = v.into(),
                "exclude" => {
                    f.aide = Some("1".into());
                    f.aide_exclude = v.into();
                }
                "roots" => f.scan_roots = v.into(),
                "endpoint" => {
                    f.scanner = "existing".into();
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
        f.scanner = "existing".into();
        f.clamd_endpoint = "tcp://10.0.0.2:3310".into();
        let p = Plan::from_form(&f, fp()).expect("plan");
        assert_eq!(
            p.allow(),
            "scan,canaries,checks,timers,baseline,firewall,quarantine"
        );
        let c = p.compose();
        assert!(c.contains("\"/data:/data:rw\"") && c.contains("/var/lib/palisade/firewall"));
        assert!(c.contains("- no-new-privileges:true\n      - apparmor=palisade-container  #"));
        assert!(!c.contains("clamav/clamav"));
        let s = p.script(&Cred::Preview);
        assert!(c.contains("/etc/ssh/sshd_config:/etc/ssh/sshd_config:ro"));
        for want in [
            "host-setup",
            "falco-modern-bpf",
            "install.crowdsec.net",
            "/usr/local/libexec/palisade/aide-init",
            "dailyaidecheck.timer",
            "PALISADE_UNINSTALL",
            "setfacl -m u:10001:rx",
            "priority: warning",
            "copytruncate",
            "NEEDS_PACKAGES=1",
            "pkg unhide",
            "pkg aide aide-common",
            "APT_AUTOGEN=\"false\"",
        ] {
            assert!(s.contains(want), "{want}");
        }
        assert!(c.contains("/var/log/palisade:/var/log/palisade:ro"));
        lint(&s);
    }

    /// The whole script parses, and shellcheck has nothing to say where it is installed (CI has both).
    pub(super) fn lint(s: &str) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        for cmd in [
            &["bash", "-n"][..],
            &["shellcheck", "-s", "bash", "-S", "warning", "-"],
        ] {
            let Ok(mut child) = Command::new(cmd[0])
                .args(&cmd[1..])
                .stdin(Stdio::piped())
                .spawn()
            else {
                continue;
            };
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(s.as_bytes()).expect("write");
            drop(stdin);
            assert!(
                child.wait().expect(cmd[0]).success(),
                "{} refused the script",
                cmd[0]
            );
        }
    }

    #[test]
    fn each_scanner_gets_its_own_compose_file() {
        let plan = |scanner: &str| {
            let mut f = form();
            f.scanner = scanner.into();
            f.aide = Some("1".into());
            f.aide_exclude = "/srv/media, /mnt/x".into();
            Plan::from_form(&f, fp()).expect("plan")
        };
        let own = plan("own");
        assert!(
            own.compose()
                .contains("CLAMD_CONF_ConcurrentDatabaseReload: \"no\"")
        );

        let server = plan("server");
        let c = server.compose();
        assert!(c.contains("AGENT_RELAY: \"true\"") && c.contains("SCAN_ROOTS: \"/data\""));
        assert!(!c.contains("CLAMD_ENDPOINT") && !c.contains("clamav"));
        let s = server.script(&Cred::Keep);
        assert!(s.contains("SCANNER=server\nSCAN_ROOTS=('/data')\n") && s.contains("Allow relay"));

        let none = plan("none");
        let c = none.compose();
        assert_eq!(none.allow(), "canaries,checks,timers");
        assert!(
            none.scan_roots.is_empty() && !c.contains("SCAN_ROOTS") && !c.contains("/data:/data")
        );
        assert!(!c.contains("CLAMD") && !c.contains("AGENT_RELAY"));
        let s = none.script(&Cred::Keep);
        assert!(s.contains("AIDE_EXTRA=('/srv/media' '/mnt/x')"));
        assert!(s.contains("WITH_TIMERS=1") && !s.contains("Allow relay"));
        for p in [own, server, none] {
            lint(&p.script(&Cred::Keep));
        }

        let mut f = form();
        f.scanner = "none".into();
        f.quarantine = Some("1".into());
        assert!(Plan::from_form(&f, fp()).is_err(), "nothing finds files");
        f.quarantine = None;
        f.scanner = "server".into();
        f.server = "http://10.0.0.1:8080".into();
        f.pin = None;
        assert!(Plan::from_form(&f, None).is_err(), "files over plain HTTP");
    }

    #[test]
    fn aide_lib_watches_the_same_folders() {
        let lib = include_str!("../../../examples/host-checks/aide-lib");
        for p in VITAL {
            assert!(
                lib.contains(&format!(" {p}/ ")) || lib.contains(&format!(" {p}/)")),
                "{p}"
            );
        }
    }

    #[test]
    fn uninstall_holds_no_secret() {
        assert!(!UNINSTALL.contains("PALISADE_UNINSTALL") && !UNINSTALL.contains("CODE"));
        lint(UNINSTALL);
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
